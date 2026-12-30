"""Canonical configuration provenance manifests and safe capability inventory (`scout.provenance/v1`).

Guarantees:
- Distinguishes `configured`, `discovered_or_cached`, `advertised`,
  `actually_invoked`, `unavailable`, and `not_applicable`.
- Local caches (`models_cache.json`, `codex_apps_tools`, remote plugins) NEVER
  establish prompt injection or model inference identity.
- Canonical `semantic_digest` binds material settings and resolved executable or
  wrapper content digests while remaining invariant to timestamps, run IDs,
  attempt directories, and clean relocation.
- Never includes credentials, raw environment dumps, hostnames, usernames, IPs,
  or personal directories.
"""

from __future__ import annotations

import hashlib
import json
import os
import platform
import subprocess
import sys
from collections.abc import Mapping, Sequence
from typing import Any

from . import PROVENANCE_SCHEMA_VERSION

PROVENANCE_VERSION = "1.0.0"
ADAPTER_VERSIONS: dict[str, str] = {
    "deterministic": "1.0.0",
    "codex": "1.1.0",
    "generic_cli": "1.0.0",
}
PARSER_VERSIONS: dict[str, str] = {
    "none": "1.0.0",
    "codex_jsonl": "1.1.0",
    "generic_jsonl": "1.0.0",
}


def canonical_digest(obj: Any) -> str:
    payload = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def _file_sha256(path: str) -> str | None:
    if not path or not os.path.isfile(path):
        return None
    h = hashlib.sha256()
    try:
        with open(path, "rb") as stream:
            for chunk in iter(lambda: stream.read(65536), b""):
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return None


def _tree_digest(path: str) -> str | None:
    if not path or not os.path.isdir(path):
        return None
    h = hashlib.sha256()
    for root, dirs, files in os.walk(path):
        dirs[:] = sorted(d for d in dirs if d not in ("__pycache__", ".git", ".scout-bench-state"))
        for fname in sorted(files):
            if fname.endswith(".pyc"):
                continue
            fpath = os.path.join(root, fname)
            rel = os.path.relpath(fpath, path).replace(os.sep, "/")
            h.update(rel.encode("utf-8") + b"\0")
            try:
                with open(fpath, "rb") as stream:
                    h.update(stream.read())
            except OSError:
                continue
            h.update(b"\0")
    return h.hexdigest()


def get_scout_revision_info() -> dict[str, Any]:
    """Return Scout package digest and optional Git revision without failing in relocated installs."""
    pkg_dir = os.path.dirname(os.path.abspath(__file__))
    hub_root = os.path.abspath(os.path.join(pkg_dir, "..", ".."))
    candidate_digest = _tree_digest(pkg_dir)
    git_rev: str | None = None
    if os.path.exists(os.path.join(hub_root, ".git")):
        try:
            proc = subprocess.run(
                ["git", "-C", hub_root, "rev-parse", "HEAD"],
                capture_output=True,
                text=True,
                timeout=3.0,
                shell=False,
            )
            if proc.returncode == 0 and proc.stdout.strip():
                git_rev = proc.stdout.strip()
        except (OSError, subprocess.SubprocessError):
            git_rev = None
    return {
        "scout_git_revision": git_rev,
        "scout_candidate_digest": candidate_digest,
    }


def _safe_host_runtime() -> dict[str, Any]:
    """Sanitized host runtime metadata with zero machine identifiers (no hostname/user/IP)."""
    return {
        "os": platform.system(),
        "os_release_major": platform.release().split(".")[0] if platform.release() else "unknown",
        "arch": platform.machine(),
        "python_version": f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}",
    }


def infer_adapter_name(arm_config: Mapping[str, Any]) -> str:
    ex = arm_config.get("executor") or {}
    if isinstance(ex, Mapping) and ex.get("adapter"):
        return str(ex["adapter"])
    kind = str(ex.get("kind") or "deterministic") if isinstance(ex, Mapping) else "deterministic"
    if kind == "deterministic":
        return "deterministic"
    parser = str(ex.get("output_parser") or "none") if isinstance(ex, Mapping) else "none"
    cmd = ex.get("command") or [] if isinstance(ex, Mapping) else []
    first = os.path.basename(str(cmd[0])) if cmd else ""
    if parser == "codex_jsonl" or first == "codex" or ex.get("codex_home_mode"):
        return "codex"
    return "generic_cli"


def extract_model_declaration(arm_config: Mapping[str, Any]) -> dict[str, Any]:
    """Normalize arm model policy and requested selector fields cleanly."""
    ex = arm_config.get("executor") or {}
    kind = str(ex.get("kind") or "deterministic") if isinstance(ex, Mapping) else "deterministic"
    raw_mspec = arm_config.get("model_spec")
    mspec: Mapping[str, Any] = raw_mspec if isinstance(raw_mspec, Mapping) else {}
    provider = arm_config.get("provider") or mspec.get("provider")
    model = arm_config.get("model_id") or mspec.get("model")
    revision = arm_config.get("model_revision") or mspec.get("revision")
    effort = arm_config.get("effort") or mspec.get("effort")
    req_exact = bool(arm_config.get("require_exact_revision", mspec.get("require_exact_revision", False)))

    raw_policy = arm_config.get("model_policy")
    if kind == "deterministic" and raw_policy is None:
        policy = "not_applicable"
    elif raw_policy is not None:
        policy = str(raw_policy)
    elif model is not None or provider is not None:
        policy = "requested_model"
    else:
        policy = "harness_default"

    return {
        "policy": policy,
        "provider": str(provider) if provider is not None else None,
        "model": str(model) if model is not None else None,
        "revision": str(revision) if revision is not None else None,
        "require_exact_revision": req_exact,
        "effort": str(effort) if effort is not None else None,
        "sampling": dict(arm_config.get("sampling") or {}) if isinstance(arm_config.get("sampling"), Mapping) else None,
        "limits": dict(arm_config.get("limits") or {}) if isinstance(arm_config.get("limits"), Mapping) else None,
        "context_settings": dict(arm_config.get("context_settings") or {}) if isinstance(arm_config.get("context_settings"), Mapping) else None,
    }


def _resolve_command_fingerprints(
    cmd: Sequence[str],
    *,
    suite_real: str,
) -> dict[str, Any]:
    """Compute portable command template (relocation-safe) plus SHA-256 digests of scripts/binaries."""
    import shutil

    if not cmd:
        return {"binary_name": None, "binary_digest": None, "wrapper_digest": None, "command_template": []}

    rel_tokens: list[str] = []
    script_digests: dict[str, str] = {}
    binary_path: str | None = None
    first = str(cmd[0])
    if os.path.isabs(first) and os.path.isfile(first):
        binary_path = os.path.realpath(first)
    elif not first.startswith("./"):
        found = shutil.which(first)
        if found:
            binary_path = os.path.realpath(found)
    else:
        cand = os.path.join(suite_real, first[2:])
        if os.path.isfile(cand):
            binary_path = os.path.realpath(cand)

    suite_prefix = os.path.realpath(suite_real) + os.sep
    for idx, raw_tok in enumerate(cmd):
        tok = str(raw_tok)
        cand = tok
        if tok.startswith("./"):
            c = os.path.join(suite_real, tok[2:])
            if os.path.isfile(c):
                cand = os.path.realpath(c)
        elif not os.path.isabs(tok) and ("/" in tok or tok.endswith((".py", ".sh"))):
            c = os.path.join(suite_real, tok)
            if os.path.isfile(c):
                cand = os.path.realpath(c)
        elif os.path.isabs(tok) and os.path.isfile(tok):
            cand = os.path.realpath(tok)

        if os.path.isfile(cand) and (cand.endswith((".py", ".sh")) or idx == 0):
            sha = _file_sha256(cand)
            if sha:
                key_label = (
                    os.path.relpath(cand, suite_real).replace(os.sep, "/")
                    if cand.startswith(suite_prefix)
                    else os.path.basename(cand)
                )
                script_digests[f"arg[{idx}]:{key_label}"] = sha
                rel_tokens.append(f"<{key_label}@{sha[:12]}>")
                continue
        rel_tokens.append(tok)

    wrapper_digests = [v for k, v in sorted(script_digests.items()) if not k.startswith("arg[0]:")]
    bin_digest = _file_sha256(binary_path) if binary_path else None
    return {
        "binary_name": os.path.basename(first),
        "binary_digest": bin_digest,
        "wrapper_digest": wrapper_digests[0] if wrapper_digests else None,
        "script_digests": script_digests,
        "command_template": rel_tokens,
    }


def _probe_binary_version(cmd: Sequence[str], suite_real: str) -> str | None:
    import shutil

    if not cmd:
        return None
    first = str(cmd[0])
    resolved = first if os.path.isabs(first) else shutil.which(first)
    if not resolved or not os.path.isfile(resolved) or not os.access(resolved, os.X_OK):
        return None
    base = os.path.basename(resolved)
    if base.startswith("python"):
        return f"python {sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}"
    if base not in ("codex", "claude", "gemini"):
        return None
    try:
        proc = subprocess.run(
            [resolved, "--version"],
            capture_output=True,
            text=True,
            timeout=5.0,
            stdin=subprocess.DEVNULL,
            shell=False,
        )
        lines = (proc.stdout or proc.stderr or "").strip().splitlines()
        return lines[0][:120] if proc.returncode == 0 and lines else None
    except (OSError, subprocess.SubprocessError):
        return None


def inspect_codex_home_safely(codex_home_dir: str | None) -> dict[str, Any]:
    """Safely summarize per-attempt CODEX_HOME caches with counts/fingerprints ONLY.

    NEVER reads auth.json, identity fields, installation_id, discovery_scope,
    or personal home directories. Explicitly marks `prompt_injection_established: False`.
    """
    if not codex_home_dir or not os.path.isdir(codex_home_dir):
        return {
            "status": "not_applicable",
            "prompt_injection_established": False,
        }

    out: dict[str, Any] = {
        "status": "discovered_or_cached",
        "prompt_injection_established": False,
        "models_cache_present": False,
        "models_cache_count": 0,
        "models_cache_fingerprint": None,
        "apps_tools_cache_present": False,
        "apps_tools_count": 0,
        "apps_tools_connectors_count": 0,
        "apps_tools_schema_bytes": 0,
        "remote_plugins_count": 0,
        "remote_plugin_skills_count": 0,
        "system_skills_count": 0,
        "rollout_files_count": 0,
        "config_toml_present": os.path.isfile(os.path.join(codex_home_dir, "config.toml")),
    }

    mc_path = os.path.join(codex_home_dir, "models_cache.json")
    if os.path.isfile(mc_path) and os.path.getsize(mc_path) > 0:
        out["models_cache_present"] = True
        try:
            with open(mc_path, encoding="utf-8") as stream:
                mc = json.load(stream)
            models = mc.get("models") if isinstance(mc, dict) else []
            if isinstance(models, list):
                out["models_cache_count"] = len(models)
                slugs = sorted(str(m.get("slug") or "") for m in models if isinstance(m, dict))
                out["models_cache_fingerprint"] = canonical_digest(slugs)[:16]
        except (OSError, json.JSONDecodeError):
            pass

    tools_dir = os.path.join(codex_home_dir, "cache", "codex_apps_tools")
    if os.path.isdir(tools_dir):
        for fn in sorted(os.listdir(tools_dir)):
            if not fn.endswith(".json"):
                continue
            fp = os.path.join(tools_dir, fn)
            try:
                with open(fp, encoding="utf-8") as stream:
                    d = json.load(stream)
                tools = d.get("tools") if isinstance(d, dict) else []
                if isinstance(tools, list):
                    out["apps_tools_cache_present"] = True
                    out["apps_tools_count"] += len(tools)
                    conns = {str(t.get("connector_name") or "unknown") for t in tools if isinstance(t, dict)}
                    out["apps_tools_connectors_count"] = max(out["apps_tools_connectors_count"], len(conns))
                    out["apps_tools_schema_bytes"] += sum(
                        len(json.dumps(t.get("tool") or {}).encode("utf-8"))
                        for t in tools
                        if isinstance(t, dict)
                    )
            except (OSError, json.JSONDecodeError):
                continue

    remote_plugs = os.path.join(codex_home_dir, "plugins", "cache", "openai-curated-remote")
    if os.path.isdir(remote_plugs):
        out["remote_plugins_count"] = len([d for d in os.listdir(remote_plugs) if os.path.isdir(os.path.join(remote_plugs, d))])
    plugs_root = os.path.join(codex_home_dir, "plugins")
    if os.path.isdir(plugs_root):
        cnt = 0
        for _, _, files in os.walk(plugs_root):
            cnt += sum(1 for f in files if f == "SKILL.md")
        out["remote_plugin_skills_count"] = cnt

    skills_root = os.path.join(codex_home_dir, "skills")
    if os.path.isdir(skills_root):
        cnt = 0
        for _, _, files in os.walk(skills_root):
            cnt += sum(1 for f in files if f == "SKILL.md")
        out["system_skills_count"] = cnt

    sessions_root = os.path.join(codex_home_dir, "sessions")
    if os.path.isdir(sessions_root):
        cnt = 0
        for _, _, files in os.walk(sessions_root):
            cnt += sum(1 for f in files if f.endswith(".jsonl"))
        out["rollout_files_count"] = cnt

    return out


def build_arm_provenance(
    *,
    arm_config: Mapping[str, Any],
    exp: Mapping[str, Any],
    suite_real: str,
    suite_manifest: Mapping[str, Any],
    suite_digest: str,
    experiment_digest: str,
    adapter_capabilities: Mapping[str, Any],
    scout_rev: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Build a sanitized, canonical per-arm provenance manifest with relocation-safe semantic digest."""
    ex = arm_config.get("executor") or {}
    kind = str(ex.get("kind") or "deterministic")
    parser = str(ex.get("output_parser") or "none")
    adapter = infer_adapter_name(arm_config)
    cmd = list(ex.get("command") or ())
    cmd_fp = _resolve_command_fingerprints(cmd, suite_real=suite_real)
    model_decl = extract_model_declaration(arm_config)
    rev_info = dict(scout_rev) if scout_rev else get_scout_revision_info()

    # Determine session persistence & config sources from configured flags/settings
    cmd_set = set(str(t) for t in cmd)
    session_persistence = str(
        arm_config.get("session_persistence")
        or ("ephemeral" if "--ephemeral" in cmd_set else ("not_applicable" if kind == "deterministic" else "default_unspecified"))
    )
    enabled_config_sources = list(arm_config.get("enabled_config_sources") or ())
    if not enabled_config_sources:
        if kind == "deterministic":
            enabled_config_sources = ["not_applicable"]
        elif "--ignore-user-config" in cmd_set:
            enabled_config_sources = ["cli_flags_only"]
        else:
            enabled_config_sources = ["harness_default"]

    delegation_enabled: bool | str = (
        bool(arm_config["delegation_enabled"])
        if arm_config.get("delegation_enabled") is not None
        else (False if "--no-subagents" in cmd_set else ("not_applicable" if kind == "deterministic" else "unknown"))
    )

    raw_budgets = exp.get("budgets")
    budgets: Mapping[str, Any] = raw_budgets if isinstance(raw_budgets, Mapping) else {}
    raw_psnap = exp.get("pricing_snapshot")
    pricing_snap: Mapping[str, Any] = raw_psnap if isinstance(raw_psnap, Mapping) else {}
    pkey = ex.get("pricing_key")
    pricing_ref = pricing_snap.get(pkey) if isinstance(pkey, str) else None

    # Semantic material settings: strictly canonical, NO timestamps, NO run_id, NO absolute host paths!
    material_settings: dict[str, Any] = {
        "arm_name": str(arm_config["name"]),
        "suite_id": str(suite_manifest["suite_id"]),
        "suite_version": str(suite_manifest["version"]),
        "suite_digest": suite_digest,
        "verifier_version": str(suite_manifest["verifier"]["version"]),
        "adapter": {
            "name": adapter,
            "version": ADAPTER_VERSIONS.get(adapter, "1.0.0"),
            "output_parser": parser,
            "parser_version": PARSER_VERSIONS.get(parser, "1.0.0"),
        },
        "harness": {
            "kind": kind,
            "binary_name": cmd_fp["binary_name"],
            "binary_digest": cmd_fp["binary_digest"],
            "wrapper_digest": cmd_fp["wrapper_digest"],
            "script_digests": cmd_fp["script_digests"],
            "command_template": cmd_fp["command_template"],
            "arg_templates": dict(ex.get("arg_templates") or {}) if isinstance(ex.get("arg_templates"), Mapping) else {},
        },
        "model": model_decl,
        "execution_policy": {
            "sandbox": str(ex.get("sandbox") or "none"),
            "network_egress": bool(arm_config.get("network_egress", False)),
            "cache_profile": str(arm_config.get("cache_profile") or "fresh"),
            "codex_home_mode": str(ex.get("codex_home_mode") or "none"),
            "session_persistence": session_persistence,
            "enabled_config_sources": sorted(enabled_config_sources),
            "delegation_enabled": delegation_enabled,
            "tool_grants": sorted(str(t) for t in (arm_config.get("tool_grants") or ())),
            "required_tools": sorted(str(t) for t in (arm_config.get("required_tools") or ())),
            "env_allowlist_names": sorted(str(k) for k in (arm_config.get("env_allowlist") or ())),
            "usage_mode": str(arm_config.get("usage_mode") or "auto"),
            "transcript_mode": str(arm_config.get("transcript_mode") or "metadata_only"),
            "max_retries": int(arm_config.get("max_retries", 0)),
            "retry_backoff_seconds": float(arm_config.get("retry_backoff_seconds", 0.0)),
            "timeout_seconds": float(ex.get("timeout_seconds") or arm_config.get("budget_seconds") or 15.0),
            "parameters": dict(arm_config.get("parameters") or {}) if isinstance(arm_config.get("parameters"), Mapping) else {},
        },
        "study_controls": {
            "seed": int(exp["seed"]),
            "split": str(exp.get("split") or "dev"),
            "schedule_strategy": str(exp.get("schedule_strategy") or ("randomized" if exp.get("randomize_order", False) else "fixed")),
            "budget_mode": (
                "enforceable_ceiling"
                if (
                    (budgets.get("max_cost_usd") is not None or ex.get("max_cost_usd") is not None)
                    and bool(pricing_ref)
                    and ex.get("cost_cap_enforcement") == "executor_enforced"
                    and ex.get("output_parser") != "codex_jsonl"
                    and infer_adapter_name(arm_config) != "codex"
                    and (
                        budgets.get("max_cost_per_dispatch_usd") is not None
                        or ex.get("max_cost_per_dispatch_usd") is not None
                    )
                )
                else "retrospective_or_bounded_calls"
            ),
            "pricing_key": str(pkey) if pkey else None,
            "pricing_snapshot_digest": canonical_digest(pricing_ref) if pricing_ref else None,
        },
    }
    sem_digest = canonical_digest(material_settings)

    return {
        "schema_version": PROVENANCE_SCHEMA_VERSION,
        "provenance_version": PROVENANCE_VERSION,
        "arm": str(arm_config["name"]),
        "semantic_digest": sem_digest,
        "scout_revision": rev_info,
        "experiment_pin": {
            "experiment_id": str(exp["experiment_id"]),
            "experiment_digest": experiment_digest,
            "suite_id": str(suite_manifest["suite_id"]),
            "suite_version": str(suite_manifest["version"]),
            "suite_digest": suite_digest,
        },
        "harness_version": _probe_binary_version(cmd, suite_real) or "not_applicable",
        "adapter_capabilities": dict(adapter_capabilities),
        "material_settings": material_settings,
        "capabilities_inventory": {
            "configured": {
                "tool_grants": material_settings["execution_policy"]["tool_grants"],
                "mcp_servers": "not_configured" if kind == "cli_harness" else "not_applicable",
                "plugins": "not_configured" if kind == "cli_harness" else "not_applicable",
                "skills": "not_configured" if kind == "cli_harness" else "not_applicable",
            },
            "discovered_or_cached": {
                "status": "not_yet_observed",
                "prompt_injection_established": False,
            },
            "advertised": {
                "status": "unavailable",
                "note": "Wire-advertised tool schemas are not observable without protocol capture.",
            },
            "actually_invoked": [],
        },
        "host_runtime": _safe_host_runtime(),
    }


def detect_uncontrolled_differences(
    base_prov: Mapping[str, Any],
    other_prov: Mapping[str, Any],
    *,
    allowed_varied_fields: Sequence[str] = ("effort",),
) -> list[dict[str, Any]]:
    """Report material setting differences between two arms outside the intentionally varied factor."""
    bm = base_prov.get("material_settings") or {}
    om = other_prov.get("material_settings") or {}
    allowed = set(allowed_varied_fields)
    diffs: list[dict[str, Any]] = []

    checks = [
        ("model.provider", (bm.get("model") or {}).get("provider"), (om.get("model") or {}).get("provider")),
        ("model.model", (bm.get("model") or {}).get("model"), (om.get("model") or {}).get("model")),
        ("model.revision", (bm.get("model") or {}).get("revision"), (om.get("model") or {}).get("revision")),
        ("model.effort", (bm.get("model") or {}).get("effort"), (om.get("model") or {}).get("effort")),
        ("harness.kind", (bm.get("harness") or {}).get("kind"), (om.get("harness") or {}).get("kind")),
        ("harness.binary_name", (bm.get("harness") or {}).get("binary_name"), (om.get("harness") or {}).get("binary_name")),
        ("execution_policy.sandbox", (bm.get("execution_policy") or {}).get("sandbox"), (om.get("execution_policy") or {}).get("sandbox")),
        ("execution_policy.network_egress", (bm.get("execution_policy") or {}).get("network_egress"), (om.get("execution_policy") or {}).get("network_egress")),
        ("execution_policy.cache_profile", (bm.get("execution_policy") or {}).get("cache_profile"), (om.get("execution_policy") or {}).get("cache_profile")),
        ("execution_policy.session_persistence", (bm.get("execution_policy") or {}).get("session_persistence"), (om.get("execution_policy") or {}).get("session_persistence")),
        ("execution_policy.tool_grants", (bm.get("execution_policy") or {}).get("tool_grants"), (om.get("execution_policy") or {}).get("tool_grants")),
    ]
    for field, bval, oval in checks:
        short = field.split(".")[-1]
        if short in allowed or field in allowed:
            continue
        if bval != oval:
            diffs.append({"field": field, "baseline": bval, "treatment": oval})
    return diffs

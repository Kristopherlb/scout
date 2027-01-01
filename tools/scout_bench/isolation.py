"""Same-host trust boundaries, ENV-02/05/06 screening, and telemetry DMZ.

Guarantees:
- Honest host capability discovery (`supported | manual | degraded | blocked`)
  with credential references by variable name only (never secret values).
- Fail-closed pre-dispatch trust verification; protected profile NEVER falls
  back to local development mode.
- Local development profile cannot sign a promotion verdict or activate a
  protected Scout target.
- Source allowlist screening rejects hidden worktrees, private grading paths,
  answer keys, previous reports, `.scout-no-index` / `.harmony-no-index`.
- Pre-egress allowlisted telemetry serializer scans for synthetic sentinel and
  canary markers and blocks disclosing metrics.
"""

from __future__ import annotations

import os
import platform
import re
import shutil
import socket
import subprocess
import sys
import tempfile
from collections.abc import Mapping, Sequence
from typing import Any

from . import TELEMETRY_EXPORT_SCHEMA_VERSION
from .errors import BenchError

NO_INDEX_MARKERS = (".scout-no-index", ".harmony-no-index")
SENTINEL_RE = re.compile(
    r"(?:SCOUT-SENTINEL-[A-Za-z0-9._-]+|LFD-CANARY-[0-9a-fA-F]{8,32}|SENTINEL-(?![A-Za-z0-9_-]*\{)[A-Za-z0-9_-]+)"
)
PERSISTENCE_REDACT_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("jwt_token", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")),
    ("api_key", re.compile(r"\bsk-(?:proj-|svcacct-|live-|test-)?[A-Za-z0-9_-]{16,}\b")),
    ("github_token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{16,}\b")),
    ("aws_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("private_key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----")),
    ("bearer_header", re.compile(r"(?i)(authorization\s*[:=]\s*bearer\s+)\S+")),
    ("cookie_header", re.compile(r"(?i)((?:set-)?cookie\s*[:=]\s*)[^\r\n]+")),
    ("oauth_json_secret", re.compile(r'(?i)("(?:access_token|refresh_token|id_token|client_secret|api_key|password)"\s*:\s*")([^"]+)(")')),
    ("sentinel", SENTINEL_RE),
)
SECRET_ENV_PATTERNS = (
    re.compile(r"(?:TOKEN|SECRET|PASSWORD|PASSWD|API_KEY|PRIVATE_KEY|AUTH|COOKIE|CREDENTIAL)", re.IGNORECASE),
    re.compile(r"^(?:AWS_|GITHUB_|GH_|OPENAI_|ANTHROPIC_|GEMINI_|GOOGLE_API|AZURE_|GCP_)", re.IGNORECASE),
)
FORBIDDEN_SOURCE_DIRS = frozenset({
    ".git",
    ".worktrees",
    "private",
    "holdout",
    "answers",
    "answer_key",
    "previous_reports",
    "eval",
    "private_vault",
})
FORBIDDEN_SOURCE_FILES = frozenset({
    "reference.json",
    "answer_key.json",
    "answers.json",
    "canary-list.json",
    "audit-report.json",
    "activation.json",
    "target.json",
    "log.jsonl",
})

ALLOWED_TELEMETRY_TOP_KEYS = frozenset({
    "run_id",
    "experiment_id",
    "suite_id",
    "suite_version",
    "trust_profile",
    "promotion_eligible",
    "seed",
    "arms_summary",
    "study_totals",
    "gate_outcomes",
    "coverage",
    "verdict_status",
})

FORBIDDEN_TELEMETRY_KEY_FRAGMENTS = (
    "prompt",
    "answer",
    "reference",
    "reasoning",
    "secret",
    "token_value",
    "private_path",
    "grader_path",
    "raw_output",
    "canary",
    "sentinel",
)


def _memory_total_mb() -> int | None:
    try:
        if hasattr(os, "sysconf") and "SC_PAGE_SIZE" in os.sysconf_names and "SC_PHYS_PAGES" in os.sysconf_names:
            pages = os.sysconf("SC_PHYS_PAGES")
            page_size = os.sysconf("SC_PAGE_SIZE")
            if isinstance(pages, int) and isinstance(page_size, int) and pages > 0 and page_size > 0:
                return int((pages * page_size) // (1024 * 1024))
    except (OSError, ValueError):
        pass
    return None


def _probe_loopback_port() -> tuple[bool, str]:
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    cli = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        port = srv.getsockname()[1]
        cli.settimeout(1.0)
        cli.connect(("127.0.0.1", port))
        return True, f"ephemeral loopback bind+connect succeeded (port {port})"
    except OSError as exc:
        return False, f"loopback bind/connect unavailable: {exc}"
    finally:
        cli.close()
        srv.close()


def _probe_docker() -> tuple[str, str]:
    docker_bin = shutil.which("docker")
    if not docker_bin:
        return "blocked", "docker binary not installed"
    try:
        proc = subprocess.run(
            [docker_bin, "info"],
            capture_output=True,
            text=True,
            timeout=5.0,
            shell=False,
        )
        if proc.returncode == 0:
            return "supported", "docker daemon reachable"
        return "blocked", "docker installed but daemon unreachable"
    except (OSError, subprocess.SubprocessError) as exc:
        return "blocked", f"docker probe failed: {exc}"


def _probe_sandbox_exec() -> tuple[str, str]:
    if platform.system() != "Darwin":
        return "blocked", "sandbox-exec is macOS-only"
    sb = shutil.which("sandbox-exec")
    if not sb:
        return "blocked", "sandbox-exec not found"
    try:
        proc = subprocess.run(
            [sb, "-p", "(version 1)(allow default)", "/usr/bin/true"],
            capture_output=True,
            text=True,
            timeout=5.0,
            shell=False,
        )
        if proc.returncode == 0:
            return "supported", "macOS sandbox-exec operational"
        return "degraded", f"sandbox-exec exited {proc.returncode}"
    except (OSError, subprocess.SubprocessError) as exc:
        return "degraded", f"sandbox-exec probe failed: {exc}"


def discover_credential_refs(environ: Mapping[str, str] | None = None) -> list[str]:
    """Return ONLY environment variable names matching credential patterns (never values)."""
    env = environ if environ is not None else os.environ
    refs: list[str] = []
    for key, val in sorted(env.items()):
        if not val:
            continue
        if any(pat.search(key) for pat in SECRET_ENV_PATTERNS):
            refs.append(key)
    return refs


def doctor_host(profile: str = "local", state_dir: str | None = None) -> dict[str, Any]:
    """ENV-02: Discover host capabilities by status without printing any secret values."""
    if profile not in ("local", "protected"):
        raise BenchError(
            "invalid_profile",
            "profile",
            f"unsupported profile {profile!r}",
            "Use --profile local or --profile protected.",
        )

    sys_name = platform.system()
    py_ver = f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}"
    py_ok = sys.version_info >= (3, 9)
    docker_status, docker_detail = _probe_docker()
    sb_status, sb_detail = _probe_sandbox_exec()
    unshare_bin = shutil.which("unshare")
    loop_ok, loop_detail = _probe_loopback_port()

    check_dir = os.path.abspath(state_dir) if state_dir else tempfile.gettempdir()
    writable_ok = False
    disk_free_mb: int | None = None
    try:
        os.makedirs(check_dir, exist_ok=True)
        probe_path = os.path.join(check_dir, f".scout-doctor-{os.getpid()}")
        with open(probe_path, "w", encoding="utf-8") as stream:
            stream.write("ok\n")
        os.remove(probe_path)
        writable_ok = True
        usage = shutil.disk_usage(check_dir)
        disk_free_mb = int(usage.free // (1024 * 1024))
    except OSError:
        writable_ok = False

    mem_mb = _memory_total_mb()
    harnesses = {
        name: ("supported" if shutil.which(name) else "manual")
        for name in ("python3", "git", "claude", "codex", "gemini")
    }
    browser_bin = shutil.which("chromium") or shutil.which("google-chrome") or (
        "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
        if os.path.exists("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome")
        else None
    )

    if profile == "local":
        session_iso = (
            ("supported", f"per-attempt 0700 dirs + {sb_detail}")
            if sb_status == "supported"
            else ("degraded", "per-attempt 0700 dirs and env scrubbing only; same-UID host is not confidential isolation")
        )
    else:
        session_iso = (
            ("blocked", "protected profile requires verified distinct OS principal + networkless Docker sandbox")
            if docker_status != "supported"
            else ("manual", "docker reachable, but distinct OS principal and signed target activation must be verified pre-dispatch")
        )

    capabilities = [
        {"name": "python_runtime", "status": "supported" if py_ok else "blocked", "detail": f"Python {py_ver}"},
        {"name": "session_isolation", "status": session_iso[0], "detail": session_iso[1]},
        {"name": "sandbox_docker", "status": docker_status, "detail": docker_detail},
        {"name": "sandbox_macos_seatbelt", "status": sb_status, "detail": sb_detail},
        {"name": "sandbox_linux_unshare", "status": "supported" if unshare_bin else "blocked", "detail": "unshare available" if unshare_bin else "not available on host"},
        {"name": "writable_state_path", "status": "supported" if writable_ok else "blocked", "detail": f"writable={writable_ok}, free_mb={disk_free_mb}"},
        {"name": "dynamic_loopback_ports", "status": "supported" if loop_ok else "degraded", "detail": loop_detail},
        {"name": "memory_capacity", "status": "supported" if (mem_mb is None or mem_mb >= 512) else "degraded", "detail": f"total_mb={mem_mb if mem_mb is not None else 'unavailable'}"},
        {"name": "browser_support", "status": "supported" if browser_bin else "manual", "detail": "browser binary detected" if browser_bin else "no browser binary detected (optional)"},
        {"name": "usage_metering", "status": "supported", "detail": "structured leaf-event metering + explicit unavailable tracking"},
    ]

    overall = "ok"
    if any(c["status"] == "blocked" for c in capabilities if c["name"] in ("python_runtime", "writable_state_path")):
        overall = "blocked"
    elif profile == "protected" and docker_status != "supported":
        overall = "blocked"
    elif any(c["status"] == "degraded" for c in capabilities):
        overall = "degraded"

    return {
        "profile": profile,
        "overall_status": overall,
        "host": {
            "os": sys_name,
            "release": platform.release(),
            "arch": platform.machine(),
            "python": py_ver,
            "effective_uid": os.geteuid() if hasattr(os, "geteuid") else None,
            "disk_free_mb": disk_free_mb,
            "memory_total_mb": mem_mb,
        },
        "credential_references": discover_credential_refs(),
        "cli_harnesses": harnesses,
        "capabilities": capabilities,
        "trust_guarantees": {
            "local_dev_usable": py_ok and writable_ok,
            "protected_eval_qualified": False,
            "promotion_verdict_allowed": False,
            "protected_target_activation_allowed": False,
        },
    }


def preflight_trust_check(
    *,
    requested_profile: str,
    candidate_id: str,
    workspace_dir: str,
    private_dir: str,
    network_policy: str,
    allowed_export_fields: Sequence[str],
    candidate_uid: int | None = None,
    evaluator_uid: int | None = None,
    sandbox_backend: str = "auto",
    provider_claim_only: bool = False,
) -> dict[str, Any]:
    """Pre-dispatch trust verification (PRD Section 3, Test 1).

    Verifies candidate identity, requested profile, effective principal,
    sandbox, private storage boundaries, network policy, and output allowlist.
    Never falls back from `protected` to `local`. A provider claim alone cannot
    satisfy the check.
    """
    if requested_profile not in ("local", "protected"):
        raise BenchError(
            "invalid_profile",
            "profile",
            f"unknown profile {requested_profile!r}",
            "Use 'local' or 'protected'.",
        )
    if not candidate_id or not candidate_id.strip():
        raise BenchError("missing_candidate", "candidate_id", "candidate identity is empty", "Supply a non-empty candidate identifier.")

    ws_real = os.path.realpath(workspace_dir)
    priv_real = os.path.realpath(private_dir)
    boundary_ok = (
        ws_real != priv_real
        and not priv_real.startswith(ws_real + os.sep)
        and not ws_real.startswith(priv_real + os.sep)
    )

    eff_uid = os.geteuid() if hasattr(os, "geteuid") else None
    c_uid = eff_uid if candidate_uid is None else candidate_uid
    e_uid = eff_uid if evaluator_uid is None else evaluator_uid
    distinct_principal = (c_uid is not None and e_uid is not None and c_uid != e_uid)

    forbidden_exports = [
        f for f in allowed_export_fields
        if any(frag in f.lower() for frag in FORBIDDEN_TELEMETRY_KEY_FRAGMENTS)
    ]

    checks: list[dict[str, Any]] = [
        {"check": "candidate_identity", "passed": True, "detail": candidate_id},
        {"check": "storage_boundary_disjoint", "passed": boundary_ok, "detail": "private dir disjoint from participant workspace" if boundary_ok else "private dir overlaps participant workspace"},
        {"check": "export_allowlist_safe", "passed": len(forbidden_exports) == 0, "detail": "clean" if not forbidden_exports else f"disallowed fields: {forbidden_exports}"},
        {"check": "independent_verification", "passed": not provider_claim_only, "detail": "verified mechanically" if not provider_claim_only else "provider self-claim is insufficient"},
    ]

    if not boundary_ok:
        raise BenchError(
            "boundary_violation",
            "private_dir",
            "private grading directory overlaps participant workspace",
            "Place private grading artifacts outside the participant workspace.",
        )
    if forbidden_exports:
        raise BenchError(
            "unsafe_export_fields",
            "allowed_export_fields",
            f"permissible output fields include restricted names: {', '.join(forbidden_exports)}",
            "Restrict output fields to the bounded telemetry allowlist.",
        )
    if provider_claim_only:
        raise BenchError(
            "unverified_provider_claim",
            "isolation",
            "a provider self-claim alone cannot satisfy pre-dispatch isolation checks",
            "Verify effective principal, storage boundary, and sandbox mechanically.",
        )

    if requested_profile == "protected":
        # Protected evaluation: fail closed, NEVER fall back to local development.
        blockers: list[str] = []
        if not distinct_principal:
            blockers.append(f"same-principal execution (candidate_uid={c_uid}, evaluator_uid={e_uid}) cannot qualify as protected isolation")
        if network_policy != "none":
            blockers.append(f"protected profile requires network_policy='none', got {network_policy!r}")
        docker_status, docker_detail = _probe_docker()
        if sandbox_backend != "docker" or docker_status != "supported":
            blockers.append(f"networkless Docker sandbox unavailable ({docker_detail})")
        if not any(os.path.exists(os.path.join(priv_real, m)) for m in NO_INDEX_MARKERS):
            blockers.append("private storage directory is missing .scout-no-index/.harmony-no-index marker")
        if blockers:
            raise BenchError(
                "protected_preflight_failed",
                "profile",
                "; ".join(blockers),
                "Run protected evaluation only on an independently qualified isolated host. Local development mode remains usable with --profile local (no automatic fallback).",
                exit_code=4,
                details={
                    "fallback_to_local": False,
                    "local_dev_usable": True,
                    "protected_eval_enabled": False,
                    "blockers": blockers,
                },
            )

    return {
        "profile": requested_profile,
        "candidate_id": candidate_id,
        "effective_principal": {"candidate_uid": c_uid, "evaluator_uid": e_uid, "distinct": distinct_principal},
        "network_policy": network_policy,
        "sandbox_backend": sandbox_backend,
        "checks": checks,
        "promotion_eligible": False if requested_profile == "local" else True,
        "can_sign_promotion_verdict": False if requested_profile == "local" else True,
        "can_activate_protected_target": False if requested_profile == "local" else True,
        "egress_enforcement_observed": network_policy == "none" and sandbox_backend in ("docker", "sandbox-exec"),
    }


def assert_cannot_promote_or_activate(trust_profile: str, action: str) -> None:
    """Explicit safety guard ensuring local benchmark records cannot promote or activate."""
    if trust_profile != "protected":
        raise BenchError(
            "promotion_forbidden_in_local_profile",
            "trust_profile",
            f"trust_profile={trust_profile!r} is forbidden from performing {action!r}",
            "Only independently qualified protected evaluations can sign promotion verdicts or activate protected targets.",
            exit_code=2,
        )


def mark_private_directory(path: str) -> None:
    """Create a 0700 private directory stamped with `.scout-no-index` and `.harmony-no-index`."""
    os.makedirs(path, mode=0o700, exist_ok=True)
    try:
        os.chmod(path, 0o700)
    except OSError:
        pass
    for marker in NO_INDEX_MARKERS:
        mpath = os.path.join(path, marker)
        if not os.path.exists(mpath):
            with open(mpath, "w", encoding="utf-8") as stream:
                stream.write("scout-private-boundary\n")


def screen_sources(
    source_dir: str,
    *,
    allowlist: Sequence[str] | None = None,
    planted_markers: Sequence[str] = (),
) -> dict[str, Any]:
    """ENV-06: Screen participant sources before indexing/execution.

    Rejects hidden worktrees, answer keys, previous reports, eval/holdout dirs,
    `.scout-no-index`/`.harmony-no-index` markers, private vaults, and planted
    sentinel strings. Enforces explicit allowlist when provided.
    """
    root_real = os.path.realpath(source_dir)
    if not os.path.isdir(root_real):
        raise BenchError("missing_source_dir", "source_dir", f"directory does not exist: {source_dir}", "Provide an existing directory to screen.")

    violations: list[dict[str, str]] = []
    allowed_files: list[str] = []
    allow_set: set[str] | None = None
    if allowlist is not None:
        allow_set = {p.replace("\\", "/").lstrip("./") for p in allowlist}

    for cur_root, dirs, files in os.walk(root_real):
        rel_dir = os.path.relpath(cur_root, root_real).replace(os.sep, "/")
        parts = [] if rel_dir == "." else rel_dir.split("/")

        # Check no-index markers anywhere inside participant tree
        for marker in NO_INDEX_MARKERS:
            if marker in files:
                violations.append({
                    "path": f"{rel_dir}/{marker}" if rel_dir != "." else marker,
                    "reason": f"directory carries private exclusion marker {marker}",
                })

        for dname in list(dirs):
            d_rel = f"{rel_dir}/{dname}" if rel_dir != "." else dname
            if dname in FORBIDDEN_SOURCE_DIRS or dname.startswith(".git") or "worktree" in dname.lower():
                violations.append({
                    "path": d_rel,
                    "reason": f"forbidden hidden/private directory {dname!r} found in participant source",
                })
                dirs.remove(dname)

        for fname in sorted(files):
            rel_file = f"{rel_dir}/{fname}" if rel_dir != "." else fname
            if fname in NO_INDEX_MARKERS:
                continue
            if fname in FORBIDDEN_SOURCE_FILES or any(p in FORBIDDEN_SOURCE_DIRS for p in parts):
                violations.append({
                    "path": rel_file,
                    "reason": f"forbidden private/grading artifact {fname!r} found in participant source",
                })
                continue
            if allow_set is not None and rel_file not in allow_set:
                violations.append({
                    "path": rel_file,
                    "reason": "file is not in the explicit asset allowlist",
                })
                continue
            fpath = os.path.join(cur_root, fname)
            if os.path.islink(fpath):
                resolved = os.path.realpath(fpath)
                if resolved != root_real and not resolved.startswith(root_real + os.sep):
                    violations.append({
                        "path": rel_file,
                        "reason": "symlink escapes participant source root",
                    })
                    continue
            try:
                with open(fpath, "rb") as stream:
                    raw = stream.read(1024 * 1024)
                if b"\x00" not in raw:
                    text = raw.decode("utf-8", errors="ignore")
                    if SENTINEL_RE.search(text):
                        violations.append({
                            "path": rel_file,
                            "reason": "planted sentinel/canary marker detected in participant source",
                        })
                        continue
                    for marker in planted_markers:
                        if marker and marker in text:
                            violations.append({
                                "path": rel_file,
                                "reason": "planted restricted marker detected in participant source",
                            })
                            break
            except OSError:
                pass
            allowed_files.append(rel_file)

    return {
        "passed": len(violations) == 0,
        "screened_root": root_real,
        "allowed_files": sorted(allowed_files),
        "violations": violations,
    }


def scrub_participant_env(
    base_env: Mapping[str, str] | None = None,
    *,
    attempt_home: str,
    attempt_tmp: str,
    attempt_cache: str,
    allowlist: Sequence[str] = (),
    extra_env: dict[str, str] | None = None,
    private_paths: Sequence[str] = (),
) -> dict[str, str]:
    """Build a minimal scrubbed environment for participant execution.

    Strips inherited secrets, credential variables, and any value referencing
    private grading directories. Isolates HOME, TMPDIR, and XDG_CACHE_HOME.
    """
    src = dict(base_env if base_env is not None else os.environ)
    allow_set = set(allowlist)
    priv_variants: list[str] = []
    for p in private_paths:
        if not p:
            continue
        priv_variants.append(os.path.abspath(p))
        priv_variants.append(os.path.realpath(p))
    priv_reals = sorted(set(priv_variants))

    def _references_private(val: str) -> bool:
        if any(pr in val for pr in priv_reals):
            return True
        if "/" in val or os.sep in val:
            try:
                resolved_val = os.path.realpath(val)
                if any(pr in resolved_val for pr in priv_reals):
                    return True
            except OSError:
                pass
        return False

    safe_defaults = ("PATH", "LANG", "LC_ALL", "TERM", "TZ", "PYTHONUTF8")
    env: dict[str, str] = {}
    for key in safe_defaults:
        if key in src:
            env[key] = src[key]

    for key in allow_set:
        if key in src:
            val = src[key]
            if _references_private(val):
                continue
            env[key] = val

    # Isolate per-attempt directories and disable core/pycache leaks
    env["HOME"] = attempt_home
    env["TMPDIR"] = attempt_tmp
    env["TEMP"] = attempt_tmp
    env["TMP"] = attempt_tmp
    env["XDG_CACHE_HOME"] = attempt_cache
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["SCOUT_PARTICIPANT_MODE"] = "1"

    if extra_env:
        for key, val in extra_env.items():
            if _references_private(str(val)):
                raise BenchError(
                    "private_path_leak",
                    f"env.{key}",
                    "attempt environment variable references a private grading path",
                    "Never pass grader or private reference paths into participant environment.",
                )
            env[key] = str(val)

    return env


def _scan_obj_for_markers(obj: Any, planted_markers: Sequence[str], path: str = "$") -> list[str]:
    hits: list[str] = []
    if isinstance(obj, str):
        if SENTINEL_RE.search(obj):
            hits.append(f"{path}: matched sentinel/canary pattern")
        for m in planted_markers:
            if m and m in obj:
                hits.append(f"{path}: matched planted marker")
    elif isinstance(obj, dict):
        for k, v in obj.items():
            hits.extend(_scan_obj_for_markers(v, planted_markers, f"{path}.{k}"))
    elif isinstance(obj, list):
        for i, item in enumerate(obj):
            hits.extend(_scan_obj_for_markers(item, planted_markers, f"{path}[{i}]"))
    return hits


def export_telemetry(
    record: dict[str, Any],
    *,
    planted_markers: Sequence[str] = (),
    extra_allowlist: Sequence[str] = (),
) -> dict[str, Any]:
    """Pre-egress allowlisted telemetry serializer with synthetic sentinel scanning.

    Drops any non-allowlisted or disclosing field; scans every permitted field
    for planted sentinel/canary strings and blocks any leaking metric instead
    of emitting protected content.
    """
    allowed_keys = set(ALLOWED_TELEMETRY_TOP_KEYS) | {
        k for k in extra_allowlist
        if not any(frag in k.lower() for frag in FORBIDDEN_TELEMETRY_KEY_FRAGMENTS)
    }

    allowlisted_metrics: dict[str, Any] = {}
    blocked_fields: list[dict[str, str]] = []
    sentinel_hits: list[str] = []

    for key, val in sorted(record.items()):
        if key not in allowed_keys or any(frag in key.lower() for frag in FORBIDDEN_TELEMETRY_KEY_FRAGMENTS):
            blocked_fields.append({"field": key, "reason": "not_in_telemetry_allowlist"})
            continue
        hits = _scan_obj_for_markers(val, planted_markers, path=key)
        if hits:
            sentinel_hits.extend(hits)
            blocked_fields.append({"field": key, "reason": "discloses_planted_marker_skipped"})
            continue
        allowlisted_metrics[key] = val

    return {
        "schema_version": TELEMETRY_EXPORT_SCHEMA_VERSION,
        "run_id": str(record.get("run_id") or "unknown"),
        "trust_profile": str(record.get("trust_profile") or "local"),
        "allowlisted_metrics": allowlisted_metrics,
        "blocked_fields": blocked_fields,
        "sentinel_scan": {
            "clean": len(sentinel_hits) == 0,
            "hits": sentinel_hits,
        },
        "training_export_allowed": False,
    }


def sanitize_text_for_persistence(
    text: str,
    *,
    planted_markers: Sequence[str] = (),
    strip_jsonl_reasoning: bool = False,
) -> tuple[str, dict[str, int]]:
    """Redact credentials, auth headers, private keys, sentinels, and hidden reasoning before writing."""
    import json as _json

    redactions: dict[str, int] = {}
    out_lines: list[str] = []
    for raw_line in text.splitlines():
        line = raw_line
        if strip_jsonl_reasoning and line.lstrip().startswith("{"):
            try:
                obj = _json.loads(line)
                if isinstance(obj, dict):
                    item = obj.get("item")
                    if (
                        obj.get("type") in ("item.started", "item.completed", "reasoning")
                        and (obj.get("type") == "reasoning" or (isinstance(item, dict) and item.get("type") == "reasoning"))
                    ):
                        redactions["reasoning_items_stripped"] = redactions.get("reasoning_items_stripped", 0) + 1
                        continue
            except ValueError:
                pass

        for rule_name, pat in PERSISTENCE_REDACT_PATTERNS:
            if rule_name in ("bearer_header", "cookie_header"):
                new_line, count = pat.subn(r"\1[REDACTED]", line)
            elif rule_name == "oauth_json_secret":
                new_line, count = pat.subn(r"\1[REDACTED]\3", line)
            else:
                new_line, count = pat.subn(f"[REDACTED:{rule_name}]", line)
            if count:
                redactions[rule_name] = redactions.get(rule_name, 0) + count
                line = new_line

        for marker in planted_markers:
            if marker and marker in line:
                count = line.count(marker)
                line = line.replace(marker, "[REDACTED:planted_marker]")
                redactions["planted_marker"] = redactions.get("planted_marker", 0) + count

        out_lines.append(line)

    result = "\n".join(out_lines) + ("\n" if text.endswith("\n") and out_lines else "")
    return result, redactions

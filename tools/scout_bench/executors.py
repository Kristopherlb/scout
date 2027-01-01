"""Pluggable executors for Scout M1: DeterministicExecutor & CliHarnessExecutor.

Both implement the exact same attempt execution contract:
- Run inside an isolated per-attempt participant workspace with scrubbed env.
- Never receive private grading references or grader paths in env or argv.
- Apply declared model/effort selectors via adapter rules without silent fallback.
- Support process-group cancellation & timeout bounded by remaining deadline.
- Stage per-attempt `CODEX_HOME/auth.json` atomically (`0600`, `O_NOFOLLOW`)
  inside outer `try ... finally` with observable cleanup failure reporting.
- Sanitize stdout/stderr and strip hidden reasoning BEFORE persistence.
- Capture normalized portable trajectories (`scout.trajectory/v1`) and separate
  `requested`, `applied`, and `observed` model identity.
- Parse real Codex CLI JSONL (`codex_jsonl`) and generic multi-adapter JSONL
  (`generic_jsonl`) without fabricating multi-turn timing or subscription spend.
"""

from __future__ import annotations

import hashlib
import json
import os
import platform
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Callable, Mapping, Sequence
from typing import Any

from .errors import BenchError
from .isolation import sanitize_text_for_persistence, scrub_participant_env
from .provenance import extract_model_declaration, infer_adapter_name, inspect_codex_home_safely
from .trajectory import (
    KNOWN_STDIN_BLOCK_MARKER,
    parse_adapter_stream,
)


def get_adapter_capabilities(arm_config: Mapping[str, Any]) -> dict[str, Any]:
    """Declare verifiable execution capabilities for an arm's adapter and output parser."""
    raw_ex = arm_config.get("executor")
    ex: Mapping[str, Any] = raw_ex if isinstance(raw_ex, Mapping) else {}
    parser = str(ex.get("output_parser") or "none")
    adapter = infer_adapter_name(arm_config)
    enforces_cap = bool(
        ex.get("cost_cap_enforcement") == "executor_enforced"
        and parser != "codex_jsonl"
        and adapter != "codex"
    )
    if parser == "generic_jsonl":
        return {
            "adapter": adapter,
            "output_parser": parser,
            "emits_observed_model_identity": True,
            "emits_per_request_timing": True,
            "emits_per_turn_timing": True,
            "enforces_hard_cost_cap": enforces_cap,
        }
    if parser == "codex_jsonl":
        return {
            "adapter": adapter,
            "output_parser": parser,
            "emits_observed_model_identity": False,
            "emits_per_request_timing": False,
            "emits_per_turn_timing": False,
            "enforces_hard_cost_cap": False,
        }
    return {
        "adapter": adapter,
        "output_parser": parser,
        "emits_observed_model_identity": False,
        "emits_per_request_timing": False,
        "emits_per_turn_timing": False,
        "enforces_hard_cost_cap": enforces_cap,
    }


def check_model_verification_support(arm_config: Mapping[str, Any]) -> None:
    """Fail closed BEFORE dispatch when `verified_model` is unsupported by the adapter/parser."""
    decl = extract_model_declaration(arm_config)
    if decl["policy"] != "verified_model":
        return
    caps = get_adapter_capabilities(arm_config)
    if not caps["emits_observed_model_identity"]:
        raise BenchError(
            "unsupported_model_verification",
            f"arms.{arm_config['name']}.model_policy",
            f"model_policy='verified_model' is unsupported: parser {caps['output_parser']!r} (adapter {caps['adapter']!r}) does not emit independent observed model identity",
            "Use an adapter/parser that emits execution-time model identity (e.g. generic_jsonl), or switch model_policy to 'requested_model' (harness observations only).",
            exit_code=2,
        )


def apply_arm_selectors(
    cmd: Sequence[str],
    arm_config: Mapping[str, Any],
) -> tuple[list[str], dict[str, Any]]:
    """Apply declared model/effort/revision selectors through adapter arg templates or CLI rules.

    Records applied flags separately from requested and observed identity;
    application proves argv injection ONLY, never inference identity.
    """
    raw_ex2 = arm_config.get("executor")
    ex: Mapping[str, Any] = raw_ex2 if isinstance(raw_ex2, Mapping) else {}
    decl = extract_model_declaration(arm_config)
    out_cmd = list(cmd)
    applied_flags: list[str] = []
    raw_atpl = ex.get("arg_templates")
    atpl: Mapping[str, Any] = raw_atpl if isinstance(raw_atpl, Mapping) else {}

    model_flag = atpl.get("model_flag")
    effort_flag = atpl.get("effort_flag")
    revision_flag = atpl.get("revision_flag")

    # Built-in Codex CLI flag insertion when invoking `codex exec ...` directly.
    # Insert immediately after `exec` so options never split another `--flag value`
    # pair and always precede the positional `[PROMPT]` argument.
    insert_idx = len(out_cmd)
    if out_cmd and os.path.basename(out_cmd[0]) == "codex" and len(out_cmd) >= 2 and out_cmd[1] == "exec":
        model_flag = model_flag or "--model"
        effort_flag = effort_flag or "--effort"
        insert_idx = 2

    to_insert: list[str] = []
    if decl["model"] and model_flag and model_flag not in out_cmd and "-m" not in out_cmd:
        to_insert.extend([str(model_flag), str(decl["model"])])
        applied_flags.extend([str(model_flag), str(decl["model"])])
    if decl["effort"] and effort_flag and effort_flag not in out_cmd:
        to_insert.extend([str(effort_flag), str(decl["effort"])])
        applied_flags.extend([str(effort_flag), str(decl["effort"])])
    if decl["revision"] and revision_flag and revision_flag not in out_cmd:
        to_insert.extend([str(revision_flag), str(decl["revision"])])
        applied_flags.extend([str(revision_flag), str(decl["revision"])])

    if to_insert:
        out_cmd = out_cmd[:insert_idx] + to_insert + out_cmd[insert_idx:]

    applied_model: str | None = None
    applied_effort: str | None = None
    for idx, tok in enumerate(out_cmd):
        if tok in ("--model", "-m", str(model_flag or "")) and idx + 1 < len(out_cmd):
            applied_model = out_cmd[idx + 1]
        elif tok.startswith("--model="):
            applied_model = tok.split("=", 1)[1]
        elif tok in ("--effort", str(effort_flag or "")) and idx + 1 < len(out_cmd):
            applied_effort = out_cmd[idx + 1]
        elif tok.startswith("--effort="):
            applied_effort = tok.split("=", 1)[1]
        elif tok in ("-c", "--config") and idx + 1 < len(out_cmd):
            kv = out_cmd[idx + 1]
            if kv.startswith("model="):
                applied_model = kv.split("=", 1)[1].strip("\"'")
            elif kv.startswith("model_reasoning_effort="):
                applied_effort = kv.split("=", 1)[1].strip("\"'")

    return out_cmd, {
        "model": applied_model,
        "effort": applied_effort,
        "applied_flags": applied_flags,
        "proves_inference_identity": False,
    }


def _build_seatbelt_profile(
    workspace_dir: str,
    tmp_dir: str,
    cache_dir: str,
    home_dir: str,
    allow_network: bool,
    extra_read_dirs: Sequence[str] = (),
) -> str:
    extra_reads = " ".join(
        f'(subpath "{os.path.realpath(p)}")' for p in extra_read_dirs if p and os.path.exists(p)
    )
    net_rule = "(allow network*)" if allow_network else "(deny network*)"
    return f"""(version 1)
(deny default)
(allow process-exec*)
(allow process-fork)
(allow signal (target same-sandbox))
(allow sysctl-read)
(allow mach-lookup)
{net_rule}
(allow file-read* (subpath "/usr") (subpath "/bin") (subpath "/sbin")
                  (subpath "/System") (subpath "/Library")
                  (subpath "/opt") (subpath "/private/tmp") (subpath "/dev")
                  (subpath "{os.path.realpath(workspace_dir)}")
                  (subpath "{os.path.realpath(tmp_dir)}")
                  (subpath "{os.path.realpath(cache_dir)}")
                  (subpath "{os.path.realpath(home_dir)}")
                  {extra_reads})
(allow file-write* (subpath "{os.path.realpath(workspace_dir)}")
                   (subpath "{os.path.realpath(tmp_dir)}")
                   (subpath "{os.path.realpath(cache_dir)}")
                   (subpath "{os.path.realpath(home_dir)}")
                   (subpath "/dev/null"))
"""


def _terminate_process_group(proc: subprocess.Popen[str]) -> None:
    try:
        pgid = os.getpgid(proc.pid)
    except OSError:
        pgid = None

    if pgid is not None:
        try:
            os.killpg(pgid, signal.SIGTERM)
        except OSError:
            pass
    elif proc.poll() is None:
        try:
            proc.terminate()
        except OSError:
            return

    deadline = time.monotonic() + 2.0
    while time.monotonic() < deadline:
        proc_done = proc.poll() is not None
        pg_alive = False
        if pgid is not None:
            try:
                os.killpg(pgid, 0)
                pg_alive = True
            except OSError:
                pg_alive = False
        if proc_done and not pg_alive:
            return
        time.sleep(0.03)

    if pgid is not None:
        try:
            os.killpg(pgid, signal.SIGKILL)
        except OSError:
            pass
    if proc.poll() is None:
        try:
            proc.kill()
        except OSError:
            return
    try:
        proc.wait(timeout=1.0)
    except subprocess.TimeoutExpired:
        pass


def _seed_isolated_codex_auth(
    src_codex_home: str,
    dst_codex_dir: str,
    *,
    private_paths: Sequence[str] = (),
) -> str | None:
    """Atomically stage ONLY `auth.json` with `0600` mode (`O_CREAT|O_EXCL|O_NOFOLLOW`)."""
    priv_reals = {os.path.realpath(p) for p in private_paths if p}
    src_real = os.path.realpath(src_codex_home)
    if any(src_real == pr or src_real.startswith(pr + os.sep) for pr in priv_reals):
        return None
    src_auth = os.path.join(src_real, "auth.json")
    if os.path.islink(src_auth) or not os.path.isfile(src_auth):
        return None

    os.makedirs(dst_codex_dir, mode=0o700, exist_ok=True)
    os.chmod(dst_codex_dir, 0o700)
    dst_auth = os.path.join(dst_codex_dir, "auth.json")
    if os.path.lexists(dst_auth):
        if os.path.islink(dst_auth):
            raise BenchError("unsafe_credential_target", "codex_home.auth.json", "destination auth.json is a symlink", "Remove symlinked attempt auth file.")
        os.remove(dst_auth)

    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(dst_auth, flags, 0o600)
    try:
        with os.fdopen(fd, "wb") as out_f, open(src_auth, "rb") as in_f:
            shutil.copyfileobj(in_f, out_f)
            out_f.flush()
    except Exception:
        try:
            if os.path.lexists(dst_auth):
                os.remove(dst_auth)
        except OSError as clean_exc:
            raise BenchError(
                "credential_cleanup_failed",
                "codex_home.auth.json",
                f"failed to remove partially staged credential after write error: {clean_exc}",
                "Inspect permissions on the ephemeral attempt directory and remove stale auth.json.",
                exit_code=4,
            ) from clean_exc
        raise
    return dst_auth


def _cleanup_ephemeral_paths(items: Sequence[tuple[str, str | None]]) -> list[dict[str, str]]:
    """Remove staged ephemeral files and return any observable cleanup failures."""
    errors: list[dict[str, str]] = []
    for kind, path in items:
        if not path or not os.path.lexists(path):
            continue
        try:
            os.remove(path)
        except OSError as exc:
            if os.path.lexists(path):
                errors.append({"kind": kind, "path": path, "error": str(exc)})
    return errors


def reconcile_abrupt_termination(run_dir: str) -> dict[str, Any]:
    """Scan a run directory for credentials left behind by abrupt termination (e.g. SIGKILL) and remove them."""
    ephemeral_attempts = os.path.join(os.path.abspath(run_dir), "ephemeral", "attempts")
    removed: list[str] = []
    failures: list[dict[str, str]] = []
    if os.path.isdir(ephemeral_attempts):
        for root, _, files in os.walk(ephemeral_attempts):
            if os.path.basename(root) != "codex-home":
                continue
            for fn in sorted(files):
                if fn != "auth.json":
                    continue
                fp = os.path.join(root, fn)
                try:
                    try:
                        os.chmod(root, 0o700)
                    except OSError:
                        pass
                    os.remove(fp)
                    removed.append(fp)
                except OSError as exc:
                    failures.append({"path": fp, "error": str(exc)})
    return {
        "scanned_root": ephemeral_attempts,
        "removed_credentials": removed,
        "cleanup_failures": failures,
        "clean": len(failures) == 0,
    }


def resolve_command_tokens(
    command: Sequence[str],
    *,
    suite_dir: str,
    workspace_dir: str,
    case_id: str,
    arm_name: str,
) -> list[str]:
    resolved: list[str] = []
    for tok in command:
        val = (
            tok.replace("{suite_dir}", suite_dir)
            .replace("{workspace}", workspace_dir)
            .replace("{case_id}", case_id)
            .replace("{arm}", arm_name)
        )
        if val.startswith("./"):
            candidate = os.path.join(suite_dir, val[2:])
            if os.path.exists(candidate):
                val = candidate
        elif not os.path.isabs(val) and ("/" in val or val.endswith((".py", ".sh"))):
            ws_candidate = os.path.join(workspace_dir, val)
            suite_candidate = os.path.join(suite_dir, val)
            if not os.path.exists(ws_candidate) and os.path.exists(suite_candidate):
                val = suite_candidate
        resolved.append(val)
    return resolved


def parse_codex_jsonl_usage(
    stdout_text: str,
    *,
    attempt_id: str,
    elapsed_ms: float,
    pricing_key: str | None = None,
    run_id: str | None = None,
) -> list[dict[str, Any]]:
    """Parse real `codex exec --json` JSONL events into Scout leaf usage records.

    - Preserves explicit `0` distinctly from missing `None`.
    - For a single turn, attributes process `[0.0, elapsed_ms]` to that turn.
    - For multiple turns WITHOUT explicit per-turn timestamps, emits an aggregate
      process timing span (`is_aggregate: True`) and marks each turn's per-turn
      timing as unavailable (`start_ms: None, end_ms: None`) — NEVER assigning
      100% of invocation wall time to Turn 1 and 0ms to subsequent turns.
    - Never infers dollar spend from a subscription (`cost: None`).
    """
    raw_turns: list[tuple[dict[str, Any], dict[str, Any]]] = []
    for raw_line in stdout_text.splitlines():
        line = raw_line.strip()
        if not line or not line.startswith("{"):
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(obj, dict) or obj.get("type") != "turn.completed":
            continue
        usage = obj.get("usage")
        if not isinstance(usage, dict):
            continue
        in_tok = usage.get("input_tokens")
        out_tok = usage.get("output_tokens")
        if not isinstance(in_tok, int) and not isinstance(out_tok, int):
            continue
        raw_turns.append((obj, usage))

    if not raw_turns:
        return []

    multi_turn = len(raw_turns) > 1
    events: list[dict[str, Any]] = []
    id_prefix = f"{run_id}:{attempt_id}" if run_id else attempt_id
    proc_span_id = f"{id_prefix}-codex-process"
    if multi_turn:
        events.append({
            "event_id": proc_span_id,
            "request_id": attempt_id,
            "span_id": proc_span_id,
            "is_aggregate": True,
            "category": "participant",
            "phase": "inference",
            "start_ms": 0.0,
            "end_ms": elapsed_ms,
            "timing_status": "measured",
            "usage": {"status": "unavailable", "source": "codex_process_aggregate"},
            "cost": None,
            "local_resources": {"cpu_seconds": round(elapsed_ms / 1000.0, 6)},
        })

    for turn_idx, (obj, usage) in enumerate(raw_turns, 1):
        in_tok = usage.get("input_tokens")
        out_tok = usage.get("output_tokens")
        cached_in = usage.get("cached_input_tokens")
        cache_write_in = usage.get("cache_write_input_tokens")
        reasoning_out = usage.get("reasoning_tokens")
        if reasoning_out is None:
            reasoning_out = usage.get("reasoning_output_tokens")
        if reasoning_out is None and isinstance(usage.get("output_tokens_details"), dict):
            reasoning_out = usage["output_tokens_details"].get("reasoning_tokens")

        explicit_s = obj.get("start_ms")
        explicit_e = obj.get("end_ms")
        if (
            isinstance(explicit_s, (int, float))
            and not isinstance(explicit_s, bool)
            and isinstance(explicit_e, (int, float))
            and not isinstance(explicit_e, bool)
            and explicit_e >= explicit_s
        ):
            s_ms: float | None = float(explicit_s)
            e_ms: float | None = float(explicit_e)
            t_status = "measured"
        elif not multi_turn:
            s_ms = 0.0
            e_ms = elapsed_ms
            t_status = "measured"
        else:
            s_ms = None
            e_ms = None
            t_status = "unavailable"

        ev_doc: dict[str, Any] = {
            "event_id": f"{id_prefix}-codex-turn-{turn_idx}",
            "request_id": id_prefix,
            "span_id": f"{id_prefix}-codex-span-{turn_idx}",
            "category": "participant",
            "phase": "inference",
            "start_ms": s_ms,
            "end_ms": e_ms,
            "timing_status": t_status,
            "pricing_key": pricing_key,
            "usage": {
                "status": "measured",
                "source": "codex_cli_jsonl",
                "input_accounting_mode": "inclusive",
                "output_accounting_mode": "inclusive",
                "input_tokens": in_tok if isinstance(in_tok, int) and not isinstance(in_tok, bool) else None,
                "cache_read": cached_in if isinstance(cached_in, int) and not isinstance(cached_in, bool) else None,
                "cache_write": cache_write_in if isinstance(cache_write_in, int) and not isinstance(cache_write_in, bool) else None,
                "output_tokens": out_tok if isinstance(out_tok, int) and not isinstance(out_tok, bool) else None,
                "reasoning_output": reasoning_out if isinstance(reasoning_out, int) and not isinstance(reasoning_out, bool) else None,
            },
            "cost": None,
        }
        if multi_turn:
            ev_doc["parent_span_id"] = proc_span_id
        else:
            ev_doc["local_resources"] = {"cpu_seconds": round(elapsed_ms / 1000.0, 6)}
        events.append(ev_doc)
    return events


def parse_generic_jsonl_usage(
    stdout_text: str,
    *,
    attempt_id: str,
    elapsed_ms: float,
    pricing_key: str | None = None,
    run_id: str | None = None,
) -> list[dict[str, Any]]:
    """Parse generic adapter `request.completed` JSONL events into Scout leaf usage records."""
    events: list[dict[str, Any]] = []
    id_prefix = f"{run_id}:{attempt_id}" if run_id else attempt_id
    req_idx = 0
    for raw_line in stdout_text.splitlines():
        line = raw_line.strip()
        if not line or not line.startswith("{"):
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(obj, dict) or obj.get("type") != "request.completed":
            continue
        usage = obj.get("usage")
        if not isinstance(usage, dict):
            continue
        req_idx += 1
        raw_ev_id = obj.get("event_id")
        ev_id = f"{run_id}:{raw_ev_id}" if (run_id and raw_ev_id) else str(raw_ev_id or f"{id_prefix}-gen-req-{req_idx}")
        raw_sp_id = obj.get("span_id")
        sp_id = f"{run_id}:{raw_sp_id}" if (run_id and raw_sp_id) else str(raw_sp_id or f"{id_prefix}-gen-span-{req_idx}")
        s_ms_raw = obj.get("start_ms")
        e_ms_raw = obj.get("end_ms")
        if (
            isinstance(s_ms_raw, (int, float))
            and not isinstance(s_ms_raw, bool)
            and isinstance(e_ms_raw, (int, float))
            and not isinstance(e_ms_raw, bool)
            and e_ms_raw >= s_ms_raw
        ):
            g_start: float | None = float(s_ms_raw)
            g_end: float | None = float(e_ms_raw)
            g_tstat = "measured"
        else:
            g_start = None
            g_end = None
            g_tstat = "unavailable"
        ev_doc: dict[str, Any] = {
            "event_id": ev_id,
            "request_id": str(obj.get("request_id") or attempt_id),
            "span_id": sp_id,
            "category": "participant",
            "phase": "inference",
            "start_ms": g_start,
            "end_ms": g_end,
            "timing_status": g_tstat,
            "pricing_key": pricing_key or obj.get("pricing_key"),
            "usage": dict(usage),
            "cost": obj.get("cost"),
        }
        if obj.get("parent_span_id"):
            ev_doc["parent_span_id"] = str(obj["parent_span_id"])
        if obj.get("subagent"):
            ev_doc["subagent"] = True
        if req_idx == 1:
            ev_doc["local_resources"] = {"cpu_seconds": round(elapsed_ms / 1000.0, 6)}
        events.append(ev_doc)
    return events


def _validate_codex_auth_file(auth_path: str) -> tuple[bool, str, str]:
    """Validate scoped `auth.json` structure without reading/logging secrets."""
    if os.path.islink(auth_path):
        return False, "scoped auth.json is a symlink (rejected)", "none"
    if not os.path.isfile(auth_path):
        return False, "scoped CODEX_HOME/auth.json not found", "none"
    try:
        with open(auth_path, encoding="utf-8") as stream:
            doc = json.load(stream)
    except (OSError, json.JSONDecodeError) as exc:
        return False, f"scoped auth.json is unreadable or invalid JSON ({type(exc).__name__})", "none"
    if not isinstance(doc, dict):
        return False, "scoped auth.json is not a JSON object", "none"
    tokens = doc.get("tokens")
    if isinstance(tokens, dict):
        has_access = isinstance(tokens.get("access_token"), str) and bool(tokens["access_token"].strip())
        has_refresh = isinstance(tokens.get("refresh_token"), str) and bool(tokens["refresh_token"].strip())
        if has_access or has_refresh:
            return True, "scoped auth.json contains non-empty OAuth session tokens", "oauth"
    api_key = doc.get("OPENAI_API_KEY")
    if isinstance(api_key, str) and bool(api_key.strip()):
        return True, "scoped auth.json contains non-empty API key", "api_key"
    return False, "scoped auth.json contains no non-empty credentials", "none"


def smoke_check_harness(
    *,
    harness: str,
    binary: str | None = None,
    codex_home: str | None = None,
    budget_usd: float | None = None,
    subscription_authorized: bool = False,
) -> dict[str, Any]:
    """Opt-in real-host harness readiness check. Validates actual scoped auth without inference."""
    blockers: list[str] = []
    checks: list[dict[str, Any]] = []

    resolved_bin = binary or shutil.which(harness)
    if resolved_bin and not os.path.isabs(resolved_bin):
        resolved_bin = shutil.which(resolved_bin)
    bin_ok = bool(resolved_bin and os.path.isfile(resolved_bin) and os.access(resolved_bin, os.X_OK))
    checks.append({
        "check": "binary_executable",
        "passed": bin_ok,
        "detail": resolved_bin or f"{harness!r} not found",
    })
    if not bin_ok:
        blockers.append(f"harness binary unavailable: {binary or harness}")

    version_str: str | None = None
    if bin_ok and resolved_bin:
        try:
            proc = subprocess.run(
                [resolved_bin, "--version"],
                capture_output=True,
                text=True,
                timeout=10.0,
                stdin=subprocess.DEVNULL,
                shell=False,
            )
            out_lines = (proc.stdout or proc.stderr or "").strip().splitlines()
            version_str = out_lines[0] if out_lines else None
            ver_ok = proc.returncode == 0 and bool(version_str)
        except (OSError, subprocess.SubprocessError) as exc:
            ver_ok = False
            version_str = str(exc)
        checks.append({"check": "version_probe", "passed": ver_ok, "detail": version_str or "no version output"})
        if not ver_ok:
            blockers.append(f"version probe failed for {resolved_bin}")

    # Distinguish 3 levels: (1) credential_presence, (2) actual_login_status, (3) verified_execution
    cred_ok = False
    cred_detail = "unauthenticated in benchmark scope"
    login_ok = False
    login_detail = "login status probe not run"

    if harness == "codex":
        scoped_ch = codex_home or os.environ.get("CODEX_HOME")
        if scoped_ch:
            auth_path = os.path.join(scoped_ch, "auth.json")
            cred_ok, cred_detail, cred_kind = _validate_codex_auth_file(auth_path)
            if cred_ok and subscription_authorized and cred_kind != "oauth":
                cred_ok = False
                cred_detail = "subscription_authorized requires OAuth session credentials, not API key"
            if cred_ok and bin_ok and resolved_bin:
                # Run live non-billable `login status` inside an isolated scrubbed temp HOME + CODEX_HOME
                with tempfile.TemporaryDirectory(prefix="scout-smoke-auth-") as probe_tmp:
                    p_home = os.path.join(probe_tmp, "home")
                    p_ch = os.path.join(probe_tmp, "codex-home")
                    p_t = os.path.join(probe_tmp, "tmp")
                    for d in (p_home, p_ch, p_t):
                        os.makedirs(d, mode=0o700, exist_ok=True)
                    staged: str | None = None
                    try:
                        staged = _seed_isolated_codex_auth(scoped_ch, p_ch)
                        probe_env = {
                            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                            "HOME": p_home,
                            "TMPDIR": p_t,
                            "CODEX_HOME": p_ch,
                            "LANG": os.environ.get("LANG", "C.UTF-8"),
                        }
                        lproc = subprocess.run(
                            [resolved_bin, "login", "status"],
                            env=probe_env,
                            stdin=subprocess.DEVNULL,
                            capture_output=True,
                            text=True,
                            timeout=10.0,
                            shell=False,
                        )
                        raw_status = (lproc.stdout or "") + "\n" + (lproc.stderr or "")
                        non_warn = [
                            ln.strip() for ln in raw_status.splitlines()
                            if ln.strip() and not ln.strip().startswith("WARNING:")
                        ]
                        san_line, _ = sanitize_text_for_persistence(non_warn[-1] if non_warn else "")
                        if lproc.returncode == 0:
                            login_ok = True
                            login_detail = san_line.strip() or "login status exited 0 in isolated scope"
                        else:
                            login_ok = False
                            login_detail = f"isolated login status exited {lproc.returncode}: {san_line.strip() or 'not logged in'}"
                    except (OSError, subprocess.SubprocessError, BenchError) as exc:
                        login_ok = False
                        login_detail = f"isolated login status probe failed: {exc}"
                    finally:
                        c_errs = _cleanup_ephemeral_paths([("credential", staged)])
                        if c_errs:
                            login_ok = False
                            blockers.append(f"smoke auth cleanup failed: {c_errs[0]['error']}")
            elif not cred_ok:
                login_detail = "skipped: scoped credential validation failed"
            else:
                login_detail = "skipped: harness binary unavailable"
        else:
            cred_ok = False
            cred_detail = "no scoped CODEX_HOME provided (env-var presence alone is not verified auth)"
            login_detail = "skipped: no scoped CODEX_HOME"
    else:
        cred_ok = False
        cred_detail = f"no non-billable scoped auth validator implemented for {harness!r} (never inferred from env vars)"
        login_detail = f"unsupported offline login probe for {harness!r}"

    checks.append({"check": "credential_presence", "passed": cred_ok, "detail": cred_detail})
    checks.append({"check": "actual_login_status", "passed": login_ok, "detail": login_detail})
    checks.append({
        "check": "benchmark_scope_auth",
        "passed": cred_ok and login_ok,
        "detail": login_detail if (cred_ok and login_ok) else f"{cred_detail}; {login_detail}",
    })
    checks.append({
        "check": "verified_execution",
        "passed": False,
        "detail": "not_run_offline: live inference execution is distinct from offline auth readiness",
    })
    if not (cred_ok and login_ok):
        blockers.append(f"{harness} scoped authentication not ready ({cred_detail}; {login_detail})")

    # Budget / subscription authorization check
    budget_ok = bool(subscription_authorized or (budget_usd is not None and budget_usd > 0.0))
    checks.append({
        "check": "spend_authorization",
        "passed": budget_ok,
        "detail": (
            "authorized subscription access"
            if subscription_authorized
            else (f"approved budget_usd={budget_usd}" if budget_ok else "no approved spend ceiling or subscription authorization")
        ),
    })
    if not budget_ok:
        blockers.append("no approved spend ceiling (--budget-usd) or subscription authorization")

    return {
        "harness": harness,
        "binary": resolved_bin,
        "version": version_str,
        "status": "ready" if not blockers else "blocked",
        "checks": checks,
        "blockers": blockers,
    }


def _check_required_tools(arm_config: dict[str, Any]) -> None:
    for idx, tool_name in enumerate(arm_config.get("required_tools") or ()):
        if os.path.isabs(tool_name):
            ok = os.path.isfile(tool_name) and os.access(tool_name, os.X_OK)
        else:
            ok = shutil.which(tool_name) is not None
        if not ok:
            raise BenchError(
                "missing_required_tool",
                f"arms.{arm_config['name']}.required_tools[{idx}]",
                f"declared required tool {tool_name!r} is not installed or executable",
                f"Install {tool_name!r} or remove it from required_tools.",
                exit_code=4,
            )


def _evaluate_model_identity(
    arm_config: Mapping[str, Any],
    *,
    applied: Mapping[str, Any],
    observed: Mapping[str, Any],
    mid_turn_changes: Sequence[Mapping[str, Any]],
) -> dict[str, Any]:
    """Compare requested, applied, and observed model identity without downgrading strict policies."""
    decl = extract_model_declaration(arm_config)
    policy = decl["policy"]
    obs_model = observed.get("model")
    obs_rev = observed.get("revision")
    obs_prov = observed.get("provider")
    obs_eff = observed.get("effort")

    mismatches: list[str] = []
    if policy in ("requested_model", "verified_model"):
        if obs_model is not None and decl["model"] and obs_model != decl["model"]:
            mismatches.append(f"model_mismatch: requested={decl['model']!r}, observed={obs_model!r}")
        if obs_prov is not None and decl["provider"] and obs_prov != decl["provider"]:
            mismatches.append(f"provider_mismatch: requested={decl['provider']!r}, observed={obs_prov!r}")
        if decl["require_exact_revision"]:
            if obs_rev is None:
                if policy == "verified_model":
                    mismatches.append("missing_observed_revision")
            elif decl["revision"] and obs_rev != decl["revision"]:
                mismatches.append(f"revision_mismatch: requested={decl['revision']!r}, observed={obs_rev!r}")
        if obs_eff is not None and decl["effort"] and obs_eff != decl["effort"]:
            mismatches.append(f"effort_mismatch: requested={decl['effort']!r}, observed={obs_eff!r}")
        if mid_turn_changes:
            mismatches.append(f"mid_turn_model_drift: {len(mid_turn_changes)} change(s) observed")

    if policy == "not_applicable":
        conf = "not_applicable"
    elif mismatches:
        conf = "observed_mismatch"
    elif obs_model is not None:
        conf = "observed_match"
    elif applied.get("model") or applied.get("effort"):
        conf = "applied_only"
    else:
        conf = "unconfirmed"

    verified_ok = bool(
        policy == "verified_model"
        and conf == "observed_match"
        and not mismatches
        and not mid_turn_changes
        and (not decl["require_exact_revision"] or (obs_rev is not None and obs_rev == decl["revision"]))
    )
    return {
        "policy": policy,
        "requested": {
            "provider": decl["provider"],
            "model": decl["model"],
            "revision": decl["revision"],
            "require_exact_revision": decl["require_exact_revision"],
            "effort": decl["effort"],
        },
        "applied": dict(applied),
        "observed": dict(observed),
        "confirmation_level": conf,
        "verified_match": verified_ok,
        "mismatches": mismatches,
        "mid_turn_changes": list(mid_turn_changes),
    }


RUNNER_TRACE_SCHEMA_VERSION = "scout.runner-trace/v1"
_MAX_CAPTURE_STDOUT_BYTES = 262144


def _file_sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as stream:
        for chunk in iter(lambda: stream.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _canonical_json_str(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def compute_trace_digest(trace: Mapping[str, Any]) -> str:
    """Compute canonical SHA-256 digest of a runner trace excluding `trace_digest`."""
    payload = {k: v for k, v in trace.items() if k != "trace_digest"}
    return hashlib.sha256(_canonical_json_str(payload).encode("utf-8")).hexdigest()


def workspace_manifest_sha256(workspace_dir: str) -> str:
    """Compute deterministic SHA-256 over sorted `[relpath, sha256]` excluding output files."""
    if not os.path.isdir(workspace_dir):
        return ""
    entries: list[list[str]] = []
    for root, dirs, files in os.walk(workspace_dir):
        dirs[:] = sorted(d for d in dirs if d not in ("__pycache__", ".scout-bench-state"))
        for fname in sorted(files):
            fpath = os.path.join(root, fname)
            if not os.path.isfile(fpath) or os.path.islink(fpath):
                continue
            rel = os.path.relpath(fpath, workspace_dir).replace(os.sep, "/")
            if rel in ("result.json", "refusal.json"):
                continue
            try:
                entries.append([rel, _file_sha256(fpath)])
            except OSError:
                continue
    entries.sort(key=lambda item: item[0])
    return hashlib.sha256(_canonical_json_str(entries).encode("utf-8")).hexdigest()


def _resolve_observed_binary_path(spec: Mapping[str, Any]) -> str | None:
    env_var = str(spec.get("env_var") or "").strip()
    if env_var:
        env_val = os.environ.get(env_var, "").strip()
        if env_val and os.path.isfile(env_val) and os.access(env_val, os.X_OK):
            return os.path.realpath(env_val)
    name = str(spec.get("name") or "").strip()
    if name:
        found = shutil.which(name)
        if found and os.path.isfile(found) and os.access(found, os.X_OK):
            return os.path.realpath(found)
    return None


def _write_observed_binary_shim(
    *,
    shim_dir: str,
    binary_name: str,
    real_bin: str,
    trace_log: str,
    seq_file: str,
    binary_sha256: str,
    capture_json_stdout: bool,
    capture_jsonrpc_stdin: bool,
) -> tuple[str, str]:
    """Write a `0500` runner-owned tracing shim for one declared binary."""
    shim_path = os.path.join(shim_dir, binary_name)
    shebang = sys.executable or "/usr/bin/python3"
    wrapper_code = f"""#!{shebang}
import fcntl, hashlib, json, os, subprocess, sys, threading, time

TRACE_PATH = {trace_log!r}
SEQ_PATH = {seq_file!r}
REAL_BIN = {real_bin!r}
BINARY_NAME = {binary_name!r}
BINARY_SHA256 = {binary_sha256!r}
CAPTURE_JSON_STDOUT = {bool(capture_json_stdout)!r}
CAPTURE_JSONRPC_STDIN = {bool(capture_jsonrpc_stdin)!r}
MAX_CAP_BYTES = {_MAX_CAPTURE_STDOUT_BYTES!r}

argv = sys.argv[1:]
subcmd = ""
skip_next = False
_PRE_VALUE_FLAGS = {{"--compliance", "--dsn", "--format", "--db", "--config"}}
for a in argv:
    if skip_next:
        skip_next = False
        continue
    if a in _PRE_VALUE_FLAGS:
        skip_next = True
        continue
    if a.startswith("-"):
        if a in ("--version", "-v", "--help", "-h"):
            subcmd = a
            break
        continue
    subcmd = a
    break

flags = {{}}
i = 0
while i < len(argv):
    tok = argv[i]
    if tok.startswith("--") and len(tok) > 2:
        if "=" in tok:
            fk, fv = tok.split("=", 1)
            flags[fk] = fv
            i += 1
            continue
        if i + 1 < len(argv) and not argv[i + 1].startswith("-"):
            flags[tok] = argv[i + 1]
            i += 2
            continue
        flags[tok] = True
    i += 1

cwd_val = ""
try:
    cwd_val = os.getcwd()
except OSError:
    cwd_val = ""

is_jsonrpc = CAPTURE_JSONRPC_STDIN and ("--stdio" in argv)
rpc_reqs = []
rpc_resps = {{}}
req_lock = threading.Lock()
out_hasher = hashlib.sha256()
err_hasher = hashlib.sha256()
stdout_bytes = 0
stdout_buf = bytearray()
stdout_overflow = False
rpc_out_buf = b""

def pump_stdin(src_fd, dst_pipe):
    buf = b""
    try:
        while True:
            chunk = os.read(src_fd, 65536)
            if not chunk:
                break
            dst_pipe.write(chunk)
            dst_pipe.flush()
            if is_jsonrpc:
                buf += chunk
                while b"\\n" in buf:
                    line, buf = buf.split(b"\\n", 1)
                    s = line.strip()
                    if s.startswith(b"{{"):
                        try:
                            msg = json.loads(s.decode("utf-8", errors="ignore"))
                            if isinstance(msg, dict) and msg.get("method") == "tools/call":
                                params = msg.get("params") if isinstance(msg.get("params"), dict) else {{}}
                                tname = params.get("name")
                                if isinstance(tname, str) and tname:
                                    with req_lock:
                                        rpc_reqs.append({{
                                            "id": msg.get("id"),
                                            "name": tname,
                                            "arguments": params.get("arguments"),
                                        }})
                        except Exception:
                            pass
    except Exception:
        pass
    finally:
        try:
            dst_pipe.close()
        except Exception:
            pass

def _record_rpc_line(raw_line):
    s = raw_line.strip()
    if not s.startswith(b"{{"):
        return
    try:
        msg = json.loads(s.decode("utf-8", errors="ignore"))
    except Exception:
        return
    if not isinstance(msg, dict) or "id" not in msg:
        return
    if "result" in msg or "error" in msg:
        res_obj = msg.get("result")
        err_obj = msg.get("error")
        is_error = bool(err_obj is not None)
        payload_bytes = b""
        parsed_payload = None
        if isinstance(res_obj, dict):
            if res_obj.get("isError") is True:
                is_error = True
            content = res_obj.get("content")
            if isinstance(content, list) and content and isinstance(content[0], dict) and isinstance(content[0].get("text"), str):
                txt = content[0]["text"]
                payload_bytes = txt.encode("utf-8")
                if len(payload_bytes) <= MAX_CAP_BYTES:
                    try:
                        p = json.loads(txt)
                        if isinstance(p, (dict, list)):
                            parsed_payload = p
                    except Exception:
                        parsed_payload = None
            else:
                payload_bytes = json.dumps(res_obj, sort_keys=True, separators=(",", ":")).encode("utf-8")
                if len(payload_bytes) <= MAX_CAP_BYTES:
                    parsed_payload = res_obj
        elif err_obj is not None:
            payload_bytes = json.dumps(err_obj, sort_keys=True, separators=(",", ":")).encode("utf-8")
            if len(payload_bytes) <= MAX_CAP_BYTES:
                parsed_payload = err_obj
        with req_lock:
            rpc_resps[str(msg.get("id"))] = {{
                "is_error": is_error,
                "payload_sha256": hashlib.sha256(payload_bytes).hexdigest(),
                "parsed_payload": parsed_payload,
            }}

def pump_out(src_pipe, dst_fd, hasher, is_stdout):
    global stdout_bytes, stdout_overflow, rpc_out_buf
    try:
        while True:
            chunk = src_pipe.read1(65536) if hasattr(src_pipe, "read1") else src_pipe.read(65536)
            if not chunk:
                break
            hasher.update(chunk)
            if is_stdout:
                stdout_bytes += len(chunk)
                if CAPTURE_JSON_STDOUT and not is_jsonrpc and not stdout_overflow:
                    if len(stdout_buf) + len(chunk) <= MAX_CAP_BYTES:
                        stdout_buf.extend(chunk)
                    else:
                        stdout_overflow = True
                        stdout_buf.clear()
                if is_jsonrpc:
                    rpc_out_buf += chunk
                    while b"\\n" in rpc_out_buf:
                        ln, rpc_out_buf = rpc_out_buf.split(b"\\n", 1)
                        _record_rpc_line(ln)
            view = memoryview(chunk)
            while view:
                written = os.write(dst_fd, view)
                view = view[written:]
    except Exception:
        pass
    finally:
        if is_stdout and is_jsonrpc and rpc_out_buf:
            _record_rpc_line(rpc_out_buf)
        try:
            src_pipe.close()
        except Exception:
            pass

def next_seq():
    os.makedirs(os.path.dirname(SEQ_PATH) or ".", exist_ok=True)
    with open(SEQ_PATH, "a+", encoding="utf-8") as sf:
        fcntl.flock(sf.fileno(), fcntl.LOCK_EX)
        sf.seek(0)
        raw = sf.read().strip()
        val = int(raw) + 1 if raw.isdigit() else 1
        sf.seek(0)
        sf.truncate()
        sf.write(str(val))
        sf.flush()
        fcntl.flock(sf.fileno(), fcntl.LOCK_UN)
        return val

t0 = time.perf_counter()
proc = subprocess.Popen(
    [REAL_BIN] + argv,
    stdin=subprocess.PIPE,
    stdout=subprocess.PIPE,
    stderr=subprocess.PIPE,
)
t_in = threading.Thread(target=pump_stdin, args=(sys.stdin.fileno(), proc.stdin), daemon=True)
t_out = threading.Thread(target=pump_out, args=(proc.stdout, sys.stdout.fileno(), out_hasher, True), daemon=True)
t_err = threading.Thread(target=pump_out, args=(proc.stderr, sys.stderr.fileno(), err_hasher, False), daemon=True)
t_in.start()
t_out.start()
t_err.start()
rc = proc.wait()
t_out.join(timeout=5)
t_err.join(timeout=5)
ms = round((time.perf_counter() - t0) * 1000.0, 2)

stdout_json = None
if CAPTURE_JSON_STDOUT and not is_jsonrpc and not stdout_overflow and stdout_buf:
    try:
        parsed = json.loads(stdout_buf.decode("utf-8"))
        if isinstance(parsed, (dict, list)):
            stdout_json = parsed
    except Exception:
        stdout_json = None

mcp_calls = []
if is_jsonrpc:
    with req_lock:
        for rq in rpc_reqs:
            resp = rpc_resps.get(str(rq["id"]))
            mcp_calls.append({{
                "id": rq["id"],
                "name": rq["name"],
                "arguments": rq["arguments"],
                "is_error": bool(resp["is_error"]) if resp is not None else None,
                "payload_sha256": resp["payload_sha256"] if resp is not None else "",
                "parsed_payload": resp["parsed_payload"] if resp is not None else None,
            }})

seq = next_seq()
rec = {{
    "seq": seq,
    "binary_name": BINARY_NAME,
    "pid": os.getpid(),
    "ppid": os.getppid(),
    "cwd": cwd_val,
    "argv": argv,
    "subcmd": subcmd,
    "flags": flags,
    "returncode": rc,
    "stdout_sha256": out_hasher.hexdigest(),
    "stderr_sha256": err_hasher.hexdigest(),
    "stdout_bytes": stdout_bytes,
    "stdout_json": stdout_json,
    "mcp_calls": mcp_calls,
    "binary_sha256": BINARY_SHA256,
    "ms": ms,
}}
with open(TRACE_PATH, "a+", encoding="utf-8") as fh:
    fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
    fh.write(json.dumps(rec, sort_keys=True, separators=(",", ":")) + "\\n")
    fh.flush()
    fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
raise SystemExit(rc)
"""
    with open(shim_path, "w", encoding="utf-8") as fh:
        fh.write(wrapper_code)
    os.chmod(shim_path, 0o500)
    return shim_path, _file_sha256(shim_path)


def build_runner_trace(
    *,
    run_id: str,
    attempt_id: str,
    case_id: str,
    seed: int,
    scheduled_arm: str,
    expected_binary_sha256: str,
    actual_binary_sha256: str,
    shim_sha256: str,
    ws_manifest_sha256: str,
    invocations: Sequence[dict[str, Any]],
    executor_returncode: int,
    elapsed_ms: float,
    binaries: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    trace: dict[str, Any] = {
        "schema_version": RUNNER_TRACE_SCHEMA_VERSION,
        "run_id": run_id,
        "attempt_id": attempt_id,
        "case_id": case_id,
        "seed": int(seed),
        "scheduled_arm": scheduled_arm,
        "expected_binary_sha256": expected_binary_sha256,
        "actual_binary_sha256": actual_binary_sha256,
        "shim_sha256": shim_sha256,
        "workspace_manifest_sha256": ws_manifest_sha256,
        "invocations": list(invocations),
        "executor_returncode": int(executor_returncode),
        "elapsed_ms": float(elapsed_ms),
    }
    if binaries:
        trace["binaries"] = dict(binaries)
    trace["trace_digest"] = compute_trace_digest(trace)
    return trace


def run_attempt_executor(
    *,
    arm_config: dict[str, Any],
    attempt_id: str,
    case_id: str,
    suite_dir: str,
    workspace_dir: str,
    attempt_home: str,
    attempt_tmp: str,
    attempt_cache: str,
    private_paths: Sequence[str],
    budget_seconds: float,
    experiment_budgets: dict[str, Any] | None = None,
    pricing_snapshot: dict[str, dict[str, Any]] | None = None,
    cancel_event: threading.Event | None = None,
    telemetry_dir: str | None = None,
    command_override: Sequence[str] | None = None,
    clock_fn: Callable[[], float] | None = None,
    _test_exec_duration_hook: Callable[[float], float] | None = None,
    run_id: str = "standalone",
    logical_attempt_id: str | None = None,
    pair_id: str | None = None,
    slot_index: int | None = None,
    is_rehearsal: bool = False,
    retry_idx: int = 0,
    planted_markers: Sequence[str] = (),
    enforced_dispatch_cost_cap_usd: float | None = None,
    remaining_cost_headroom_usd: float | None = None,
    seed: int = 0,
    expected_workspace_digest: str | None = None,
) -> dict[str, Any]:
    """Execute one attempt dispatch using `deterministic` or `cli_harness` executor."""
    ex = arm_config["executor"]
    kind = ex["kind"]
    raw_cmd = list(command_override if command_override is not None else ex["command"])
    timeout_s = min(float(ex.get("timeout_seconds") or budget_seconds), float(budget_seconds))
    if timeout_s <= 0.0:
        raise BenchError(
            "budget_deadline_exceeded",
            f"arms.{arm_config['name']}.timeout",
            "remaining wall-clock deadline is <= 0 seconds before dispatch",
            "Increase budgets.max_wall_seconds or reduce per-attempt timeouts.",
            exit_code=3,
        )

    sandbox_pref = str(ex.get("sandbox") or "none")
    allow_network = bool(arm_config.get("network_egress", False))
    usage_mode = str(arm_config.get("usage_mode") or "auto")
    output_parser = str(ex.get("output_parser") or "none")
    transcript_mode = str(arm_config.get("transcript_mode") or "metadata_only")

    _check_required_tools(arm_config)
    check_model_verification_support(arm_config)

    # Access & F02 enforceable paid-run budget check for cli_harness
    if kind == "cli_harness":
        binary = raw_cmd[0]
        if not os.path.isabs(binary) and not binary.startswith("./"):
            found = shutil.which(binary)
            if not found:
                raise BenchError(
                    "missing_harness_binary",
                    f"arms.{arm_config['name']}.executor.command[0]",
                    f"CLI harness binary {binary!r} is not installed on PATH",
                    f"Install {binary!r} or switch the arm to an available executor.",
                    exit_code=4,
                )
        if bool(ex.get("authorized_paid", False)):
            has_dollar_cap = bool(
                (ex.get("max_cost_usd") is not None and float(ex["max_cost_usd"]) > 0.0)
                or (
                    (experiment_budgets or {}).get("max_cost_usd") is not None
                    and float((experiment_budgets or {})["max_cost_usd"]) > 0.0
                )
            )
            allow_retro = bool(
                ex.get("allow_retrospective_cost_estimate", False)
                or arm_config.get("allow_retrospective_cost_estimate", False)
            )
            has_pricing = bool(
                ex.get("pricing_key")
                and isinstance(pricing_snapshot, dict)
                and ex["pricing_key"] in pricing_snapshot
            )
            if not has_dollar_cap:
                has_non_cost_cap = bool(
                    (experiment_budgets or {}).get("max_attempts") is not None
                    or (experiment_budgets or {}).get("max_calls") is not None
                    or (experiment_budgets or {}).get("max_wall_seconds") is not None
                )
                err_code = "unenforceable_cost_cap" if has_non_cost_cap else "paid_run_missing_budget"
                raise BenchError(
                    err_code,
                    f"arms.{arm_config['name']}.executor",
                    "paid CLI harness run refused: an attempt/call limit alone cannot guarantee a dollar ceiling",
                    "Configure an explicit positive budgets.max_cost_usd or executor.max_cost_usd (and pricing_snapshot or allow_retrospective_cost_estimate) before billable dispatch.",
                    exit_code=2,
                )
            has_dispatch_bound = bool(
                (ex.get("max_cost_per_dispatch_usd") is not None and float(ex["max_cost_per_dispatch_usd"]) >= 0.0)
                or (
                    (experiment_budgets or {}).get("max_cost_per_dispatch_usd") is not None
                    and float((experiment_budgets or {})["max_cost_per_dispatch_usd"]) >= 0.0
                )
            )
            caps = get_adapter_capabilities(arm_config)
            if not has_pricing and not allow_retro:
                raise BenchError(
                    "unenforceable_cost_cap",
                    f"arms.{arm_config['name']}.executor.pricing_key",
                    "paid CLI harness has no pricing_snapshot entry to enforce max_cost_usd",
                    "Provide pricing_snapshot[pricing_key] or explicitly set allow_retrospective_cost_estimate: true for opaque billing.",
                    exit_code=2,
                )
            if (not has_dispatch_bound or not caps["enforces_hard_cost_cap"]) and not allow_retro:
                raise BenchError(
                    "unenforceable_cost_cap",
                    f"arms.{arm_config['name']}.executor.cost_cap_enforcement",
                    "paid CLI harness does not mechanically enforce a bounded per-dispatch cost ceiling",
                    "Configure cost_cap_enforcement='executor_enforced' with max_cost_per_dispatch_usd on a supported executor, or explicitly set allow_retrospective_cost_estimate: true.",
                    exit_code=2,
                )

    cmd = resolve_command_tokens(
        raw_cmd,
        suite_dir=suite_dir,
        workspace_dir=workspace_dir,
        case_id=case_id,
        arm_name=arm_config["name"],
    )
    cmd, applied_selectors = apply_arm_selectors(cmd, arm_config)
    raw_atpl = ex.get("arg_templates")
    if (
        enforced_dispatch_cost_cap_usd is not None
        and isinstance(raw_atpl, Mapping)
        and isinstance(raw_atpl.get("max_cost_flag"), str)
        and raw_atpl["max_cost_flag"]
    ):
        cmd = list(cmd) + [str(raw_atpl["max_cost_flag"]), f"{float(enforced_dispatch_cost_cap_usd):.8f}"]

    usage_out_path = os.path.join(attempt_tmp, "usage-events.json")
    extra_env = {
        "SCOUT_ATTEMPT_ID": attempt_id,
        "SCOUT_CASE_ID": case_id,
        "SCOUT_ARM": arm_config["name"],
        "SCOUT_CACHE_PROFILE": str(arm_config.get("cache_profile") or "fresh"),
        "SCOUT_TOOL_GRANTS": json.dumps(arm_config.get("tool_grants") or []),
        "SCOUT_USAGE_OUT": usage_out_path,
        "SCOUT_USAGE_MODE": usage_mode,
    }
    if enforced_dispatch_cost_cap_usd is not None:
        extra_env["SCOUT_MAX_DISPATCH_COST_USD"] = f"{float(enforced_dispatch_cost_cap_usd):.8f}"
    if remaining_cost_headroom_usd is not None:
        extra_env["SCOUT_REMAINING_COST_BUDGET_USD"] = f"{max(0.0, float(remaining_cost_headroom_usd)):.8f}"

    seeded_codex_auth: str | None = None
    codex_dir: str | None = None
    seatbelt_profile_file: str | None = None
    obs_trace_dir: str | None = None
    obs_trace_log: str | None = None
    obs_shim_dir: str | None = None
    obs_binaries_meta: dict[str, dict[str, Any]] = {}
    runner_trace: dict[str, Any] | None = None
    observed_binaries_cfg = ex.get("observed_binaries") or []
    pre_ws_manifest = (
        str(expected_workspace_digest)
        if expected_workspace_digest is not None
        else workspace_manifest_sha256(workspace_dir)
    )
    stdout_tmp = os.path.join(attempt_tmp, f"{attempt_id}.exec.stdout.tmp")
    stderr_tmp = os.path.join(attempt_tmp, f"{attempt_id}.exec.stderr.tmp")
    cleanup_errors: list[dict[str, str]] = []
    infra_failure_reason: str | None = None
    discovered_cache_inventory: dict[str, Any] = {"status": "not_applicable", "prompt_injection_established": False}

    clk = clock_fn or time.monotonic
    real_t0 = time.monotonic()
    logical_t0 = clk()
    status = "completed"
    returncode: int | None = None
    stdout_text = ""
    stderr_text = ""
    cancelled = False
    timed_out = False
    applied_sandbox = "none"
    prior_exc: BaseException | None = None

    # Outer try/finally starts BEFORE credential staging so EVERY early failure cleans up auth.json!
    try:
        if ex.get("codex_home_mode") == "per_attempt":
            codex_dir = os.path.join(attempt_home, "codex-home")
            os.makedirs(codex_dir, mode=0o700, exist_ok=True)
            os.chmod(codex_dir, 0o700)
            extra_env["CODEX_HOME"] = codex_dir
            allow_env = set(arm_config.get("env_allowlist") or ())
            src_codex_home = os.environ.get("CODEX_HOME")
            if "CODEX_HOME" in allow_env and src_codex_home:
                seeded_codex_auth = _seed_isolated_codex_auth(
                    src_codex_home,
                    codex_dir,
                    private_paths=private_paths,
                )

        # Reject private path overlap with workspace BEFORE execution
        ws_real = os.path.realpath(workspace_dir)
        for pp in private_paths:
            if not pp:
                continue
            pr = os.path.realpath(pp)
            if ws_real == pr or ws_real.startswith(pr + os.sep) or pr.startswith(ws_real + os.sep):
                raise BenchError(
                    "boundary_violation",
                    "workspace_dir",
                    "participant workspace overlaps a private path",
                    "Keep private grading paths disjoint from participant workspaces.",
                )

        # Stage runner-owned observed_binaries tracing wrappers OUTSIDE workspace/home/tmp/cache
        if isinstance(observed_binaries_cfg, Sequence) and not isinstance(observed_binaries_cfg, (str, bytes)) and observed_binaries_cfg:
            obs_trace_dir = tempfile.mkdtemp(prefix="scout-obs-")
            os.chmod(obs_trace_dir, 0o700)
            obs_shim_dir = os.path.join(obs_trace_dir, "shim")
            os.makedirs(obs_shim_dir, mode=0o700, exist_ok=True)
            obs_trace_log = os.path.join(obs_trace_dir, "trace.jsonl")
            obs_seq_file = os.path.join(obs_trace_dir, "trace.seq")
            for bspec in observed_binaries_cfg:
                bname = str(bspec["name"])
                benv = str(bspec["env_var"])
                real_bin = _resolve_observed_binary_path(bspec)
                actual_sha = _file_sha256(real_bin) if real_bin else ""
                exp_sha = str(bspec.get("expected_sha256") or "").strip()
                if not exp_sha and bspec.get("expected_sha256_env"):
                    exp_sha = os.environ.get(str(bspec["expected_sha256_env"]), "").strip()
                if not exp_sha:
                    exp_sha = actual_sha
                if real_bin:
                    shim_path, shim_sha = _write_observed_binary_shim(
                        shim_dir=obs_shim_dir,
                        binary_name=bname,
                        real_bin=real_bin,
                        trace_log=obs_trace_log,
                        seq_file=obs_seq_file,
                        binary_sha256=actual_sha,
                        capture_json_stdout=bool(bspec.get("capture_json_stdout", False)),
                        capture_jsonrpc_stdin=bool(bspec.get("capture_jsonrpc_stdin", False)),
                    )
                    extra_env[benv] = shim_path
                    obs_binaries_meta[bname] = {
                        "name": bname,
                        "env_var": benv,
                        "expected_sha256": exp_sha,
                        "actual_sha256": actual_sha,
                        "shim_sha256": shim_sha,
                    }
                else:
                    extra_env[benv] = os.path.join(obs_trace_dir, f"missing-{bname}")
                    obs_binaries_meta[bname] = {
                        "name": bname,
                        "env_var": benv,
                        "expected_sha256": exp_sha,
                        "actual_sha256": "",
                        "shim_sha256": "",
                    }

        env = scrub_participant_env(
            os.environ,
            attempt_home=attempt_home,
            attempt_tmp=attempt_tmp,
            attempt_cache=attempt_cache,
            allowlist=arm_config.get("env_allowlist") or (),
            extra_env=extra_env,
            private_paths=private_paths,
        )
        if obs_shim_dir:
            base_path = env.get("PATH", "/usr/bin:/bin")
            env["PATH"] = f"{obs_shim_dir}:{base_path}"

        exec_cmd = cmd
        if sandbox_pref in ("seatbelt", "auto") and platform.system() == "Darwin" and shutil.which("sandbox-exec"):
            extra_reads = [
                suite_dir,
                os.path.dirname(os.path.realpath(cmd[0])) if os.path.isabs(cmd[0]) else "",
            ]
            if obs_trace_dir:
                extra_reads.append(obs_trace_dir)
            profile_text = _build_seatbelt_profile(
                workspace_dir=workspace_dir,
                tmp_dir=attempt_tmp,
                cache_dir=attempt_cache,
                home_dir=attempt_home,
                allow_network=allow_network,
                extra_read_dirs=extra_reads,
            )
            fd, seatbelt_profile_file = tempfile.mkstemp(prefix="scout-sb-", suffix=".sb", dir=attempt_tmp)
            with os.fdopen(fd, "w", encoding="utf-8") as stream:
                stream.write(profile_text)
            exec_cmd = ["sandbox-exec", "-f", seatbelt_profile_file] + cmd
            applied_sandbox = "sandbox-exec"
        elif sandbox_pref == "seatbelt":
            raise BenchError(
                "sandbox_unavailable",
                f"arms.{arm_config['name']}.executor.sandbox",
                "requested macOS seatbelt sandbox is unavailable on this host",
                "Use sandbox: 'auto' or 'none' for local development on non-macOS hosts.",
                exit_code=4,
            )

        real_t0 = time.monotonic()
        logical_t0 = clk()
        try:
            with open(stdout_tmp, "w+", encoding="utf-8") as out_fh, open(stderr_tmp, "w+", encoding="utf-8") as err_fh:
                proc = subprocess.Popen(
                    exec_cmd,
                    cwd=workspace_dir,
                    env=env,
                    stdin=subprocess.DEVNULL,
                    stdout=out_fh,
                    stderr=err_fh,
                    text=True,
                    start_new_session=True,
                    shell=False,
                )
                real_deadline = real_t0 + timeout_s
                while proc.poll() is None:
                    if cancel_event is not None and cancel_event.is_set():
                        cancelled = True
                        status = "cancelled"
                        _terminate_process_group(proc)
                        break
                    if time.monotonic() >= real_deadline:
                        timed_out = True
                        status = "timeout"
                        _terminate_process_group(proc)
                        break
                    time.sleep(0.02)

                try:
                    proc.wait(timeout=1.0)
                except subprocess.TimeoutExpired:
                    _terminate_process_group(proc)
                    proc.wait(timeout=1.0)
                out_fh.flush()
                err_fh.flush()
                out_fh.seek(0)
                err_fh.seek(0)
                stdout_text = out_fh.read()
                stderr_text = err_fh.read()
                returncode = proc.returncode
            if not cancelled and not timed_out and returncode != 0:
                status = "failed"
        except OSError as exc:
            status = "infra_error"
            infra_failure_reason = f"executor_os_error: {exc}"
            stderr_text = str(exc)

        if codex_dir and os.path.isdir(codex_dir):
            discovered_cache_inventory = inspect_codex_home_safely(codex_dir)

        if obs_trace_dir:
            traced_invs: list[dict[str, Any]] = []
            if obs_trace_log and os.path.isfile(obs_trace_log):
                try:
                    with open(obs_trace_log, encoding="utf-8") as tfh:
                        for ln in tfh:
                            s = ln.strip()
                            if s:
                                obj = json.loads(s)
                                if isinstance(obj, dict):
                                    traced_invs.append(obj)
                except (OSError, json.JSONDecodeError):
                    pass
            traced_invs.sort(key=lambda r: int(r.get("seq", 0)))
            primary_name = str(observed_binaries_cfg[0]["name"])
            primary_meta = obs_binaries_meta.get(primary_name) or {}
            runner_trace = build_runner_trace(
                run_id=run_id,
                attempt_id=attempt_id,
                case_id=case_id,
                seed=seed,
                scheduled_arm=arm_config["name"],
                expected_binary_sha256=str(primary_meta.get("expected_sha256") or ""),
                actual_binary_sha256=str(primary_meta.get("actual_sha256") or ""),
                shim_sha256=str(primary_meta.get("shim_sha256") or ""),
                ws_manifest_sha256=pre_ws_manifest,
                invocations=traced_invs,
                executor_returncode=int(returncode or 0),
                elapsed_ms=round((time.monotonic() - real_t0) * 1000.0, 3),
                binaries=obs_binaries_meta,
            )
    except BaseException as exc:
        prior_exc = exc
        raise
    finally:
        cleanup_errors = _cleanup_ephemeral_paths([
            ("credential", seeded_codex_auth),
            ("seatbelt_profile", seatbelt_profile_file),
            ("stdout_tmp", stdout_tmp),
            ("stderr_tmp", stderr_tmp),
        ])
        if obs_trace_dir and os.path.isdir(obs_trace_dir):
            try:
                for root_d, dirs_d, files_d in os.walk(obs_trace_dir):
                    for fn_d in files_d:
                        try:
                            os.chmod(os.path.join(root_d, fn_d), 0o600)
                        except OSError:
                            pass
                    for dn_d in dirs_d:
                        try:
                            os.chmod(os.path.join(root_d, dn_d), 0o700)
                        except OSError:
                            pass
                os.chmod(obs_trace_dir, 0o700)
                shutil.rmtree(obs_trace_dir)
            except OSError as exc:
                cleanup_errors.append({"kind": "observed_trace_dir", "path": obs_trace_dir, "error": str(exc)})
        cred_errs = [e for e in cleanup_errors if e["kind"] == "credential"]
        if cred_errs:
            if prior_exc is not None:
                raise BenchError(
                    "credential_cleanup_failed",
                    "codex_home.auth.json",
                    f"failed to remove staged credential during error unwind: {cred_errs[0]['error']}",
                    "Manually inspect and remove stale auth.json from the attempt home directory.",
                    exit_code=4,
                    details={"cleanup_errors": cleanup_errors, "prior_error": str(prior_exc)},
                ) from prior_exc
            status = "infra_error"
            infra_failure_reason = f"credential_cleanup_failed: {cred_errs[0]['error']}"

    real_elapsed_ms = round((time.monotonic() - real_t0) * 1000.0, 3)
    if _test_exec_duration_hook is not None:
        elapsed_ms = round(float(_test_exec_duration_hook(real_elapsed_ms)), 3)
    elif clock_fn is not None:
        elapsed_ms = round(max(0.0, (clk() - logical_t0) * 1000.0), 3)
    else:
        elapsed_ms = real_elapsed_ms

    # Collect usage events from declared usage channel or structured CLI output parser
    events: list[dict[str, Any]] = []
    telemetry_fault: str | None = None
    if usage_mode == "broken_telemetry":
        telemetry_fault = "configured telemetry channel failed health check"
    elif os.path.isfile(usage_out_path):
        try:
            with open(usage_out_path, encoding="utf-8") as stream:
                raw_events = json.load(stream)
            if isinstance(raw_events, list):
                events = [e for e in raw_events if isinstance(e, dict)]
            elif isinstance(raw_events, dict):
                events = [raw_events]
            else:
                telemetry_fault = "usage file did not contain JSON object or list"
        except (OSError, json.JSONDecodeError) as exc:
            telemetry_fault = f"failed to parse usage telemetry: {exc}"
    elif output_parser == "codex_jsonl" and stdout_text.strip():
        events = parse_codex_jsonl_usage(
            stdout_text,
            attempt_id=attempt_id,
            elapsed_ms=elapsed_ms,
            pricing_key=ex.get("pricing_key"),
            run_id=run_id,
        )
    elif output_parser == "generic_jsonl" and stdout_text.strip():
        events = parse_generic_jsonl_usage(
            stdout_text,
            attempt_id=attempt_id,
            elapsed_ms=elapsed_ms,
            pricing_key=ex.get("pricing_key"),
            run_id=run_id,
        )

    if not events:
        events = [{
            "event_id": f"{run_id}:{attempt_id}:leaf:1",
            "request_id": f"{run_id}:{attempt_id}",
            "span_id": f"{run_id}:{attempt_id}:span:1",
            "category": "participant",
            "phase": "inference" if kind == "cli_harness" else "tool_wait",
            "start_ms": 0.0,
            "end_ms": elapsed_ms,
            "pricing_key": ex.get("pricing_key"),
            "usage": {"status": "unavailable", "source": f"{kind}_no_meter"},
            "cost": None,
            "local_resources": {"cpu_seconds": round(elapsed_ms / 1000.0, 6)},
        }]

    # Parse normalized portable trajectory & extract observed model identity
    traj = parse_adapter_stream(
        stdout_text,
        output_parser=output_parser,
        run_id=run_id,
        attempt_id=logical_attempt_id or attempt_id,
        sub_attempt_id=attempt_id,
        arm=arm_config["name"],
        case_id=case_id,
        pair_id=pair_id,
        slot_index=slot_index,
        is_rehearsal=is_rehearsal,
        retry_idx=retry_idx,
        elapsed_ms=elapsed_ms,
        transcript_mode=transcript_mode,
        planted_markers=planted_markers,
        capture_mode="event_time",
    )

    # Distinguish known harness stdin block from genuine product timeout
    if (
        status == "timeout"
        and KNOWN_STDIN_BLOCK_MARKER in stderr_text
        and (traj["summary"]["counts"]["completed_turns"]["value"] or 0) == 0
        and infra_failure_reason is None
    ):
        infra_failure_reason = "harness_stdin_blocked"

    model_identity = _evaluate_model_identity(
        arm_config,
        applied=applied_selectors,
        observed=traj["summary"]["observed_model"],
        mid_turn_changes=traj["summary"]["mid_turn_changes"],
    )

    # Apply allowlist + secret/sentinel redaction + hidden reasoning stripping BEFORE persistence!
    san_stdout, out_redactions = sanitize_text_for_persistence(
        stdout_text,
        planted_markers=planted_markers,
        strip_jsonl_reasoning=(output_parser in ("codex_jsonl", "generic_jsonl")),
    )
    san_stderr, err_redactions = sanitize_text_for_persistence(
        stderr_text,
        planted_markers=planted_markers,
        strip_jsonl_reasoning=False,
    )
    redaction_counts: dict[str, int] = dict(out_redactions)
    for rk, rv in err_redactions.items():
        redaction_counts[rk] = redaction_counts.get(rk, 0) + rv

    if telemetry_dir:
        os.makedirs(telemetry_dir, mode=0o700, exist_ok=True)
        out_log = os.path.join(telemetry_dir, f"{attempt_id}.stdout.log")
        err_log = os.path.join(telemetry_dir, f"{attempt_id}.stderr.log")
        with open(out_log, "w", encoding="utf-8") as f:
            f.write(san_stdout)
        with open(err_log, "w", encoding="utf-8") as f:
            f.write(san_stderr)
        try:
            os.chmod(out_log, 0o600)
            os.chmod(err_log, 0o600)
        except OSError:
            pass

    claimed_success = False
    claim_path = os.path.join(workspace_dir, "participant_claim.json")
    if os.path.isfile(claim_path):
        try:
            with open(claim_path, encoding="utf-8") as f:
                c = json.load(f)
            claimed_success = bool(isinstance(c, dict) and c.get("claimed_success") is True)
        except (OSError, json.JSONDecodeError):
            claimed_success = False

    return {
        "attempt_id": attempt_id,
        "executor_kind": kind,
        "applied_sandbox": applied_sandbox,
        "status": status,
        "returncode": returncode,
        "elapsed_ms": elapsed_ms,
        "first_response_ms": None,  # Never infer first-token latency from a buffered post-exit log
        "participant_finish_ms": elapsed_ms,
        "cancelled": cancelled,
        "timed_out": timed_out,
        "telemetry_fault": telemetry_fault,
        "cleanup_errors": cleanup_errors,
        "infra_failure_reason": infra_failure_reason,
        "participant_claimed_success": claimed_success,
        "events": events,
        "trajectory_events": traj["events"],
        "trajectory_summary": traj["summary"],
        "model_identity": model_identity,
        "discovered_cache_inventory": discovered_cache_inventory,
        "redaction_counts": redaction_counts,
        "stdout_bytes": len(san_stdout.encode("utf-8")),
        "stderr_bytes": len(san_stderr.encode("utf-8")),
        "runner_trace": runner_trace,
        "workspace_manifest_sha256": pre_ws_manifest,
    }

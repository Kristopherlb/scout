"""Pluggable executors for Scout M1: DeterministicExecutor & CliHarnessExecutor.

Both implement the exact same attempt execution contract:
- Run inside an isolated per-attempt participant workspace with scrubbed env.
- Never receive private grading references or grader paths in env or argv.
- Support process-group cancellation & timeout bounded by remaining deadline.
- Capture monotonic wall-clock timing, per-try milestones, and leaf usage events.
- Parse real Codex CLI JSONL usage records (`turn.completed`) when configured.
- Distinguish measured usage from `unavailable` usage (never substitute 0).
- Refuse paid CLI runs unless an explicit dollar cap is enforceable (or
  retrospective estimate mode is explicitly opted in for subscription/opaque CLIs).
"""

from __future__ import annotations

import json
import os
import platform
import shutil
import signal
import subprocess
import tempfile
import threading
import time
from collections.abc import Callable, Sequence
from typing import Any

from .errors import BenchError
from .isolation import scrub_participant_env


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
) -> list[dict[str, Any]]:
    """Parse real `codex exec --json` JSONL events into Scout leaf usage records.

    Extracts `turn.completed` `usage` payloads (`input_tokens`,
    `cached_input_tokens`, `output_tokens`, optional `reasoning_tokens`).
    Never infers dollar spend from a subscription (leaves `cost: None` unless
    priced externally via `pricing_snapshot`).
    """
    events: list[dict[str, Any]] = []
    turn_idx = 0
    for raw_line in stdout_text.splitlines():
        line = raw_line.strip()
        if not line or not line.startswith("{"):
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(obj, dict):
            continue
        if obj.get("type") != "turn.completed":
            continue
        usage = obj.get("usage")
        if not isinstance(usage, dict):
            continue
        in_tok = usage.get("input_tokens")
        out_tok = usage.get("output_tokens")
        if not isinstance(in_tok, int) and not isinstance(out_tok, int):
            continue
        turn_idx += 1
        cached_in = usage.get("cached_input_tokens")
        cache_write_in = usage.get("cache_write_input_tokens")
        reasoning_out = usage.get("reasoning_tokens")
        if reasoning_out is None:
            reasoning_out = usage.get("reasoning_output_tokens")
        if reasoning_out is None and isinstance(usage.get("output_tokens_details"), dict):
            reasoning_out = usage["output_tokens_details"].get("reasoning_tokens")
        ev_doc: dict[str, Any] = {
            "event_id": f"{attempt_id}-codex-turn-{turn_idx}",
            "request_id": attempt_id,
            "span_id": f"{attempt_id}-codex-span-{turn_idx}",
            "category": "participant",
            "phase": "inference",
            "start_ms": 0.0 if turn_idx == 1 else elapsed_ms,
            "end_ms": elapsed_ms,
            "pricing_key": pricing_key,
            "usage": {
                "status": "measured",
                "source": "codex_cli_jsonl",
                "input_accounting_mode": "inclusive",
                "output_accounting_mode": "inclusive",
                "input_tokens": in_tok if isinstance(in_tok, int) else None,
                "cache_read": cached_in if isinstance(cached_in, int) else None,
                "cache_write": cache_write_in if isinstance(cache_write_in, int) else None,
                "output_tokens": out_tok if isinstance(out_tok, int) else None,
                "reasoning_output": reasoning_out if isinstance(reasoning_out, int) else None,
            },
            "cost": None,
        }
        if turn_idx == 1:
            ev_doc["local_resources"] = {"cpu_seconds": round(elapsed_ms / 1000.0, 6)}
        events.append(ev_doc)
    return events


def smoke_check_harness(
    *,
    harness: str,
    binary: str | None = None,
    codex_home: str | None = None,
    budget_usd: float | None = None,
    subscription_authorized: bool = False,
) -> dict[str, Any]:
    """Opt-in real-host harness readiness check. Reports BLOCKED when requirements are absent."""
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

    # Benchmark-scoped authentication check (never inspects personal login dirs implicitly)
    auth_ok = False
    auth_detail = "unauthenticated in benchmark scope"
    if harness == "codex":
        if os.environ.get("OPENAI_API_KEY"):
            auth_ok = True
            auth_detail = "OPENAI_API_KEY reference present"
        elif codex_home and os.path.isfile(os.path.join(codex_home, "auth.json")):
            auth_ok = True
            auth_detail = "scoped CODEX_HOME/auth.json present"
        elif os.environ.get("CODEX_HOME") and os.path.isfile(os.path.join(os.environ["CODEX_HOME"], "auth.json")):
            auth_ok = True
            auth_detail = "env CODEX_HOME/auth.json present"
    elif harness == "claude":
        if os.environ.get("ANTHROPIC_API_KEY"):
            auth_ok = True
            auth_detail = "ANTHROPIC_API_KEY reference present"
    elif harness == "gemini":
        if os.environ.get("GEMINI_API_KEY") or os.environ.get("GOOGLE_API_KEY"):
            auth_ok = True
            auth_detail = "GEMINI/GOOGLE API key reference present"
    else:
        auth_detail = f"unsupported automatic auth probe for {harness!r}"

    checks.append({"check": "benchmark_scope_auth", "passed": auth_ok, "detail": auth_detail})
    if not auth_ok:
        blockers.append(f"{harness} is not authenticated in benchmark scope ({auth_detail})")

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

    _check_required_tools(arm_config)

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
            if not has_pricing and not allow_retro:
                raise BenchError(
                    "unenforceable_cost_cap",
                    f"arms.{arm_config['name']}.executor.pricing_key",
                    "paid CLI harness has no pricing_snapshot entry to enforce max_cost_usd",
                    "Provide pricing_snapshot[pricing_key] or explicitly set allow_retrospective_cost_estimate: true for opaque billing.",
                    exit_code=2,
                )

    cmd = resolve_command_tokens(
        raw_cmd,
        suite_dir=suite_dir,
        workspace_dir=workspace_dir,
        case_id=case_id,
        arm_name=arm_config["name"],
    )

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
    seeded_codex_auth: str | None = None
    if ex.get("codex_home_mode") == "per_attempt":
        codex_dir = os.path.join(attempt_home, "codex-home")
        os.makedirs(codex_dir, mode=0o700, exist_ok=True)
        os.chmod(codex_dir, 0o700)
        extra_env["CODEX_HOME"] = codex_dir
        allow_env = set(arm_config.get("env_allowlist") or ())
        src_codex_home = os.environ.get("CODEX_HOME")
        if "CODEX_HOME" in allow_env and src_codex_home:
            priv_reals = {os.path.realpath(p) for p in private_paths if p}
            src_real = os.path.realpath(src_codex_home)
            in_private = any(src_real == pr or src_real.startswith(pr + os.sep) for pr in priv_reals)
            src_auth = os.path.join(src_real, "auth.json")
            if not in_private and os.path.isfile(src_auth):
                dst_auth = os.path.join(codex_dir, "auth.json")
                shutil.copyfile(src_auth, dst_auth)
                os.chmod(dst_auth, 0o600)
                seeded_codex_auth = dst_auth

    env = scrub_participant_env(
        os.environ,
        attempt_home=attempt_home,
        attempt_tmp=attempt_tmp,
        attempt_cache=attempt_cache,
        allowlist=arm_config.get("env_allowlist") or (),
        extra_env=extra_env,
        private_paths=private_paths,
    )

    seatbelt_profile_file: str | None = None
    exec_cmd = cmd
    applied_sandbox = "none"
    if sandbox_pref in ("seatbelt", "auto") and platform.system() == "Darwin" and shutil.which("sandbox-exec"):
        profile_text = _build_seatbelt_profile(
            workspace_dir=workspace_dir,
            tmp_dir=attempt_tmp,
            cache_dir=attempt_cache,
            home_dir=attempt_home,
            allow_network=allow_network,
            extra_read_dirs=[
                suite_dir,
                os.path.dirname(os.path.realpath(cmd[0])) if os.path.isabs(cmd[0]) else "",
            ],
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

    clk = clock_fn or time.monotonic
    real_t0 = time.monotonic()
    logical_t0 = clk()
    status = "completed"
    returncode: int | None = None
    stdout_text = ""
    stderr_text = ""
    cancelled = False
    timed_out = False

    stdout_tmp = os.path.join(attempt_tmp, f"{attempt_id}.exec.stdout.tmp")
    stderr_tmp = os.path.join(attempt_tmp, f"{attempt_id}.exec.stderr.tmp")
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
        stderr_text = str(exc)
    finally:
        for tmp_path in (seatbelt_profile_file, seeded_codex_auth, stdout_tmp, stderr_tmp):
            if tmp_path and os.path.exists(tmp_path):
                try:
                    os.remove(tmp_path)
                except OSError:
                    pass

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
        )

    if not events:
        events = [{
            "event_id": f"{attempt_id}-leaf-1",
            "request_id": attempt_id,
            "span_id": f"{attempt_id}-span-1",
            "category": "participant",
            "phase": "inference" if kind == "cli_harness" else "tool_wait",
            "start_ms": 0.0,
            "end_ms": elapsed_ms,
            "pricing_key": ex.get("pricing_key"),
            "usage": {"status": "unavailable", "source": f"{kind}_no_meter"},
            "cost": None,
            "local_resources": {"cpu_seconds": round(elapsed_ms / 1000.0, 6)},
        }]

    if telemetry_dir:
        os.makedirs(telemetry_dir, mode=0o700, exist_ok=True)
        with open(os.path.join(telemetry_dir, f"{attempt_id}.stdout.log"), "w", encoding="utf-8") as f:
            f.write(stdout_text)
        with open(os.path.join(telemetry_dir, f"{attempt_id}.stderr.log"), "w", encoding="utf-8") as f:
            f.write(stderr_text)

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
        "first_response_ms": elapsed_ms if (stdout_text or status == "completed") else None,
        "participant_finish_ms": elapsed_ms,
        "cancelled": cancelled,
        "timed_out": timed_out,
        "telemetry_fault": telemetry_fault,
        "participant_claimed_success": claimed_success,
        "events": events,
        "stdout_bytes": len(stdout_text.encode("utf-8")),
        "stderr_bytes": len(stderr_text.encode("utf-8")),
    }

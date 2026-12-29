"""Pluggable executors for Scout M1: DeterministicExecutor & CliHarnessExecutor.

Both implement the exact same attempt execution contract:
- Run inside an isolated per-attempt participant workspace with scrubbed env.
- Never receive private grading references or grader paths in env or argv.
- Support process-group cancellation & timeout with zero surviving child processes.
- Capture monotonic wall-clock timing, local resource usage, and leaf usage events.
- Distinguish measured usage from `unavailable` usage (never substitute 0).
- `CliHarnessExecutor` verifies executable availability and refuses paid runs
  unless explicitly authorized with an established budget cap.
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
from typing import Any, Dict, List, Optional, Sequence

from .errors import BenchError
from .isolation import scrub_participant_env


def _build_seatbelt_profile(workspace_dir: str, tmp_dir: str, cache_dir: str, home_dir: str, allow_network: bool, extra_read_dirs: Sequence[str] = ()) -> str:
    extra_reads = " ".join(f'(subpath "{os.path.realpath(p)}")' for p in extra_read_dirs if p and os.path.exists(p))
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


def _resolve_command_tokens(
    command: Sequence[str],
    *,
    suite_dir: str,
    workspace_dir: str,
    case_id: str,
    arm_name: str,
) -> List[str]:
    resolved: List[str] = []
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


def run_attempt_executor(
    *,
    arm_config: Dict[str, Any],
    attempt_id: str,
    case_id: str,
    suite_dir: str,
    workspace_dir: str,
    attempt_home: str,
    attempt_tmp: str,
    attempt_cache: str,
    private_paths: Sequence[str],
    budget_seconds: float,
    experiment_budgets: Optional[Dict[str, Any]] = None,
    cancel_event: Optional[threading.Event] = None,
    telemetry_dir: Optional[str] = None,
) -> Dict[str, Any]:
    """Execute one attempt using either `deterministic` or `cli_harness` executor."""
    ex = arm_config["executor"]
    kind = ex["kind"]
    raw_cmd = list(ex["command"])
    timeout_s = float(ex.get("timeout_seconds") or budget_seconds)
    sandbox_pref = str(ex.get("sandbox") or "none")
    allow_network = bool(arm_config.get("network_egress", False))
    usage_mode = str(arm_config.get("usage_mode") or "measured")

    # Access & paid-run budget check for cli_harness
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
            has_cap = bool(
                ex.get("max_cost_usd") is not None
                or (experiment_budgets or {}).get("max_cost_usd") is not None
                or (experiment_budgets or {}).get("max_attempts") is not None
            )
            if not has_cap:
                raise BenchError(
                    "paid_run_missing_budget",
                    f"arms.{arm_config['name']}.executor",
                    "paid CLI harness run refused without an established budget cap",
                    "Configure budgets.max_cost_usd or executor.max_cost_usd before initiating paid runs.",
                    exit_code=2,
                )

    cmd = _resolve_command_tokens(
        raw_cmd,
        suite_dir=suite_dir,
        workspace_dir=workspace_dir,
        case_id=case_id,
        arm_name=arm_config["name"],
    )

    # Telemetry channel inside workspace or declared out-of-band file (ENV-05: participant
    # never needs write access to coordinator storage; coordinator reads declared channel).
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
    env = scrub_participant_env(
        os.environ,
        attempt_home=attempt_home,
        attempt_tmp=attempt_tmp,
        attempt_cache=attempt_cache,
        allowlist=arm_config.get("env_allowlist") or (),
        extra_env=extra_env,
        private_paths=private_paths,
    )

    seatbelt_profile_file: Optional[str] = None
    exec_cmd = cmd
    applied_sandbox = "none"
    if sandbox_pref in ("seatbelt", "auto") and platform.system() == "Darwin" and shutil.which("sandbox-exec"):
        # Include suite_dir and interpreter prefix read-only so python scripts can run
        profile_text = _build_seatbelt_profile(
            workspace_dir=workspace_dir,
            tmp_dir=attempt_tmp,
            cache_dir=attempt_cache,
            home_dir=attempt_home,
            allow_network=allow_network,
            extra_read_dirs=[suite_dir, os.path.dirname(os.path.realpath(cmd[0])) if os.path.isabs(cmd[0]) else ""],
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

    t0 = time.monotonic()
    status = "completed"
    returncode: Optional[int] = None
    stdout_text = ""
    stderr_text = ""
    cancelled = False
    timed_out = False

    try:
        proc = subprocess.Popen(
            exec_cmd,
            cwd=workspace_dir,
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            start_new_session=True,
            shell=False,
        )
        deadline = t0 + timeout_s
        while proc.poll() is None:
            if cancel_event is not None and cancel_event.is_set():
                cancelled = True
                status = "cancelled"
                _terminate_process_group(proc)
                break
            if time.monotonic() >= deadline:
                timed_out = True
                status = "timeout"
                _terminate_process_group(proc)
                break
            time.sleep(0.02)

        try:
            out, err = proc.communicate(timeout=1.0)
        except subprocess.TimeoutExpired:
            _terminate_process_group(proc)
            out, err = proc.communicate(timeout=1.0)
        stdout_text = out or ""
        stderr_text = err or ""
        returncode = proc.returncode
        if not cancelled and not timed_out and returncode != 0:
            status = "failed"
    except OSError as exc:
        status = "infra_error"
        stderr_text = str(exc)
    finally:
        if seatbelt_profile_file and os.path.exists(seatbelt_profile_file):
            try:
                os.remove(seatbelt_profile_file)
            except OSError:
                pass

    elapsed_ms = round((time.monotonic() - t0) * 1000.0, 3)

    # Collect usage events from declared usage channel (never substitute 0 for missing)
    events: List[Dict[str, Any]] = []
    telemetry_fault: Optional[str] = None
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

    if not events:
        # Record a single leaf span with explicit `unavailable` token/cost usage
        # (never substitute 0 for unavailable usage!).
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

    # Persist captured logs in coordinator telemetry_dir if supplied (outside participant workspace)
    if telemetry_dir:
        os.makedirs(telemetry_dir, mode=0o700, exist_ok=True)
        with open(os.path.join(telemetry_dir, f"{attempt_id}.stdout.log"), "w", encoding="utf-8") as f:
            f.write(stdout_text)
        with open(os.path.join(telemetry_dir, f"{attempt_id}.stderr.log"), "w", encoding="utf-8") as f:
            f.write(stderr_text)

    # Check if participant self-claimed success (never trusted as ground truth)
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
        "cancelled": cancelled,
        "timed_out": timed_out,
        "telemetry_fault": telemetry_fault,
        "participant_claimed_success": claimed_success,
        "events": events,
        "stdout_bytes": len(stdout_text.encode("utf-8")),
        "stderr_bytes": len(stderr_text.encode("utf-8")),
    }

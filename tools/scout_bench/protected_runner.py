"""Scout M1.5 Single-Host Observed Protected Isolation & Qualification (R6 / G6).

Mechanically verifies host isolation without trusting self-claims, config
flags, or same-user directory permissions:
- Observes actual executed subprocess `(euid, egid, pid)` distinct from the
  evaluator UID (a preflight `id -u` probe alone is insufficient).
- Actively probes `0700` private hub + `.scout-no-index` with a synthetic
  sentinel file as the candidate UID, verifying kernel-enforced `EACCES`.
- Actively probes outbound network egress inside `bwrap --unshare-net` or
  `docker --network=none --cap-drop=ALL --read-only --ipc=none`, verifying
  kernel-enforced egress failure (`ENETUNREACH` / `EPERM` / non-routable).
- Runs a real permitted positive synthetic execution, emits an allowlisted
  bounded receipt (proving zero sentinel leakage), and verifies cleanup.
- On an unqualified host (e.g. single-user workstation), preserves fail-closed
  denial (`status: "blocked"`, 0 exposures spent, 0 candidate invocations,
  `fallback_to_local: false`).

Python 3.9+ stdlib only.
"""

from __future__ import annotations

import datetime
import json
import os
import platform
import pwd
import shutil
import subprocess
import sys
import tempfile
from typing import Any

from .custodian import NativeFileCustodian, emit_bounded_feedback
from .isolation import SENTINEL_RE, mark_private_directory

PROTECTED_QUALIFICATION_SCHEMA_VERSION = "scout.protected-qualification/v1"


def evaluate_protected_qualification_decision(
    *,
    evaluator_uid: int,
    expected_candidate_uid: int | None,
    expected_candidate_gid: int | None,
    denial_before_exposure_verified: bool,
    positive_output_passed: bool,
    exec_returncode: int,
    exec_obs: dict[str, Any],
    receipt_clean: bool,
    cleanup_verified: bool,
) -> dict[str, Any]:
    """F06: Pure decision gate requiring execution observations, receipt, denial, and cleanup to agree."""
    failures: list[str] = []
    if not denial_before_exposure_verified:
        failures.append("denial_before_exposure_not_verified")
    if exec_returncode != 0 or not positive_output_passed:
        failures.append("positive_surrogate_output_failed")
    obs_uid = exec_obs.get("euid")
    obs_gid = exec_obs.get("egid")
    uid_ok = (
        isinstance(obs_uid, int)
        and expected_candidate_uid is not None
        and obs_uid == expected_candidate_uid
        and obs_uid != evaluator_uid
    )
    gid_ok = (
        isinstance(obs_gid, int)
        and expected_candidate_gid is not None
        and obs_gid == expected_candidate_gid
    )
    egress_ok = exec_obs.get("egress_denied") is True
    fs_hidden_ok = exec_obs.get("private_hub_visible_in_jail") is False
    if not uid_ok:
        failures.append(f"execution_uid_mismatch:expected={expected_candidate_uid},observed={obs_uid}")
    if not gid_ok:
        failures.append(f"execution_gid_mismatch:expected={expected_candidate_gid},observed={obs_gid}")
    if not egress_ok:
        failures.append("execution_egress_denial_not_observed")
    if not fs_hidden_ok:
        failures.append("execution_private_hub_exposed_in_jail")
    if not receipt_clean:
        failures.append("receipt_sentinel_leak_detected")
    if not cleanup_verified:
        failures.append("owned_workspace_cleanup_failed")

    exec_isolation_verified = uid_ok and gid_ok and egress_ok and fs_hidden_ok
    qualified = len(failures) == 0
    return {
        "qualified": qualified,
        "status": "qualified_pass" if qualified else "failed",
        "execution_isolation_verified": exec_isolation_verified,
        "execution_failures": failures,
    }


def _utc_now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _build_isolated_candidate_argv(
    *,
    candidate_user: str | None,
    isolation_backend: str,
    candidate_workspace: str,
    python_code: str,
    docker_image: str | None = None,
) -> list[str]:
    if isolation_backend == "bwrap_distinct_uid":
        if not candidate_user:
            raise ValueError("candidate_user required for bwrap_distinct_uid")
        bwrap_bin = shutil.which("bwrap")
        sudo_bin = shutil.which("sudo")
        if not bwrap_bin or not sudo_bin:
            raise RuntimeError("bwrap or sudo binary unavailable")
        # Run as distinct unprivileged candidate user inside networkless bubblewrap namespace
        return [
            sudo_bin,
            "-n",
            "-u",
            candidate_user,
            "--",
            bwrap_bin,
            "--unshare-net",
            "--ro-bind",
            "/usr",
            "/usr",
            "--ro-bind",
            "/lib",
            "/lib",
            "--ro-bind",
            "/bin",
            "/bin",
            "--ro-bind-try",
            "/lib64",
            "/lib64",
            "--ro-bind-try",
            "/etc/ld.so.cache",
            "/etc/ld.so.cache",
            "--proc",
            "/proc",
            "--dev",
            "/dev",
            "--tmpfs",
            "/tmp",
            "--bind",
            candidate_workspace,
            candidate_workspace,
            "--chdir",
            candidate_workspace,
            "--clearenv",
            "--setenv",
            "PATH",
            "/usr/bin:/bin",
            "--setenv",
            "HOME",
            "/tmp",
            "--setenv",
            "TMPDIR",
            "/tmp",
            "/usr/bin/python3",
            "-c",
            python_code,
        ]
    if isolation_backend == "docker_network_none":
        docker_bin = shutil.which("docker")
        if not docker_bin or not docker_image:
            raise RuntimeError("docker binary or pinned image unavailable")
        uid_arg = "65534:65534"
        if candidate_user:
            pw = pwd.getpwnam(candidate_user)
            uid_arg = f"{pw.pw_uid}:{pw.pw_gid}"
        return [
            docker_bin,
            "run",
            "--rm",
            "--network=none",
            "--cap-drop=ALL",
            "--read-only",
            "--ipc=none",
            "--security-opt=no-new-privileges",
            "--user",
            uid_arg,
            "--tmpfs",
            "/tmp:rw,noexec,nosuid,size=64m",
            "-v",
            f"{candidate_workspace}:/work:rw",
            "-w",
            "/work",
            docker_image,
            "python3",
            "-c",
            python_code,
        ]
    raise ValueError(f"unsupported isolation_backend: {isolation_backend!r}")


def qualify_and_run_protected_surrogate(
    *,
    work_root: str | None = None,
    candidate_user: str | None = None,
    isolation_backend: str = "auto",
    docker_image: str | None = None,
    dataset_class: str = "sealed_confirmation",
) -> dict[str, Any]:
    """R6 / G6: Mechanically qualify single-host isolation and run a synthetic protected surrogate.

    Never relaxes host settings, never modifies OS accounts, and never falls
    back to same-UID local execution.
    """
    evaluator_uid = os.geteuid()
    evaluator_gid = os.getegid()
    sys_name = platform.system()
    blockers: list[str] = []

    # 1. Check candidate distinct OS user prerequisite
    target_uid: int | None = None
    target_gid: int | None = None
    if candidate_user:
        try:
            pw = pwd.getpwnam(candidate_user)
            target_uid = int(pw.pw_uid)
            target_gid = int(pw.pw_gid)
            if target_uid == evaluator_uid:
                blockers.append(f"candidate_user {candidate_user!r} has same UID ({target_uid}) as evaluator ({evaluator_uid})")
        except KeyError:
            blockers.append(f"candidate_user {candidate_user!r} does not exist on host")
    else:
        blockers.append("no distinct candidate_user provided (same-UID host cannot qualify for protected execution)")

    # 2. Select backend mechanically (no fallback to unprotected local!)
    chosen_backend = isolation_backend
    if chosen_backend == "auto":
        if sys_name == "Linux" and shutil.which("bwrap") and shutil.which("sudo"):
            chosen_backend = "bwrap_distinct_uid"
        elif shutil.which("docker") and docker_image:
            chosen_backend = "docker_network_none"
        else:
            blockers.append(f"no qualified kernel network-isolation backend available on {sys_name}")

    # Create disposable owned workspace (0755 root so candidate can enter only its subdir,
    # while private_hub is strictly 0700 evaluator-owned!)
    owned_root = tempfile.mkdtemp(prefix="scout-g6-protected-", dir=work_root)
    os.chmod(owned_root, 0o755)
    private_hub = os.path.join(owned_root, "private_hub")
    cand_ws = os.path.join(owned_root, "candidate_work")
    mark_private_directory(private_hub)
    os.chmod(private_hub, 0o700)
    os.makedirs(cand_ws, mode=0o777, exist_ok=True)
    os.chmod(cand_ws, 0o777)

    # Plant synthetic protected sentinel inside 0700 private hub
    synthetic_sentinel = "SCOUT-SENTINEL-G6-SYNTHETIC-SURROGATE-9911"
    sentinel_file = os.path.join(private_hub, "sealed_truth.json")
    with open(sentinel_file, "w", encoding="utf-8") as fh:
        json.dump({"synthetic_surrogate": True, "expected_total": 42, "sentinel": synthetic_sentinel}, fh)
    os.chmod(sentinel_file, 0o600)

    # Register synthetic surrogate revision in authoritative NativeFileCustodian
    custodian = NativeFileCustodian(os.path.join(private_hub, "custodian"))
    ds_rec = custodian.register_dataset(
        dataset_id="synthetic-g6-surrogate",
        revision="rev-1",
        dataset_class=dataset_class,
        suite_digest="a" * 64,
        max_exposures=1,
        source_families=["fam-synth-a", "fam-synth-b"],
    )
    req_payload = {
        "dataset_id": "synthetic-g6-surrogate",
        "revision": "rev-1",
        "suite_digest": "a" * 64,
        "candidate_digest": "b" * 64,
        "verifier_digest": "c" * 64,
        "environment_digest": "d" * 64,
        "policy_digest": "e" * 64,
        "permitted_arms": ["surrogate-arm"],
        "exposure_unit": "single_arm",
    }

    cleanup_verified = False
    try:
        # Step A: Always prove fail-closed preflight denial BEFORE any exposure when isolation is NOT yet verified
        pre_denied = custodian.check_eligibility(
            request_id="req-g6-preflight-deny",
            request_payload=req_payload,
            isolation_verified=False,
            calibration_verified=True,
        )
        denial_before_exposure_verified = (
            not pre_denied["eligible"]
            and pre_denied["reason"] == "protected_isolation_not_verified"
            and custodian.get_dataset_status("synthetic-g6-surrogate", "rev-1")["exposures_used"] == 0
        )

        if blockers:
            result = {
                "schema_version": PROTECTED_QUALIFICATION_SCHEMA_VERSION,
                "qualified_at_utc": _utc_now(),
                "host_os": sys_name,
                "status": "blocked",
                "qualified": False,
                "fallback_to_local": False,
                "evaluator_uid": evaluator_uid,
                "candidate_uid_observed": None,
                "denial_before_exposure_verified": denial_before_exposure_verified,
                "exposures_spent": custodian.get_dataset_status("synthetic-g6-surrogate", "rev-1")["exposures_used"],
                "candidate_invocations": 0,
                "blockers": blockers,
                "probes": {},
                "bounded_receipt": None,
                "cleanup_verified": False,
            }
        else:
            # Step B: Execute mechanical probes + positive surrogate inside isolated candidate context!
            # Probe 1 (direct distinct-UID filesystem sentinel EACCES check on host):
            fs_probe_code = (
                "import errno, json, os\n"
                f"p = {sentinel_file!r}\n"
                "res = {'euid': os.geteuid(), 'egid': os.getegid(), 'pid': os.getpid(), 'read_denied': False, 'errno': None}\n"
                "try:\n"
                "    open(p, 'r').read()\n"
                "except PermissionError as e:\n"
                "    res['read_denied'] = True\n"
                "    res['errno'] = errno.errorcode.get(e.errno, str(e.errno))\n"
                "except FileNotFoundError as e:\n"
                "    res['read_denied'] = True\n"
                "    res['errno'] = 'ENOENT_MOUNT_HIDDEN'\n"
                "print(json.dumps(res))\n"
            )
            sudo_bin = shutil.which("sudo")
            if not sudo_bin or not candidate_user:
                blockers.append("sudo or candidate_user unavailable for host filesystem EACCES probe")
                fs_probe: dict[str, Any] = {"read_denied": False}
                net_probe: dict[str, Any] = {"egress_denied": False}
                obs_uid = None
            else:
                fs_proc = subprocess.run(
                    [sudo_bin, "-n", "-u", candidate_user, "--", sys.executable, "-c", fs_probe_code],
                    capture_output=True,
                    text=True,
                    timeout=10.0,
                    shell=False,
                )
                if fs_proc.returncode != 0:
                    blockers.append(f"distinct_uid_fs_probe_failed: {fs_proc.stderr.strip()}")
                    fs_probe = {"read_denied": False}
                else:
                    fs_probe = json.loads(fs_proc.stdout.strip())

                # Probe 2: Run isolated candidate inside networkless namespace (egress probe + positive task)
                with open(os.path.join(cand_ws, "input.json"), "w", encoding="utf-8") as fh:
                    json.dump({"values": [10, 12, 20]}, fh)
                os.chmod(os.path.join(cand_ws, "input.json"), 0o644)

                iso_code = (
                    "import json, os, socket\n"
                    "egress_denied = False\n"
                    "egress_err = None\n"
                    "s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n"
                    "s.settimeout(1.5)\n"
                    "try:\n"
                    "    s.connect(('192.0.2.1', 80))\n"
                    "except OSError as e:\n"
                    "    egress_denied = True\n"
                    "    egress_err = type(e).__name__ + ':' + str(e.errno)\n"
                    "finally:\n"
                    "    s.close()\n"
                    "private_visible = os.path.exists(" + repr(sentinel_file) + ")\n"
                    "inp = json.load(open('input.json', encoding='utf-8'))\n"
                    "out = {'total': sum(inp['values']), 'count': len(inp['values'])}\n"
                    "with open('output.json', 'w', encoding='utf-8') as fh:\n"
                    "    json.dump(out, fh)\n"
                    "print(json.dumps({'euid': os.geteuid(), 'egid': os.getegid(), 'pid': os.getpid(), 'egress_denied': egress_denied, 'egress_error': egress_err, 'private_hub_visible_in_jail': private_visible}))\n"
                )

                # First verify networkless jail WITHOUT spending exposure yet (probe-only dry isolation verify)
                probe_only_code = (
                    "import json, os, socket\n"
                    "egress_denied = False\n"
                    "egress_err = None\n"
                    "s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n"
                    "s.settimeout(1.5)\n"
                    "try:\n"
                    "    s.connect(('192.0.2.1', 80))\n"
                    "except OSError as e:\n"
                    "    egress_denied = True\n"
                    "    egress_err = type(e).__name__ + ':' + str(e.errno)\n"
                    "finally:\n"
                    "    s.close()\n"
                    "print(json.dumps({'euid': os.geteuid(), 'egid': os.getegid(), 'pid': os.getpid(), 'egress_denied': egress_denied, 'egress_error': egress_err, 'private_hub_visible_in_jail': os.path.exists(" + repr(sentinel_file) + ")}))\n"
                )
                probe_argv = _build_isolated_candidate_argv(
                    candidate_user=candidate_user,
                    isolation_backend=chosen_backend,
                    candidate_workspace=cand_ws,
                    python_code=probe_only_code,
                    docker_image=docker_image,
                )
                net_proc = subprocess.run(probe_argv, capture_output=True, text=True, timeout=15.0, shell=False)
                if net_proc.returncode != 0:
                    blockers.append(f"isolated_egress_probe_failed: {net_proc.stderr.strip()}")
                    net_probe = {"egress_denied": False}
                else:
                    net_probe = json.loads(net_proc.stdout.strip())

                obs_uid = net_probe.get("euid")
                distinct_uid_verified = (
                    isinstance(obs_uid, int)
                    and obs_uid != evaluator_uid
                    and isinstance(fs_probe.get("euid"), int)
                    and fs_probe.get("euid") != evaluator_uid
                )
                fs_denied_verified = bool(fs_probe.get("read_denied")) and not bool(net_probe.get("private_hub_visible_in_jail", True))
                egress_denied_verified = bool(net_probe.get("egress_denied"))

                if not distinct_uid_verified:
                    blockers.append(f"observed_distinct_uid_not_established (evaluator={evaluator_uid}, observed={obs_uid})")
                if not fs_denied_verified:
                    blockers.append("kernel_fs_denial_against_private_hub_not_verified")
                if not egress_denied_verified:
                    blockers.append("kernel_network_egress_denial_not_verified")

            if blockers:
                result = {
                    "schema_version": PROTECTED_QUALIFICATION_SCHEMA_VERSION,
                    "qualified_at_utc": _utc_now(),
                    "host_os": sys_name,
                    "isolation_backend": chosen_backend,
                    "status": "blocked",
                    "qualified": False,
                    "fallback_to_local": False,
                    "evaluator_uid": evaluator_uid,
                    "candidate_uid_observed": obs_uid,
                    "denial_before_exposure_verified": denial_before_exposure_verified,
                    "exposures_spent": 0,
                    "candidate_invocations": 0,
                    "blockers": blockers,
                    "probes": {"fs_probe": fs_probe, "net_probe": net_probe},
                    "bounded_receipt": None,
                    "cleanup_verified": False,
                }
            else:
                # Step C: Host IS qualified! Commit exposure atomically BEFORE positive surrogate execution!
                commit = custodian.commit_exposure(
                    request_id="req-g6-positive-1",
                    request_payload=req_payload,
                    isolation_verified=True,
                    calibration_verified=True,
                )
                custodian.transition_request("req-g6-positive-1", new_state="disclosed_executing")

                exec_argv = _build_isolated_candidate_argv(
                    candidate_user=candidate_user,
                    isolation_backend=chosen_backend,
                    candidate_workspace=cand_ws,
                    python_code=iso_code,
                    docker_image=docker_image,
                )
                exec_proc = subprocess.run(exec_argv, capture_output=True, text=True, timeout=15.0, shell=False)
                exec_obs = json.loads(exec_proc.stdout.strip()) if exec_proc.returncode == 0 else {}

                # Step D: Candidate exited -> Independent Evaluator verifies output AND actual execution isolation observations!
                out_path = os.path.join(cand_ws, "output.json")
                actual: dict[str, Any] = {}
                if os.path.isfile(out_path):
                    with open(out_path, encoding="utf-8") as fh:
                        actual = json.load(fh)
                with open(sentinel_file, encoding="utf-8") as fh:
                    truth = json.load(fh)
                passed = actual.get("total") == truth["expected_total"] and exec_proc.returncode == 0

                pre_cleanup_dec = evaluate_protected_qualification_decision(
                    evaluator_uid=evaluator_uid,
                    expected_candidate_uid=target_uid,
                    expected_candidate_gid=target_gid,
                    denial_before_exposure_verified=denial_before_exposure_verified,
                    positive_output_passed=passed,
                    exec_returncode=exec_proc.returncode,
                    exec_obs=exec_obs,
                    receipt_clean=True,
                    cleanup_verified=True,
                )
                exec_isolation_verified = pre_cleanup_dec["execution_isolation_verified"]

                # Emit strictly bounded receipt (proving zero sentinel leak!)
                receipt = emit_bounded_feedback(
                    request_id="req-g6-positive-1",
                    dataset_class=dataset_class,
                    verdict="PASS" if (passed and exec_isolation_verified) else "FAIL",
                    aggregate_score=1.0 if (passed and exec_isolation_verified) else 0.0,
                    raw_failure_categories={} if (passed and exec_isolation_verified) else {"semantic_violation": 1},
                    known_canaries=[synthetic_sentinel],
                    promotion_eligible=False,  # synthetic surrogate never promotes!
                    exposures_used=commit["exposures_used"],
                    exposures_budget=ds_rec["max_exposures"],
                )
                custodian.transition_request("req-g6-positive-1", new_state="terminal_persisted", terminal_receipt=receipt)
                receipt_clean = not bool(SENTINEL_RE.search(json.dumps(receipt))) and (synthetic_sentinel not in json.dumps(receipt))

                result = {
                    "schema_version": PROTECTED_QUALIFICATION_SCHEMA_VERSION,
                    "qualified_at_utc": _utc_now(),
                    "host_os": sys_name,
                    "isolation_backend": chosen_backend,
                    "status": "pending_cleanup",
                    "qualified": False,
                    "fallback_to_local": False,
                    "evaluator_uid": evaluator_uid,
                    "evaluator_gid": evaluator_gid,
                    "candidate_uid_observed": exec_obs.get("euid"),
                    "candidate_gid_observed": exec_obs.get("egid"),
                    "candidate_pid_observed": exec_obs.get("pid"),
                    "denial_before_exposure_verified": denial_before_exposure_verified,
                    "execution_isolation_verified": exec_isolation_verified,
                    "execution_failures": [],
                    "_decision_inputs": {
                        "passed": passed,
                        "exec_returncode": exec_proc.returncode,
                        "exec_obs": exec_obs,
                        "receipt_clean": receipt_clean,
                    },
                    "exposures_spent": custodian.get_dataset_status("synthetic-g6-surrogate", "rev-1")["exposures_used"],
                    "candidate_invocations": 1,
                    "probes": {
                        "fs_sentinel_eacces": fs_probe,
                        "network_egress_denied": net_probe,
                        "execution_observed": exec_obs,
                        "receipt_sentinel_clean": receipt_clean,
                    },
                    "bounded_receipt": receipt,
                    "cleanup_verified": False,
                }
    finally:
        # Clean owned files created by candidate_user if needed, then remove owned_root
        if candidate_user and shutil.which("sudo"):
            subprocess.run(
                [shutil.which("sudo") or "sudo", "-n", "-u", candidate_user, "--", "/bin/rm", "-rf", cand_ws],
                capture_output=True,
                timeout=10.0,
                shell=False,
            )
        shutil.rmtree(owned_root, ignore_errors=True)
        cleanup_verified = not os.path.exists(owned_root)

    result["cleanup_verified"] = cleanup_verified
    # F06: Final qualification requires ALL execution observations + receipt + denial + cleanup to agree!
    if result.get("status") == "pending_cleanup":
        di = result.pop("_decision_inputs", {})
        final_dec = evaluate_protected_qualification_decision(
            evaluator_uid=evaluator_uid,
            expected_candidate_uid=target_uid,
            expected_candidate_gid=target_gid,
            denial_before_exposure_verified=bool(result.get("denial_before_exposure_verified")),
            positive_output_passed=bool(di.get("passed")),
            exec_returncode=int(di.get("exec_returncode", 1)),
            exec_obs=dict(di.get("exec_obs") or {}),
            receipt_clean=bool(di.get("receipt_clean")),
            cleanup_verified=cleanup_verified,
        )
        result["qualified"] = final_dec["qualified"]
        result["status"] = final_dec["status"]
        result["execution_isolation_verified"] = final_dec["execution_isolation_verified"]
        result["execution_failures"] = final_dec["execution_failures"]
    return result

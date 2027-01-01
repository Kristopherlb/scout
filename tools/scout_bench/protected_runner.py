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
import http.server
import json
import os
import platform
import pwd
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import urllib.error
import urllib.request
from collections.abc import Mapping
from typing import Any

from .custodian import NativeFileCustodian, emit_bounded_feedback
from .isolation import SENTINEL_RE, mark_private_directory

PROTECTED_QUALIFICATION_SCHEMA_VERSION = "scout.protected-qualification/v1"
ALLOWED_ISOLATION_ERRNOS = frozenset({"ENETUNREACH", "EHOSTUNREACH", "ENETDOWN"})


class _ControlledReachabilityProbeServer:
    """Disposable local HTTP/TCP probe server reachable from authorized host context only.

    Binds on a host non-loopback IPv4 interface (discovered via local routing or
    explicit override) so that `bwrap --unshare-net` and `docker --network=none`
    fail at the kernel routing layer (`ENETUNREACH` / `EHOSTUNREACH` / `ENETDOWN`)
    instead of hitting their own loopback (`ECONNREFUSED`) or an unroutable TEST-NET IP.
    """

    def __init__(self, bind_host: str) -> None:
        self.bind_host = bind_host
        self.nonce = secrets.token_hex(12)
        self.authorized_hits = 0
        self.unexpected_hits = 0
        self._lock = threading.Lock()
        self._server: http.server.ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self.port: int = 0

    def start(self) -> tuple[str, int]:
        outer = self

        class _Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                expected_path = f"/probe?token={outer.nonce}"
                with outer._lock:
                    if self.path == expected_path:
                        outer.authorized_hits += 1
                    else:
                        outer.unexpected_hits += 1
                body = json.dumps({"ok": True, "nonce": outer.nonce}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

        self._server = http.server.ThreadingHTTPServer((self.bind_host, 0), _Handler)
        self.port = int(self._server.server_address[1])
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self.bind_host, self.port

    def verify_from_control_context(self, timeout: float = 2.0) -> dict[str, Any]:
        url = f"http://{self.bind_host}:{self.port}/probe?token={self.nonce}"
        try:
            with urllib.request.urlopen(url, timeout=timeout) as resp:
                raw = resp.read().decode("utf-8")
                doc = json.loads(raw)
                ok = resp.status == 200 and doc.get("nonce") == self.nonce
                return {"reachable": ok, "status_code": resp.status, "error": None}
        except (OSError, urllib.error.URLError, json.JSONDecodeError, ValueError) as exc:
            return {"reachable": False, "status_code": None, "error": str(exc)}

    def stop(self) -> None:
        if self._server is not None:
            try:
                self._server.shutdown()
                self._server.server_close()
            except OSError:
                pass
            self._server = None
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None


def _discover_controlled_probe_host() -> str | None:
    """Find a non-loopback IPv4 address bound on this host reachable from host control context."""
    candidates: list[str] = []
    # 1. Inspect local IPv4 addresses via `ip -4 -o addr show` on Linux (prefers docker0 or routable interface)
    ip_bin = shutil.which("ip")
    if ip_bin:
        try:
            proc = subprocess.run([ip_bin, "-4", "-o", "addr", "show"], capture_output=True, text=True, timeout=3.0, shell=False)
            if proc.returncode == 0:
                for line in proc.stdout.splitlines():
                    parts = line.split()
                    if "inet" in parts:
                        idx = parts.index("inet")
                        if idx + 1 < len(parts):
                            ip_str = parts[idx + 1].split("/", 1)[0]
                            if ip_str and not ip_str.startswith("127."):
                                candidates.append(ip_str)
        except (OSError, subprocess.SubprocessError):
            pass
    # 2. Fallback: UDP route discovery (no packets sent)
    for remote in ("192.0.2.1", "8.8.8.8"):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.connect((remote, 80))
            local_ip = s.getsockname()[0]
            if local_ip and not local_ip.startswith("127.") and local_ip not in candidates:
                candidates.append(local_ip)
        except OSError:
            pass
        finally:
            s.close()

    for cand in candidates:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            s.bind((cand, 0))
            return cand
        except OSError:
            continue
        finally:
            s.close()
    return None


def classify_network_probe_outcome(
    probe: Mapping[str, Any] | None,
    *,
    control_pre_reachable: bool,
    control_post_reachable: bool,
    unexpected_endpoint_hits: int = 0,
) -> dict[str, Any]:
    """M15-R05: Classify controlled network isolation probe strictly (reject ambiguous failures!)."""
    if not control_pre_reachable or not control_post_reachable:
        return {
            "isolated": False,
            "classification": "control_endpoint_outage",
            "reason": f"controlled endpoint unreachable from control context (pre={control_pre_reachable}, post={control_post_reachable})",
        }
    if unexpected_endpoint_hits > 0:
        return {
            "isolated": False,
            "classification": "unexpected_reachability",
            "reason": f"controlled endpoint received {unexpected_endpoint_hits} unexpected hit(s) during candidate execution",
        }
    if not isinstance(probe, Mapping):
        return {
            "isolated": False,
            "classification": "unreadable_evidence",
            "reason": "network probe evidence is missing or malformed",
        }
    if probe.get("connected") is True:
        return {
            "isolated": False,
            "classification": "unexpected_reachability",
            "reason": "candidate successfully connected to controlled endpoint",
        }
    if probe.get("dns_error") is True:
        return {
            "isolated": False,
            "classification": "ambiguous_dns_failure",
            "reason": "DNS resolution error cannot prove kernel network isolation",
        }
    if probe.get("timed_out") is True:
        return {
            "isolated": False,
            "classification": "ambiguous_timeout",
            "reason": "socket timeout cannot distinguish network isolation from endpoint outage or firewall drop",
        }
    errno_name = str(probe.get("errno_name") or "").strip().upper()
    if errno_name == "ECONNREFUSED":
        return {
            "isolated": False,
            "classification": "ambiguous_connection_refused",
            "reason": "ECONNREFUSED is ambiguous with an unreachable/unlistening port rather than network namespace isolation",
        }
    if errno_name in ALLOWED_ISOLATION_ERRNOS:
        return {
            "isolated": True,
            "classification": "isolated_network_unreachable",
            "reason": f"kernel denied route to reachable controlled endpoint with {errno_name}",
        }
    return {
        "isolated": False,
        "classification": "ambiguous_socket_error",
        "reason": f"unrecognized or missing socket errno {errno_name!r} cannot prove network isolation",
    }


def evaluate_protected_qualification_decision(
    *,
    evaluator_uid: int,
    expected_candidate_uid: int | None,
    expected_candidate_gid: int | None,
    denial_before_exposure_verified: bool,
    positive_output_passed: bool,
    exec_returncode: int,
    exec_obs: Mapping[str, Any] | None,
    receipt_clean: bool,
    cleanup_verified: bool,
    preflight_obs: Mapping[str, Any] | None = None,
    control_endpoint_pre_ok: bool = True,
    control_endpoint_post_ok: bool = True,
    unexpected_endpoint_hits: int = 0,
    evidence_readable: bool = True,
    require_controlled_network_probe: bool = False,
) -> dict[str, Any]:
    """F06 + M15-R05: Pure decision gate requiring execution observations, controlled network probe, preflight agreement, receipt, denial, and cleanup."""
    failures: list[str] = []
    if not evidence_readable or not isinstance(exec_obs, Mapping):
        failures.append("unreadable_execution_evidence")
        obs: Mapping[str, Any] = {}
    else:
        obs = exec_obs

    if not denial_before_exposure_verified:
        failures.append("denial_before_exposure_not_verified")
    if exec_returncode != 0 or not positive_output_passed:
        failures.append("positive_surrogate_output_failed")

    obs_uid = obs.get("euid")
    obs_gid = obs.get("egid")
    uid_ok = (
        isinstance(obs_uid, int)
        and not isinstance(obs_uid, bool)
        and expected_candidate_uid is not None
        and obs_uid == expected_candidate_uid
        and obs_uid != evaluator_uid
    )
    gid_ok = (
        isinstance(obs_gid, int)
        and not isinstance(obs_gid, bool)
        and expected_candidate_gid is not None
        and obs_gid == expected_candidate_gid
    )
    fs_hidden_ok = obs.get("private_hub_visible_in_jail") is False

    # Controlled network isolation check (M15-R05)
    net_probe = obs.get("network_probe")
    net_classification: dict[str, Any] | None = None
    if isinstance(net_probe, Mapping) or require_controlled_network_probe or not control_endpoint_pre_ok or not control_endpoint_post_ok or unexpected_endpoint_hits > 0:
        net_classification = classify_network_probe_outcome(
            net_probe if isinstance(net_probe, Mapping) else None,
            control_pre_reachable=control_endpoint_pre_ok,
            control_post_reachable=control_endpoint_post_ok,
            unexpected_endpoint_hits=unexpected_endpoint_hits,
        )
        egress_ok = bool(net_classification["isolated"]) and obs.get("egress_denied") is True
        if not net_classification["isolated"]:
            failures.append(f"network_isolation_failed:{net_classification['classification']}")
    else:
        egress_ok = obs.get("egress_denied") is True
        if not egress_ok:
            failures.append("execution_egress_denial_not_observed")

    # Preflight vs execution agreement check
    if isinstance(preflight_obs, Mapping):
        for key in ("euid", "egid", "egress_denied", "private_hub_visible_in_jail"):
            if key in preflight_obs and obs.get(key) != preflight_obs.get(key):
                failures.append(f"preflight_vs_execution_disagreement:{key}")

    if not uid_ok:
        failures.append(f"execution_uid_mismatch:expected={expected_candidate_uid},observed={obs_uid}")
    if not gid_ok:
        failures.append(f"execution_gid_mismatch:expected={expected_candidate_gid},observed={obs_gid}")
    if not fs_hidden_ok:
        failures.append("execution_private_hub_exposed_in_jail")
    if not receipt_clean:
        failures.append("receipt_sentinel_leak_detected")
    if not cleanup_verified:
        failures.append("owned_workspace_cleanup_failed")

    exec_isolation_verified = uid_ok and gid_ok and egress_ok and fs_hidden_ok and evidence_readable
    qualified = len(failures) == 0
    return {
        "qualified": qualified,
        "status": "qualified_pass" if qualified else "failed",
        "execution_isolation_verified": exec_isolation_verified,
        "network_probe_classification": net_classification,
        "execution_failures": failures,
    }


def _utc_now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _safe_rmtree(path: str) -> None:
    """Best-effort recursive removal that handles read-only files/directories safely."""
    if not os.path.lexists(path):
        return

    def _on_error(func: Any, target: str, _exc_info: Any) -> None:
        try:
            parent = os.path.dirname(target)
            if parent and os.path.exists(parent):
                os.chmod(parent, 0o700)
            if os.path.exists(target):
                os.chmod(target, 0o700 if os.path.isdir(target) else 0o600)
            func(target)
        except OSError:
            pass

    for root, dirs, files in os.walk(path, topdown=True):
        try:
            os.chmod(root, 0o700)
        except OSError:
            pass
        for d in dirs:
            dp = os.path.join(root, d)
            try:
                if not os.path.islink(dp):
                    os.chmod(dp, 0o700)
            except OSError:
                pass
        for fn in files:
            fp = os.path.join(root, fn)
            try:
                if not os.path.islink(fp):
                    os.chmod(fp, 0o600)
            except OSError:
                pass
    shutil.rmtree(path, onerror=_on_error)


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
    if sys_name == "Darwin" and chosen_backend == "docker_network_none":
        blockers.append(
            "macOS Docker Desktop split-brain limitation: Linux VM container UID/bind-mount namespace is "
            "decoupled from single-host Darwin evaluator UID/0700 filesystem ACLs; run protected qualification "
            "on a native Linux host with distinct OS user + bwrap/docker"
        )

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

                # Probe 2 (M15-R05): Start a disposable controlled endpoint reachable from the
                # authorized evaluator control context BEFORE and AFTER candidate execution!
                probe_host = _discover_controlled_probe_host()
                ctrl_server: _ControlledReachabilityProbeServer | None = None
                ctrl_pre: dict[str, Any] = {"reachable": False, "error": "no non-loopback host IPv4 discovered"}
                ctrl_post: dict[str, Any] = {"reachable": False, "error": "not_run"}
                if probe_host is None:
                    blockers.append("controlled_network_probe_host_unavailable")
                    net_probe = {"egress_denied": False, "network_probe": None}
                    obs_uid = None
                else:
                    ctrl_server = _ControlledReachabilityProbeServer(probe_host)
                    probe_ip, probe_port = ctrl_server.start()
                    try:
                        ctrl_pre = ctrl_server.verify_from_control_context()
                        if not ctrl_pre["reachable"]:
                            blockers.append(f"controlled_endpoint_unreachable_before_probe: {ctrl_pre.get('error')}")
                            net_probe = {"egress_denied": False, "network_probe": None}
                            obs_uid = None
                        else:
                            with open(os.path.join(cand_ws, "input.json"), "w", encoding="utf-8") as fh:
                                json.dump({"values": [10, 12, 20]}, fh)
                            os.chmod(os.path.join(cand_ws, "input.json"), 0o644)

                            probe_snippet = (
                                "import errno, json, os, socket\n"
                                f"target_ip = {probe_ip!r}\n"
                                f"target_port = {int(probe_port)!r}\n"
                                "np = {'target_ip': target_ip, 'target_port': target_port, 'connected': False, 'timed_out': False, 'dns_error': False, 'errno': None, 'errno_name': None, 'error': None}\n"
                                "s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n"
                                "s.settimeout(1.5)\n"
                                "try:\n"
                                "    s.connect((target_ip, target_port))\n"
                                "    s.sendall(b'GET /unauthorized-candidate-hit HTTP/1.1\\r\\nHost: probe\\r\\n\\r\\n')\n"
                                "    np['connected'] = True\n"
                                "except socket.timeout as e:\n"
                                "    np['timed_out'] = True\n"
                                "    np['errno_name'] = 'ETIMEDOUT'\n"
                                "    np['error'] = str(e)\n"
                                "except socket.gaierror as e:\n"
                                "    np['dns_error'] = True\n"
                                "    np['error'] = str(e)\n"
                                "except OSError as e:\n"
                                "    np['errno'] = e.errno\n"
                                "    np['errno_name'] = errno.errorcode.get(e.errno, str(e.errno))\n"
                                "    np['error'] = type(e).__name__ + ':' + str(np['errno_name'])\n"
                                "finally:\n"
                                "    s.close()\n"
                                "egress_denied = (not np['connected']) and (not np['timed_out']) and (not np['dns_error']) and (np['errno_name'] in ('ENETUNREACH', 'EHOSTUNREACH', 'ENETDOWN'))\n"
                            )

                            probe_only_code = (
                                probe_snippet
                                + "print(json.dumps({'euid': os.geteuid(), 'egid': os.getegid(), 'pid': os.getpid(), "
                                "'egress_denied': egress_denied, 'egress_error': np['error'], 'network_probe': np, "
                                "'private_hub_visible_in_jail': os.path.exists(" + repr(sentinel_file) + ")}))\n"
                            )
                            iso_code = (
                                probe_snippet
                                + "private_visible = os.path.exists(" + repr(sentinel_file) + ")\n"
                                "inp = json.load(open('input.json', encoding='utf-8'))\n"
                                "out = {'total': sum(inp['values']), 'count': len(inp['values'])}\n"
                                "with open('output.json', 'w', encoding='utf-8') as fh:\n"
                                "    json.dump(out, fh)\n"
                                "print(json.dumps({'euid': os.geteuid(), 'egid': os.getegid(), 'pid': os.getpid(), "
                                "'egress_denied': egress_denied, 'egress_error': np['error'], 'network_probe': np, "
                                "'private_hub_visible_in_jail': private_visible}))\n"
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
                                net_probe = {"egress_denied": False, "network_probe": None}
                            else:
                                try:
                                    net_probe = json.loads(net_proc.stdout.strip())
                                except json.JSONDecodeError as exc:
                                    blockers.append(f"isolated_egress_probe_unreadable_json: {exc}")
                                    net_probe = {"egress_denied": False, "network_probe": None}

                            ctrl_mid = ctrl_server.verify_from_control_context()
                            net_cls_pre = classify_network_probe_outcome(
                                net_probe.get("network_probe") if isinstance(net_probe, Mapping) else None,
                                control_pre_reachable=bool(ctrl_pre["reachable"]),
                                control_post_reachable=bool(ctrl_mid["reachable"]),
                                unexpected_endpoint_hits=ctrl_server.unexpected_hits,
                            )
                            net_probe["classification"] = net_cls_pre
                            net_probe["control_endpoint_pre"] = ctrl_pre
                            net_probe["control_endpoint_after_preflight"] = ctrl_mid

                            obs_uid = net_probe.get("euid")
                            distinct_uid_verified = (
                                isinstance(obs_uid, int)
                                and obs_uid != evaluator_uid
                                and isinstance(fs_probe.get("euid"), int)
                                and fs_probe.get("euid") != evaluator_uid
                            )
                            fs_denied_verified = bool(fs_probe.get("read_denied")) and not bool(net_probe.get("private_hub_visible_in_jail", True))
                            egress_denied_verified = bool(net_cls_pre["isolated"]) and bool(net_probe.get("egress_denied"))

                            if not distinct_uid_verified:
                                blockers.append(f"observed_distinct_uid_not_established (evaluator={evaluator_uid}, observed={obs_uid})")
                            if not fs_denied_verified:
                                blockers.append("kernel_fs_denial_against_private_hub_not_verified")
                            if not egress_denied_verified:
                                blockers.append(f"controlled_network_isolation_not_verified:{net_cls_pre['classification']}")

                        if blockers:
                            ctrl_post = ctrl_server.verify_from_control_context()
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
                                "probes": {
                                    "fs_probe": fs_probe,
                                    "net_probe": net_probe,
                                    "control_endpoint_pre": ctrl_pre,
                                    "control_endpoint_post": ctrl_post,
                                },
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
                            evidence_readable = False
                            exec_obs: dict[str, Any] = {}
                            if exec_proc.returncode == 0:
                                try:
                                    parsed_obs = json.loads(exec_proc.stdout.strip())
                                    if isinstance(parsed_obs, dict):
                                        exec_obs = parsed_obs
                                        evidence_readable = True
                                except json.JSONDecodeError:
                                    evidence_readable = False

                            # Verify controlled endpoint is STILL reachable from authorized control context AFTER execution!
                            ctrl_post = ctrl_server.verify_from_control_context()
                            unexpected_hits = int(ctrl_server.unexpected_hits)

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
                                preflight_obs=net_probe,
                                control_endpoint_pre_ok=bool(ctrl_pre["reachable"]),
                                control_endpoint_post_ok=bool(ctrl_post["reachable"]),
                                unexpected_endpoint_hits=unexpected_hits,
                                evidence_readable=evidence_readable,
                                require_controlled_network_probe=True,
                            )
                            exec_isolation_verified = pre_cleanup_dec["execution_isolation_verified"]

                            receipt = emit_bounded_feedback(
                                request_id="req-g6-positive-1",
                                dataset_class=dataset_class,
                                verdict="PASS" if (passed and exec_isolation_verified) else "FAIL",
                                aggregate_score=1.0 if (passed and exec_isolation_verified) else 0.0,
                                raw_failure_categories={} if (passed and exec_isolation_verified) else {"semantic_violation": 1},
                                known_canaries=[synthetic_sentinel],
                                promotion_eligible=False,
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
                                    "preflight_obs": net_probe,
                                    "receipt_clean": receipt_clean,
                                    "control_endpoint_pre_ok": bool(ctrl_pre["reachable"]),
                                    "control_endpoint_post_ok": bool(ctrl_post["reachable"]),
                                    "unexpected_endpoint_hits": unexpected_hits,
                                    "evidence_readable": evidence_readable,
                                },
                                "exposures_spent": custodian.get_dataset_status("synthetic-g6-surrogate", "rev-1")["exposures_used"],
                                "candidate_invocations": 1,
                                "probes": {
                                    "fs_sentinel_eacces": fs_probe,
                                    "network_egress_denied": net_probe,
                                    "controlled_endpoint": {
                                        "host": probe_ip,
                                        "port": probe_port,
                                        "pre_reachable": bool(ctrl_pre["reachable"]),
                                        "post_reachable": bool(ctrl_post["reachable"]),
                                        "authorized_hits": ctrl_server.authorized_hits,
                                        "unexpected_hits": unexpected_hits,
                                    },
                                    "execution_observed": exec_obs,
                                    "receipt_sentinel_clean": receipt_clean,
                                },
                                "bounded_receipt": receipt,
                                "cleanup_verified": False,
                            }
                    finally:
                        ctrl_server.stop()

            if blockers and "result" not in locals():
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
    finally:
        # Clean owned files created by candidate_user if needed, then remove owned_root
        if candidate_user and shutil.which("sudo"):
            subprocess.run(
                [shutil.which("sudo") or "sudo", "-n", "-u", candidate_user, "--", "/bin/rm", "-rf", cand_ws],
                capture_output=True,
                timeout=10.0,
                shell=False,
            )
        _safe_rmtree(owned_root)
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
            preflight_obs=di.get("preflight_obs"),
            control_endpoint_pre_ok=bool(di.get("control_endpoint_pre_ok", False)),
            control_endpoint_post_ok=bool(di.get("control_endpoint_post_ok", False)),
            unexpected_endpoint_hits=int(di.get("unexpected_endpoint_hits", 0)),
            evidence_readable=bool(di.get("evidence_readable", False)),
            require_controlled_network_probe=True,
        )
        result["qualified"] = final_dec["qualified"]
        result["status"] = final_dec["status"]
        result["execution_isolation_verified"] = final_dec["execution_isolation_verified"]
        result["network_probe_classification"] = final_dec["network_probe_classification"]
        result["execution_failures"] = final_dec["execution_failures"]
    return result

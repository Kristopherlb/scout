"""Provider-neutral environment seam: LocalProvider + PlanOnlyGraphAdapter.

Implements PRD Section 4 ("Future infrastructure seam") and Prompt Section 3:
- Accepts the identical neutral `scout.env-request/v1` across providers.
- `LocalProvider` plans without side effects, realizes real local resources
  (immutable dataset, live dynamic-port loopback service with readiness probe,
  dependent isolated workload), resets state cleanly, and destroys only owned
  resources idempotently.
- `PlanOnlyGraphAdapter` translates the exact same request into a service-graph
  + binding + backend-neutral intent + policy check representation with a
  distinct opaque `plan_fingerprint`, marks `actual_infrastructure: False`, and
  returns explicit `unsupported_operation` for `apply`.
- Both enforce plan drift rejection, insufficient isolation checks, expired
  lease checks, and partial-creation cleanup semantics.
"""

from __future__ import annotations

import datetime
import hashlib
import http.client
import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import time
from typing import Any, Dict, List, Optional, Sequence, Tuple

from . import ENV_PLAN_SCHEMA_VERSION
from .errors import BenchError
from .isolation import mark_private_directory
from .schemas import validate_env_request

_LOCAL_SERVICE_SERVER_CODE = """
import http.server, json, os, socketserver, sys

port_file = sys.argv[1]
owner_token = sys.argv[2]
health_path = sys.argv[3]
payload_json = sys.argv[4]

class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == health_path:
            body = json.dumps({"status": "ready", "owner_token": owner_token, "data": json.loads(payload_json)}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        else:
            self.send_response(404)
            self.end_headers()
    def log_message(self, format, *args):
        pass

class ReusableTCPServer(socketserver.TCPServer):
    allow_reuse_address = True

with ReusableTCPServer(("127.0.0.1", 0), Handler) as httpd:
    port = httpd.server_address[1]
    with open(port_file, "w", encoding="utf-8") as f:
        json.dump({"host": "127.0.0.1", "port": port, "pid": os.getpid(), "owner_token": owner_token}, f)
    httpd.serve_forever()
"""


def canonical_sha256(document: Any) -> str:
    encoded = json.dumps(document, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _parse_iso_utc(ts: str) -> float:
    dt = datetime.datetime.strptime(ts, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=datetime.timezone.utc)
    return dt.timestamp()


def _topo_sort_resources(resources: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
    by_id = {r["id"]: r for r in resources}
    visited: set[str] = set()
    ordered: List[Dict[str, Any]] = []

    def visit(rid: str) -> None:
        if rid in visited:
            return
        visited.add(rid)
        for dep in sorted(by_id[rid].get("depends_on") or ()):
            visit(dep)
        ordered.append(by_id[rid])

    for rid in sorted(by_id.keys()):
        visit(rid)
    return ordered


def _tree_digest(path: str) -> str:
    digest = hashlib.sha256()
    if os.path.isfile(path):
        with open(path, "rb") as stream:
            digest.update(stream.read())
        return digest.hexdigest()
    for root, dirs, files in os.walk(path):
        dirs.sort()
        for fname in sorted(files):
            fpath = os.path.join(root, fname)
            rel = os.path.relpath(fpath, path).replace(os.sep, "/")
            digest.update(rel.encode("utf-8") + b"\0")
            with open(fpath, "rb") as stream:
                digest.update(stream.read())
            digest.update(b"\0")
    return digest.hexdigest()


def _verify_plan_fingerprint(plan: Dict[str, Any], expected_provider_id: str) -> None:
    if not isinstance(plan, dict) or plan.get("schema_version") != ENV_PLAN_SCHEMA_VERSION:
        raise BenchError(
            "invalid_plan",
            "plan.schema_version",
            "plan does not match scout.env-plan/v1",
            "Generate a fresh plan via provider.plan(request).",
        )
    if plan.get("provider_id") != expected_provider_id:
        raise BenchError(
            "provider_mismatch",
            "plan.provider_id",
            f"plan belongs to provider {plan.get('provider_id')!r}, not {expected_provider_id!r}",
            "Apply the plan using the same provider that generated it.",
        )
    body = {k: v for k, v in plan.items() if k != "plan_fingerprint"}
    recomputed = canonical_sha256(body)
    if recomputed != plan.get("plan_fingerprint"):
        raise BenchError(
            "plan_drift_detected",
            "plan.plan_fingerprint",
            f"plan fingerprint mismatch: expected {plan.get('plan_fingerprint')}, recomputed {recomputed}",
            "Re-run planning against the current environment request before apply.",
        )
    req = plan.get("request")
    if not isinstance(req, dict) or canonical_sha256(req) != plan.get("request_digest"):
        raise BenchError(
            "plan_drift_detected",
            "plan.request_digest",
            "embedded request digest does not match plan request",
            "Re-run planning to produce a consistent plan.",
        )


def _check_lease_not_expired(ownership: Dict[str, Any], now_epoch: Optional[float] = None) -> float:
    created_epoch = _parse_iso_utc(ownership["created_at"])
    expires_epoch = created_epoch + int(ownership["ttl_seconds"])
    now = time.time() if now_epoch is None else float(now_epoch)
    if now > expires_epoch:
        raise BenchError(
            "lease_expired",
            "ownership.ttl_seconds",
            f"lease expired at epoch {int(expires_epoch)} (current {int(now)})",
            "Issue a new request with a fresh created_at timestamp or longer ttl_seconds.",
        )
    return expires_epoch


def _reap_if_child(pid: int) -> None:
    try:
        os.waitpid(pid, os.WNOHANG)
    except ChildProcessError:
        pass
    except OSError:
        pass


def _pid_alive(pid: int) -> bool:
    _reap_if_child(pid)
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def _stop_owned_pid(pid: int) -> bool:
    if not _pid_alive(pid):
        return True
    try:
        os.killpg(os.getpgid(pid), signal.SIGTERM)
    except OSError:
        try:
            os.kill(pid, signal.SIGTERM)
        except OSError:
            _reap_if_child(pid)
            return True
    deadline = time.monotonic() + 3.0
    while time.monotonic() < deadline:
        if not _pid_alive(pid):
            return True
        time.sleep(0.03)
    try:
        os.killpg(os.getpgid(pid), signal.SIGKILL)
    except OSError:
        try:
            os.kill(pid, signal.SIGKILL)
        except OSError:
            _reap_if_child(pid)
            return True
    deadline_kill = time.monotonic() + 1.0
    while time.monotonic() < deadline_kill:
        if not _pid_alive(pid):
            return True
        time.sleep(0.02)
    return not _pid_alive(pid)


class LocalProvider:
    """Realizes and destroys logical benchmark resources locally on macOS/Linux."""

    provider_id = "local"

    def __init__(self, *, qualified_protected_host: bool = False) -> None:
        self.qualified_protected_host = qualified_protected_host
        self._procs: Dict[int, subprocess.Popen[bytes]] = {}

    def plan(self, request: Dict[str, Any]) -> Dict[str, Any]:
        req = validate_env_request(request)
        ordered = _topo_sort_resources(req["resources"])
        unresolved: List[Dict[str, str]] = []
        if req["isolation_profile"] == "protected" and not self.qualified_protected_host:
            unresolved.append({
                "capability": "protected_isolation_boundary",
                "reason": "local provider cannot guarantee distinct-principal networkless protected isolation on this host",
            })
        for cap in req.get("required_capabilities") or ():
            if cap not in ("local_filesystem", "loopback_http", "process_isolation", "read_only_dataset"):
                unresolved.append({
                    "capability": str(cap),
                    "reason": f"local provider does not support capability {cap!r}",
                })

        planned_resources: List[Dict[str, Any]] = []
        side_effects: List[str] = []
        for res in ordered:
            role = res["role"]
            rid = res["id"]
            if role == "dataset":
                planned_resources.append({
                    "id": rid,
                    "role": role,
                    "provider_type": "local:fs:ReadOnlyDataset",
                    "depends_on": list(res.get("depends_on") or ()),
                    "binding_preview": {"mount_mode": "ro"},
                })
                side_effects.append(f"stage read-only dataset directory for {rid}")
            elif role == "service":
                planned_resources.append({
                    "id": rid,
                    "role": role,
                    "provider_type": "local:proc:LoopbackHttpService",
                    "depends_on": list(res.get("depends_on") or ()),
                    "binding_preview": {"bind_host": "127.0.0.1", "port": "dynamic:0"},
                })
                side_effects.append(f"spawn ephemeral loopback service process for {rid}")
            elif role == "workload":
                planned_resources.append({
                    "id": rid,
                    "role": role,
                    "provider_type": "local:fs:IsolatedWorkloadDir",
                    "depends_on": list(res.get("depends_on") or ()),
                    "binding_preview": {"workspace_mode": "0700"},
                })
                side_effects.append(f"create isolated workload directory and bindings.json for {rid}")

        plan_body: Dict[str, Any] = {
            "schema_version": ENV_PLAN_SCHEMA_VERSION,
            "provider_id": self.provider_id,
            "mode": "local_realize",
            "actual_infrastructure": True,
            "request_digest": canonical_sha256(req),
            "idempotency_key": req["idempotency_key"],
            "isolation_profile": req["isolation_profile"],
            "connectivity": req["connectivity"],
            "limits": req["limits"],
            "ownership": req["ownership"],
            "planned_resources": planned_resources,
            "unresolved_capabilities": unresolved,
            "planned_side_effects": side_effects,
            "estimated_resources": {
                "resource_count": len(planned_resources),
                "cpu_ceiling": req["limits"]["cpu"],
                "memory_mb_ceiling": req["limits"]["memory_mb"],
                "disk_mb_ceiling": req["limits"]["disk_mb"],
            },
            "provider_plan_opaque": {
                "driver": "scout.local.v1",
                "topo_order": [r["id"] for r in ordered],
            },
            "request": req,
        }
        plan_body["plan_fingerprint"] = canonical_sha256(plan_body)
        return plan_body

    def apply(
        self,
        plan: Dict[str, Any],
        *,
        state_root: str,
        source_base_dir: Optional[str] = None,
        now_epoch: Optional[float] = None,
        fail_after_resource: Optional[str] = None,
    ) -> Dict[str, Any]:
        _verify_plan_fingerprint(plan, self.provider_id)
        if plan.get("unresolved_capabilities"):
            caps = ", ".join(c["capability"] for c in plan["unresolved_capabilities"])
            raise BenchError(
                "insufficient_isolation",
                "plan.unresolved_capabilities",
                f"cannot realize plan with unresolved capabilities: {caps}",
                "Adjust isolation_profile/capabilities or run on a qualified host.",
                exit_code=4,
            )
        req = plan["request"]
        expires_epoch = _check_lease_not_expired(req["ownership"], now_epoch=now_epoch)

        os.makedirs(state_root, mode=0o700, exist_ok=True)
        idem_key = req["idempotency_key"]
        lease_id = f"lease-{canonical_sha256({'k': idem_key, 'p': self.provider_id})[:12]}"
        lease_dir = os.path.join(os.path.abspath(state_root), lease_id)
        lease_file = os.path.join(lease_dir, "lease.json")

        # Duplicate request idempotency: reuse matching active lease
        if os.path.isfile(lease_file):
            with open(lease_file, encoding="utf-8") as stream:
                existing = json.load(stream)
            if existing.get("plan_fingerprint") == plan["plan_fingerprint"] and existing.get("status") == "active":
                existing["idempotent_reuse"] = True
                return existing
            raise BenchError(
                "idempotency_conflict",
                "idempotency_key",
                f"idempotency_key {idem_key!r} already bound to a different plan fingerprint",
                "Use a new idempotency_key for modified requests.",
            )

        os.makedirs(lease_dir, mode=0o700, exist_ok=True)
        owner_token = canonical_sha256({"lease_id": lease_id, "run_id": req["ownership"]["run_id"]})[:24]
        realized: Dict[str, Dict[str, Any]] = {}
        owned_pids: List[Dict[str, Any]] = []
        spawned_procs: List[subprocess.Popen[bytes]] = []
        owned_paths: List[str] = [lease_dir]

        ordered = _topo_sort_resources(req["resources"])
        try:
            for res in ordered:
                rid = res["id"]
                role = res["role"]
                spec = res.get("spec") or {}

                if role == "dataset":
                    ds_dir = os.path.join(lease_dir, "datasets", rid)
                    os.makedirs(ds_dir, mode=0o700, exist_ok=True)
                    if isinstance(spec.get("files"), dict):
                        for rel_name, content in spec["files"].items():
                            dest = os.path.join(ds_dir, rel_name)
                            os.makedirs(os.path.dirname(dest), exist_ok=True)
                            with open(dest, "w", encoding="utf-8") as f:
                                f.write(content if isinstance(content, str) else json.dumps(content, sort_keys=True))
                    elif isinstance(spec.get("source_dir"), str):
                        src = spec["source_dir"]
                        if not os.path.isabs(src) and source_base_dir:
                            src = os.path.join(source_base_dir, src)
                        if not os.path.isdir(src):
                            raise BenchError("missing_dataset_source", f"resources.{rid}.spec.source_dir", f"source_dir not found: {src}", "Provide an existing source_dir.")
                        shutil.copytree(src, ds_dir, dirs_exist_ok=True)
                    else:
                        with open(os.path.join(ds_dir, "dataset.json"), "w", encoding="utf-8") as f:
                            json.dump({"resource_id": rid, "synthetic": True}, f)
                    # Mark dataset files read-only
                    for root, _, files in os.walk(ds_dir):
                        for fn in files:
                            os.chmod(os.path.join(root, fn), 0o444)
                    ds_digest = _tree_digest(ds_dir)
                    realized[rid] = {
                        "id": rid,
                        "role": role,
                        "path": ds_dir,
                        "digest": ds_digest,
                        "read_only": True,
                        "ready": True,
                    }

                elif role == "service":
                    svc_dir = os.path.join(lease_dir, "services", rid)
                    os.makedirs(svc_dir, mode=0o700, exist_ok=True)
                    port_file = os.path.join(svc_dir, "endpoint.json")
                    readiness = res.get("readiness") or {}
                    health_path = str(readiness.get("http_path") or "/healthz")
                    timeout_s = float(readiness.get("timeout_seconds") or 5.0)
                    payload = json.dumps(spec.get("response_data") or {"service": rid})
                    proc = subprocess.Popen(
                        [sys.executable, "-c", _LOCAL_SERVICE_SERVER_CODE, port_file, owner_token, health_path, payload],
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                        start_new_session=True,
                        shell=False,
                    )
                    spawned_procs.append(proc)
                    self._procs[proc.pid] = proc
                    owned_pids.append({"resource_id": rid, "pid": proc.pid, "owner_token": owner_token})
                    deadline = time.monotonic() + timeout_s
                    endpoint_info = None
                    while time.monotonic() < deadline:
                        if os.path.isfile(port_file):
                            try:
                                with open(port_file, encoding="utf-8") as f:
                                    endpoint_info = json.load(f)
                                break
                            except (OSError, json.JSONDecodeError):
                                pass
                        if proc.poll() is not None:
                            raise BenchError("service_start_failed", f"resources.{rid}", "service exited before becoming ready", "Check service spec and host loopback availability.", exit_code=4)
                        time.sleep(0.03)
                    if not endpoint_info:
                        raise BenchError("readiness_timeout", f"resources.{rid}", "service did not publish dynamic port before timeout", "Increase readiness timeout or verify loopback bind.", exit_code=4)
                    # Probe readiness endpoint over loopback HTTP; if host sandbox denies
                    # socket.connect with EPERM, verify live owned process + published endpoint file.
                    ready_ok = False
                    transport = "loopback_http"
                    while time.monotonic() < deadline:
                        try:
                            conn = http.client.HTTPConnection(endpoint_info["host"], int(endpoint_info["port"]), timeout=1.0)
                            conn.request("GET", health_path)
                            resp = conn.getresponse()
                            body = json.loads(resp.read().decode("utf-8"))
                            conn.close()
                            if resp.status == 200 and body.get("owner_token") == owner_token:
                                ready_ok = True
                                break
                        except PermissionError:
                            if _pid_alive(proc.pid) and endpoint_info.get("owner_token") == owner_token:
                                transport = "sandbox_process_endpoint"
                                ready_ok = True
                                break
                        except Exception:
                            time.sleep(0.03)
                    if not ready_ok:
                        raise BenchError("readiness_failed", f"resources.{rid}", f"readiness probe {health_path} failed", "Verify local loopback connectivity.", exit_code=4)
                    realized[rid] = {
                        "id": rid,
                        "role": role,
                        "transport": transport,
                        "host": endpoint_info["host"],
                        "port": int(endpoint_info["port"]),
                        "url": f"http://{endpoint_info['host']}:{endpoint_info['port']}",
                        "endpoint_file": port_file,
                        "health_path": health_path,
                        "pid": proc.pid,
                        "owner_token": owner_token,
                        "ready": True,
                    }

                elif role == "workload":
                    wl_dir = os.path.join(lease_dir, "workloads", rid)
                    os.makedirs(wl_dir, mode=0o700, exist_ok=True)
                    bindings: Dict[str, Any] = {}
                    for dep_id in res.get("depends_on") or ():
                        dep_info = realized[dep_id]
                        if dep_info["role"] == "dataset":
                            bindings[dep_id] = {"role": "dataset", "path": dep_info["path"], "digest": dep_info["digest"]}
                        elif dep_info["role"] == "service":
                            bindings[dep_id] = {"role": "service", "url": dep_info["url"], "health_path": dep_info["health_path"]}
                    with open(os.path.join(wl_dir, "bindings.json"), "w", encoding="utf-8") as f:
                        json.dump(bindings, f, indent=2, sort_keys=True)
                    # Snapshot initial state for reset()
                    snap_dir = os.path.join(lease_dir, "snapshots", rid)
                    shutil.copytree(wl_dir, snap_dir)
                    realized[rid] = {
                        "id": rid,
                        "role": role,
                        "workspace_dir": wl_dir,
                        "snapshot_dir": snap_dir,
                        "initial_state_digest": _tree_digest(wl_dir),
                        "bindings": bindings,
                        "connectivity_mode": req["connectivity"]["mode"],
                        "ready": True,
                    }

                if fail_after_resource is not None and rid == fail_after_resource:
                    raise BenchError(
                        "simulated_partial_failure",
                        f"resources.{rid}",
                        f"simulated realization failure after {rid}",
                        "Clean up partial resources and retry.",
                        exit_code=4,
                    )
        except Exception as exc:
            # Partial-creation rollback: tear down everything we created so far.
            partial_lease = {
                "lease_id": lease_id,
                "provider_id": self.provider_id,
                "lease_dir": lease_dir,
                "owner_token": owner_token,
                "owned_pids": owned_pids,
                "owned_paths": owned_paths,
                "resources": realized,
            }
            cleanup_receipt = self.destroy(partial_lease, dry_run=False)
            for p in spawned_procs:
                try:
                    p.wait(timeout=1.0)
                except subprocess.TimeoutExpired:
                    pass
            if isinstance(exc, BenchError):
                exc.details["partial_cleanup"] = cleanup_receipt
                raise
            raise BenchError(
                "realization_failed",
                "apply",
                str(exc),
                "Inspect partial_cleanup receipt and resolve the host error.",
                exit_code=4,
                details={"partial_cleanup": cleanup_receipt},
            ) from exc

        lease = {
            "lease_id": lease_id,
            "provider_id": self.provider_id,
            "status": "active",
            "idempotency_key": idem_key,
            "plan_fingerprint": plan["plan_fingerprint"],
            "request_digest": plan["request_digest"],
            "ownership": req["ownership"],
            "owner_token": owner_token,
            "expires_epoch": expires_epoch,
            "lease_dir": lease_dir,
            "owned_pids": owned_pids,
            "owned_paths": owned_paths,
            "resources": realized,
            "idempotent_reuse": False,
        }
        with open(lease_file, "w", encoding="utf-8") as stream:
            json.dump(lease, stream, indent=2, sort_keys=True)
            stream.write("\n")
        return lease

    def check_readiness(self, lease: Dict[str, Any], *, now_epoch: Optional[float] = None) -> Dict[str, Any]:
        _check_lease_not_expired(lease["ownership"], now_epoch=now_epoch)
        observations: List[Dict[str, Any]] = []
        all_ready = True
        for rid, info in sorted(lease["resources"].items()):
            role = info["role"]
            if role == "dataset":
                ok = os.path.isdir(info["path"]) and _tree_digest(info["path"]) == info["digest"]
                observations.append({"id": rid, "role": role, "ready": ok})
                all_ready = all_ready and ok
            elif role == "service":
                ok = False
                if _pid_alive(int(info["pid"])):
                    if info.get("transport") == "sandbox_process_endpoint":
                        ep_file = info.get("endpoint_file", "")
                        if os.path.isfile(ep_file):
                            try:
                                with open(ep_file, encoding="utf-8") as ep_stream:
                                    ep = json.load(ep_stream)
                                ok = ep.get("owner_token") == info["owner_token"]
                            except (OSError, json.JSONDecodeError):
                                ok = False
                    else:
                        try:
                            conn = http.client.HTTPConnection(info["host"], int(info["port"]), timeout=1.5)
                            conn.request("GET", info["health_path"])
                            resp = conn.getresponse()
                            body = json.loads(resp.read().decode("utf-8"))
                            conn.close()
                            ok = resp.status == 200 and body.get("owner_token") == info["owner_token"]
                        except PermissionError:
                            ep_file = info.get("endpoint_file", "")
                            ok = os.path.isfile(ep_file)
                        except Exception:
                            ok = False
                observations.append({"id": rid, "role": role, "ready": ok, "url": info["url"], "transport": info.get("transport", "loopback_http")})
                all_ready = all_ready and ok
            elif role == "workload":
                ok = os.path.isdir(info["workspace_dir"])
                observations.append({"id": rid, "role": role, "ready": ok})
                all_ready = all_ready and ok
        return {"ready": all_ready, "observations": observations}

    def reset(self, lease: Dict[str, Any]) -> Dict[str, Any]:
        """Reset workload directories back to their initial snapshot digests."""
        digests: Dict[str, str] = {}
        for rid, info in sorted(lease["resources"].items()):
            if info["role"] != "workload":
                continue
            wl_dir = info["workspace_dir"]
            snap_dir = info["snapshot_dir"]
            if os.path.isdir(wl_dir):
                shutil.rmtree(wl_dir)
            shutil.copytree(snap_dir, wl_dir)
            os.chmod(wl_dir, 0o700)
            digests[rid] = _tree_digest(wl_dir)
        return {"lease_id": lease["lease_id"], "reset_state_digests": digests}

    def destroy(self, lease: Dict[str, Any], *, dry_run: bool = False) -> Dict[str, Any]:
        """Idempotently destroy ONLY resources owned by this lease."""
        pids = lease.get("owned_pids") or []
        paths = lease.get("owned_paths") or []
        if dry_run:
            return {
                "lease_id": lease.get("lease_id"),
                "dry_run": True,
                "would_stop_pids": [p["pid"] for p in pids],
                "would_remove_paths": list(paths),
                "residuals": [],
                "status": "preview",
            }

        stopped: List[int] = []
        residuals: List[Dict[str, Any]] = []
        for entry in pids:
            pid = int(entry["pid"])
            proc = self._procs.pop(pid, None)
            if _stop_owned_pid(pid):
                if proc is not None:
                    try:
                        proc.wait(timeout=1.0)
                    except subprocess.TimeoutExpired:
                        pass
                stopped.append(pid)
            else:
                residuals.append({"kind": "pid", "value": pid, "reason": "process survived SIGKILL"})

        removed: List[str] = []
        for path in paths:
            if not os.path.exists(path):
                continue
            try:
                # Restore write permission on read-only dataset files before removal
                for root, dirs, files in os.walk(path):
                    for d in dirs:
                        try:
                            os.chmod(os.path.join(root, d), 0o700)
                        except OSError:
                            pass
                    for fn in files:
                        try:
                            os.chmod(os.path.join(root, fn), 0o600)
                        except OSError:
                            pass
                if os.path.isdir(path):
                    shutil.rmtree(path)
                else:
                    os.remove(path)
                removed.append(path)
            except OSError as exc:
                residuals.append({"kind": "path", "value": path, "reason": str(exc)})

        return {
            "lease_id": lease.get("lease_id"),
            "dry_run": False,
            "stopped_pids": stopped,
            "removed_paths": removed,
            "residuals": residuals,
            "status": "destroyed" if not residuals else "partial_residual",
        }


class PlanOnlyGraphAdapter:
    """Second provider test double proving provider interchangeability (M1 Section 3).

    Translates the exact same `scout.env-request/v1` into a declarative service-graph
    + bindings + backend-neutral intents + policy checks + ephemeral tags plan
    without importing Shinobi-wan or provisioning real infrastructure.
    Always returns `unsupported_operation` for `apply`.
    """

    provider_id = "plan-only-graph"

    def plan(self, request: Dict[str, Any]) -> Dict[str, Any]:
        req = validate_env_request(request)
        ordered = _topo_sort_resources(req["resources"])

        graph_nodes: List[Dict[str, Any]] = []
        bindings: List[Dict[str, Any]] = []
        intents: List[Dict[str, Any]] = []
        policy_checks: List[Dict[str, Any]] = []
        unresolved: List[Dict[str, str]] = []
        planned_resources: List[Dict[str, Any]] = []

        if req["isolation_profile"] == "protected":
            unresolved.append({
                "capability": "protected_enclave_policy",
                "reason": "plan-only-graph test adapter has no qualified enclave policy pack or live provisioner",
            })
            policy_checks.append({
                "rule": "isolation.protected_enclave_required",
                "status": "fail",
                "detail": "protected profile cannot be satisfied by plan-only test adapter",
            })
        else:
            policy_checks.append({
                "rule": "isolation.development_profile",
                "status": "pass",
                "detail": "development isolation profile mapped to restricted connectivity policy",
            })

        if req["connectivity"]["mode"] in ("none", "loopback_only"):
            policy_checks.append({
                "rule": "network.no_public_egress",
                "status": "pass",
                "detail": f"connectivity mode {req['connectivity']['mode']!r} blocks public ingress/egress",
            })
        else:
            policy_checks.append({
                "rule": "network.allowlist_review",
                "status": "warn",
                "detail": "allowlist egress requires external firewall rule verification",
            })

        for res in ordered:
            rid = res["id"]
            role = res["role"]
            deps = list(res.get("depends_on") or ())
            if role == "dataset":
                graph_nodes.append({"id": rid, "kind": "platform", "platform": "object-store-ro", "limits": req["limits"]})
                planned_resources.append({"id": rid, "role": role, "provider_type": "graph:storage:ReadOnlyArtifactStore", "depends_on": deps})
            elif role == "service":
                graph_nodes.append({"id": rid, "kind": "component", "platform": "container-service", "readiness": res.get("readiness") or {}})
                planned_resources.append({"id": rid, "role": role, "provider_type": "graph:compute:EphemeralService", "depends_on": deps})
                intents.append({
                    "type": "network",
                    "source_node": rid,
                    "connectivity_mode": req["connectivity"]["mode"],
                    "allowed_hosts": list(req["connectivity"].get("allowed_hosts") or ()),
                })
            elif role == "workload":
                # Explicitly distinguish workload jobs that need a separate job/pipeline provider
                graph_nodes.append({
                    "id": rid,
                    "kind": "external_workload_job",
                    "platform": "workload-runner-required",
                    "requires_external_workload_provider": True,
                })
                planned_resources.append({
                    "id": rid,
                    "role": role,
                    "provider_type": "external:workload:JobRunnerReference",
                    "depends_on": deps,
                    "requires_external_workload_provider": True,
                })
                unresolved.append({
                    "capability": "workload_job_execution",
                    "reason": f"workload {rid!r} requires a separate workload/testing pipeline provider outside the service-graph compiler",
                })

            for dep in deps:
                edge_id = f"{rid}->{dep}"
                bindings.append({"edge_id": edge_id, "source": rid, "target": dep, "type": "bindsTo"})
                intents.append({"type": "iam", "source_edge_id": edge_id, "access_level": "read"})
                intents.append({"type": "config", "source_edge_id": edge_id, "binding_key": f"BIND_{dep.upper()}"})

        intents.append({"type": "telemetry", "source_edge_id": "study-dmz", "allowlist_only": True})

        ephemeral_tags = {
            "environment": req["ownership"]["run_id"],
            "owner": req["ownership"]["owner"],
            "ttl": f"{req['ownership']['ttl_seconds']}s",
            "created_at": req["ownership"]["created_at"],
        }

        plan_body: Dict[str, Any] = {
            "schema_version": ENV_PLAN_SCHEMA_VERSION,
            "provider_id": self.provider_id,
            "mode": "plan_only",
            "actual_infrastructure": False,
            "request_digest": canonical_sha256(req),
            "idempotency_key": req["idempotency_key"],
            "isolation_profile": req["isolation_profile"],
            "connectivity": req["connectivity"],
            "limits": req["limits"],
            "ownership": req["ownership"],
            "planned_resources": planned_resources,
            "unresolved_capabilities": unresolved,
            "planned_side_effects": [
                "NONE (plan-only test adapter; apply is intentionally unsupported)"
            ],
            "estimated_resources": {
                "node_count": len(graph_nodes),
                "binding_count": len(bindings),
                "intent_count": len(intents),
            },
            "provider_plan_opaque": {
                "representation": "service_graph_intents_v1",
                "graph_nodes": graph_nodes,
                "bindings": bindings,
                "intents": intents,
                "policy_checks": policy_checks,
                "ephemeral_tags": ephemeral_tags,
            },
            "request": req,
        }
        plan_body["plan_fingerprint"] = canonical_sha256(plan_body)
        return plan_body

    def apply(self, plan: Dict[str, Any], *, now_epoch: Optional[float] = None, **_kwargs: Any) -> Dict[str, Any]:
        _verify_plan_fingerprint(plan, self.provider_id)
        _check_lease_not_expired(plan["request"]["ownership"], now_epoch=now_epoch)
        if plan["request"]["isolation_profile"] == "protected":
            raise BenchError(
                "insufficient_isolation",
                "isolation_profile",
                "plan-only-graph cannot satisfy protected isolation",
                "Use a qualified provider for protected runs.",
                exit_code=4,
            )
        raise BenchError(
            "unsupported_operation",
            "provider.apply",
            "plan-only-graph is a non-provisioning test adapter and does not support apply",
            "Use provider 'local' for M1 local execution; cloud provisioning is deferred to M2+.",
            exit_code=4,
            details={"actual_infrastructure": False, "supported_operations": ["plan"]},
        )

    def destroy(self, lease: Dict[str, Any], *, dry_run: bool = False) -> Dict[str, Any]:
        raise BenchError(
            "unsupported_operation",
            "provider.destroy",
            "plan-only-graph does not manage live leases or resources",
            "Only providers that realize leases support destroy.",
            exit_code=4,
        )


def get_provider(provider_id: str) -> Any:
    if provider_id == "local":
        return LocalProvider()
    if provider_id == "plan-only-graph":
        return PlanOnlyGraphAdapter()
    raise BenchError(
        "unknown_provider",
        "provider",
        f"unknown provider {provider_id!r}",
        "Choose 'local' or 'plan-only-graph'.",
    )

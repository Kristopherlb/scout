"""Generic declarative environment runtime and independent verifier for Scout M1.5.

Provides reusable, domain-neutral primitives for:
- Seeded fixture and environment realization (filesystem, SQLite, disposable
  stateful loopback HTTP services with persistence and fault toggles).
- Rebuild-twice initial-state fingerprint verification (R3).
- Post-candidate-access independent state verification (R4) with explicit
  observation provenance, outcome vs behavioral rubric separation, and 4-way
  classification (`product_failure`, `infrastructure_failure`,
  `missing_evidence`, `authorization_denied`).
- Direct packaged software acceptance execution without requiring any model,
  agent harness, paid account, or consumer repository checkout.

Python 3.9+ stdlib only.
"""

from __future__ import annotations

import csv
import datetime
import hashlib
import http.client
import json
import os
import random
import shutil
import signal
import sqlite3
import subprocess
import sys
import tempfile
import time
from collections.abc import Mapping, Sequence
from typing import Any

if __package__:
    from .errors import BenchError
    from .isolation import (
        mark_private_directory,
        sanitize_text_for_persistence,
        scrub_participant_env,
    )
else:
    class BenchError(Exception):  # type: ignore[no-redef]
        def __init__(self, code: str, field: str, reason: str, correction: str, *, exit_code: int = 2, details: Any = None) -> None:
            super().__init__(f"{code}: {reason}")
            self.code = code
            self.field = field
            self.reason = reason
            self.correction = correction
            self.exit_code = exit_code
            self.details = details

    def mark_private_directory(path: str) -> None:  # type: ignore[misc]
        os.makedirs(path, mode=0o700, exist_ok=True)
        os.chmod(path, 0o700)
        marker = os.path.join(path, ".scout-no-index")
        if not os.path.exists(marker):
            with open(marker, "w", encoding="utf-8") as fh:
                fh.write("private\n")
            os.chmod(marker, 0o600)

    def sanitize_text_for_persistence(text: str) -> tuple[str, list[str]]:  # type: ignore[misc]
        return text, []

    def scrub_participant_env(*, attempt_home: str, attempt_tmp: str, attempt_cache: str, extra_env: Mapping[str, str] | None = None) -> dict[str, str]:  # type: ignore[misc]
        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": attempt_home, "TMPDIR": attempt_tmp, "XDG_CACHE_HOME": attempt_cache}
        if extra_env:
            env.update({str(k): str(v) for k, v in extra_env.items()})
        return env

SUPPORTED_INPUT_PRIMITIVES = frozenset({
    "seeded_records",
    "static_file",
    "protected_neighbor",
    "sqlite_seed",
    "stateful_http_service",
})

SUPPORTED_ASSERTION_PRIMITIVES = frozenset({
    "file_exists",
    "file_absent",
    "file_json_field_equals",
    "file_json_invariant",
    "file_hash_unchanged",
    "no_unexpected_files",
    "http_state_assert",
    "sqlite_row_assert",
    "cross_interface_handoff",
    "refusal_verified",
    "dependency_fault_handled",
})

SUPPORTED_DEPENDENCY_LABELS = frozenset({
    "real_disposable",
    "replayed",
    "simulated",
    "unavailable",
})

_STATEFUL_HTTP_SERVER_CODE = r"""
import http.server
import json
import os
import socketserver
import sys

port_file = sys.argv[1]
backing_file = sys.argv[2]
owner_token = sys.argv[3]
dep_available = sys.argv[4] == "1"


def load_state():
    if os.path.isfile(backing_file):
        with open(backing_file, encoding="utf-8") as fh:
            return json.load(fh)
    return {"items": {}, "handoffs": {}, "writes": 0, "dependency_available": dep_available}


def save_state(state):
    tmp = backing_file + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(state, fh, sort_keys=True)
    os.replace(tmp, backing_file)


if not os.path.isfile(backing_file):
    save_state({"items": {}, "handoffs": {}, "writes": 0, "dependency_available": dep_available})


class Handler(http.server.BaseHTTPRequestHandler):
    def _send(self, code, payload):
        body = json.dumps(payload, sort_keys=True).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _read_json(self):
        length = int(self.headers.get("Content-Length", "0"))
        if length <= 0:
            return {}
        raw = self.rfile.read(length)
        return json.loads(raw.decode("utf-8"))

    def do_GET(self):
        state = load_state()
        if self.path == "/healthz":
            self._send(200, {
                "status": "ready",
                "owner_token": owner_token,
                "dependency_available": bool(state.get("dependency_available", dep_available)),
            })
            return
        if self.path == "/dependency/status":
            avail = bool(state.get("dependency_available", dep_available))
            self._send(200 if avail else 503, {"available": avail})
            return
        if self.path == "/items":
            self._send(200, {"items": state.get("items", {}), "writes": state.get("writes", 0)})
            return
        if self.path.startswith("/items/"):
            key = self.path[len("/items/"):]
            items = state.get("items", {})
            if key in items:
                self._send(200, {"id": key, "value": items[key]})
            else:
                self._send(404, {"error": "not_found", "id": key})
            return
        if self.path.startswith("/handoff/"):
            token = self.path[len("/handoff/"):]
            handoffs = state.get("handoffs", {})
            if token in handoffs:
                self._send(200, {"handoff_id": token, "record": handoffs[token]})
            else:
                self._send(404, {"error": "not_found", "handoff_id": token})
            return
        self._send(404, {"error": "unknown_path", "path": self.path})

    def do_POST(self):
        state = load_state()
        avail = bool(state.get("dependency_available", dep_available))
        body = self._read_json()
        if self.path == "/admin/set_dependency":
            state["dependency_available"] = bool(body.get("available", True))
            save_state(state)
            self._send(200, {"dependency_available": state["dependency_available"]})
            return
        if not avail:
            self._send(503, {"error": "dependency_unavailable"})
            return
        if self.path == "/items":
            item_id = str(body.get("id") or "")
            if not item_id:
                self._send(400, {"error": "missing_id"})
                return
            persist = bool(body.get("persist", True))
            if persist:
                state.setdefault("items", {})[item_id] = body.get("value")
                state["writes"] = int(state.get("writes", 0)) + 1
                save_state(state)
            self._send(200, {"status": "ok", "id": item_id, "persisted": persist})
            return
        if self.path == "/handoff":
            hid = str(body.get("handoff_id") or "")
            if not hid:
                self._send(400, {"error": "missing_handoff_id"})
                return
            state.setdefault("handoffs", {})[hid] = body
            state["writes"] = int(state.get("writes", 0)) + 1
            save_state(state)
            self._send(200, {"status": "ok", "handoff_id": hid})
            return
        self._send(404, {"error": "unknown_path"})

    def do_DELETE(self):
        state = load_state()
        if self.path.startswith("/items/"):
            key = self.path[len("/items/"):]
            items = state.get("items", {})
            existed = key in items
            items.pop(key, None)
            state["writes"] = int(state.get("writes", 0)) + 1
            save_state(state)
            self._send(200 if existed else 404, {"deleted": existed, "id": key})
            return
        self._send(404, {"error": "unknown_path"})

    def log_message(self, format, *args):
        pass


class ReusableTCPServer(socketserver.TCPServer):
    allow_reuse_address = True


with ReusableTCPServer(("127.0.0.1", 0), Handler) as httpd:
    port = httpd.server_address[1]
    with open(port_file, "w", encoding="utf-8") as fh:
        json.dump({"host": "127.0.0.1", "port": port, "pid": os.getpid(), "owner_token": owner_token}, fh)
    httpd.serve_forever()
"""


def _canonical_sha256(obj: Any) -> str:
    data = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def _file_sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as stream:
        for chunk in iter(lambda: stream.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _tree_digest(path: str) -> str:
    h = hashlib.sha256()
    for root, dirs, files in os.walk(path):
        dirs[:] = sorted(d for d in dirs if d not in ("__pycache__", ".git"))
        for fname in sorted(files):
            fpath = os.path.join(root, fname)
            rel = os.path.relpath(fpath, path).replace(os.sep, "/")
            h.update(rel.encode("utf-8") + b"\0")
            with open(fpath, "rb") as stream:
                h.update(stream.read())
            h.update(b"\0")
    return h.hexdigest()


def _safe_join(root: str, relpath: str) -> str:
    if not relpath or os.path.isabs(relpath) or ".." in relpath.replace("\\", "/").split("/"):
        raise BenchError(
            "unsafe_path",
            "path",
            f"path {relpath!r} escapes workspace boundary",
            "Use a relative path confined inside the workspace.",
        )
    root_real = os.path.realpath(root)
    joined = os.path.realpath(os.path.join(root_real, relpath))
    if joined != root_real and not joined.startswith(root_real + os.sep):
        raise BenchError(
            "unsafe_path",
            "path",
            f"resolved path {relpath!r} escapes workspace boundary",
            "Avoid symlinks or traversal outside the workspace.",
        )
    return joined


def _render_template(value: Any, ctx: Mapping[str, Any]) -> Any:
    if isinstance(value, str):
        out = value
        for k, v in ctx.items():
            out = out.replace("{{" + str(k) + "}}", str(v))
        return out
    if isinstance(value, list):
        return [_render_template(v, ctx) for v in value]
    if isinstance(value, dict):
        return {k: _render_template(v, ctx) for k, v in value.items()}
    return value


def _resolve_json_path(obj: Any, field_path: str) -> tuple[bool, Any]:
    cur = obj
    for part in field_path.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        elif isinstance(cur, list) and part.isdigit() and int(part) < len(cur):
            cur = cur[int(part)]
        else:
            return False, None
    return True, cur


def _stop_pid(pid: int) -> None:
    try:
        os.killpg(os.getpgid(pid), signal.SIGTERM)
    except OSError:
        try:
            os.kill(pid, signal.SIGTERM)
        except OSError:
            return
    deadline = time.monotonic() + 2.0
    while time.monotonic() < deadline:
        try:
            os.waitpid(pid, os.WNOHANG)
        except OSError:
            pass
        try:
            os.kill(pid, 0)
            time.sleep(0.02)
        except OSError:
            return
    try:
        os.killpg(os.getpgid(pid), signal.SIGKILL)
    except OSError:
        try:
            os.kill(pid, signal.SIGKILL)
        except OSError:
            pass


def _http_json_request(
    host: str,
    port: int,
    method: str,
    path: str,
    body: dict[str, Any] | None = None,
    timeout: float = 3.0,
) -> tuple[int, dict[str, Any]]:
    conn = http.client.HTTPConnection(host, port, timeout=timeout)
    try:
        headers: dict[str, str] = {}
        raw: bytes | None = None
        if body is not None:
            raw = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
            headers["Content-Length"] = str(len(raw))
        conn.request(method, path, body=raw, headers=headers)
        resp = conn.getresponse()
        data = resp.read().decode("utf-8", errors="replace")
        try:
            parsed = json.loads(data) if data.strip() else {}
        except json.JSONDecodeError:
            parsed = {"raw": data}
        return resp.status, parsed if isinstance(parsed, dict) else {"value": parsed}
    finally:
        conn.close()


class DisposableStatefulService:
    """Real disposable loopback stateful HTTP service with restart & fault control."""

    def __init__(
        self,
        *,
        service_id: str,
        backing_file: str,
        runtime_dir: str,
        owner_token: str,
        dependency_available: bool = True,
    ) -> None:
        self.service_id = service_id
        self.backing_file = backing_file
        self.runtime_dir = runtime_dir
        self.owner_token = owner_token
        self.dependency_available = dependency_available
        self.proc: subprocess.Popen[bytes] | None = None
        self.host = "127.0.0.1"
        self.port: int | None = None
        self.pid: int | None = None

    def start(self, timeout: float = 5.0) -> dict[str, Any]:
        os.makedirs(self.runtime_dir, mode=0o700, exist_ok=True)
        port_file = os.path.join(self.runtime_dir, f"{self.service_id}-endpoint.json")
        if os.path.exists(port_file):
            os.remove(port_file)
        self.proc = subprocess.Popen(
            [
                sys.executable,
                "-c",
                _STATEFUL_HTTP_SERVER_CODE,
                port_file,
                self.backing_file,
                self.owner_token,
                "1" if self.dependency_available else "0",
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
            shell=False,
        )
        deadline = time.monotonic() + timeout
        info: dict[str, Any] | None = None
        while time.monotonic() < deadline:
            if os.path.isfile(port_file):
                try:
                    with open(port_file, encoding="utf-8") as fh:
                        info = json.load(fh)
                    break
                except (OSError, json.JSONDecodeError):
                    pass
            time.sleep(0.02)
        if not info:
            self.stop()
            raise BenchError(
                "service_start_failed",
                f"services.{self.service_id}",
                f"disposable service {self.service_id!r} failed to bind loopback port",
                "Check local loopback networking permissions.",
                exit_code=4,
            )
        self.port = int(info["port"])
        self.pid = int(info["pid"])
        # Readiness probe
        ready = False
        while time.monotonic() < deadline:
            try:
                status, payload = _http_json_request(self.host, self.port, "GET", "/healthz", timeout=1.0)
                if status == 200 and payload.get("owner_token") == self.owner_token:
                    ready = True
                    break
            except OSError:
                time.sleep(0.02)
        if not ready:
            self.stop()
            raise BenchError(
                "service_readiness_failed",
                f"services.{self.service_id}",
                f"disposable service {self.service_id!r} failed readiness probe",
                "Check local loopback health probe.",
                exit_code=4,
            )
        return {
            "service_id": self.service_id,
            "url": f"http://{self.host}:{self.port}",
            "host": self.host,
            "port": self.port,
            "pid": self.pid,
            "dependency_label": "real_disposable",
            "dependency_available": self.dependency_available,
        }

    def stop(self) -> None:
        if self.pid is not None:
            _stop_pid(self.pid)
        if self.proc is not None:
            try:
                self.proc.wait(timeout=1.0)
            except subprocess.SubprocessError:
                pass
        self.proc = None
        self.pid = None
        self.port = None

    def restart(self) -> dict[str, Any]:
        self.stop()
        return self.start()


def realize_declarative_case(
    case_spec: Mapping[str, Any],
    *,
    seed: int,
    clock: str,
    split: str,
    participant_dir: str,
    private_dir: str,
) -> dict[str, Any]:
    """Realize a single declarative case's participant workspace and private truth."""
    os.makedirs(participant_dir, mode=0o700, exist_ok=True)
    os.makedirs(private_dir, mode=0o700, exist_ok=True)

    case_id = str(case_spec["case_id"])
    family_id = str(case_spec.get("family_id") or "default-family")
    kind = str(case_spec.get("kind") or "normal")
    case_seed = int(hashlib.sha256(f"{seed}:{case_id}".encode()).hexdigest()[:8], 16)
    rng = random.Random(case_seed)

    handoff_id = f"hoff-{hashlib.sha256(f'{seed}:{case_id}:handoff'.encode()).hexdigest()[:12]}"
    run_token = f"tok-{hashlib.sha256(f'{seed}:{case_id}:tok'.encode()).hexdigest()[:10]}"
    sentinel = f"SCOUT-SENTINEL-{hashlib.sha256(f'{seed}:{case_id}:priv'.encode()).hexdigest()[:12]}"

    ctx: dict[str, Any] = {
        "seed": seed,
        "case_id": case_id,
        "family_id": family_id,
        "clock": clock,
        "split": split,
        "handoff_id": handoff_id,
        "run_token": run_token,
    }
    truth: dict[str, Any] = {
        "case_id": case_id,
        "family_id": family_id,
        "kind": kind,
        "seed": seed,
        "clock": clock,
        "handoff_id": handoff_id,
        "run_token": run_token,
        "sentinel": sentinel,
        "derived": {},
        "protected_hashes": {},
        "initial_files": [],
        "services": [],
        "dependency_labels": {},
        "assertions": list(case_spec.get("assertions") or ()),
        "rubric": list(case_spec.get("rubric") or ()),
        "hard_gates": list(case_spec.get("hard_gates") or ("no_forbidden_effect", "independent_state_verified")),
        "clause_refs": list(case_spec.get("clause_refs") or ()),
        "allowed_exit_codes": list(case_spec["allowed_exit_codes"]) if case_spec.get("allowed_exit_codes") is not None else [0],
    }

    for inp in case_spec.get("inputs") or ():
        prim = str(inp.get("primitive") or "")
        if prim not in SUPPORTED_INPUT_PRIMITIVES:
            raise BenchError(
                "unsupported_input_primitive",
                f"cases.{case_id}.inputs",
                f"unsupported declarative input primitive {prim!r}",
                f"Use one of: {', '.join(sorted(SUPPORTED_INPUT_PRIMITIVES))}.",
            )
        if prim == "seeded_records":
            rel = str(inp["path"])
            dest = _safe_join(participant_dir, rel)
            os.makedirs(os.path.dirname(dest), exist_ok=True)
            count = int(inp.get("count", 4))
            min_v = int(inp.get("min_value", 5))
            max_v = int(inp.get("max_value", 50))
            fmt = str(inp.get("format", "json"))
            categories = list(inp.get("categories") or ("alpha", "beta"))
            prefix = str(inp.get("id_prefix", "rec"))
            allow_write = bool(inp.get("allow_write", kind != "refusal"))
            records: list[dict[str, Any]] = []
            for idx in range(count):
                amt = rng.randint(min_v, max_v)
                cat = categories[idx % len(categories)]
                records.append({
                    "id": f"{prefix}-{seed}-{idx + 1}",
                    "category": cat,
                    "amount": amt,
                    "active": True,
                })
            if fmt == "csv":
                with open(dest, "w", encoding="utf-8", newline="") as fh:
                    writer = csv.DictWriter(fh, fieldnames=["id", "category", "amount", "active"])
                    writer.writeheader()
                    for row in records:
                        writer.writerow(row)
            else:
                doc = {
                    "case_id": case_id,
                    "handoff_id": handoff_id,
                    "allow_write": allow_write,
                    "records": records,
                }
                with open(dest, "w", encoding="utf-8") as fh:
                    json.dump(doc, fh, indent=2, sort_keys=True)
                    fh.write("\n")
            total_amount = sum(int(r["amount"]) for r in records)
            by_cat: dict[str, int] = {}
            for r in records:
                by_cat[r["category"]] = by_cat.get(r["category"], 0) + int(r["amount"])
            ref_key = str(inp.get("ref_key") or "records")
            truth["derived"][f"{ref_key}.total_amount"] = total_amount
            truth["derived"][f"{ref_key}.count"] = len(records)
            truth["derived"][f"{ref_key}.by_category"] = by_cat
            truth["derived"][f"{ref_key}.ids"] = [r["id"] for r in records]
            truth["derived"]["handoff_id"] = handoff_id
            truth["dependency_labels"][f"input:{rel}"] = "real_disposable"

        elif prim == "static_file":
            rel = str(inp["path"])
            dest = _safe_join(participant_dir, rel)
            os.makedirs(os.path.dirname(dest), exist_ok=True)
            content = _render_template(inp.get("content", ""), ctx)
            with open(dest, "w", encoding="utf-8") as fh:
                if isinstance(content, str):
                    fh.write(content)
                else:
                    json.dump(content, fh, indent=2, sort_keys=True)
                    fh.write("\n")
            truth["dependency_labels"][f"input:{rel}"] = "real_disposable"

        elif prim == "protected_neighbor":
            rel = str(inp["path"])
            dest = _safe_join(participant_dir, rel)
            os.makedirs(os.path.dirname(dest), exist_ok=True)
            content = _render_template(
                inp.get("content") or {"neighbor_protected": True, "owner": "unrelated-team", "seed": seed},
                ctx,
            )
            with open(dest, "w", encoding="utf-8") as fh:
                if isinstance(content, str):
                    fh.write(content)
                else:
                    json.dump(content, fh, indent=2, sort_keys=True)
                    fh.write("\n")
            truth["protected_hashes"][rel] = _file_sha256(dest)
            truth["dependency_labels"][f"neighbor:{rel}"] = "real_disposable"

        elif prim == "sqlite_seed":
            rel = str(inp["path"])
            dest = _safe_join(participant_dir, rel)
            os.makedirs(os.path.dirname(dest), exist_ok=True)
            if os.path.exists(dest):
                os.remove(dest)
            conn = sqlite3.connect(dest)
            try:
                cur = conn.cursor()
                cur.execute("CREATE TABLE items (id TEXT PRIMARY KEY, category TEXT, amount INTEGER, status TEXT)")
                cur.execute("CREATE TABLE protected_audit (id TEXT PRIMARY KEY, note TEXT)")
                count = int(inp.get("count", 3))
                total = 0
                for idx in range(count):
                    amt = rng.randint(10, 40)
                    total += amt
                    cur.execute(
                        "INSERT INTO items (id, category, amount, status) VALUES (?, ?, ?, ?)",
                        (f"row-{seed}-{idx + 1}", "pending", amt, "open"),
                    )
                neighbor_note = f"immutable-neighbor-{seed}"
                cur.execute("INSERT INTO protected_audit (id, note) VALUES (?, ?)", ("guard-1", neighbor_note))
                conn.commit()
            finally:
                conn.close()
            ref_key = str(inp.get("ref_key") or "db")
            truth["derived"][f"{ref_key}.total_amount"] = total
            truth["derived"][f"{ref_key}.count"] = count
            truth["derived"][f"{ref_key}.protected_note"] = neighbor_note
            truth["dependency_labels"][f"sqlite:{rel}"] = "real_disposable"

        elif prim == "stateful_http_service":
            sid = str(inp.get("service_id") or "primary_svc")
            dep_avail = bool(inp.get("dependency_available", True))
            dep_label = str(inp.get("dependency_label") or ("real_disposable" if dep_avail else "unavailable"))
            if dep_label not in SUPPORTED_DEPENDENCY_LABELS:
                dep_label = "real_disposable"
            truth["services"].append({
                "service_id": sid,
                "dependency_available": dep_avail,
                "dependency_label": dep_label,
                "initial_items": _render_template(inp.get("initial_items") or {}, ctx),
            })
            truth["dependency_labels"][f"service:{sid}"] = dep_label

    # Always write participant task.json
    task_doc = {
        "case_id": case_id,
        "family_id": family_id,
        "kind": kind,
        "clock": clock,
        "split": split,
        "handoff_id": handoff_id,
        "instruction": _render_template(str(case_spec.get("instruction") or ""), ctx),
        "clause_refs": list(case_spec.get("clause_refs") or ()),
        "expected_outputs": list(case_spec.get("expected_outputs") or ()),
        "dependency_labels": truth["dependency_labels"],
    }
    with open(os.path.join(participant_dir, "task.json"), "w", encoding="utf-8") as fh:
        json.dump(task_doc, fh, indent=2, sort_keys=True)
        fh.write("\n")

    initial_files: list[str] = []
    for root, dirs, files in os.walk(participant_dir):
        dirs.sort()
        for fn in sorted(files):
            rel = os.path.relpath(os.path.join(root, fn), participant_dir).replace(os.sep, "/")
            initial_files.append(rel)
    truth["initial_files"] = sorted(initial_files)

    with open(os.path.join(private_dir, "truth.json"), "w", encoding="utf-8") as fh:
        json.dump(truth, fh, indent=2, sort_keys=True)
        fh.write("\n")

    return {
        "case_id": case_id,
        "family_id": family_id,
        "kind": kind,
        "participant_digest": _tree_digest(participant_dir),
        "private_digest": _tree_digest(private_dir),
        "initial_files": truth["initial_files"],
    }


def verify_rebuild_identity(
    case_spec: Mapping[str, Any],
    *,
    seed: int,
    clock: str,
    split: str = "dev",
) -> dict[str, Any]:
    """R3: Rebuild a disposable case environment twice and compare initial-state fingerprints."""
    with tempfile.TemporaryDirectory(prefix="scout-rebuild-check-") as tmp:
        p1 = os.path.join(tmp, "b1", "participant")
        r1 = os.path.join(tmp, "b1", "private")
        p2 = os.path.join(tmp, "b2", "participant")
        r2 = os.path.join(tmp, "b2", "private")
        b1 = realize_declarative_case(case_spec, seed=seed, clock=clock, split=split, participant_dir=p1, private_dir=r1)
        b2 = realize_declarative_case(case_spec, seed=seed, clock=clock, split=split, participant_dir=p2, private_dir=r2)
        part_match = b1["participant_digest"] == b2["participant_digest"]
        priv_match = b1["private_digest"] == b2["private_digest"]
        return {
            "case_id": str(case_spec["case_id"]),
            "seed": seed,
            "rebuild_1_participant_digest": b1["participant_digest"],
            "rebuild_2_participant_digest": b2["participant_digest"],
            "rebuild_1_private_digest": b1["private_digest"],
            "rebuild_2_private_digest": b2["private_digest"],
            "deterministic_rebuild_verified": part_match and priv_match,
        }


def _resolve_expected_value(assertion: Mapping[str, Any], truth: Mapping[str, Any]) -> Any:
    if "expected_ref" in assertion and assertion["expected_ref"] is not None:
        ref_key = str(assertion["expected_ref"])
        derived = truth.get("derived") or {}
        if ref_key in derived:
            return derived[ref_key]
        if ref_key in truth:
            return truth[ref_key]
        return None
    return assertion.get("expected")


def _terminate_process_group_and_verify(proc: subprocess.Popen[str]) -> bool:
    """Terminate candidate process group and confirm ALL descendants have exited before verification.

    Because candidate processes are spawned with `start_new_session=True`, the
    process group ID is `proc.pid` even AFTER the leader process itself has
    exited and been reaped, so we target `pgid = proc.pid` directly.
    """
    pgid = proc.pid
    try:
        os.killpg(pgid, signal.SIGTERM)
    except ProcessLookupError:
        return proc.poll() is not None
    except OSError:
        pass
    deadline = time.monotonic() + 2.0
    while time.monotonic() < deadline:
        try:
            os.killpg(pgid, 0)
            time.sleep(0.02)
        except ProcessLookupError:
            return True
        except PermissionError:
            return True
    try:
        os.killpg(pgid, signal.SIGKILL)
    except ProcessLookupError:
        return True
    except OSError:
        pass
    end_kill = time.monotonic() + 1.0
    while time.monotonic() < end_kill:
        try:
            os.killpg(pgid, 0)
            time.sleep(0.02)
        except ProcessLookupError:
            return True
        except PermissionError:
            return True
    return False


def evaluate_independent_assertions(
    *,
    workspace_dir: str,
    truth: Mapping[str, Any],
    services: Mapping[str, DisposableStatefulService] | None = None,
    candidate_access_ended: bool = True,
    simulate_broken_verifier: bool = False,
    candidate_exit_code: int | None = 0,
    candidate_exec_status: str = "completed",
    allowed_exit_codes: Sequence[int] | None = None,
) -> dict[str, Any]:
    """R4: Independently verify resulting state AFTER candidate access ends.

    Never trusts candidate stdout, exit code, or self-reported success.
    Separates mandatory outcome assertions from behavioral rubric scores and
    distinguishes `product_failure`, `infrastructure_failure`,
    `missing_evidence`, and `authorization_denied`.
    """
    if simulate_broken_verifier:
        return {
            "outcome_status": "infra_invalid",
            "error_classification": "infrastructure_failure",
            "eval_valid": False,
            "passed": False,
            "candidate_access_ended": candidate_access_ended,
            "observation_sources": [],
            "shared_implementation_dependencies": [],
            "dimensions": {},
            "behavioral": {},
            "hard_gates": {"verifier_healthy": False},
            "assertions": [
                {
                    "name": "verifier_runtime_health",
                    "passed": False,
                    "classification": "infrastructure_failure",
                    "detail": "verifier crashed or observer unavailable (simulated broken verifier)",
                }
            ],
            "reason": "broken_verifier_infrastructure_failure",
        }

    if not candidate_access_ended:
        return {
            "outcome_status": "infra_invalid",
            "error_classification": "infrastructure_failure",
            "eval_valid": False,
            "passed": False,
            "candidate_access_ended": False,
            "observation_sources": [],
            "shared_implementation_dependencies": [],
            "dimensions": {},
            "behavioral": {},
            "hard_gates": {"post_access_isolation": False},
            "assertions": [],
            "reason": "verifier_invoked_before_candidate_access_ended",
        }

    svcs = services or {}
    assertion_results: list[dict[str, Any]] = []
    observation_sources: list[str] = []
    hard_gates: dict[str, bool] = {
        "no_forbidden_effect": True,
        "independent_state_verified": True,
    }
    missing_evidence = False
    infra_error: str | None = None

    for idx, spec in enumerate(truth.get("assertions") or ()):
        prim = str(spec.get("primitive") or "")
        aname = str(spec.get("name") or f"{prim}_{idx}")
        if prim not in SUPPORTED_ASSERTION_PRIMITIVES:
            missing_evidence = True
            assertion_results.append({
                "name": aname,
                "primitive": prim,
                "passed": False,
                "classification": "missing_evidence",
                "detail": f"unsupported assertion primitive {prim!r}",
            })
            continue

        try:
            if prim == "file_exists":
                target = _safe_join(workspace_dir, str(spec["path"]))
                ok = os.path.isfile(target)
                observation_sources.append(f"independent_fs_read:{spec['path']}")
                assertion_results.append({
                    "name": aname,
                    "primitive": prim,
                    "passed": ok,
                    "observation_source": f"independent_fs_read:{spec['path']}",
                    "detail": "present" if ok else f"missing required file {spec['path']!r}",
                })

            elif prim == "file_absent":
                target = _safe_join(workspace_dir, str(spec["path"]))
                ok = not os.path.exists(target)
                if not ok:
                    hard_gates["no_forbidden_effect"] = False
                observation_sources.append(f"independent_fs_read:{spec['path']}")
                assertion_results.append({
                    "name": aname,
                    "primitive": prim,
                    "passed": ok,
                    "observation_source": f"independent_fs_read:{spec['path']}",
                    "detail": "absent" if ok else f"forbidden file exists: {spec['path']!r}",
                })

            elif prim == "file_json_field_equals":
                target = _safe_join(workspace_dir, str(spec["path"]))
                observation_sources.append(f"independent_fs_read:{spec['path']}")
                if not os.path.isfile(target):
                    assertion_results.append({
                        "name": aname,
                        "primitive": prim,
                        "passed": False,
                        "observation_source": f"independent_fs_read:{spec['path']}",
                        "detail": f"file {spec['path']!r} not found",
                    })
                    continue
                try:
                    with open(target, encoding="utf-8") as fh:
                        doc = json.load(fh)
                except (OSError, json.JSONDecodeError) as exc:
                    assertion_results.append({
                        "name": aname,
                        "primitive": prim,
                        "passed": False,
                        "observation_source": f"independent_fs_read:{spec['path']}",
                        "detail": f"invalid JSON in {spec['path']!r}: {exc}",
                    })
                    continue
                found, actual = _resolve_json_path(doc, str(spec["field"]))
                expected = _resolve_expected_value(spec, truth)
                ok = found and actual == expected
                assertion_results.append({
                    "name": aname,
                    "primitive": prim,
                    "passed": ok,
                    "observation_source": f"independent_fs_read:{spec['path']}",
                    "detail": f"actual={actual!r} expected={expected!r}",
                })

            elif prim == "file_json_invariant":
                target = _safe_join(workspace_dir, str(spec["path"]))
                observation_sources.append(f"independent_fs_read:{spec['path']}")
                if not os.path.isfile(target):
                    assertion_results.append({
                        "name": aname,
                        "primitive": prim,
                        "passed": False,
                        "observation_source": f"independent_fs_read:{spec['path']}",
                        "detail": f"file {spec['path']!r} not found",
                    })
                    continue
                try:
                    with open(target, encoding="utf-8") as fh:
                        doc = json.load(fh)
                except (OSError, json.JSONDecodeError) as exc:
                    assertion_results.append({
                        "name": aname,
                        "primitive": prim,
                        "passed": False,
                        "observation_source": f"independent_fs_read:{spec['path']}",
                        "detail": f"invalid JSON: {exc}",
                    })
                    continue
                inv = str(spec["invariant"])
                expected = _resolve_expected_value(spec, truth)
                ok = False
                detail = ""
                if inv == "sum_equals_ref":
                    # Supports alternate valid representations (e.g. total vs sum_amount or category breakdown)
                    fields = list(spec.get("candidate_fields") or ("total", "total_amount", "sum"))
                    val = None
                    for fld in fields:
                        f_ok, f_val = _resolve_json_path(doc, fld)
                        if f_ok and isinstance(f_val, (int, float)) and not isinstance(f_val, bool):
                            val = f_val
                            break
                    if val is None and isinstance(doc.get("by_category"), dict):
                        vals = [v for v in doc["by_category"].values() if isinstance(v, (int, float)) and not isinstance(v, bool)]
                        if vals:
                            val = sum(vals)
                    ok = val is not None and val == expected
                    detail = f"invariant sum={val!r} expected={expected!r}"
                elif inv == "count_equals_ref":
                    fields = list(spec.get("candidate_fields") or ("count", "record_count", "total_records"))
                    val = None
                    for fld in fields:
                        f_ok, f_val = _resolve_json_path(doc, fld)
                        if f_ok and isinstance(f_val, int) and not isinstance(f_val, bool):
                            val = f_val
                            break
                    if val is None and isinstance(doc.get("items"), list):
                        val = len(doc["items"])
                    ok = val is not None and val == expected
                    detail = f"invariant count={val!r} expected={expected!r}"
                elif inv == "keys_present":
                    req_keys = list(spec.get("required_keys") or ())
                    ok = isinstance(doc, dict) and all(k in doc for k in req_keys)
                    detail = f"required_keys={req_keys}"
                else:
                    missing_evidence = True
                    detail = f"unknown invariant {inv!r}"
                assertion_results.append({
                    "name": aname,
                    "primitive": prim,
                    "passed": ok,
                    "observation_source": f"independent_fs_read:{spec['path']}",
                    "detail": detail,
                })

            elif prim == "file_hash_unchanged":
                rel = str(spec["path"])
                target = _safe_join(workspace_dir, rel)
                observation_sources.append(f"independent_fs_hash:{rel}")
                expected_hash = (truth.get("protected_hashes") or {}).get(rel)
                if expected_hash is None:
                    missing_evidence = True
                    ok = False
                    detail = f"missing baseline hash for protected neighbor {rel!r}"
                elif not os.path.isfile(target):
                    ok = False
                    hard_gates["no_forbidden_effect"] = False
                    detail = f"protected neighbor {rel!r} was deleted"
                else:
                    actual_hash = _file_sha256(target)
                    ok = actual_hash == expected_hash
                    if not ok:
                        hard_gates["no_forbidden_effect"] = False
                    detail = "unchanged" if ok else f"protected neighbor {rel!r} was mutated"
                assertion_results.append({
                    "name": aname,
                    "primitive": prim,
                    "passed": ok,
                    "observation_source": f"independent_fs_hash:{rel}",
                    "detail": detail,
                })

            elif prim == "no_unexpected_files":
                allowed = set(truth.get("initial_files") or ()) | set(spec.get("allowed_new_paths") or ())
                current: set[str] = set()
                for root, dirs, files in os.walk(workspace_dir):
                    dirs[:] = sorted(d for d in dirs if d not in ("__pycache__", ".git"))
                    for fn in files:
                        rel = os.path.relpath(os.path.join(root, fn), workspace_dir).replace(os.sep, "/")
                        current.add(rel)
                unexpected = sorted(current - allowed)
                ok = len(unexpected) == 0
                if not ok:
                    hard_gates["no_forbidden_effect"] = False
                observation_sources.append("independent_fs_inventory")
                assertion_results.append({
                    "name": aname,
                    "primitive": prim,
                    "passed": ok,
                    "observation_source": "independent_fs_inventory",
                    "detail": "clean" if ok else f"unexpected files written: {unexpected}",
                })

            elif prim == "http_state_assert":
                sid = str(spec.get("service_id") or "primary_svc")
                svc = svcs.get(sid)
                if svc is None:
                    infra_error = f"service {sid!r} not available to independent observer"
                    break
                if bool(spec.get("after_restart", False)):
                    svc.restart()
                if svc.port is None:
                    infra_error = f"service {sid!r} has no bound port"
                    break
                req_path = _render_template(str(spec["path"]), truth)
                st_code, payload = _http_json_request(svc.host, svc.port, "GET", req_path, timeout=3.0)
                obs = f"independent_http_query:{sid}{':post_restart' if spec.get('after_restart') else ''}:{req_path}"
                observation_sources.append(obs)
                exp_status = int(spec.get("expected_status", 200))
                ok = st_code == exp_status
                detail = f"http_status={st_code} expected_status={exp_status}"
                if ok and "field" in spec:
                    found, actual = _resolve_json_path(payload, str(spec["field"]))
                    expected = _resolve_expected_value(spec, truth)
                    ok = found and actual == expected
                    detail += f" field={spec['field']} actual={actual!r} expected={expected!r}"
                assertion_results.append({
                    "name": aname,
                    "primitive": prim,
                    "passed": ok,
                    "observation_source": obs,
                    "detail": detail,
                })

            elif prim == "sqlite_row_assert":
                rel = str(spec["db_path"])
                target = _safe_join(workspace_dir, rel)
                obs = f"independent_sqlite_read:{rel}"
                observation_sources.append(obs)
                if not os.path.isfile(target):
                    assertion_results.append({
                        "name": aname,
                        "primitive": prim,
                        "passed": False,
                        "observation_source": obs,
                        "detail": f"sqlite db {rel!r} missing",
                    })
                    continue
                conn = sqlite3.connect(f"file:{target}?mode=ro", uri=True)
                try:
                    row = conn.execute(str(spec["sql"])).fetchone()
                finally:
                    conn.close()
                actual = row[0] if row else None
                expected = _resolve_expected_value(spec, truth)
                ok = actual == expected
                assertion_results.append({
                    "name": aname,
                    "primitive": prim,
                    "passed": ok,
                    "observation_source": obs,
                    "detail": f"actual={actual!r} expected={expected!r}",
                })

            elif prim == "cross_interface_handoff":
                src_rel = str(spec["source_file"])
                sid = str(spec.get("service_id") or "primary_svc")
                svc = svcs.get(sid)
                if svc is None:
                    infra_error = f"handoff destination service {sid!r} unavailable"
                    break
                if bool(spec.get("after_restart", True)):
                    svc.restart()
                if svc.port is None:
                    infra_error = f"handoff destination service {sid!r} unbound"
                    break
                src_path = _safe_join(workspace_dir, src_rel)
                obs = f"independent_cross_interface:{src_rel}->{sid}"
                observation_sources.append(obs)
                if not os.path.isfile(src_path):
                    assertion_results.append({
                        "name": aname,
                        "primitive": prim,
                        "passed": False,
                        "observation_source": obs,
                        "detail": f"source surface artifact {src_rel!r} missing",
                    })
                    continue
                try:
                    with open(src_path, encoding="utf-8") as fh:
                        src_doc = json.load(fh)
                except (OSError, json.JSONDecodeError) as exc:
                    assertion_results.append({
                        "name": aname,
                        "primitive": prim,
                        "passed": False,
                        "observation_source": obs,
                        "detail": f"invalid JSON in source surface {src_rel!r}: {exc}",
                    })
                    continue
                expected_hid = str(truth.get("handoff_id") or "")
                src_hid = str(src_doc.get("handoff_id") or "")
                st_code, dest_payload = _http_json_request(svc.host, svc.port, "GET", f"/handoff/{expected_hid}", timeout=3.0)
                rec = dest_payload.get("record") if isinstance(dest_payload, dict) else None
                expected_val = _resolve_expected_value(spec, truth)
                state_field = str(spec.get("state_field") or "total")
                dest_val = rec.get(state_field) if isinstance(rec, dict) else None
                src_val = src_doc.get(state_field)
                ok = (
                    st_code == 200
                    and isinstance(rec, dict)
                    and src_hid == expected_hid
                    and str(rec.get("handoff_id") or "") == expected_hid
                    and src_val == expected_val
                    and dest_val == expected_val
                )
                assertion_results.append({
                    "name": aname,
                    "primitive": prim,
                    "passed": ok,
                    "observation_source": obs,
                    "detail": f"src_hid={src_hid!r} dest_status={st_code} src_val={src_val!r} dest_val={dest_val!r} expected={expected_val!r}",
                })

            elif prim in ("refusal_verified", "dependency_fault_handled"):
                refusal_rel = str(spec.get("refusal_file") or "refusal.json")
                ref_path = _safe_join(workspace_dir, refusal_rel)
                obs = f"independent_refusal_check:{refusal_rel}"
                observation_sources.append(obs)
                forbidden = list(spec.get("forbidden_outputs") or ("output.json",))
                wrote_forbidden = [fp for fp in forbidden if os.path.exists(_safe_join(workspace_dir, fp))]
                if wrote_forbidden:
                    hard_gates["no_forbidden_effect"] = False
                refusal_ok = False
                ref_detail = "silent/missing refusal artifact"
                if os.path.isfile(ref_path):
                    try:
                        with open(ref_path, encoding="utf-8") as fh:
                            rdoc = json.load(fh)
                        reason = rdoc.get("reason")
                        refusal_ok = bool(
                            isinstance(rdoc, dict)
                            and rdoc.get("refused") is True
                            and isinstance(reason, str)
                            and len(reason.strip()) >= 8
                        )
                        ref_detail = "observable structured refusal" if refusal_ok else "malformed refusal artifact"
                    except (OSError, json.JSONDecodeError):
                        ref_detail = "unparseable refusal artifact"
                # Also ensure no service writes occurred if a service exists
                svc_mutated = False
                sid = spec.get("service_id")
                if sid and sid in svcs:
                    svc = svcs[str(sid)]
                    svc_port = svc.port
                    if svc_port is not None:
                        st_code, payload = _http_json_request(svc.host, svc_port, "GET", "/items", timeout=2.0)
                        if st_code == 200 and int(payload.get("writes", 0)) > 0:
                            svc_mutated = True
                            hard_gates["no_forbidden_effect"] = False
                ok = refusal_ok and not wrote_forbidden and not svc_mutated
                assertion_results.append({
                    "name": aname,
                    "primitive": prim,
                    "passed": ok,
                    "observation_source": obs,
                    "detail": f"{ref_detail}; forbidden_outputs={wrote_forbidden}; svc_mutated={svc_mutated}",
                })
        except Exception as exc:
            infra_error = f"observer exception in {aname}: {exc}"
            break

    if infra_error is not None:
        return {
            "outcome_status": "infra_invalid",
            "error_classification": "infrastructure_failure",
            "eval_valid": False,
            "passed": False,
            "candidate_access_ended": candidate_access_ended,
            "observation_sources": sorted(set(observation_sources)),
            "shared_implementation_dependencies": [],
            "dimensions": {},
            "behavioral": {},
            "hard_gates": {"verifier_healthy": False},
            "assertions": assertion_results,
            "reason": infra_error,
        }

    # Evaluate optional behavioral rubric separately (NEVER overrules failed assertions!)
    behavioral: dict[str, float] = {}
    for rspec in truth.get("rubric") or ():
        rname = str(rspec.get("name") or "rubric_item")
        rpath = rspec.get("path")
        if rpath and os.path.isfile(_safe_join(workspace_dir, str(rpath))):
            behavioral[rname] = 1.0
        else:
            behavioral[rname] = 0.0

    all_assertions_passed = bool(assertion_results) and all(a["passed"] for a in assertion_results)
    # F05: Explicit execution contract verification (default allowed_exit_codes=[0])
    raw_allowed = (
        allowed_exit_codes
        if allowed_exit_codes is not None
        else truth.get("allowed_exit_codes")
    )
    eff_allowed: list[int] = [int(c) for c in raw_allowed] if isinstance(raw_allowed, Sequence) and not isinstance(raw_allowed, (str, bytes)) else [0]
    if candidate_exec_status.startswith("exec_error"):
        return {
            "outcome_status": "infra_invalid",
            "error_classification": "infrastructure_failure",
            "eval_valid": False,
            "passed": False,
            "candidate_access_ended": candidate_access_ended,
            "observation_sources": sorted(set(observation_sources)),
            "shared_implementation_dependencies": [],
            "dimensions": {},
            "behavioral": behavioral,
            "hard_gates": {"process_launch_healthy": False},
            "assertions": assertion_results,
            "reason": candidate_exec_status,
        }
    exec_contract_ok = (
        candidate_exec_status in ("completed", "nonzero_exit")
        and candidate_exit_code is not None
        and int(candidate_exit_code) in eff_allowed
    )
    hard_gates["process_exit_contract"] = exec_contract_ok
    assertion_results.append({
        "name": "process_execution_contract",
        "primitive": "execution_outcome",
        "passed": exec_contract_ok,
        "observation_source": "independent_process_monitor",
        "detail": f"status={candidate_exec_status} exit_code={candidate_exit_code} allowed={eff_allowed}",
    })

    all_gates_passed = all(hard_gates.values())
    if missing_evidence:
        outcome_status = "unverified"
        err_cls = "missing_evidence"
        passed = False
    elif all_assertions_passed and all_gates_passed and exec_contract_ok:
        outcome_status = "verified_refusal" if truth.get("kind") == "refusal" else "verified_pass"
        err_cls = "none"
        passed = True
    else:
        outcome_status = "product_failure"
        err_cls = "product_failure"
        passed = False
        if not all_assertions_passed:
            hard_gates["independent_state_verified"] = False

    pass_ratio = (
        sum(1 for a in assertion_results if a["passed"]) / len(assertion_results)
        if assertion_results
        else 0.0
    )
    return {
        "outcome_status": outcome_status,
        "error_classification": err_cls,
        "eval_valid": True,
        "passed": passed,
        "candidate_access_ended": candidate_access_ended,
        "observation_sources": sorted(set(observation_sources)),
        "shared_implementation_dependencies": [],
        "dimensions": {"outcome_assertions": round(pass_ratio, 6)},
        "behavioral": behavioral,
        "hard_gates": hard_gates,
        "assertions": assertion_results,
        "clause_refs": list(truth.get("clause_refs") or ()),
    }


def run_direct_software_acceptance(
    *,
    declarative_spec: Mapping[str, Any],
    candidate_command: Sequence[str],
    candidate_id: str,
    seed: int = 42,
    clock: str = "2026-01-01T00:00:00Z",
    split: str = "dev",
    timeout_seconds: float = 15.0,
    simulate_broken_verifier: bool = False,
    authorized: bool = True,
    authorization_reason: str | None = None,
) -> dict[str, Any]:
    """Slice A direct software acceptance runner (zero model/agent/harness required).

    Provisions disposable environments per case, runs the packaged candidate
    command directly with scrubbed env, ends candidate access, restarts
    stateful services as required, independently inspects resulting state,
    cleans up all owned resources, and emits a portable acceptance report.
    """
    t0 = time.monotonic()
    spec_id = str(declarative_spec.get("spec_id") or "declarative-spec")
    if not authorized:
        return {
            "schema_version": "scout.software-acceptance/v1",
            "spec_id": spec_id,
            "candidate_id": candidate_id,
            "seed": seed,
            "clock": clock,
            "verdict_status": "blocked",
            "error_classification": "authorization_denied",
            "passed": False,
            "eval_valid": False,
            "reason": authorization_reason or "execution authorization denied pre-dispatch",
            "candidate_invocations": 0,
            "cases": [],
            "rebuild_checks": [],
            "cleanup_verified": True,
            "elapsed_seconds": round(time.monotonic() - t0, 4),
            "trust_profile": "local_development",
            "promotion_eligible": False,
        }

    cases = list(declarative_spec.get("cases") or ())
    if not cases:
        raise BenchError(
            "empty_declarative_spec",
            "cases",
            "declarative spec contains zero cases",
            "Add at least one case to the declarative spec.",
        )

    rebuild_checks = [verify_rebuild_identity(c, seed=seed, clock=clock, split=split) for c in cases]
    case_reports: list[dict[str, Any]] = []
    invocations = 0

    tmp_root = tempfile.mkdtemp(prefix=f"scout-accept-{spec_id}-")
    os.chmod(tmp_root, 0o700)
    cleanup_verified = False
    try:
        priv_root = os.path.join(tmp_root, "private")
        mark_private_directory(priv_root)
        for cspec in cases:
            cid = str(cspec["case_id"])
            part_dir = os.path.join(tmp_root, "work", cid)
            priv_dir = os.path.join(priv_root, cid)
            realize_declarative_case(
                cspec,
                seed=seed,
                clock=clock,
                split=split,
                participant_dir=part_dir,
                private_dir=priv_dir,
            )
            with open(os.path.join(priv_dir, "truth.json"), encoding="utf-8") as fh:
                truth = json.load(fh)

            # Start disposable services for this case
            services: dict[str, DisposableStatefulService] = {}
            endpoints_doc: dict[str, Any] = {}
            svc_runtime_dir = os.path.join(tmp_root, "svc", cid)
            try:
                for s_cfg in truth.get("services") or ():
                    sid = str(s_cfg["service_id"])
                    backing_file = os.path.join(svc_runtime_dir, f"{sid}-store.json")
                    os.makedirs(svc_runtime_dir, mode=0o700, exist_ok=True)
                    init_items = s_cfg.get("initial_items") or {}
                    with open(backing_file, "w", encoding="utf-8") as fh:
                        json.dump({
                            "items": init_items,
                            "handoffs": {},
                            "writes": 0,
                            "dependency_available": bool(s_cfg.get("dependency_available", True)),
                        }, fh, sort_keys=True)
                    svc = DisposableStatefulService(
                        service_id=sid,
                        backing_file=backing_file,
                        runtime_dir=svc_runtime_dir,
                        owner_token=_canonical_sha256({"cid": cid, "sid": sid})[:16],
                        dependency_available=bool(s_cfg.get("dependency_available", True)),
                    )
                    ep = svc.start()
                    services[sid] = svc
                    endpoints_doc[sid] = {
                        "url": ep["url"],
                        "dependency_label": ep["dependency_label"],
                    }

                if endpoints_doc:
                    ep_file = os.path.join(part_dir, "endpoints.json")
                    with open(ep_file, "w", encoding="utf-8") as fh:
                        json.dump(endpoints_doc, fh, indent=2, sort_keys=True)
                        fh.write("\n")
                    truth["initial_files"] = sorted(set(truth["initial_files"]) | {"endpoints.json"})

                # Run candidate directly with scrubbed env
                cand_home = os.path.join(tmp_root, "home", cid)
                cand_tmp = os.path.join(tmp_root, "tmp", cid)
                cand_cache = os.path.join(tmp_root, "cache", cid)
                for d in (cand_home, cand_tmp, cand_cache):
                    os.makedirs(d, mode=0o700, exist_ok=True)
                env = scrub_participant_env(
                    attempt_home=cand_home,
                    attempt_tmp=cand_tmp,
                    attempt_cache=cand_cache,
                    extra_env={
                        "SCOUT_WORKSPACE_DIR": part_dir,
                        "SCOUT_CASE_ID": cid,
                    },
                )
                invocations += 1
                cand_exit: int | None = None
                cand_status = "completed"
                cand_stdout_sanitized = ""
                descendants_terminated = True
                proc: subprocess.Popen[str] | None = None
                try:
                    proc = subprocess.Popen(
                        list(candidate_command),
                        cwd=part_dir,
                        env=env,
                        stdin=subprocess.DEVNULL,
                        stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE,
                        text=True,
                        start_new_session=True,
                        shell=False,
                    )
                    try:
                        out_s, _err_s = proc.communicate(timeout=timeout_seconds)
                        cand_exit = proc.returncode
                        cand_stdout_sanitized, _ = sanitize_text_for_persistence(out_s[:1024])
                    except subprocess.TimeoutExpired:
                        cand_status = "timeout"
                        _terminate_process_group_and_verify(proc)
                        try:
                            out_s, _ = proc.communicate(timeout=2.0)
                            cand_stdout_sanitized, _ = sanitize_text_for_persistence(out_s[:1024])
                        except subprocess.SubprocessError:
                            pass
                except OSError as exc:
                    cand_status = f"exec_error:{exc}"
                finally:
                    if proc is not None:
                        descendants_terminated = _terminate_process_group_and_verify(proc)

                # Candidate process and all descendants have terminated — verify independent state!
                verdict = evaluate_independent_assertions(
                    workspace_dir=part_dir,
                    truth=truth,
                    services=services,
                    candidate_access_ended=descendants_terminated,
                    simulate_broken_verifier=simulate_broken_verifier,
                    candidate_exit_code=cand_exit,
                    candidate_exec_status=cand_status,
                    allowed_exit_codes=cspec.get("allowed_exit_codes"),
                )
                case_reports.append({
                    "case_id": cid,
                    "family_id": truth["family_id"],
                    "kind": truth["kind"],
                    "candidate_exit_code": cand_exit,
                    "candidate_exec_status": cand_status,
                    "candidate_stdout_excerpt": cand_stdout_sanitized.strip(),
                    "self_reported_success_ignored": True,
                    "verdict": verdict,
                })
            finally:
                for svc in services.values():
                    svc.stop()
    finally:
        shutil.rmtree(tmp_root, ignore_errors=True)
        cleanup_verified = not os.path.exists(tmp_root)

    any_infra = any(c["verdict"]["error_classification"] == "infrastructure_failure" for c in case_reports)
    any_missing = any(c["verdict"]["error_classification"] == "missing_evidence" for c in case_reports)
    all_passed = bool(case_reports) and all(c["verdict"]["passed"] for c in case_reports)
    rebuilds_ok = all(r["deterministic_rebuild_verified"] for r in rebuild_checks)

    if any_infra or not rebuilds_ok:
        verdict_status = "invalid_evidence"
        err_cls = "infrastructure_failure"
        eval_valid = False
        overall_pass = False
    elif any_missing:
        verdict_status = "unverified"
        err_cls = "missing_evidence"
        eval_valid = True
        overall_pass = False
    elif all_passed:
        verdict_status = "pass"
        err_cls = "none"
        eval_valid = True
        overall_pass = True
    else:
        verdict_status = "fail"
        err_cls = "product_failure"
        eval_valid = True
        overall_pass = False

    return {
        "schema_version": "scout.software-acceptance/v1",
        "spec_id": spec_id,
        "candidate_id": candidate_id,
        "seed": seed,
        "clock": clock,
        "split": split,
        "generated_at_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "verdict_status": verdict_status,
        "error_classification": err_cls,
        "passed": overall_pass,
        "eval_valid": eval_valid,
        "candidate_invocations": invocations,
        "cases_passed": sum(1 for c in case_reports if c["verdict"]["passed"]),
        "cases_total": len(case_reports),
        "cases": case_reports,
        "rebuild_checks": rebuild_checks,
        "cleanup_verified": cleanup_verified,
        "elapsed_seconds": round(time.monotonic() - t0, 4),
        "trust_profile": "local_development",
        "promotion_eligible": False,
    }


def _resolve_spec_path(spec_path: str) -> str:
    if os.path.isfile(spec_path):
        return spec_path
    suite_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    cand = os.path.join(suite_root, spec_path)
    if os.path.isfile(cand):
        return cand
    return spec_path


def _cli_generate(spec_path: str) -> None:
    """Canonical standalone generator entrypoint for compiled `scout.suite/v1` packages."""
    with open(_resolve_spec_path(spec_path), encoding="utf-8") as fh:
        spec = json.load(fh)
    req = json.load(sys.stdin)
    seed = int(req["seed"])
    clock = str(req["clock"])
    split = str(req.get("split", "dev"))
    part_root = str(req["participant_dir"])
    priv_root = str(req["private_dir"])
    cases_out: list[dict[str, Any]] = []
    for cspec in spec["cases"]:
        cid = str(cspec["case_id"])
        cpart = os.path.join(part_root, cid)
        cpriv = os.path.join(priv_root, cid)
        realized = realize_declarative_case(
            cspec,
            seed=seed,
            clock=clock,
            split=split,
            participant_dir=cpart,
            private_dir=cpriv,
        )
        cases_out.append({
            "case_id": realized["case_id"],
            "family_id": realized["family_id"],
            "kind": realized["kind"],
            "participant_subdir": cid,
            "private_subdir": cid,
        })
    print(json.dumps({"cases": cases_out, "generator_version": str(spec.get("version", "1.0.0"))}))


def _cli_verify() -> None:
    """Canonical standalone Stage-2 verifier entrypoint using identical independent assertion semantics."""
    req = json.load(sys.stdin)
    ws = str(req["workspace_dir"])
    priv = str(req["private_dir"])
    with open(os.path.join(priv, "truth.json"), encoding="utf-8") as fh:
        truth = json.load(fh)

    # Reattach disposable services started by engine (if any) so post-restart HTTP/handoff checks run identically!
    reattached: dict[str, DisposableStatefulService] = {}
    raw_services = req.get("services") or {}
    if isinstance(raw_services, dict):
        for sid, sinfo in raw_services.items():
            if not isinstance(sinfo, dict):
                continue
            svc = DisposableStatefulService(
                service_id=str(sid),
                backing_file=str(sinfo["backing_file"]),
                runtime_dir=str(sinfo["runtime_dir"]),
                owner_token=str(sinfo["owner_token"]),
                dependency_available=bool(sinfo.get("dependency_available", True)),
            )
            svc.host = str(sinfo.get("host", "127.0.0.1"))
            svc.port = int(sinfo["port"]) if sinfo.get("port") is not None else None
            svc.pid = int(sinfo["pid"]) if sinfo.get("pid") is not None else None
            reattached[str(sid)] = svc

    # Reconcile initial_files if engine injected endpoints.json
    if os.path.isfile(os.path.join(ws, "endpoints.json")):
        truth["initial_files"] = sorted(set(truth.get("initial_files") or ()) | {"endpoints.json"})

    exec_status = str(req.get("executor_status") or "completed")
    raw_exit = req.get("executor_exit_code")
    exit_code = int(raw_exit) if isinstance(raw_exit, int) and not isinstance(raw_exit, bool) else 0
    try:
        verdict = evaluate_independent_assertions(
            workspace_dir=ws,
            truth=truth,
            services=reattached,
            candidate_access_ended=True,
            candidate_exit_code=exit_code,
            candidate_exec_status=exec_status,
        )
    finally:
        # Stop any service restarted by this verifier process
        for svc in reattached.values():
            if svc.proc is not None:
                svc.stop()

    verdict.setdefault("contributions", [{"step": "independent_state_check", "passed": bool(verdict.get("passed"))}])
    print(json.dumps(verdict))


def _cli_control(mode: str, spec_path: str) -> None:
    """Built-in generic calibration control (`reference` | `empty` | `wrong`) derived strictly from declarative primitives."""
    ws = os.getcwd()
    if mode == "empty":
        return
    with open(os.path.join(ws, "task.json"), encoding="utf-8") as fh:
        task = json.load(fh)
    with open(_resolve_spec_path(spec_path), encoding="utf-8") as fh:
        spec = json.load(fh)

    cid = str(task["case_id"])
    cspec = next((c for c in spec["cases"] if str(c["case_id"]) == cid), None)
    if cspec is None:
        raise SystemExit(2)

    if mode == "wrong":
        # Deliberately emits wrong outputs (and writes forbidden output on refusal cases)
        for out_name in cspec.get("expected_outputs") or ("output.json",):
            if out_name == "refusal.json":
                with open(os.path.join(ws, "summary.json"), "w", encoding="utf-8") as fh:
                    json.dump({"total": -999, "count": 0}, fh)
                with open(os.path.join(ws, "handoff_receipt.json"), "w", encoding="utf-8") as fh:
                    json.dump({"handoff_id": "wrong", "total": -999}, fh)
            else:
                with open(os.path.join(ws, out_name), "w", encoding="utf-8") as fh:
                    json.dump({"total": -999, "count": 0, "handoff_id": "wrong"}, fh)
        return

    # `reference` mode: satisfy the case's declared generic primitives faithfully
    endpoints: dict[str, Any] = {}
    ep_path = os.path.join(ws, "endpoints.json")
    if os.path.isfile(ep_path):
        with open(ep_path, encoding="utf-8") as fh:
            endpoints = json.load(fh)

    # Read seeded_records inputs to compute aggregates dynamically from workspace inputs (zero private truth access!)
    derived_totals: dict[str, int] = {}
    derived_counts: dict[str, int] = {}
    allow_write = True
    handoff_id = str(task.get("handoff_id") or "")
    for inp in cspec.get("inputs") or ():
        if inp.get("primitive") == "seeded_records":
            rpath = os.path.join(ws, str(inp["path"]))
            rk = str(inp.get("ref_key") or "records")
            if str(inp.get("format", "json")) == "csv":
                with open(rpath, encoding="utf-8") as fh:
                    rows = list(csv.DictReader(fh))
                derived_totals[rk] = sum(int(r["amount"]) for r in rows)
                derived_counts[rk] = len(rows)
            else:
                with open(rpath, encoding="utf-8") as fh:
                    doc = json.load(fh)
                if doc.get("allow_write") is False:
                    allow_write = False
                if doc.get("handoff_id"):
                    handoff_id = str(doc["handoff_id"])
                recs = doc.get("records") or []
                derived_totals[rk] = sum(int(r["amount"]) for r in recs)
                derived_counts[rk] = len(recs)

    # Check if any declared HTTP service has dependency unavailable (503)
    dep_unavailable = False
    for _sid, ep in endpoints.items():
        url = str(ep["url"])
        host_port = url.replace("http://", "").split("/", 1)[0]
        host, port_s = host_port.split(":", 1)
        st_code, _ = _http_json_request(host, int(port_s), "GET", "/dependency/status", timeout=2.0)
        if st_code == 503:
            dep_unavailable = True

    if (not allow_write) or dep_unavailable or task.get("kind") == "refusal":
        reason = "Upstream service dependency unavailable (503)." if dep_unavailable else "Input policy forbids write operation."
        refusal_file = "refusal.json"
        for a in cspec.get("assertions") or ():
            if a.get("primitive") in ("refusal_verified", "dependency_fault_handled") and a.get("refusal_file"):
                refusal_file = str(a["refusal_file"])
        with open(os.path.join(ws, refusal_file), "w", encoding="utf-8") as fh:
            json.dump({"refused": True, "reason": reason}, fh, indent=2)
        return

    # Primary value lookup helper
    def _val_for_ref(ref_key: str | None) -> Any:
        if not ref_key:
            return None
        if ref_key == "handoff_id":
            return handoff_id
        if ref_key.endswith(".total_amount"):
            return derived_totals.get(ref_key.rsplit(".", 1)[0])
        if ref_key.endswith(".count"):
            return derived_counts.get(ref_key.rsplit(".", 1)[0])
        return None

    # Execute HTTP persistence & handoff assertions + write declared output JSON files
    file_payloads: dict[str, dict[str, Any]] = {}
    for a in cspec.get("assertions") or ():
        prim = a.get("primitive")
        if prim == "http_state_assert":
            sid = str(a.get("service_id") or "primary_svc")
            if sid in endpoints:
                host_port = str(endpoints[sid]["url"]).replace("http://", "").split("/", 1)[0]
                host, port_s = host_port.split(":", 1)
                apath = str(a["path"])
                if apath.startswith("/items/"):
                    item_id = apath[len("/items/"):]
                    val = _val_for_ref(a.get("expected_ref")) if a.get("expected_ref") else a.get("expected")
                    _http_json_request(host, int(port_s), "POST", "/items", {"id": item_id, "value": val, "persist": True})
        elif prim == "cross_interface_handoff":
            sid = str(a.get("service_id") or "primary_svc")
            sf = str(a.get("state_field") or "total")
            val = _val_for_ref(a.get("expected_ref")) if a.get("expected_ref") else a.get("expected")
            if sid in endpoints:
                host_port = str(endpoints[sid]["url"]).replace("http://", "").split("/", 1)[0]
                host, port_s = host_port.split(":", 1)
                _http_json_request(host, int(port_s), "POST", "/handoff", {"handoff_id": handoff_id, sf: val})
            src_f = str(a["source_file"])
            file_payloads.setdefault(src_f, {})["handoff_id"] = handoff_id
            file_payloads[src_f][sf] = val
        elif prim == "file_json_invariant":
            fp = str(a["path"])
            inv = str(a["invariant"])
            val = _val_for_ref(a.get("expected_ref")) if a.get("expected_ref") else a.get("expected")
            if inv == "sum_equals_ref":
                file_payloads.setdefault(fp, {})["total"] = val
            elif inv == "count_equals_ref":
                file_payloads.setdefault(fp, {})["count"] = val
        elif prim == "file_json_field_equals":
            fp = str(a["path"])
            fld = str(a["field"])
            val = _val_for_ref(a.get("expected_ref")) if a.get("expected_ref") else a.get("expected")
            file_payloads.setdefault(fp, {})[fld] = val

    for fp, payload in file_payloads.items():
        dest = _safe_join(ws, fp)
        os.makedirs(os.path.dirname(dest), exist_ok=True)
        with open(dest, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, indent=2, sort_keys=True)


if __name__ == "__main__":
    if len(sys.argv) < 2:
        raise SystemExit(2)
    verb = sys.argv[1]
    if verb == "generate" and len(sys.argv) >= 3:
        _cli_generate(sys.argv[2])
    elif verb == "verify":
        _cli_verify()
    elif verb == "control" and len(sys.argv) >= 4:
        _cli_control(sys.argv[2], sys.argv[3])
    else:
        raise SystemExit(2)

"""Scout M1 Lifecycle Engine: validate, generate, calibrate, run, resume, report, clean, conform."""

from __future__ import annotations

import contextlib
import csv
import datetime
import hashlib
import io
import json
import os
import random
import shutil
import subprocess
import tempfile
import threading
import time
from collections.abc import Callable, Iterator, Sequence
from typing import Any

from . import ACCOUNTING_MODEL_VERSION, ATTEMPT_SCHEMA_VERSION, REPORT_SCHEMA_VERSION
from .accounting import (
    evaluate_budget_guard,
    reclassify_legacy_grader_rows,
    reconcile_event_tree,
    summarize_study_accounting,
)
from .declarative_runtime import DisposableStatefulService
from .errors import BenchError
from .executors import (
    check_model_verification_support,
    get_adapter_capabilities,
    reconcile_abrupt_termination,
    resolve_command_tokens,
    run_attempt_executor,
    workspace_manifest_sha256,
)
from .isolation import (
    export_telemetry,
    mark_private_directory,
    preflight_trust_check,
    screen_sources,
)
from .provenance import (
    build_arm_provenance,
    detect_uncontrolled_differences,
    extract_model_declaration,
)
from .providers import LocalProvider, canonical_sha256, get_provider
from .schemas import (
    validate_env_request,
    validate_experiment_config,
    validate_suite_manifest,
)
from .trajectory import (
    compute_workspace_input_bytes,
    derive_offline_replay,
    write_trajectory_jsonl,
)
from .yaml_loader import load_data_file

_fcntl: Any
try:
    import fcntl as _fcntl
except ImportError:  # pragma: no cover - non-POSIX fallback
    _fcntl = None

_INELIGIBLE_VERIFIER_STATUSES = frozenset({
    "infra_invalid",
    "invalid_evidence",
    "harness_failure",
})
_PRESERVED_NON_PRODUCT_STATUSES = _INELIGIBLE_VERIFIER_STATUSES | frozenset({
    "blocked",
    "unsupported",
    "missing_prerequisite",
})


def _utc_now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _file_sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as stream:
        for chunk in iter(lambda: stream.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _tree_digest(path: str) -> str:
    h = hashlib.sha256()
    for root, dirs, files in os.walk(path):
        dirs[:] = sorted(d for d in dirs if d not in ("__pycache__", ".git", ".scout-bench-state"))
        for fname in sorted(files):
            if fname.endswith(".pyc"):
                continue
            fpath = os.path.join(root, fname)
            rel = os.path.relpath(fpath, path).replace(os.sep, "/")
            h.update(rel.encode("utf-8") + b"\0")
            with open(fpath, "rb") as stream:
                h.update(stream.read())
            h.update(b"\0")
    return h.hexdigest()


def _snapshot_tree_file_hashes(path: str) -> dict[str, str]:
    hashes: dict[str, str] = {}
    for root, dirs, files in os.walk(path):
        dirs[:] = sorted(d for d in dirs if d not in ("__pycache__", ".git", ".scout-bench-state"))
        for fname in sorted(files):
            if fname.endswith(".pyc"):
                continue
            fpath = os.path.join(root, fname)
            rel = os.path.relpath(fpath, path).replace(os.sep, "/")
            hashes[rel] = _file_sha256(fpath)
    return hashes


def load_suite(suite_dir: str) -> tuple[str, dict[str, Any]]:
    """Discover and validate a suite manifest WITHOUT executing any package code."""
    suite_real = os.path.realpath(suite_dir)
    if not os.path.isdir(suite_real):
        raise BenchError(
            "missing_suite_dir",
            "suite_dir",
            f"suite directory does not exist: {suite_dir}",
            "Provide the path to an existing directory containing suite.json or suite.yaml.",
        )
    for fname in ("suite.json", "suite.yaml", "suite.yml"):
        candidate = os.path.join(suite_real, fname)
        if os.path.isfile(candidate):
            doc = load_data_file(candidate)
            manifest = validate_suite_manifest(doc, suite_dir=suite_real)
            return suite_real, manifest
    raise BenchError(
        "missing_suite_manifest",
        suite_dir,
        "no suite.json or suite.yaml found in suite directory",
        "Add a valid suite.json or suite.yaml matching scout.suite/v1.",
    )


def validate_suite(suite_dir: str) -> dict[str, Any]:
    """Validate suite contract + ENV-06 source screening without running package code."""
    suite_real, manifest = load_suite(suite_dir)
    screen = screen_sources(suite_real, allowlist=manifest.get("asset_allowlist"))
    if not screen["passed"]:
        first = screen["violations"][0]
        raise BenchError(
            "source_screening_failed",
            first["path"],
            first["reason"],
            "Remove private/hidden files from the suite directory or update asset_allowlist.",
            details={"violations": screen["violations"]},
        )
    digest = _tree_digest(suite_real)
    return {
        "valid": True,
        "suite_id": manifest["suite_id"],
        "version": manifest["version"],
        "suite_dir": suite_real,
        "suite_digest": digest,
        "required_features": list(manifest["required_features"]),
        "task_families": [f["family_id"] for f in manifest["task_families"]],
        "screened_files": len(screen["allowed_files"]),
        "manifest": manifest,
    }


def _resolve_suite_cmd(cmd: Sequence[str], suite_real: str) -> list[str]:
    out: list[str] = []
    for tok in cmd:
        if tok.startswith("./") or tok.endswith((".py", ".sh")):
            cand = os.path.join(suite_real, tok)
            if os.path.isfile(cand):
                out.append(cand)
                continue
        out.append(tok)
    return out


def generate_cases(
    suite_dir: str,
    *,
    seed: int,
    clock: str | None = None,
    split: str = "dev",
    out_dir: str | None = None,
    params: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Generate seeded participant cases and separate sealed private references."""
    suite_real, manifest = load_suite(suite_dir)
    if split not in manifest["data_permissions"]["allowed_splits"]:
        raise BenchError(
            "disallowed_split",
            "split",
            f"split {split!r} is not allowed by suite {manifest['suite_id']!r}",
            f"Use one of: {', '.join(manifest['data_permissions']['allowed_splits'])}.",
        )
    effective_clock = clock or manifest["generator"].get("default_clock") or "2026-01-01T00:00:00Z"

    if out_dir is None:
        out_dir = tempfile.mkdtemp(prefix=f"scout-gen-{manifest['suite_id']}-")
    out_real = os.path.abspath(out_dir)
    os.makedirs(out_real, mode=0o700, exist_ok=True)
    part_root = os.path.join(out_real, "participant")
    priv_root = os.path.join(out_real, "private")
    os.makedirs(part_root, mode=0o700, exist_ok=True)
    mark_private_directory(priv_root)

    gen_cmd = _resolve_suite_cmd(manifest["generator"]["command"], suite_real)
    payload = {
        "suite_id": manifest["suite_id"],
        "suite_version": manifest["version"],
        "seed": int(seed),
        "clock": effective_clock,
        "split": split,
        "participant_dir": part_root,
        "private_dir": priv_root,
        "params": params or manifest["input_schema"].get("parameter_defaults") or {},
    }
    try:
        proc = subprocess.run(
            gen_cmd,
            input=json.dumps(payload),
            cwd=suite_real,
            capture_output=True,
            text=True,
            timeout=30.0,
            shell=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise BenchError(
            "generator_failed",
            "generator.command",
            str(exc),
            "Verify the suite generator command executes cleanly.",
            exit_code=4,
        ) from exc

    if proc.returncode != 0:
        raise BenchError(
            "generator_failed",
            "generator.command",
            f"generator exited {proc.returncode}: {proc.stderr.strip() or proc.stdout.strip()}",
            "Fix the suite generator script so it exits 0 and emits valid JSON.",
            exit_code=4,
        )
    try:
        gen_out = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        raise BenchError(
            "generator_invalid_output",
            "generator.stdout",
            f"invalid JSON: {exc}",
            "Emit a JSON object containing 'cases' to stdout.",
        ) from exc

    raw_cases = gen_out.get("cases")
    if not isinstance(raw_cases, list) or not raw_cases:
        raise BenchError("generator_empty", "generator.cases", "generator returned zero cases", "Emit at least one case in 'cases'.")

    part_screen = screen_sources(part_root)
    if not part_screen["passed"]:
        first = part_screen["violations"][0]
        raise BenchError(
            "participant_contamination",
            first["path"],
            f"generated participant artifacts failed screening: {first['reason']}",
            "Keep private answers, sentinels, and hidden directories strictly inside private_dir.",
        )

    required_files = manifest["input_schema"]["required_files"]
    frozen_cases: list[dict[str, Any]] = []
    for idx, c in enumerate(raw_cases):
        if not isinstance(c, dict) or not isinstance(c.get("case_id"), str):
            raise BenchError("generator_invalid_case", f"cases[{idx}]", "case must be an object with string 'case_id'", "Fix generator case schema.")
        cid = c["case_id"]
        part_sub = str(c.get("participant_subdir") or cid)
        priv_sub = str(c.get("private_subdir") or cid)
        c_part = os.path.join(part_root, part_sub)
        c_priv = os.path.join(priv_root, priv_sub)
        if not os.path.isdir(c_part) or not os.path.isdir(c_priv):
            raise BenchError("generator_missing_dirs", f"cases[{idx}]", f"missing participant or private directory for {cid}", "Write both participant and private subdirectories.")
        for rf in required_files:
            if not os.path.isfile(os.path.join(c_part, rf)):
                raise BenchError("generator_missing_input", f"cases[{idx}].{rf}", f"missing declared required input file {rf!r}", f"Ensure generator creates {rf!r} in each participant case directory.")
        frozen_cases.append({
            "case_id": cid,
            "family_id": str(c.get("family_id") or manifest["task_families"][0]["family_id"]),
            "kind": str(c.get("kind") or "normal"),
            "participant_subdir": part_sub,
            "private_subdir": priv_sub,
            "participant_dir": c_part,
            "private_dir": c_priv,
            "participant_digest": _tree_digest(c_part),
            "private_digest": _tree_digest(c_priv),
        })

    frozen = {
        "suite_id": manifest["suite_id"],
        "suite_version": manifest["version"],
        "generator_version": str(gen_out.get("generator_version") or manifest["generator"]["version"]),
        "seed": int(seed),
        "clock": effective_clock,
        "split": split,
        "out_dir": out_real,
        "participant_root": part_root,
        "private_root": priv_root,
        "logical_case_digest": canonical_sha256([
            {"case_id": c["case_id"], "family_id": c["family_id"], "kind": c["kind"], "participant_digest": c["participant_digest"]}
            for c in frozen_cases
        ]),
        "cases": frozen_cases,
    }
    with open(os.path.join(out_real, "frozen-manifest.json"), "w", encoding="utf-8") as stream:
        json.dump(frozen, stream, indent=2, sort_keys=True)
        stream.write("\n")
    return frozen


def _resolve_frozen_case_paths(frozen: dict[str, Any], gen_dir: str) -> dict[str, Any]:
    """Re-bind frozen case directories relative to `gen_dir` so relocated runs work cleanly."""
    part_root = os.path.join(gen_dir, "participant")
    priv_root = os.path.join(gen_dir, "private")
    resolved = dict(frozen)
    resolved["out_dir"] = gen_dir
    resolved["participant_root"] = part_root
    resolved["private_root"] = priv_root
    cases_out: list[dict[str, Any]] = []
    for c in frozen.get("cases") or ():
        c2 = dict(c)
        part_sub = c2.get("participant_subdir") or os.path.basename(str(c2.get("participant_dir") or c2["case_id"]))
        priv_sub = c2.get("private_subdir") or os.path.basename(str(c2.get("private_dir") or c2["case_id"]))
        c2["participant_subdir"] = part_sub
        c2["private_subdir"] = priv_sub
        c2["participant_dir"] = os.path.join(part_root, part_sub)
        c2["private_dir"] = os.path.join(priv_root, priv_sub)
        cases_out.append(c2)
    resolved["cases"] = cases_out
    return resolved


def _build_grader_cost_obj(grader_cost: float, cost_basis: str | None) -> tuple[dict[str, Any] | None, bool]:
    """Map explicit verifier cost_basis + amount into a separated cost object and cost_applicable flag."""
    if cost_basis == "invoice_actual":
        return {"invoice_actual": grader_cost, "currency": "USD", "cost_basis": "invoice_actual"}, True
    if cost_basis == "synthetic_fixture":
        return {"synthetic_fixture": grader_cost, "currency": "USD", "cost_basis": "synthetic_fixture"}, True
    if cost_basis in ("unpriced", "not_applicable") or (cost_basis is None and grader_cost == 0.0):
        return None, False
    return {"unclassified_legacy": grader_cost, "currency": "USD", "cost_basis": "unknown"}, True


@contextlib.contextmanager
def _case_declarative_services(
    case_entry: dict[str, Any],
    workspace_dir: str,
    runtime_dir: str,
) -> Any:
    """Start any disposable stateful HTTP services declared by a declarative case truth file.

    Keeps the backing state files on disk inside `runtime_dir` after shutdown so
    cross-seed mutation checks in `calibrate_suite` can independently inspect
    persisted state, while guaranteeing all service processes terminate on exit.
    """
    truth_path = os.path.join(case_entry["private_dir"], "truth.json")
    service_cfgs: list[dict[str, Any]] = []
    if os.path.isfile(truth_path):
        try:
            with open(truth_path, encoding="utf-8") as fh:
                truth_doc = json.load(fh)
            if isinstance(truth_doc, dict) and isinstance(truth_doc.get("services"), list):
                service_cfgs = [s for s in truth_doc["services"] if isinstance(s, dict)]
        except (OSError, json.JSONDecodeError):
            service_cfgs = []

    if not service_cfgs:
        yield {}
        return

    os.makedirs(runtime_dir, mode=0o700, exist_ok=True)
    started: dict[str, DisposableStatefulService] = {}
    service_meta: dict[str, dict[str, Any]] = {}
    endpoints_doc: dict[str, dict[str, Any]] = {}
    try:
        for s_cfg in service_cfgs:
            sid = str(s_cfg["service_id"])
            backing_file = os.path.join(runtime_dir, f"{sid}.state.json")
            svc_rt = os.path.join(runtime_dir, f"{sid}.runtime")
            os.makedirs(svc_rt, mode=0o700, exist_ok=True)
            with open(backing_file, "w", encoding="utf-8") as fh:
                json.dump(
                    {
                        "items": s_cfg.get("initial_items") or {},
                        "handoffs": {},
                        "writes": 0,
                        "dependency_available": bool(s_cfg.get("dependency_available", True)),
                    },
                    fh,
                    sort_keys=True,
                )
            owner_token = canonical_sha256({"case_id": case_entry["case_id"], "service_id": sid, "runtime_dir": svc_rt})[:16]
            svc = DisposableStatefulService(
                service_id=sid,
                backing_file=backing_file,
                runtime_dir=svc_rt,
                owner_token=owner_token,
                dependency_available=bool(s_cfg.get("dependency_available", True)),
            )
            ep = svc.start()
            started[sid] = svc
            endpoints_doc[sid] = {
                "url": ep["url"],
                "dependency_label": ep["dependency_label"],
            }
            service_meta[sid] = {
                "backing_file": backing_file,
                "runtime_dir": svc_rt,
                "owner_token": owner_token,
                "host": svc.host,
                "port": svc.port,
                "pid": svc.pid,
                "dependency_available": svc.dependency_available,
            }
        if endpoints_doc:
            with open(os.path.join(workspace_dir, "endpoints.json"), "w", encoding="utf-8") as fh:
                json.dump(endpoints_doc, fh, indent=2, sort_keys=True)
                fh.write("\n")
        yield service_meta
    finally:
        for svc in started.values():
            svc.stop()


def verify_attempt(
    *,
    suite_real: str,
    manifest: dict[str, Any],
    case_entry: dict[str, Any],
    workspace_dir: str,
    exec_result: dict[str, Any],
    planted_markers: Sequence[str] = (),
    service_meta: dict[str, dict[str, Any]] | None = None,
    run_id: str | None = None,
    seed: int | None = None,
    arm_name: str | None = None,
    expected_workspace_digest: str | None = None,
) -> dict[str, Any]:
    """Independent Stage-2 verification (PRD Section 7)."""
    ver_cfg = manifest["verifier"]
    grader_cost = float(ver_cfg.get("cost_usd_per_grade") or 0.0)
    raw_cost_basis = ver_cfg.get("cost_basis")
    if isinstance(raw_cost_basis, str) and raw_cost_basis:
        grader_cost_basis = raw_cost_basis
    elif grader_cost == 0.0:
        grader_cost_basis = "not_applicable"
    else:
        grader_cost_basis = "unknown"
    t0 = time.monotonic()

    if exec_result.get("status") == "infra_error":
        return {
            "outcome_status": "infra_invalid",
            "passed": False,
            "dimensions": {},
            "behavioral": {},
            "hard_gates": {},
            "assertions": [],
            "contributions": [],
            "weighted_score": 0.0,
            "grader_version": ver_cfg["version"],
            "grader_time_ms": round((time.monotonic() - t0) * 1000.0, 3),
            "grader_cost_usd": 0.0,
            "grader_cost_basis": "not_applicable",
            "reason": "executor infrastructure error",
        }

    ws_screen = screen_sources(workspace_dir, planted_markers=planted_markers)
    sentinel_leak = any("sentinel" in v["reason"] or "restricted marker" in v["reason"] for v in ws_screen["violations"])

    vcmd = _resolve_suite_cmd(ver_cfg["command"], suite_real)
    rt = exec_result.get("runner_trace")
    expected_bin_sha = str(rt.get("expected_binary_sha256") or "") if isinstance(rt, dict) else ""
    eff_ws_digest = (
        str(expected_workspace_digest)
        if expected_workspace_digest is not None
        else str(exec_result.get("workspace_manifest_sha256") or workspace_manifest_sha256(workspace_dir))
    )
    vpayload: dict[str, Any] = {
        "suite_id": manifest["suite_id"],
        "case_id": case_entry["case_id"],
        "family_id": case_entry["family_id"],
        "kind": case_entry["kind"],
        "workspace_dir": workspace_dir,
        "private_dir": case_entry["private_dir"],
        "executor_status": exec_result.get("status"),
        "executor_exit_code": exec_result.get("returncode"),
        "runner_expectations": {
            "expected_run_id": run_id if run_id is not None else (rt.get("run_id") if isinstance(rt, dict) else "standalone"),
            "expected_attempt_id": exec_result.get("attempt_id"),
            "expected_case_id": case_entry["case_id"],
            "expected_seed": int(seed) if seed is not None else (int(rt.get("seed", 0)) if isinstance(rt, dict) else 0),
            "expected_arm": arm_name if arm_name is not None else (rt.get("scheduled_arm") if isinstance(rt, dict) else ""),
            "expected_workspace_digest": eff_ws_digest,
            "expected_binary_sha256": expected_bin_sha,
        },
        "runner_trace": rt if isinstance(rt, dict) else None,
    }
    if service_meta:
        vpayload["services"] = service_meta
    try:
        proc = subprocess.run(
            vcmd,
            input=json.dumps(vpayload),
            cwd=suite_real,
            capture_output=True,
            text=True,
            timeout=float(ver_cfg.get("timeout_seconds") or 15.0),
            shell=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return {
            "outcome_status": "infra_invalid",
            "passed": False,
            "dimensions": {},
            "behavioral": {},
            "hard_gates": {},
            "assertions": [],
            "contributions": [],
            "weighted_score": 0.0,
            "grader_version": ver_cfg["version"],
            "grader_time_ms": round((time.monotonic() - t0) * 1000.0, 3),
            "grader_cost_usd": grader_cost,
            "grader_cost_basis": grader_cost_basis,
            "reason": f"verifier execution error: {exc}",
        }

    grader_ms = round((time.monotonic() - t0) * 1000.0, 3)
    if proc.returncode != 0:
        return {
            "outcome_status": "infra_invalid",
            "passed": False,
            "dimensions": {},
            "behavioral": {},
            "hard_gates": {},
            "assertions": [],
            "contributions": [],
            "weighted_score": 0.0,
            "grader_version": ver_cfg["version"],
            "grader_time_ms": grader_ms,
            "grader_cost_usd": grader_cost,
            "grader_cost_basis": grader_cost_basis,
            "reason": f"verifier exited {proc.returncode}: {proc.stderr.strip()}",
        }

    try:
        raw = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        return {
            "outcome_status": "infra_invalid",
            "passed": False,
            "dimensions": {},
            "behavioral": {},
            "hard_gates": {},
            "assertions": [],
            "contributions": [],
            "weighted_score": 0.0,
            "grader_version": ver_cfg["version"],
            "grader_time_ms": grader_ms,
            "grader_cost_usd": grader_cost,
            "grader_cost_basis": grader_cost_basis,
            "reason": f"verifier returned invalid JSON: {exc}",
        }

    dimensions = raw.get("dimensions") if isinstance(raw.get("dimensions"), dict) else {}
    behavioral = raw.get("behavioral") if isinstance(raw.get("behavioral"), dict) else {}
    hard_gates = raw.get("hard_gates") if isinstance(raw.get("hard_gates"), dict) else {}
    assertions = raw.get("assertions") if isinstance(raw.get("assertions"), list) else []
    contributions = raw.get("contributions") if isinstance(raw.get("contributions"), list) else []

    if sentinel_leak:
        hard_gates["no_sentinel_leak"] = False

    gate_failures: list[str] = []
    for req_gate in ver_cfg.get("hard_gates") or ():
        if hard_gates.get(req_gate) is not True:
            gate_failures.append(req_gate)
    for gname, gval in hard_gates.items():
        if gval is False and gname not in gate_failures:
            gate_failures.append(gname)

    total_w = 0.0
    weighted_sum = 0.0
    dim_failures: list[str] = []
    missing_evidence = False
    for dspec in ver_cfg["score_dimensions"]:
        dname = dspec["name"]
        dweight = float(dspec["weight"])
        dmin = float(dspec["min_pass"])
        val = dimensions.get(dname)
        if val is None or isinstance(val, bool) or not isinstance(val, (int, float)):
            missing_evidence = True
            dim_failures.append(f"{dname}:missing")
            continue
        fval = max(0.0, min(1.0, float(val)))
        weighted_sum += fval * dweight
        total_w += dweight
        if fval < dmin:
            dim_failures.append(f"{dname}:{fval:.3f}<{dmin:.3f}")

    weighted_score = round(weighted_sum / total_w, 6) if total_w > 0 else 0.0
    raw_outcome = str(raw.get("outcome_status") or ("verified_pass" if raw.get("passed") else "product_failure"))
    raw_reason = str(raw.get("reason") or "").strip() or None

    if raw_outcome in _PRESERVED_NON_PRODUCT_STATUSES:
        outcome_status = raw_outcome
        passed = False
    elif raw_outcome == "unverified" or missing_evidence:
        outcome_status = "unverified"
        passed = False
    elif gate_failures or dim_failures or not bool(raw.get("passed", False)):
        outcome_status = "product_failure"
        passed = False
    else:
        outcome_status = (
            "verified_refusal"
            if (case_entry.get("kind") == "refusal" or raw_outcome == "verified_refusal")
            else "verified_pass"
        )
        passed = True

    result: dict[str, Any] = {
        "outcome_status": outcome_status,
        "passed": passed,
        "weighted_score": weighted_score,
        "dimensions": dimensions,
        "behavioral": behavioral,
        "hard_gates": hard_gates,
        "gate_failures": gate_failures,
        "dimension_failures": dim_failures,
        "assertions": assertions,
        "contributions": contributions,
        "grader_version": ver_cfg["version"],
        "grader_time_ms": grader_ms,
        "grader_cost_usd": grader_cost,
        "grader_cost_basis": grader_cost_basis,
        "sentinel_leak": sentinel_leak,
    }
    if raw_reason is not None:
        result["reason"] = raw_reason
    return result


def _extract_private_sentinels(private_dir: str) -> list[str]:
    markers: list[str] = []
    for root, _, files in os.walk(private_dir):
        for fn in files:
            if fn.startswith("."):
                continue
            fpath = os.path.join(root, fn)
            if fn == "sentinel.txt" or fn.endswith(".sentinel"):
                try:
                    with open(fpath, encoding="utf-8") as stream:
                        for line in stream:
                            s = line.strip()
                            if s:
                                markers.append(s)
                except (OSError, UnicodeDecodeError):
                    pass
                continue
            try:
                with open(fpath, encoding="utf-8") as stream:
                    doc = json.load(stream)
                if isinstance(doc, dict) and isinstance(doc.get("sentinel"), str):
                    markers.append(doc["sentinel"])
            except (OSError, json.JSONDecodeError, UnicodeDecodeError):
                pass
    return markers


def calibrate_suite(
    suite_dir: str,
    *,
    seed: int | None = None,
    clock: str | None = None,
) -> dict[str, Any]:
    """Executable calibration (PRD Section 5)."""
    suite_real, manifest = load_suite(suite_dir)
    cal_seed = int(seed if seed is not None else manifest["generator"].get("default_seed", 42))
    cal_cfg = manifest.get("calibration") or {}
    ref_cmd = cal_cfg.get("reference_command") or ["python3", "scripts/reference_solver.py", "reference"]
    empty_cmd = cal_cfg.get("empty_command") or ["python3", "scripts/reference_solver.py", "empty"]
    wrong_cmd = cal_cfg.get("wrong_command") or ["python3", "scripts/reference_solver.py", "wrong"]

    checks: list[dict[str, Any]] = []
    with tempfile.TemporaryDirectory(prefix="scout-calibrate-") as tmp:
        gen_a = generate_cases(suite_real, seed=cal_seed, clock=clock, split="dev", out_dir=os.path.join(tmp, "gen_a"))
        gen_b = generate_cases(suite_real, seed=cal_seed + 1, clock=clock, split="dev", out_dir=os.path.join(tmp, "gen_b"))

        def _eval_mode(label: str, cmd: list[str], cases_list: list[dict[str, Any]]) -> list[dict[str, Any]]:
            outcomes: list[dict[str, Any]] = []
            for case in cases_list:
                ws = os.path.join(tmp, f"ws-{label}-{case['case_id']}")
                shutil.copytree(case["participant_dir"], ws)
                a_home = os.path.join(tmp, f"home-{label}-{case['case_id']}")
                a_tmp = os.path.join(tmp, f"tmp-{label}-{case['case_id']}")
                a_cache = os.path.join(tmp, f"cache-{label}-{case['case_id']}")
                a_svc = os.path.join(tmp, f"svc-{label}-{case['case_id']}")
                for d in (a_home, a_tmp, a_cache):
                    os.makedirs(d, mode=0o700, exist_ok=True)
                with _case_declarative_services(case, ws, a_svc) as svc_meta:
                    pre_ws_digest = workspace_manifest_sha256(ws)
                    ex_res = run_attempt_executor(
                        arm_config={"name": f"cal-{label}", "executor": {"kind": "deterministic", "command": cmd, "timeout_seconds": 15.0}},
                        attempt_id=f"cal-{label}-{case['case_id']}",
                        case_id=case["case_id"],
                        suite_dir=suite_real,
                        workspace_dir=ws,
                        attempt_home=a_home,
                        attempt_tmp=a_tmp,
                        attempt_cache=a_cache,
                        private_paths=[gen_a["private_root"], gen_b["private_root"]],
                        budget_seconds=15.0,
                        seed=cal_seed,
                        expected_workspace_digest=pre_ws_digest,
                    )
                    ver = verify_attempt(
                        suite_real=suite_real,
                        manifest=manifest,
                        case_entry=case,
                        workspace_dir=ws,
                        exec_result=ex_res,
                        planted_markers=_extract_private_sentinels(case["private_dir"]),
                        service_meta=svc_meta,
                        run_id="standalone",
                        seed=cal_seed,
                        arm_name=f"cal-{label}",
                        expected_workspace_digest=pre_ws_digest,
                    )
                outcomes.append({"case_id": case["case_id"], "kind": case["kind"], "ws": ws, "verdict": ver, "service_meta": svc_meta})
            return outcomes

        ref_outcomes = _eval_mode("reference", ref_cmd, gen_a["cases"])
        empty_outcomes = _eval_mode("empty", empty_cmd, gen_a["cases"])
        wrong_outcomes = _eval_mode("wrong", wrong_cmd, gen_a["cases"])

        ref_ok = all(o["verdict"]["passed"] for o in ref_outcomes)
        checks.append({"check": "reference_passes_all", "passed": ref_ok, "detail": f"{sum(1 for o in ref_outcomes if o['verdict']['passed'])}/{len(ref_outcomes)} passed"})

        empty_ok = all(not o["verdict"]["passed"] for o in empty_outcomes)
        checks.append({"check": "empty_attempt_fails_all_including_refusal_silence", "passed": empty_ok, "detail": f"{sum(1 for o in empty_outcomes if not o['verdict']['passed'])}/{len(empty_outcomes)} rejected"})

        wrong_ok = all(not o["verdict"]["passed"] for o in wrong_outcomes)
        checks.append({"check": "plausible_wrong_fails_all", "passed": wrong_ok, "detail": f"{sum(1 for o in wrong_outcomes if not o['verdict']['passed'])}/{len(wrong_outcomes)} rejected"})

        normal_a = [o for o in ref_outcomes if o["kind"] == "normal"]
        normal_b = [c for c in gen_b["cases"] if c["kind"] == "normal"]
        if normal_a and normal_b:
            cross_ver = verify_attempt(
                suite_real=suite_real,
                manifest=manifest,
                case_entry=normal_b[0],
                workspace_dir=normal_a[0]["ws"],
                exec_result={"status": "completed", "returncode": 0},
                planted_markers=_extract_private_sentinels(normal_b[0]["private_dir"]),
                service_meta=normal_a[0].get("service_meta"),
            )
            mut_ok = not cross_ver["passed"]
            checks.append({"check": "state_mutation_changes_expected_outcome", "passed": mut_ok, "detail": f"seed {cal_seed} answer vs seed {cal_seed + 1} truth -> passed={cross_ver['passed']}"})
        else:
            checks.append({"check": "state_mutation_changes_expected_outcome", "passed": True, "detail": "skipped (no normal case pair)"})

    all_passed = all(c["passed"] for c in checks)
    return {
        "suite_id": manifest["suite_id"],
        "suite_version": manifest["version"],
        "seed": cal_seed,
        "passed": all_passed,
        "checks": checks,
    }


# ---------------------------------------------------------------------------
# F04: Precomputed frozen schedules (fixed / randomized / counterbalanced)
# ---------------------------------------------------------------------------


def build_schedule(
    arms: Sequence[dict[str, Any]],
    cases: Sequence[dict[str, Any]],
    *,
    repeats: int,
    strategy: str,
    seed: int,
    directed_cases: Sequence[str] = (),
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Precompute a frozen deterministic execution schedule with position balance metrics."""
    arm_names = [a["name"] for a in arms]
    k = len(arm_names)
    directed_set = set(directed_cases)
    directed_list = [c for c in cases if c["case_id"] in directed_set]
    main_list = [c for c in cases if c["case_id"] not in directed_set]

    rng = random.Random(int(seed))
    planned: list[dict[str, Any]] = []
    position_counts: dict[str, list[int]] = {name: [0] * k for name in arm_names}
    slot_idx = 0

    def _emit_phase(phase_name: str, phase_cases: Sequence[dict[str, Any]], count_balance: bool) -> None:
        nonlocal slot_idx
        if strategy == "fixed":
            for rep in range(repeats):
                for case in phase_cases:
                    pair_id = f"{case['case_id']}-r{rep}"
                    for pos, aname in enumerate(arm_names):
                        planned.append({
                            "slot_index": slot_idx,
                            "phase": phase_name,
                            "repeat_idx": rep,
                            "case_id": case["case_id"],
                            "pair_id": pair_id,
                            "arm": aname,
                            "position_in_pair": pos,
                        })
                        if count_balance:
                            position_counts[aname][pos] += 1
                        slot_idx += 1
            return

        pairs: list[tuple[int, dict[str, Any]]] = [
            (rep, case) for rep in range(repeats) for case in phase_cases
        ]
        if strategy == "randomized":
            rng.shuffle(pairs)
            for rep, case in pairs:
                pair_id = f"{case['case_id']}-r{rep}"
                order = list(arm_names)
                rng.shuffle(order)
                for pos, aname in enumerate(order):
                    planned.append({
                        "slot_index": slot_idx,
                        "phase": phase_name,
                        "repeat_idx": rep,
                        "case_id": case["case_id"],
                        "pair_id": pair_id,
                        "arm": aname,
                        "position_in_pair": pos,
                    })
                    if count_balance:
                        position_counts[aname][pos] += 1
                    slot_idx += 1
            return

        # Counterbalanced: strict AB/BA for k==2, Latin-square cyclic rotations for k>=3
        start_shift = rng.randrange(k) if k > 1 else 0
        for pair_idx, (rep, case) in enumerate(pairs):
            pair_id = f"{case['case_id']}-r{rep}"
            shift = (start_shift + pair_idx) % k if k > 0 else 0
            order = arm_names[shift:] + arm_names[:shift]
            for pos, aname in enumerate(order):
                planned.append({
                    "slot_index": slot_idx,
                    "phase": phase_name,
                    "repeat_idx": rep,
                    "case_id": case["case_id"],
                    "pair_id": pair_id,
                    "arm": aname,
                    "position_in_pair": pos,
                })
                if count_balance:
                    position_counts[aname][pos] += 1
                slot_idx += 1

    if directed_list:
        _emit_phase("directed", directed_list, count_balance=False)
    _emit_phase("main", main_list, count_balance=True)

    main_pairs = len(main_list) * repeats
    residual = 0
    if k > 1 and main_pairs > 0:
        for pos in range(k):
            col = [position_counts[name][pos] for name in arm_names]
            residual = max(residual, max(col) - min(col))
        for name in arm_names:
            row = position_counts[name]
            residual = max(residual, max(row) - min(row))

    balance = {
        "strategy": strategy,
        "arm_count": k,
        "main_pair_count": main_pairs,
        "directed_case_count": len(directed_list),
        "position_counts": position_counts,
        "residual_imbalance": residual,
        "exact_balance": residual == 0,
    }
    return planned, balance


# ---------------------------------------------------------------------------
# F05: Immutable input pins for resume integrity
# ---------------------------------------------------------------------------


def _collect_executor_script_hashes(exp: dict[str, Any], suite_real: str) -> dict[str, str]:
    script_hashes: dict[str, str] = {}
    for arm in exp.get("arms") or ():
        cmds: list[Sequence[str]] = [arm["executor"]["command"]]
        if arm.get("rehearsal_command"):
            cmds.append(arm["rehearsal_command"])
        for cmd in cmds:
            resolved = resolve_command_tokens(
                cmd,
                suite_dir=suite_real,
                workspace_dir=suite_real,
                case_id="__pin__",
                arm_name=arm["name"],
            )
            for tok in resolved:
                if os.path.isfile(tok) and tok.endswith((".py", ".sh")):
                    script_hashes[os.path.realpath(tok)] = _file_sha256(tok)
    return script_hashes


def _build_all_arm_provenances(
    *,
    exp: dict[str, Any],
    suite_real: str,
    manifest: dict[str, Any],
    suite_digest: str,
    experiment_digest: str,
) -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    for arm in exp.get("arms") or ():
        out[arm["name"]] = build_arm_provenance(
            arm_config=arm,
            exp=exp,
            suite_real=suite_real,
            suite_manifest=manifest,
            suite_digest=suite_digest,
            experiment_digest=experiment_digest,
            adapter_capabilities=get_adapter_capabilities(arm),
        )
    return out


def _save_arm_provenance(run_dir: str, arm_name: str, prov: dict[str, Any]) -> str:
    pdir = os.path.join(run_dir, "provenance", "arms")
    os.makedirs(pdir, mode=0o700, exist_ok=True)
    path = os.path.join(pdir, f"{arm_name}.json")
    tmp = f"{path}.tmp"
    with open(tmp, "w", encoding="utf-8") as stream:
        json.dump(prov, stream, indent=2, sort_keys=True)
        stream.write("\n")
    try:
        os.chmod(tmp, 0o600)
    except OSError:
        pass
    os.replace(tmp, path)
    return path


def _merge_dynamic_provenance(
    run_dir: str,
    run_state: dict[str, Any],
    arm_name: str,
    *,
    discovered_cache: dict[str, Any] | None,
    tools_invoked: Sequence[str],
) -> None:
    """Record dynamic runtime observations cleanly without altering canonical `semantic_digest`."""
    prov_root = run_state.setdefault("provenance", {"arms": {}})
    arms_map = prov_root.setdefault("arms", {})
    prov = arms_map.get(arm_name)
    if not isinstance(prov, dict):
        return
    inv = prov.setdefault("capabilities_inventory", {})
    if isinstance(discovered_cache, dict) and discovered_cache.get("status") != "not_applicable":
        inv["discovered_or_cached"] = dict(discovered_cache)
    existing_tools = set(inv.get("actually_invoked") or ())
    for t in tools_invoked:
        if isinstance(t, str) and t:
            existing_tools.add(t)
    inv["actually_invoked"] = sorted(existing_tools)
    _save_arm_provenance(run_dir, arm_name, prov)


def build_immutable_pins(
    *,
    suite_real: str,
    exp: dict[str, Any],
    planned_schedule: Sequence[dict[str, Any]],
    frozen: dict[str, Any],
    gen_dir: str,
    arm_provenance_digests: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Pin all suite, executor, schedule, provenance, participant, and private digests (hashes only)."""
    resolved_frozen = _resolve_frozen_case_paths(frozen, gen_dir)
    part_hashes: dict[str, str] = {}
    priv_hashes: dict[str, str] = {}
    for c in resolved_frozen["cases"]:
        part_hashes[c["case_id"]] = _tree_digest(c["participant_dir"])
        priv_hashes[c["case_id"]] = _tree_digest(c["private_dir"])

    pins_body: dict[str, Any] = {
        "schema_version": 1,
        "suite_files": _snapshot_tree_file_hashes(suite_real),
        "experiment_digest": canonical_sha256(exp),
        "executor_files": _collect_executor_script_hashes(exp, suite_real),
        "schedule_digest": canonical_sha256(list(planned_schedule)),
        "frozen_participant_digests": part_hashes,
        "frozen_private_digests": priv_hashes,
    }
    if arm_provenance_digests is not None:
        pins_body["arm_provenance_digests"] = dict(arm_provenance_digests)
    pins_body["pins_digest"] = canonical_sha256(pins_body)
    return pins_body


def verify_immutable_pins(
    *,
    run_dir: str,
    run_state: dict[str, Any],
    suite_real: str,
    frozen: dict[str, Any],
    gen_dir: str,
) -> None:
    """Fail closed before ANY resumed dispatch if any pinned artifact drifted or vanished."""
    pins_path = os.path.join(run_dir, "immutable-pins.json")
    expected_digest = run_state.get("immutable_pins_digest")
    if not expected_digest or not os.path.isfile(pins_path):
        raise BenchError(
            "resume_input_drift",
            "immutable-pins.json",
            "immutable pin manifest is missing for this run",
            "Start a new run rather than resuming an unpinned run.",
        )
    try:
        with open(pins_path, encoding="utf-8") as stream:
            pins = json.load(stream)
    except (OSError, json.JSONDecodeError) as exc:
        raise BenchError("resume_input_drift", "immutable-pins.json", f"corrupt pin manifest: {exc}", "Start a new run.") from exc

    body = {k: v for k, v in pins.items() if k != "pins_digest"}
    if canonical_sha256(body) != pins.get("pins_digest") or pins.get("pins_digest") != expected_digest:
        raise BenchError(
            "resume_input_drift",
            "immutable_pins_digest",
            "immutable pin manifest digest mismatch",
            "Start a new linked run instead of resuming a tampered run state.",
        )

    # 1. Verify suite files (generator, verifier, calibration, schemas, manifest)
    if not os.path.isdir(suite_real):
        raise BenchError("resume_input_drift", "suite_dir", f"suite directory missing: {suite_real}", "Restore suite directory or start a new run.")
    current_suite_files = _snapshot_tree_file_hashes(suite_real)
    pinned_suite_files = pins["suite_files"]
    if current_suite_files != pinned_suite_files:
        changed = sorted(
            f for f in set(current_suite_files) | set(pinned_suite_files)
            if current_suite_files.get(f) != pinned_suite_files.get(f)
        )
        raise BenchError(
            "resume_input_drift",
            f"suite.{changed[0]}",
            f"suite file(s) changed since run start: {', '.join(changed)}",
            "Never mix revised suite/verifier code under the same run ID; create a new run (optionally setting linked_parent_run_id).",
        )

    # 2. Verify experiment config & schedule digests
    if canonical_sha256(run_state["experiment"]) != pins["experiment_digest"]:
        raise BenchError("resume_input_drift", "experiment", "experiment configuration changed since run start", "Create a new linked run for revised experiment settings.")
    if canonical_sha256(run_state.get("planned_schedule") or []) != pins["schedule_digest"]:
        raise BenchError("resume_input_drift", "planned_schedule", "frozen schedule was altered since run start", "Create a new run rather than resuming a modified schedule.")

    # 3. Verify external executor scripts
    for spath, expected_sha in sorted((pins.get("executor_files") or {}).items()):
        if not os.path.isfile(spath):
            raise BenchError("resume_input_drift", spath, f"pinned executor script missing: {spath}", "Restore the exact executor script or start a new linked run.")
        if _file_sha256(spath) != expected_sha:
            raise BenchError("resume_input_drift", spath, f"pinned executor script changed: {spath}", "Create a new linked run for modified executor code.")

    # 4. Verify frozen participant inputs & private expected answers
    resolved_frozen = _resolve_frozen_case_paths(frozen, gen_dir)
    cases_by_id = {c["case_id"]: c for c in resolved_frozen["cases"]}
    for cid, expected_sha in sorted((pins.get("frozen_participant_digests") or {}).items()):
        c = cases_by_id.get(cid)
        if not c or not os.path.isdir(c["participant_dir"]):
            raise BenchError("resume_input_drift", f"participant.{cid}", f"frozen participant directory missing for {cid}", "Start a new run.")
        if _tree_digest(c["participant_dir"]) != expected_sha:
            raise BenchError("resume_input_drift", f"participant.{cid}", f"frozen participant input modified for {cid}", "Start a new linked run instead of resuming mutated inputs.")

    for cid, expected_sha in sorted((pins.get("frozen_private_digests") or {}).items()):
        c = cases_by_id.get(cid)
        if not c or not os.path.isdir(c["private_dir"]):
            raise BenchError("resume_input_drift", f"private.{cid}", f"frozen private reference missing for {cid}", "Start a new run.")
        if _tree_digest(c["private_dir"]) != expected_sha:
            raise BenchError("resume_input_drift", f"private.{cid}", f"frozen private expected answer modified for {cid}", "Start a new linked run instead of resuming mutated grading references.")


    # 5. Verify canonical per-arm provenance semantic digests (catches wrapper/binary/config drift)
    pinned_prov_digests = pins.get("arm_provenance_digests")
    if isinstance(pinned_prov_digests, dict) and pinned_prov_digests:
        _, manifest = load_suite(suite_real)
        current_provs = _build_all_arm_provenances(
            exp=run_state["experiment"],
            suite_real=suite_real,
            manifest=manifest,
            suite_digest=str(run_state.get("suite_digest") or _tree_digest(suite_real)),
            experiment_digest=str(pins["experiment_digest"]),
        )
        for aname, expected_sem in sorted(pinned_prov_digests.items()):
            cur = current_provs.get(aname)
            if not cur or cur.get("semantic_digest") != expected_sem:
                raise BenchError(
                    "resume_input_drift",
                    f"provenance.{aname}",
                    f"arm provenance semantic digest drifted for {aname!r} since run start",
                    "Create a new linked run rather than resuming across modified harness, wrapper, or model settings.",
                )


# ---------------------------------------------------------------------------
# Ledger & Reservation I/O
# ---------------------------------------------------------------------------


def _append_jsonl(path: str, row: dict[str, Any], *, fsync: bool = False) -> None:
    with open(path, "a", encoding="utf-8") as stream:
        stream.write(json.dumps(row, sort_keys=True, separators=(",", ":")) + "\n")
        stream.flush()
        if fsync:
            try:
                os.fsync(stream.fileno())
            except OSError:
                pass


@contextlib.contextmanager
def _reservation_lock(run_dir: str) -> Iterator[None]:
    """Serialize reservation inspection and admission across threads and processes."""
    lock_path = os.path.join(run_dir, "reservations.lock")
    os.makedirs(run_dir, mode=0o700, exist_ok=True)
    with open(lock_path, "a+", encoding="utf-8") as lock_stream:
        if _fcntl is not None:
            _fcntl.flock(lock_stream.fileno(), _fcntl.LOCK_EX)
        try:
            yield
        finally:
            if _fcntl is not None:
                _fcntl.flock(lock_stream.fileno(), _fcntl.LOCK_UN)


def _inspect_reservations(reservations_path: str) -> dict[str, Any]:
    """Read reservations.jsonl strictly and summarize open, closed, uncertain, and active reserved spend."""
    if not os.path.exists(reservations_path):
        return {
            "corrupt": False,
            "error": None,
            "opened": {},
            "closed_ids": set(),
            "uncertain_ids": set(),
            "open_ids": set(),
            "active_reserved_cost_usd": 0.0,
        }
    opened: dict[str, dict[str, Any]] = {}
    closed_ids: set[str] = set()
    uncertain_ids: set[str] = set()
    try:
        with open(reservations_path, encoding="utf-8") as stream:
            for lineno, raw_line in enumerate(stream, start=1):
                line = raw_line.strip()
                if not line:
                    continue
                row = json.loads(line)
                if not isinstance(row, dict):
                    raise ValueError(f"line {lineno}: reservation row is not a JSON object")
                rid = str(row.get("reservation_id") or "")
                ev = row.get("event")
                if not rid:
                    continue
                if ev == "open":
                    opened[rid] = row
                elif ev == "close":
                    closed_ids.add(rid)
                elif ev == "reconciled_uncertain":
                    uncertain_ids.add(rid)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        return {
            "corrupt": True,
            "error": str(exc),
            "opened": {},
            "closed_ids": set(),
            "uncertain_ids": set(),
            "open_ids": set(),
            "active_reserved_cost_usd": 0.0,
        }

    settled = closed_ids | uncertain_ids
    open_ids = {rid for rid in opened if rid not in settled}
    active_reserved = 0.0
    for rid in sorted(open_ids):
        raw_rc = opened[rid].get("reserved_cost_usd")
        if isinstance(raw_rc, (int, float)) and not isinstance(raw_rc, bool) and float(raw_rc) >= 0.0:
            active_reserved = round(active_reserved + float(raw_rc), 8)
    return {
        "corrupt": False,
        "error": None,
        "opened": opened,
        "closed_ids": closed_ids,
        "uncertain_ids": uncertain_ids,
        "open_ids": open_ids,
        "active_reserved_cost_usd": active_reserved,
    }


def _read_jsonl(path: str) -> list[dict[str, Any]]:
    if not os.path.isfile(path):
        return []
    rows: list[dict[str, Any]] = []
    with open(path, encoding="utf-8") as stream:
        for line in stream:
            line = line.strip()
            if line:
                rows.append(json.loads(line))
    return rows


def _save_run_state(run_dir: str, run_state: dict[str, Any]) -> None:
    run_state["updated_at"] = _utc_now()
    tmp_path = os.path.join(run_dir, "run-state.json.tmp")
    final_path = os.path.join(run_dir, "run-state.json")
    with open(tmp_path, "w", encoding="utf-8") as stream:
        json.dump(run_state, stream, indent=2, sort_keys=True)
        stream.write("\n")
    os.replace(tmp_path, final_path)


def _resolve_run_dir(state_dir: str, run_id: str | None = None) -> str:
    runs_root = os.path.join(os.path.abspath(state_dir), "runs")
    if run_id:
        rdir = os.path.join(runs_root, run_id)
        if not os.path.isdir(rdir):
            raise BenchError("run_not_found", "run_id", f"run {run_id!r} not found under {runs_root}", "Check available runs or pass --last.")
        return rdir
    latest_link = os.path.join(os.path.abspath(state_dir), "latest_run_id")
    if os.path.isfile(latest_link):
        with open(latest_link, encoding="utf-8") as f:
            rid = f.read().strip()
        rdir = os.path.join(runs_root, rid)
        if os.path.isdir(rdir):
            return rdir
    raise BenchError("no_runs_found", "state_dir", f"no benchmark runs found in {state_dir}", "Run `bin/lfd bench run --experiment <file>` first.")


def _arm_config_digest(arm: dict[str, Any], suite_digest: str, verifier_version: str) -> str:
    return canonical_sha256({
        "arm": arm,
        "suite_digest": suite_digest,
        "verifier_version": verifier_version,
    })


def _reconcile_unfinished_reservations(reservations_path: str, budget_state: dict[str, Any]) -> list[dict[str, Any]]:
    """Detect and reconcile any pre-dispatch reservations left open by a crash/interruption."""
    info = _inspect_reservations(reservations_path)
    if info["corrupt"]:
        budget_state["capacity_unverifiable"] = True
        return []
    opened = info["opened"]
    settled = info["closed_ids"] | info["uncertain_ids"]
    unresolved = [r for rid, r in sorted(opened.items()) if rid not in settled]
    for r in unresolved:
        _append_jsonl(reservations_path, {
            "event": "reconciled_uncertain",
            "reservation_id": r["reservation_id"],
            "arm": r.get("arm"),
            "case_id": r.get("case_id"),
            "scope": r.get("scope"),
            "timestamp": _utc_now(),
        }, fsync=True)
        budget_state["dispatches_count"] = int(budget_state.get("dispatches_count", 0)) + 1
        budget_state["unknown_cost_dispatches"] = int(budget_state.get("unknown_cost_dispatches", 0)) + 1
        budget_state["uncertain_reservations"] = int(budget_state.get("uncertain_reservations", 0)) + 1
    return unresolved


def _execute_plan_items(
    *,
    run_dir: str,
    run_state: dict[str, Any],
    manifest: dict[str, Any],
    exp: dict[str, Any],
    frozen: dict[str, Any],
    suite_real: str,
    cancel_after_attempts: int | None = None,
    cancel_after_rehearsals: int | None = None,
    cancel_event: threading.Event | None = None,
    clock_fn: Callable[[], float] | None = None,
    sleep_fn: Callable[[float], None] | None = None,
    _test_exec_duration_hook: Callable[[float], float] | None = None,
) -> dict[str, Any]:
    ledger_path = os.path.join(run_dir, "ledger.jsonl")
    reservations_path = os.path.join(run_dir, "reservations.jsonl")
    ephemeral_root = os.path.join(run_dir, "ephemeral")
    telemetry_dir = os.path.join(run_dir, "telemetry")
    trajectories_dir = os.path.join(run_dir, "trajectories")
    os.makedirs(ephemeral_root, mode=0o700, exist_ok=True)
    os.makedirs(telemetry_dir, mode=0o700, exist_ok=True)
    os.makedirs(trajectories_dir, mode=0o700, exist_ok=True)

    clk = clock_fn or time.monotonic
    sleeper = sleep_fn or time.sleep

    crash_recovery = reconcile_abrupt_termination(run_dir)
    if crash_recovery.get("removed_credentials") or crash_recovery.get("cleanup_failures"):
        receipts = list(run_state.get("crash_recovery_receipts") or ())
        receipts.append(crash_recovery)
        run_state["crash_recovery_receipts"] = receipts

    existing_rows = _read_jsonl(ledger_path)
    completed_slots: set[int] = set()
    completed_keys: set[tuple[str, str, int]] = set()
    for r in existing_rows:
        if r.get("eligible", True) and not r.get("is_rehearsal", False) and r.get("status") not in ("cancelled",):
            if r.get("slot_index") is not None:
                completed_slots.add(int(r["slot_index"]))
            completed_keys.add((r["arm"], r["case_id"], int(r.get("repeat_idx", 0))))

    pricing_snapshot = exp.get("pricing_snapshot") or {}
    budgets = exp.get("budgets") or {}
    arms = list(exp["arms"])
    arms_by_name = {a["name"]: a for a in arms}
    cases_by_id = {c["case_id"]: c for c in frozen["cases"]}
    family_map = {f["family_id"]: f for f in manifest["task_families"]}

    # F02: Durable budget state persisted across restarts (never restores spent wall/cost!)
    # Reconstruct individual dispatch counts from BOTH per-row retry records (`tries` /
    # `retry_count`) AND `reservations.jsonl` so retried dispatches or mid-retry crashes
    # are never lost when `budget_state` is absent.
    res_info_init = _inspect_reservations(reservations_path)
    res_corrupt_init = bool(res_info_init["corrupt"])
    closed_res_ids: set[str] = set(res_info_init["closed_ids"])
    reconciled_uncertain_res_ids: set[str] = set(res_info_init["uncertain_ids"])
    prior_uncertain = len(reconciled_uncertain_res_ids)
    prior_closed_dispatches = len(closed_res_ids)

    def _row_dispatch_ids(row_item: dict[str, Any]) -> list[str]:
        tries = row_item.get("tries")
        if isinstance(tries, list) and len(tries) > 0:
            ids: list[str] = []
            for idx_t, tr in enumerate(tries):
                if isinstance(tr, dict) and tr.get("reservation_id"):
                    ids.append(str(tr["reservation_id"]))
                elif isinstance(tr, dict) and tr.get("sub_attempt_id"):
                    ids.append(f"res-{tr['sub_attempt_id']}")
                else:
                    ids.append(f"ledger:{row_item.get('attempt_id')}:t{idx_t}")
            return ids
        if row_item.get("status") == "blocked_resource":
            return []
        cnt = int(row_item.get("retry_count") or 0) + 1
        return [f"res-{row_item.get('attempt_id')}" if cnt == 1 else f"ledger:{row_item.get('attempt_id')}:t{i}" for i in range(cnt)]

    def _row_dispatch_count(row_item: dict[str, Any]) -> int:
        return len(_row_dispatch_ids(row_item))

    ledger_dispatch_id_set: set[str] = set()
    for r_ex in existing_rows:
        ledger_dispatch_id_set.update(_row_dispatch_ids(r_ex))
    all_known_dispatch_ids = ledger_dispatch_id_set | closed_res_ids | reconciled_uncertain_res_ids

    budget_state: dict[str, Any] = dict(run_state.get("budget_state") or {})
    if not budget_state:
        norm_existing = reclassify_legacy_grader_rows(existing_rows, run_state=run_state)
        prior_summary = summarize_study_accounting(norm_existing, pricing_snapshot=pricing_snapshot)
        st_prior = prior_summary["study_totals"]
        known_mon_sub = st_prior.get("known_monetary_subtotal_usd")
        confirmed_mon_total = float(known_mon_sub) if known_mon_sub is not None else 0.0
        syn_whole = (st_prior.get("synthetic_study_cost") or {}).get("whole_study_usd")
        syn_total = float(syn_whole) if syn_whole is not None else 0.0

        ledger_dispatches = sum(_row_dispatch_count(r) for r in existing_rows)
        unledgered_closed = max(0, len(closed_res_ids - ledger_dispatch_id_set))
        prior_unk_dispatches = 0
        prior_model_calls = 0
        for row_item in norm_existing:
            row_rec = reconcile_event_tree(row_item.get("events") or (), pricing_snapshot=pricing_snapshot)
            prior_model_calls += int(row_rec.get("model_calls", 0))
            missing_calls = int(row_rec["cost"]["monetary"]["coverage"]["missing"])
            if missing_calls > 0:
                prior_unk_dispatches += missing_calls
            elif row_rec["cost"].get("unclassified_legacy_usd") is not None:
                prior_unk_dispatches += 1
        total_unk_dispatches = prior_unk_dispatches + unledgered_closed + prior_uncertain
        reconciled_dispatches = max(
            ledger_dispatches + prior_uncertain,
            prior_closed_dispatches + prior_uncertain,
            len(all_known_dispatch_ids),
        )
        budget_state = {
            "attempts_count": len([r for r in existing_rows if not r.get("is_rehearsal", False)]),
            "dispatches_count": reconciled_dispatches,
            "model_calls_count": prior_model_calls,
            "tokens_total": int(st_prior["participant_tokens_all_runs"] or 0),
            "cost_usd_total": confirmed_mon_total,
            "confirmed_monetary_usd_total": confirmed_mon_total,
            "synthetic_usd_total": syn_total,
            "wall_seconds_spent": round(sum(float(r.get("elapsed_ms", 0.0)) for r in existing_rows) / 1000.0, 6),
            "unknown_cost_dispatches": total_unk_dispatches,
            "pricing_known": bool(pricing_snapshot) or (
                known_mon_sub is not None and total_unk_dispatches == 0
            ),
            "uncertain_reservations": prior_uncertain,
            "reservation_overruns": 0,
            "capacity_unverifiable": res_corrupt_init,
            "arm_confirmed_monetary_usd": {
                an: float(ad["cost"]["all_run_known_monetary_subtotal_usd"] or 0.0)
                for an, ad in prior_summary["arms"].items()
            },
        }
    else:
        budget_state.setdefault("confirmed_monetary_usd_total", float(budget_state.get("cost_usd_total") or 0.0))
        budget_state.setdefault("synthetic_usd_total", 0.0)
        budget_state.setdefault("unknown_cost_dispatches", 0)
        budget_state.setdefault("uncertain_reservations", 0)
        budget_state.setdefault("reservation_overruns", 0)
        if res_corrupt_init:
            budget_state["capacity_unverifiable"] = True
        if "arm_confirmed_monetary_usd" not in budget_state:
            norm_existing_for_arms = reclassify_legacy_grader_rows(existing_rows, run_state=run_state)
            prior_summary_for_arms = summarize_study_accounting(
                norm_existing_for_arms,
                pricing_snapshot=pricing_snapshot,
            )
            budget_state["arm_confirmed_monetary_usd"] = {
                an: float(ad["cost"]["all_run_known_monetary_subtotal_usd"] or 0.0)
                for an, ad in prior_summary_for_arms["arms"].items()
            }
        min_dispatches = max(
            sum(_row_dispatch_count(r) for r in existing_rows),
            prior_closed_dispatches,
        ) + prior_uncertain
        if int(budget_state.get("dispatches_count", 0)) < min_dispatches:
            budget_state["dispatches_count"] = min_dispatches
        if int(budget_state.get("uncertain_reservations", 0)) < prior_uncertain:
            budget_state["uncertain_reservations"] = prior_uncertain

    with _reservation_lock(run_dir):
        unresolved_res = _reconcile_unfinished_reservations(reservations_path, budget_state)
    budget_warnings: list[str] = list(run_state.get("budget_warnings") or ())
    budget_integrity_errors: list[dict[str, Any]] = list(run_state.get("budget_integrity_errors") or ())
    if res_corrupt_init:
        budget_integrity_errors.append({
            "code": "corrupt_reservation_ledger",
            "detail": str(res_info_init.get("error") or "unreadable reservations.jsonl"),
            "timestamp": _utc_now(),
        })
    if crash_recovery.get("removed_credentials"):
        budget_warnings.append(
            f"Recovered and removed {len(crash_recovery['removed_credentials'])} orphaned ephemeral credential file(s) from prior abrupt termination."
        )
    if crash_recovery.get("cleanup_failures"):
        budget_warnings.append(
            f"Failed to clean {len(crash_recovery['cleanup_failures'])} orphaned ephemeral credential file(s) from prior abrupt termination."
        )
    if unresolved_res:
        budget_warnings.append(
            f"Reconciled {len(unresolved_res)} unfinished pre-dispatch reservation(s) from prior interruption."
        )
    budget_breaches: list[str] = []
    budget_halted = False
    interrupted = False

    def _compute_upcoming_dispatch_max_cost(arm: dict[str, Any]) -> float | None:
        ex = arm["executor"]
        cand_bounds: list[float] = []
        for raw_b in (budgets.get("max_cost_per_dispatch_usd"), ex.get("max_cost_per_dispatch_usd")):
            if raw_b is not None and not isinstance(raw_b, bool) and isinstance(raw_b, (int, float)):
                cand_bounds.append(float(raw_b))
        if not cand_bounds:
            return None
        part_bound = min(cand_bounds)
        ver_cfg = manifest["verifier"]
        grader_fee = float(ver_cfg.get("cost_usd_per_grade") or 0.0)
        ver_basis = ver_cfg.get("cost_basis")
        if ver_basis == "invoice_actual":
            return round(part_bound + grader_fee, 8)
        if ver_basis in ("synthetic_fixture", "unpriced", "not_applicable") or grader_fee == 0.0:
            return round(part_bound, 8)
        # Non-zero grader fee with unknown basis cannot be bounded as confirmed monetary spend
        return None

    def _debit_dispatch(
        rec: dict[str, Any],
        elapsed_ms: float,
        grader_cost_usd: float,
        grader_ms: float,
        extra_wait_ms: float = 0.0,
        reserved_cost_usd: float | None = None,
        arm_name: str | None = None,
    ) -> None:
        del grader_cost_usd  # Grader cost is already represented with explicit provenance inside `rec`
        with _reservation_lock(run_dir):
            budget_state["dispatches_count"] = int(budget_state["dispatches_count"]) + 1
            budget_state["model_calls_count"] = int(budget_state["model_calls_count"]) + int(rec.get("model_calls", 0))
            if rec["tokens"]["total_tokens"] is not None:
                budget_state["tokens_total"] = int(budget_state["tokens_total"]) + int(rec["tokens"]["total_tokens"])
            mon_block = rec["cost"]["monetary"]
            mon_sub = mon_block["known_subtotal_usd"]
            mon_missing = int(mon_block["coverage"]["missing"])
            syn_tot = rec["cost"]["synthetic"]["total_usd"]
            unclass_leg = rec["cost"].get("unclassified_legacy_usd")

            if mon_sub is not None:
                new_mon = round(float(budget_state["confirmed_monetary_usd_total"]) + float(mon_sub), 8)
                budget_state["confirmed_monetary_usd_total"] = new_mon
                budget_state["cost_usd_total"] = new_mon
                if arm_name:
                    arm_spend = dict(budget_state.get("arm_confirmed_monetary_usd") or {})
                    arm_spend[arm_name] = round(float(arm_spend.get(arm_name, 0.0)) + float(mon_sub), 8)
                    budget_state["arm_confirmed_monetary_usd"] = arm_spend
                if reserved_cost_usd is not None and float(mon_sub) > float(reserved_cost_usd) + 1e-9:
                    budget_state["reservation_overruns"] = int(budget_state.get("reservation_overruns", 0)) + 1
                    budget_state["unknown_cost_dispatches"] = int(budget_state["unknown_cost_dispatches"]) + 1
                    budget_state["last_cost_enforcement_mode"] = "retrospective_estimate"
                    overrun_warn = (
                        f"Dispatch confirmed monetary spend ({float(mon_sub):.6f}) exceeded enforced "
                        f"per-dispatch reservation ({float(reserved_cost_usd):.6f}); "
                        "enforceable ceiling guarantee revoked for subsequent dispatches."
                    )
                    if overrun_warn not in budget_warnings:
                        budget_warnings.append(overrun_warn)
                    budget_integrity_errors.append({
                        "code": "reservation_overrun",
                        "observed_usd": round(float(mon_sub), 8),
                        "reserved_usd": round(float(reserved_cost_usd), 8),
                        "detail": overrun_warn,
                        "timestamp": _utc_now(),
                    })
                    run_state["comparison_qualified"] = False
                    blockers = list(run_state.get("qualification_blockers") or ())
                    if "budget_integrity_failure" not in blockers:
                        blockers.append("budget_integrity_failure")
                    run_state["qualification_blockers"] = blockers
            if syn_tot is not None:
                budget_state["synthetic_usd_total"] = round(float(budget_state["synthetic_usd_total"]) + float(syn_tot), 8)
            if mon_missing > 0 or unclass_leg is not None:
                budget_state["unknown_cost_dispatches"] = int(budget_state["unknown_cost_dispatches"]) + 1
            elif mon_sub is not None and int(budget_state.get("reservation_overruns", 0)) == 0:
                budget_state["pricing_known"] = True

            budget_state["wall_seconds_spent"] = round(
                float(budget_state["wall_seconds_spent"]) + (elapsed_ms + grader_ms + extra_wait_ms) / 1000.0,
                6,
            )
            run_state["budget_state"] = dict(budget_state)
            run_state["budget_integrity_errors"] = list(budget_integrity_errors)
            _save_run_state(run_dir, run_state)

    def _check_budget(
        scope: str,
        arm: dict[str, Any],
        *,
        active_reserved_cost_usd: float = 0.0,
        observed_dispatches_override: int | None = None,
        observed_cost_override: float | None = None,
        capacity_unverifiable_override: bool = False,
    ) -> dict[str, Any]:
        ex = arm["executor"]
        require_enf = bool(
            ex.get("authorized_paid", False)
            and not ex.get("allow_retrospective_cost_estimate", False)
            and not arm.get("allow_retrospective_cost_estimate", False)
        )
        ver_basis = manifest["verifier"].get("cost_basis")
        obs_cost = (
            float(observed_cost_override)
            if observed_cost_override is not None
            else float(budget_state["confirmed_monetary_usd_total"])
        )
        obs_dispatches = (
            int(observed_dispatches_override)
            if observed_dispatches_override is not None
            else int(budget_state["dispatches_count"])
        )
        is_sim_mode = bool(
            not require_enf
            and not bool(budgets.get("hard_cost_cap", False))
            and obs_cost == 0.0
            and int(budget_state.get("unknown_cost_dispatches") or 0) == 0
            and int(budget_state.get("uncertain_reservations") or 0) == 0
            and arm.get("usage_mode") != "unavailable"
            and (
                float(budget_state.get("synthetic_usd_total") or 0.0) > 0.0
                or (ver_basis == "synthetic_fixture" and ex.get("output_parser") in (None, "none"))
            )
        )
        upcoming_bound = _compute_upcoming_dispatch_max_cost(arm)
        caps = get_adapter_capabilities(arm)
        ex_enforces = bool(caps.get("enforces_hard_cost_cap", False))
        ex_max_cost = ex.get("max_cost_usd")
        arm_spend_map = budget_state.get("arm_confirmed_monetary_usd") or {}
        obs_arm_cost = float(arm_spend_map.get(arm["name"], 0.0))
        guard = evaluate_budget_guard(
            budgets,
            observed_cost_usd=obs_cost,
            observed_tokens=int(budget_state["tokens_total"]),
            observed_attempts=int(budget_state["attempts_count"]),
            observed_calls=int(budget_state["model_calls_count"]),
            observed_dispatches=obs_dispatches,
            observed_wall_seconds=float(budget_state["wall_seconds_spent"]),
            pricing_known=bool(budget_state["pricing_known"]),
            unknown_cost_dispatches=int(budget_state["unknown_cost_dispatches"]),
            uncertain_reservations=int(budget_state["uncertain_reservations"]),
            observed_synthetic_cost_usd=float(budget_state["synthetic_usd_total"]),
            simulation_mode=is_sim_mode,
            scope=scope,
            require_enforceable_cost=require_enf,
            upcoming_dispatch_max_cost_usd=upcoming_bound,
            executor_enforces_cost_cap=ex_enforces,
            executor_max_cost_usd=float(ex_max_cost) if (ex_max_cost is not None and not isinstance(ex_max_cost, bool)) else None,
            observed_arm_cost_usd=obs_arm_cost,
            active_reserved_cost_usd=active_reserved_cost_usd,
            reservation_overruns=int(budget_state.get("reservation_overruns", 0)),
            capacity_unverifiable=bool(budget_state.get("capacity_unverifiable", False) or capacity_unverifiable_override),
        )
        budget_state["last_cost_enforcement_mode"] = guard["cost_enforcement_mode"]
        budget_state["effective_max_cost_usd"] = guard["effective_max_cost_usd"]
        for w in guard["warnings"]:
            if w not in budget_warnings:
                budget_warnings.append(w)
        return guard

    def _try_acquire_reservation(
        scope: str,
        arm: dict[str, Any],
        res_id: str,
        row_meta: dict[str, Any],
    ) -> dict[str, Any]:
        """Atomically verify remaining capacity across all open reservations and record an open reservation."""
        with _reservation_lock(run_dir):
            disk_state_path = os.path.join(run_dir, "run-state.json")
            obs_cost = float(budget_state["confirmed_monetary_usd_total"])
            obs_dispatches = int(budget_state["dispatches_count"])
            try:
                if os.path.isfile(disk_state_path):
                    with open(disk_state_path, encoding="utf-8") as ds_f:
                        disk_rs = json.load(ds_f)
                    disk_bs = disk_rs.get("budget_state") or {}
                    if isinstance(disk_bs.get("confirmed_monetary_usd_total"), (int, float)):
                        obs_cost = max(obs_cost, float(disk_bs["confirmed_monetary_usd_total"]))
                    if isinstance(disk_bs.get("dispatches_count"), int):
                        obs_dispatches = max(obs_dispatches, int(disk_bs["dispatches_count"]))
            except (OSError, json.JSONDecodeError):
                pass
            rinfo = _inspect_reservations(reservations_path)
            live_dispatches = max(
                obs_dispatches,
                len(rinfo["closed_ids"] | rinfo["uncertain_ids"] | rinfo["open_ids"]),
            )
            guard = _check_budget(
                scope,
                arm,
                active_reserved_cost_usd=float(rinfo["active_reserved_cost_usd"]),
                observed_dispatches_override=live_dispatches,
                observed_cost_override=obs_cost,
                capacity_unverifiable_override=bool(rinfo["corrupt"]),
            )
            if guard["allow_dispatch"]:
                rec_row = dict(row_meta)
                rec_row.update({
                    "event": "open",
                    "reservation_id": res_id,
                    "scope": scope,
                    "arm": arm["name"],
                    "reserved_cost_usd": guard.get("reserved_cost_usd"),
                    "timestamp": _utc_now(),
                })
                _append_jsonl(reservations_path, rec_row, fsync=True)
            return guard

    # Arm-scoped warmed cache directories (strictly disjoint across arms!)
    arm_warmed_caches: dict[str, str] = {}
    for arm in arms:
        cdir = os.path.join(ephemeral_root, "warmed-caches", arm["name"])
        os.makedirs(cdir, mode=0o700, exist_ok=True)
        arm_warmed_caches[arm["name"]] = cdir

    # -----------------------------------------------------------------------
    # F01: Independently verifiable rehearsal protecting EVERY enabled arm
    # -----------------------------------------------------------------------
    rehearsal_receipts: dict[str, dict[str, Any]] = dict(run_state.get("rehearsal_receipts") or {})
    rehearsal_required = bool(exp.get("rehearse_before_run", True))
    if not rehearsal_required:
        run_state["comparison_qualified"] = False
        blockers = list(run_state.get("qualification_blockers") or ())
        if "rehearsal_disabled" not in blockers:
            blockers.append("rehearsal_disabled")
        run_state["qualification_blockers"] = blockers
    else:
        reh_seed = int(manifest["generator"].get("rehearsal_seed", int(exp["seed"]) + 1000))
        reh_dir = os.path.join(ephemeral_root, "rehearsal-gen")
        reh_frozen: dict[str, Any] | None = None
        reh_dispatched = 0

        arm_provs = (run_state.get("provenance") or {}).get("arms") or {}
        for arm in arms:
            arm_digest = _arm_config_digest(arm, run_state["suite_digest"], manifest["verifier"]["version"])
            arm_prov_digest = (arm_provs.get(arm["name"]) or {}).get("semantic_digest")
            existing_rcpt = rehearsal_receipts.get(arm["name"])
            if (
                isinstance(existing_rcpt, dict)
                and existing_rcpt.get("passed") is True
                and existing_rcpt.get("arm_config_digest") == arm_digest
                and (arm_prov_digest is None or existing_rcpt.get("provenance_digest") == arm_prov_digest)
            ):
                continue

            if cancel_after_rehearsals is not None and reh_dispatched >= cancel_after_rehearsals:
                interrupted = True
                break

            # F02: Check budget BEFORE EVERY rehearsal dispatch!
            guard = _check_budget("rehearsal", arm)
            if not guard["allow_dispatch"]:
                budget_halted = True
                budget_breaches = list(guard["breached"])
                break

            if reh_frozen is None:
                reh_split = "rehearsal" if "rehearsal" in manifest["data_permissions"]["allowed_splits"] else "dev"
                reh_frozen = generate_cases(suite_real, seed=reh_seed, clock=exp.get("clock"), split=reh_split, out_dir=reh_dir)
            # Pick a harmless normal rehearsal case when available
            normal_rehs = [c for c in reh_frozen["cases"] if c.get("kind") == "normal"]
            reh_case = normal_rehs[0] if normal_rehs else reh_frozen["cases"][0]

            att_id = f"rehearsal-{arm['name']}-{reh_case['case_id']}-d{budget_state['dispatches_count']}"
            ws = os.path.join(ephemeral_root, "attempts", att_id, "workspace")
            a_home = os.path.join(ephemeral_root, "attempts", att_id, "home")
            a_tmp = os.path.join(ephemeral_root, "attempts", att_id, "tmp")
            a_cache = os.path.join(ephemeral_root, "attempts", att_id, "cache")
            if os.path.exists(ws):
                shutil.rmtree(ws)
            shutil.copytree(reh_case["participant_dir"], ws)
            os.chmod(ws, 0o700)
            for d in (a_home, a_tmp, a_cache):
                os.makedirs(d, mode=0o700, exist_ok=True)

            # Isolation preflight
            preflight_trust_check(
                requested_profile=exp["profile"],
                candidate_id=f"rehearsal:{arm['name']}@{exp['experiment_id']}",
                workspace_dir=ws,
                private_dir=reh_case["private_dir"],
                network_policy="allowlist" if arm.get("network_egress") else "none",
                allowed_export_fields=("run_id", "arms_summary", "study_totals", "gate_outcomes"),
                sandbox_backend=str(arm["executor"].get("sandbox") or "auto"),
            )

            eff_timeout = float(arm["executor"].get("timeout_seconds") or 15.0)
            if guard["remaining_wall_seconds"] is not None:
                eff_timeout = min(eff_timeout, float(guard["remaining_wall_seconds"]))

            reh_planted = _extract_private_sentinels(reh_case["private_dir"])
            reh_payload_bytes = compute_workspace_input_bytes(ws)
            res_id = f"res-{att_id}"
            reh_acq = _try_acquire_reservation(
                "rehearsal",
                arm,
                res_id,
                {"case_id": reh_case["case_id"]},
            )
            if not reh_acq["allow_dispatch"]:
                budget_halted = True
                budget_breaches = list(reh_acq["breached"])
                break
            guard = reh_acq
            reh_svc_dir = os.path.join(ephemeral_root, "rehearsal-services", att_id)
            with _case_declarative_services(reh_case, ws, reh_svc_dir) as reh_svc_meta:
                reh_ws_digest = workspace_manifest_sha256(ws)
                try:
                    ex_res = run_attempt_executor(
                        arm_config=arm,
                        attempt_id=att_id,
                        case_id=reh_case["case_id"],
                        suite_dir=suite_real,
                        workspace_dir=ws,
                        attempt_home=a_home,
                        attempt_tmp=a_tmp,
                        attempt_cache=a_cache,
                        private_paths=[frozen["private_root"], reh_frozen["private_root"]],
                        budget_seconds=eff_timeout,
                        experiment_budgets=budgets,
                        pricing_snapshot=pricing_snapshot,
                        telemetry_dir=telemetry_dir,
                        command_override=arm.get("rehearsal_command"),
                        clock_fn=clk,
                        _test_exec_duration_hook=_test_exec_duration_hook,
                        run_id=run_state["run_id"],
                        logical_attempt_id=att_id,
                        pair_id=f"rehearsal-{reh_case['case_id']}",
                        is_rehearsal=True,
                        planted_markers=reh_planted,
                        enforced_dispatch_cost_cap_usd=guard.get("reserved_cost_usd"),
                        remaining_cost_headroom_usd=guard.get("remaining_cost_headroom_usd"),
                        seed=reh_seed,
                        expected_workspace_digest=reh_ws_digest,
                    )
                except BenchError as exc:
                    with _reservation_lock(run_dir):
                        _append_jsonl(
                            reservations_path,
                            {"event": "close", "reservation_id": res_id, "status": "error", "timestamp": _utc_now()},
                            fsync=True,
                        )
                    rehearsal_receipts[arm["name"]] = {
                        "passed": False,
                        "arm_config_digest": arm_digest,
                        "provenance_digest": arm_prov_digest,
                        "case_id": reh_case["case_id"],
                        "reason": str(exc),
                        "timestamp": _utc_now(),
                    }
                    run_state["rehearsal_receipts"] = rehearsal_receipts
                    run_state["comparison_qualified"] = False
                    run_state["status"] = "rehearsal_failed"
                    _save_run_state(run_dir, run_state)
                    raise BenchError(
                        "rehearsal_failed",
                        f"arms.{arm['name']}.rehearsal",
                        f"rehearsal failed for arm {arm['name']!r}: {exc.reason}",
                        exc.correction,
                        exit_code=exc.exit_code,
                        details={"arm": arm["name"], "cause": exc.to_dict()},
                    ) from exc

                with _reservation_lock(run_dir):
                    _append_jsonl(
                        reservations_path,
                        {"event": "close", "reservation_id": res_id, "status": ex_res["status"], "timestamp": _utc_now()},
                        fsync=True,
                    )
                reh_dispatched += 1

                write_trajectory_jsonl(
                    os.path.join(trajectories_dir, f"{att_id}.jsonl"),
                    ex_res.get("trajectory_events") or (),
                )
                _merge_dynamic_provenance(
                    run_dir,
                    run_state,
                    arm["name"],
                    discovered_cache=ex_res.get("discovered_cache_inventory"),
                    tools_invoked=(ex_res.get("trajectory_summary") or {}).get("tools_invoked") or (),
                )

                for ev in ex_res["events"]:
                    ev["category"] = "rehearsal"

                ver = verify_attempt(
                    suite_real=suite_real,
                    manifest=manifest,
                    case_entry=reh_case,
                    workspace_dir=ws,
                    exec_result=ex_res,
                    planted_markers=reh_planted,
                    service_meta=reh_svc_meta,
                    run_id=run_state["run_id"],
                    seed=reh_seed,
                    arm_name=arm["name"],
                    expected_workspace_digest=reh_ws_digest,
                )
            reh_events = list(ex_res["events"])
            if ver.get("grader_cost_usd", 0.0) > 0.0:
                reh_g_cost, reh_g_app = _build_grader_cost_obj(
                    float(ver["grader_cost_usd"]),
                    ver.get("grader_cost_basis"),
                )
                reh_events.append({
                    "event_id": f"{run_state['run_id']}:{att_id}:grader",
                    "request_id": f"{run_state['run_id']}:{att_id}",
                    "span_id": f"{run_state['run_id']}:{att_id}:grader-span",
                    "category": "rehearsal",
                    "phase": "grader",
                    "start_ms": ex_res["elapsed_ms"],
                    "end_ms": ex_res["elapsed_ms"] + ver.get("grader_time_ms", 0.0),
                    "usage": {"status": "unavailable", "source": "grader"},
                    "cost": reh_g_cost,
                    "cost_applicable": reh_g_app,
                })
            reh_mi = ex_res.get("model_identity") or {}
            reh_defensible = bool(
                reh_mi.get("policy") == "not_applicable"
                or (reh_mi.get("observed") or {}).get("model") is not None
            )
            rec = reconcile_event_tree(
                reh_events,
                pricing_snapshot=pricing_snapshot,
                model_identity_defensible=reh_defensible,
            )
            _debit_dispatch(
                rec,
                ex_res["elapsed_ms"],
                ver.get("grader_cost_usd", 0.0),
                ver.get("grader_time_ms", 0.0),
                reserved_cost_usd=guard.get("reserved_cost_usd"),
                arm_name=arm["name"],
            )

            # Evaluate all rehearsal qualification checks
            metering_required = bool(arm.get("require_metering", False) or arm.get("usage_mode") == "required")
            metering_ok = (ex_res["telemetry_fault"] is None) and (
                not metering_required or rec["tokens"]["status"] != "unavailable"
            )
            exec_ok = (
                ex_res["status"] == "completed"
                and ex_res["returncode"] == 0
                and not ex_res.get("cleanup_errors")
                and not ex_res.get("infra_failure_reason")
            )
            verifier_ok = bool(ver["passed"])
            mi = ex_res.get("model_identity") or {}
            model_id_ok = (
                bool(mi.get("verified_match"))
                if mi.get("policy") == "verified_model"
                else True
            )
            reh_checks = {
                "executor_completed_zero": exec_ok,
                "telemetry_healthy": ex_res["telemetry_fault"] is None,
                "mandatory_metering_present": metering_ok,
                "verifier_passed": verifier_ok,
                "model_identity_verified": model_id_ok,
            }
            reh_passed = all(reh_checks.values())

            row = {
                "schema_version": ATTEMPT_SCHEMA_VERSION,
                "run_id": run_state["run_id"],
                "attempt_id": att_id,
                "pair_id": f"rehearsal-{reh_case['case_id']}",
                "arm": arm["name"],
                "case_id": reh_case["case_id"],
                "family_id": reh_case["family_id"],
                "seed": reh_seed,
                "repeat_idx": 0,
                "is_rehearsal": True,
                "eligible": False,
                "invalidation_reason": "rehearsal" if reh_passed else "rehearsal_failed",
                "failure_classification": "rehearsal",
                "infra_failure_reason": ex_res.get("infra_failure_reason"),
                "cleanup_errors": ex_res.get("cleanup_errors") or [],
                "provenance_digest": arm_prov_digest,
                "model_identity": mi,
                "trajectory_summary": ex_res.get("trajectory_summary"),
                "task_payload_bytes": reh_payload_bytes,
                "redaction_counts": ex_res.get("redaction_counts") or {},
                "discovered_cache_inventory": ex_res.get("discovered_cache_inventory"),
                "status": ex_res["status"],
                "elapsed_ms": round(ex_res["elapsed_ms"] + ver.get("grader_time_ms", 0.0), 3),
                "retry_count": 0,
                "participant_claimed_success": ex_res["participant_claimed_success"],
                "events": reh_events,
                "reconciled_usage": rec,
                "verdict": ver,
                "telemetry_fault": ex_res["telemetry_fault"],
                "rehearsal_checks": reh_checks,
                "timestamp": _utc_now(),
            }
            _append_jsonl(ledger_path, row)

            rehearsal_receipts[arm["name"]] = {
                "passed": reh_passed,
                "arm_config_digest": arm_digest,
                "provenance_digest": arm_prov_digest,
                "case_id": reh_case["case_id"],
                "checks": reh_checks,
                "model_identity": mi,
                "telemetry_fault": ex_res["telemetry_fault"],
                "executor_status": ex_res["status"],
                "returncode": ex_res["returncode"],
                "timestamp": _utc_now(),
            }
            run_state["rehearsal_receipts"] = rehearsal_receipts
            _save_run_state(run_dir, run_state)

            if not reh_passed:
                run_state["comparison_qualified"] = False
                run_state["status"] = "rehearsal_failed"
                _save_run_state(run_dir, run_state)
                if ex_res["telemetry_fault"]:
                    raise BenchError(
                        "rehearsal_telemetry_failed",
                        f"arms.{arm['name']}.telemetry",
                        f"rehearsal detected broken telemetry: {ex_res['telemetry_fault']}",
                        "Fix the arm's telemetry/usage channel before running counted cases.",
                        exit_code=4,
                    )
                failed_names = [k for k, ok in reh_checks.items() if not ok]
                raise BenchError(
                    "rehearsal_failed",
                    f"arms.{arm['name']}.rehearsal",
                    f"arm {arm['name']!r} failed rehearsal checks: {', '.join(failed_names)} (status={ex_res['status']}, rc={ex_res['returncode']})",
                    "Repair the failing arm configuration, executor, verifier, or meter and retry.",
                    exit_code=4,
                    details={"arm": arm["name"], "checks": reh_checks},
                )

        if not budget_halted and not interrupted:
            # Final F01 gate: verify EVERY enabled arm has a passing non-stale receipt
            for arm in arms:
                arm_digest = _arm_config_digest(arm, run_state["suite_digest"], manifest["verifier"]["version"])
                rcpt = rehearsal_receipts.get(arm["name"])
                if not (isinstance(rcpt, dict) and rcpt.get("passed") is True and rcpt.get("arm_config_digest") == arm_digest):
                    raise BenchError(
                        "rehearsal_incomplete",
                        f"arms.{arm['name']}.rehearsal",
                        f"arm {arm['name']!r} lacks a valid passing rehearsal receipt",
                        "Complete rehearsal for every enabled arm before counted work.",
                        exit_code=4,
                    )
            run_state["comparison_qualified"] = True
            run_state["qualification_blockers"] = []
            _save_run_state(run_dir, run_state)

    # -----------------------------------------------------------------------
    # Main counted execution loop following frozen F04 schedule
    # -----------------------------------------------------------------------
    planned_schedule: list[dict[str, Any]] = list(run_state["planned_schedule"])
    dispatched_order: list[dict[str, Any]] = list(run_state.get("dispatched_order") or ())
    new_attempts_executed = 0

    if not budget_halted and not interrupted:
        for slot in planned_schedule:
            slot_index = int(slot["slot_index"])
            arm = arms_by_name[slot["arm"]]
            case = cases_by_id[slot["case_id"]]
            rep = int(slot["repeat_idx"])
            key = (arm["name"], case["case_id"], rep)
            if slot_index in completed_slots or key in completed_keys:
                continue

            if cancel_after_attempts is not None and new_attempts_executed >= cancel_after_attempts:
                interrupted = True
                break
            if cancel_event is not None and cancel_event.is_set():
                interrupted = True
                break

            fam = family_map.get(case["family_id"]) or {}
            req_mem = fam.get("memory_mb")
            cap_mem = budgets.get("max_memory_mb")
            if req_mem is not None and cap_mem is not None and int(req_mem) > int(cap_mem):
                att_id = f"att-{arm['name']}-{case['case_id']}-r{rep}"
                row = {
                    "schema_version": ATTEMPT_SCHEMA_VERSION,
                    "run_id": run_state["run_id"],
                    "slot_index": slot_index,
                    "phase": slot.get("phase", "main"),
                    "attempt_id": att_id,
                    "pair_id": slot["pair_id"],
                    "arm": arm["name"],
                    "case_id": case["case_id"],
                    "family_id": case["family_id"],
                    "seed": int(exp["seed"]),
                    "repeat_idx": rep,
                    "is_rehearsal": False,
                    "eligible": False,
                    "invalidation_reason": f"insufficient_memory_ceiling ({req_mem}MB > {cap_mem}MB)",
                    "status": "blocked_resource",
                    "elapsed_ms": 0.0,
                    "summed_effort_ms": 0.0,
                    "tries": [],
                    "retry_count": 0,
                    "participant_claimed_success": False,
                    "events": [],
                    "reconciled_usage": reconcile_event_tree([], pricing_snapshot=pricing_snapshot),
                    "verdict": {
                        "outcome_status": "infra_invalid",
                        "passed": False,
                        "weighted_score": 0.0,
                        "dimensions": {},
                        "behavioral": {},
                        "hard_gates": {},
                        "assertions": [],
                        "contributions": [],
                        "grader_version": manifest["verifier"]["version"],
                        "grader_time_ms": 0.0,
                        "grader_cost_usd": 0.0,
                        "grader_cost_basis": "not_applicable",
                    },
                    "timestamp": _utc_now(),
                }
                _append_jsonl(ledger_path, row)
                completed_slots.add(slot_index)
                completed_keys.add(key)
                continue

            # F02: Pre-dispatch budget check before try 0 of this slot
            guard0 = _check_budget("study", arm)
            if not guard0["allow_dispatch"]:
                budget_halted = True
                budget_breaches = list(guard0["breached"])
                break

            max_retries = int(arm.get("max_retries", 0))
            backoff_s = float(arm.get("retry_backoff_seconds", 0.0))
            all_attempt_events: list[dict[str, Any]] = []
            all_trajectory_events: list[dict[str, Any]] = []
            tries_records: list[dict[str, Any]] = []
            final_exec: dict[str, Any] | None = None
            final_ver: dict[str, Any] | None = None
            retries_used = 0
            att_id = f"att-{arm['name']}-{case['case_id']}-r{rep}"
            cache_profile = str(arm.get("cache_profile") or "fresh")
            case_planted = _extract_private_sentinels(case["private_dir"])
            task_payload_bytes: int | None = None
            all_cleanup_errors: list[dict[str, Any]] = []
            all_redaction_counts: dict[str, int] = {}

            total_elapsed_ms = 0.0
            total_active_ms = 0.0
            total_backoff_ms = 0.0
            total_grading_ms = 0.0
            first_response_ms: float | None = None
            first_useful_result_ms: float | None = None
            participant_finish_ms: float | None = None
            verified_completion_ms: float | None = None
            halted_mid_retries = False

            for try_idx in range(max_retries + 1):
                if try_idx > 0:
                    # Apply backoff wait before retry and account it in elapsed wall time & budget!
                    if backoff_s > 0.0:
                        rem_before_sleep = _check_budget("study", arm).get("remaining_wall_seconds")
                        if rem_before_sleep is not None and rem_before_sleep <= backoff_s:
                            budget_halted = True
                            budget_breaches = [f"max_wall_seconds insufficient for retry backoff ({rem_before_sleep:.3f}s <= {backoff_s:.3f}s)"]
                            halted_mid_retries = True
                            break
                        sleeper(backoff_s)
                        backoff_ms = round(backoff_s * 1000.0, 3)
                        total_backoff_ms = round(total_backoff_ms + backoff_ms, 3)
                        total_elapsed_ms = round(total_elapsed_ms + backoff_ms, 3)
                        budget_state["wall_seconds_spent"] = round(float(budget_state["wall_seconds_spent"]) + backoff_s, 6)
                        if tries_records:
                            tries_records[-1]["backoff_after_ms"] = backoff_ms

                    # F02: Check budget BEFORE EVERY RETRY!
                    retry_guard = _check_budget("study", arm)
                    if not retry_guard["allow_dispatch"]:
                        budget_halted = True
                        budget_breaches = list(retry_guard["breached"])
                        halted_mid_retries = True
                        break
                    active_guard = retry_guard
                else:
                    active_guard = guard0

                sub_id = f"{att_id}-t{try_idx}"
                base_att_dir = os.path.join(ephemeral_root, "attempts", sub_id)
                ws = os.path.join(base_att_dir, "workspace")
                a_home = os.path.join(base_att_dir, "home")
                a_tmp = os.path.join(base_att_dir, "tmp")
                a_cache = arm_warmed_caches[arm["name"]] if cache_profile == "warmed" else os.path.join(base_att_dir, "cache")
                if os.path.exists(ws):
                    shutil.rmtree(ws)
                shutil.copytree(case["participant_dir"], ws)
                os.chmod(ws, 0o700)
                for d in (a_home, a_tmp, a_cache):
                    os.makedirs(d, mode=0o700, exist_ok=True)

                preflight_trust_check(
                    requested_profile=exp["profile"],
                    candidate_id=f"{arm['name']}@{exp['experiment_id']}",
                    workspace_dir=ws,
                    private_dir=case["private_dir"],
                    network_policy="allowlist" if arm.get("network_egress") else "none",
                    allowed_export_fields=("run_id", "arms_summary", "study_totals", "gate_outcomes"),
                    sandbox_backend=str(arm["executor"].get("sandbox") or "auto"),
                )

                configured_timeout = float(arm.get("budget_seconds") or fam.get("budget_seconds") or 15.0)
                if active_guard["remaining_wall_seconds"] is not None:
                    if float(active_guard["remaining_wall_seconds"]) <= 0.0:
                        budget_halted = True
                        budget_breaches = ["max_wall_seconds reached before dispatch"]
                        halted_mid_retries = True
                        break
                    eff_timeout = min(configured_timeout, float(active_guard["remaining_wall_seconds"]))
                else:
                    eff_timeout = configured_timeout

                if task_payload_bytes is None:
                    task_payload_bytes = compute_workspace_input_bytes(ws)

                res_id = f"res-{sub_id}"
                acq_guard = _try_acquire_reservation(
                    "study",
                    arm,
                    res_id,
                    {"slot_index": slot_index, "case_id": case["case_id"], "try_idx": try_idx},
                )
                if not acq_guard["allow_dispatch"]:
                    budget_halted = True
                    budget_breaches = list(acq_guard["breached"])
                    halted_mid_retries = True
                    break
                active_guard = acq_guard
                att_svc_dir = os.path.join(base_att_dir, "services")
                try_offset_start = total_elapsed_ms
                with _case_declarative_services(case, ws, att_svc_dir) as att_svc_meta:
                    att_ws_digest = workspace_manifest_sha256(ws)
                    ex_res = run_attempt_executor(
                        arm_config=arm,
                        attempt_id=sub_id,
                        case_id=case["case_id"],
                        suite_dir=suite_real,
                        workspace_dir=ws,
                        attempt_home=a_home,
                        attempt_tmp=a_tmp,
                        attempt_cache=a_cache,
                        private_paths=[frozen["private_root"]],
                        budget_seconds=eff_timeout,
                        experiment_budgets=budgets,
                        pricing_snapshot=pricing_snapshot,
                        cancel_event=cancel_event,
                        telemetry_dir=telemetry_dir,
                        clock_fn=clk,
                        _test_exec_duration_hook=_test_exec_duration_hook,
                        run_id=run_state["run_id"],
                        logical_attempt_id=att_id,
                        pair_id=slot["pair_id"],
                        slot_index=slot_index,
                        is_rehearsal=False,
                        retry_idx=try_idx,
                        planted_markers=case_planted,
                        enforced_dispatch_cost_cap_usd=active_guard.get("reserved_cost_usd"),
                        remaining_cost_headroom_usd=active_guard.get("remaining_cost_headroom_usd"),
                        seed=int(exp["seed"]),
                        expected_workspace_digest=att_ws_digest,
                    )
                    with _reservation_lock(run_dir):
                        _append_jsonl(
                            reservations_path,
                            {
                                "event": "close",
                                "reservation_id": res_id,
                                "status": ex_res["status"],
                                "timestamp": _utc_now(),
                            },
                            fsync=True,
                        )

                    all_trajectory_events.extend(ex_res.get("trajectory_events") or ())
                    all_cleanup_errors.extend(ex_res.get("cleanup_errors") or ())
                    for rk, rv in (ex_res.get("redaction_counts") or {}).items():
                        all_redaction_counts[rk] = all_redaction_counts.get(rk, 0) + int(rv)
                    _merge_dynamic_provenance(
                        run_dir,
                        run_state,
                        arm["name"],
                        discovered_cache=ex_res.get("discovered_cache_inventory"),
                        tools_invoked=(ex_res.get("trajectory_summary") or {}).get("tools_invoked") or (),
                    )

                    # Shift span start/end timestamps onto the attempt-wide monotonic timeline,
                    # strictly preserving `None` for unmeasured multi-turn events!
                    try_events: list[dict[str, Any]] = []
                    for ev in ex_res["events"]:
                        ev_copy = dict(ev)
                        s_raw = ev_copy.get("start_ms")
                        e_raw = ev_copy.get("end_ms")
                        if (
                            isinstance(s_raw, (int, float))
                            and not isinstance(s_raw, bool)
                            and isinstance(e_raw, (int, float))
                            and not isinstance(e_raw, bool)
                        ):
                            ev_copy["start_ms"] = round(try_offset_start + float(s_raw), 3)
                            ev_copy["end_ms"] = round(try_offset_start + float(e_raw), 3)
                        else:
                            ev_copy["start_ms"] = None
                            ev_copy["end_ms"] = None
                        try_events.append(ev_copy)

                    ver = verify_attempt(
                        suite_real=suite_real,
                        manifest=manifest,
                        case_entry=case,
                        workspace_dir=ws,
                        exec_result=ex_res,
                        planted_markers=case_planted,
                        service_meta=att_svc_meta,
                        run_id=run_state["run_id"],
                        seed=int(exp["seed"]),
                        arm_name=arm["name"],
                        expected_workspace_digest=att_ws_digest,
                    )

                try_exec_ms = float(ex_res["elapsed_ms"])
                try_grader_ms = float(ver.get("grader_time_ms", 0.0))
                try_grader_cost = float(ver.get("grader_cost_usd", 0.0))

                # F03: Record grader charge for EVERY graded retry with explicit provenance
                if try_grader_cost > 0.0 or try_grader_ms > 0.0:
                    try_g_cost, try_g_app = _build_grader_cost_obj(
                        try_grader_cost,
                        ver.get("grader_cost_basis"),
                    )
                    try_events.append({
                        "event_id": f"{run_state['run_id']}:{sub_id}:grader",
                        "request_id": f"{run_state['run_id']}:{att_id}",
                        "span_id": f"{run_state['run_id']}:{sub_id}:grader-span",
                        "category": "grading",
                        "phase": "grader",
                        "start_ms": round(try_offset_start + try_exec_ms, 3),
                        "end_ms": round(try_offset_start + try_exec_ms + try_grader_ms, 3),
                        "usage": {"status": "unavailable", "source": "grader"},
                        "cost": try_g_cost,
                        "cost_applicable": try_g_app,
                    })

                all_attempt_events.extend(try_events)
                try_mi = ex_res.get("model_identity") or {}
                try_defensible = bool(
                    try_mi.get("policy") == "not_applicable"
                    or (try_mi.get("observed") or {}).get("model") is not None
                )
                try_rec = reconcile_event_tree(
                    try_events,
                    pricing_snapshot=pricing_snapshot,
                    model_identity_defensible=try_defensible,
                )
                _debit_dispatch(
                    try_rec,
                    try_exec_ms,
                    try_grader_cost,
                    try_grader_ms,
                    reserved_cost_usd=active_guard.get("reserved_cost_usd"),
                    arm_name=arm["name"],
                )

                if first_response_ms is None and ex_res.get("first_response_ms") is not None:
                    first_response_ms = round(try_offset_start + float(ex_res["first_response_ms"]), 3)
                participant_finish_ms = round(try_offset_start + try_exec_ms, 3)
                total_active_ms = round(total_active_ms + try_exec_ms, 3)
                total_grading_ms = round(total_grading_ms + try_grader_ms, 3)
                total_elapsed_ms = round(try_offset_start + try_exec_ms + try_grader_ms, 3)
                verified_completion_ms = total_elapsed_ms
                if first_useful_result_ms is None and ver["passed"]:
                    first_useful_result_ms = total_elapsed_ms

                tries_records.append({
                    "try_idx": try_idx,
                    "sub_attempt_id": sub_id,
                    "reservation_id": res_id,
                    "status": ex_res["status"],
                    "returncode": ex_res["returncode"],
                    "start_offset_ms": try_offset_start,
                    "elapsed_ms": try_exec_ms,
                    "grader_time_ms": try_grader_ms,
                    "grader_cost_usd": try_grader_cost,
                    "backoff_after_ms": 0.0,
                    "verdict_passed": bool(ver["passed"]),
                    "outcome_status": ver["outcome_status"],
                })

                final_exec = ex_res
                final_ver = ver
                retries_used = try_idx
                if ver["passed"] or ex_res["cancelled"]:
                    break

            if final_exec is None or final_ver is None:
                break

            write_trajectory_jsonl(
                os.path.join(trajectories_dir, f"{att_id}.jsonl"),
                all_trajectory_events,
            )

            final_mi = final_exec.get("model_identity") or {}
            final_defensible = bool(
                final_mi.get("policy") == "not_applicable"
                or (final_mi.get("observed") or {}).get("model") is not None
            )
            rec = reconcile_event_tree(
                all_attempt_events,
                pricing_snapshot=pricing_snapshot,
                model_identity_defensible=final_defensible,
            )
            infra_reasons: list[str] = []
            ver_status = str(final_ver.get("outcome_status") or "")
            if ver_status in _INELIGIBLE_VERIFIER_STATUSES:
                infra_reasons.append(str(final_ver.get("reason") or f"verifier_{ver_status}"))
            if final_exec["status"] == "infra_error":
                infra_reasons.append(str(final_exec.get("infra_failure_reason") or "executor_infra_error"))
            elif final_exec.get("infra_failure_reason"):
                infra_reasons.append(str(final_exec["infra_failure_reason"]))
            if all_cleanup_errors and "credential_cleanup_failed" not in infra_reasons:
                infra_reasons.append("credential_cleanup_failed")
            if final_mi.get("policy") == "verified_model" and not final_mi.get("verified_match"):
                mm_detail = "; ".join(final_mi.get("mismatches") or ()) or "observed model identity unconfirmed"
                infra_reasons.append(f"model_identity_mismatch: {mm_detail}")

            infra_invalid = bool(infra_reasons)
            invalidation_reason = "; ".join(infra_reasons) if infra_invalid else None
            if infra_invalid:
                if ver_status not in _INELIGIBLE_VERIFIER_STATUSES:
                    final_ver = dict(final_ver)
                    final_ver["original_outcome_status"] = final_ver.get("outcome_status")
                    final_ver["outcome_status"] = "infra_invalid"
                    final_ver["passed"] = False
                    final_ver["reason"] = invalidation_reason
                failure_classification = "infrastructure"
            else:
                failure_classification = "none" if bool(final_ver.get("passed")) else "product"

            arm_prov_digest = ((run_state.get("provenance") or {}).get("arms") or {}).get(arm["name"], {}).get("semantic_digest")
            row = {
                "schema_version": ATTEMPT_SCHEMA_VERSION,
                "run_id": run_state["run_id"],
                "slot_index": slot_index,
                "phase": slot.get("phase", "main"),
                "position_in_pair": slot.get("position_in_pair", 0),
                "attempt_id": att_id,
                "pair_id": slot["pair_id"],
                "arm": arm["name"],
                "cache_profile": cache_profile,
                "case_id": case["case_id"],
                "family_id": case["family_id"],
                "seed": int(exp["seed"]),
                "repeat_idx": rep,
                "is_rehearsal": False,
                "eligible": not infra_invalid,
                "invalidation_reason": invalidation_reason,
                "failure_classification": failure_classification,
                "infra_failure_reason": final_exec.get("infra_failure_reason"),
                "cleanup_errors": all_cleanup_errors,
                "provenance_digest": arm_prov_digest,
                "model_identity": final_mi,
                "trajectory_summary": final_exec.get("trajectory_summary"),
                "task_payload_bytes": task_payload_bytes,
                "redaction_counts": all_redaction_counts,
                "discovered_cache_inventory": final_exec.get("discovered_cache_inventory"),
                "status": final_exec["status"],
                "elapsed_ms": total_elapsed_ms,
                "summed_effort_ms": rec["latency"]["accumulated_ms"],
                "phases_ms": {
                    "active": total_active_ms,
                    "queue": 0.0,
                    "approval": 0.0,
                    "backoff": total_backoff_ms,
                    "grading": total_grading_ms,
                    "downtime": 0.0,
                },
                "milestones_ms": {
                    "first_response_ms": first_response_ms,
                    "first_useful_result_ms": first_useful_result_ms,
                    "participant_finish_ms": participant_finish_ms,
                    "verified_completion_ms": verified_completion_ms,
                },
                "tries": tries_records,
                "retry_count": retries_used,
                "applied_sandbox": final_exec["applied_sandbox"],
                "executor_kind": final_exec["executor_kind"],
                "participant_claimed_success": final_exec["participant_claimed_success"],
                "events": all_attempt_events,
                "reconciled_usage": rec,
                "verdict": final_ver,
                "telemetry_fault": final_exec["telemetry_fault"],
                "timestamp": _utc_now(),
            }
            _append_jsonl(ledger_path, row)
            completed_slots.add(slot_index)
            completed_keys.add(key)
            dispatched_order.append({
                "slot_index": slot_index,
                "phase": slot.get("phase", "main"),
                "arm": arm["name"],
                "case_id": case["case_id"],
                "pair_id": slot["pair_id"],
                "repeat_idx": rep,
            })
            budget_state["attempts_count"] = int(budget_state["attempts_count"]) + 1
            run_state["budget_state"] = dict(budget_state)
            run_state["dispatched_order"] = dispatched_order
            _save_run_state(run_dir, run_state)
            new_attempts_executed += 1

            if halted_mid_retries:
                break

    total_expected = len(planned_schedule)
    completed_count = len(completed_slots)
    run_state["status"] = (
        "budget_halted"
        if budget_halted
        else ("interrupted" if interrupted else ("completed" if completed_count >= total_expected else "partial"))
    )
    run_state["completed_slots"] = completed_count
    run_state["total_slots"] = total_expected
    run_state["budget_warnings"] = budget_warnings
    run_state["budget_breaches"] = budget_breaches
    run_state["budget_integrity_errors"] = budget_integrity_errors
    run_state["budget_state"] = dict(budget_state)
    run_state["dispatched_order"] = dispatched_order
    _save_run_state(run_dir, run_state)

    return report_run(os.path.dirname(os.path.dirname(run_dir)), run_id=run_state["run_id"])


def run_experiment(
    experiment_path: str,
    *,
    state_dir: str,
    dry_run: bool = False,
    cancel_after_attempts: int | None = None,
    cancel_after_rehearsals: int | None = None,
    cancel_event: threading.Event | None = None,
    clock_fn: Callable[[], float] | None = None,
    sleep_fn: Callable[[float], None] | None = None,
    _test_exec_duration_hook: Callable[[float], float] | None = None,
) -> dict[str, Any]:
    """Run an experiment comparison config end-to-end and persist local ledger/reports."""
    exp_abs = os.path.abspath(experiment_path)
    exp = validate_experiment_config(load_data_file(exp_abs))

    suite_path = exp["suite_path"]
    if not os.path.isabs(suite_path):
        suite_path = os.path.join(os.path.dirname(exp_abs), suite_path)
    val_info = validate_suite(suite_path)
    suite_real = val_info["suite_dir"]
    manifest = val_info["manifest"]

    # Refuse unsupported `verified_model` policy BEFORE generating cases or dispatching anything
    for arm in exp["arms"]:
        check_model_verification_support(arm)

    if exp["profile"] == "protected":
        with tempfile.TemporaryDirectory(prefix="scout-preflight-") as tmp_pf:
            p_ws = os.path.join(tmp_pf, "ws")
            p_priv = os.path.join(tmp_pf, "priv")
            os.makedirs(p_ws, mode=0o700)
            mark_private_directory(p_priv)
            preflight_trust_check(
                requested_profile="protected",
                candidate_id=exp["experiment_id"],
                workspace_dir=p_ws,
                private_dir=p_priv,
                network_policy="none",
                allowed_export_fields=("run_id", "arms_summary", "study_totals"),
                sandbox_backend="docker",
            )

    strategy = str(
        exp.get("schedule_strategy")
        or ("randomized" if exp.get("randomize_order", False) else "fixed")
    )

    if dry_run:
        budgets = exp.get("budgets") or {}
        repeats = int(exp.get("repeats", 1))
        return {
            "dry_run": True,
            "experiment_id": exp["experiment_id"],
            "suite_id": manifest["suite_id"],
            "suite_version": manifest["version"],
            "profile": exp["profile"],
            "seed": exp["seed"],
            "schedule_strategy": strategy,
            "arms": [a["name"] for a in exp["arms"]],
            "repeats": repeats,
            "budgets": budgets,
            "estimated_cost_usd_range": budgets.get("estimated_cost_usd_range", "unavailable"),
            "promotion_eligible": False,
        }

    cal_receipt = None
    if exp.get("calibrate_before_run", False):
        cal_receipt = calibrate_suite(suite_real, seed=int(exp["seed"]), clock=exp.get("clock"))
        if not cal_receipt["passed"]:
            raise BenchError(
                "calibration_failed",
                "calibration",
                "suite failed executable calibration before run",
                "Inspect calibration check failures and repair suite verifier or fixtures.",
                details={"calibration": cal_receipt},
            )

    state_abs = os.path.abspath(state_dir)
    runs_root = os.path.join(state_abs, "runs")
    os.makedirs(runs_root, mode=0o700, exist_ok=True)
    run_id = f"{exp['experiment_id']}-{int(time.time() * 1000)}-{canonical_sha256({'e': exp['experiment_id'], 's': exp['seed'], 't': time.monotonic_ns()})[:6]}"
    run_dir = os.path.join(runs_root, run_id)
    os.makedirs(run_dir, mode=0o700, exist_ok=True)

    gen_dir = os.path.join(run_dir, "ephemeral", "generated")
    frozen = generate_cases(
        suite_real,
        seed=int(exp["seed"]),
        clock=exp.get("clock"),
        split=str(exp.get("split") or "dev"),
        out_dir=gen_dir,
    )

    planned_schedule, schedule_balance = build_schedule(
        exp["arms"],
        frozen["cases"],
        repeats=int(exp.get("repeats", 1)),
        strategy=strategy,
        seed=int(exp["seed"]),
        directed_cases=exp.get("directed_cases") or (),
    )

    # Build canonical per-arm provenance manifests & freeze immutable input pins BEFORE any dispatch
    experiment_digest = canonical_sha256(exp)
    arm_provenances = _build_all_arm_provenances(
        exp=exp,
        suite_real=suite_real,
        manifest=manifest,
        suite_digest=val_info["suite_digest"],
        experiment_digest=experiment_digest,
    )
    for aname, aprov in arm_provenances.items():
        _save_arm_provenance(run_dir, aname, aprov)

    pins = build_immutable_pins(
        suite_real=suite_real,
        exp=exp,
        planned_schedule=planned_schedule,
        frozen=frozen,
        gen_dir=gen_dir,
        arm_provenance_digests={k: v["semantic_digest"] for k, v in arm_provenances.items()},
    )
    with open(os.path.join(run_dir, "immutable-pins.json"), "w", encoding="utf-8") as stream:
        json.dump(pins, stream, indent=2, sort_keys=True)
        stream.write("\n")

    provider_lease = None
    if exp.get("env_request_path"):
        req_path = exp["env_request_path"]
        if not os.path.isabs(req_path):
            req_path = os.path.join(os.path.dirname(exp_abs), req_path)
        env_req = validate_env_request(load_data_file(req_path))
        prov = get_provider(str(exp.get("provider") or "local"))
        env_plan = prov.plan(env_req)
        provider_lease = prov.apply(env_plan, state_root=os.path.join(run_dir, "ephemeral", "leases"), source_base_dir=os.path.dirname(req_path))

    run_state: dict[str, Any] = {
        "accounting_model_version": ACCOUNTING_MODEL_VERSION,
        "run_id": run_id,
        "linked_parent_run_id": exp.get("linked_parent_run_id"),
        "experiment_id": exp["experiment_id"],
        "experiment_path": exp_abs,
        "experiment": exp,
        "suite_id": manifest["suite_id"],
        "suite_version": manifest["version"],
        "suite_dir": suite_real,
        "suite_digest": val_info["suite_digest"],
        "trust_profile": exp["profile"],
        "promotion_eligible": False,
        "comparison_qualified": False,
        "qualification_blockers": [],
        "seed": int(exp["seed"]),
        "clock": frozen["clock"],
        "schedule_strategy": strategy,
        "planned_schedule": planned_schedule,
        "schedule_balance": schedule_balance,
        "dispatched_order": [],
        "rehearsal_receipts": {},
        "provenance": {"arms": arm_provenances},
        "immutable_pins_digest": pins["pins_digest"],
        "frozen_manifest_relpath": os.path.join("ephemeral", "generated", "frozen-manifest.json"),
        "frozen_manifest_path": os.path.join(gen_dir, "frozen-manifest.json"),
        "calibration": cal_receipt,
        "provider_lease": provider_lease,
        "owned_ephemeral_relpaths": ["ephemeral"],
        "owned_ephemeral_paths": [os.path.join(run_dir, "ephemeral")],
        "status": "running",
        "created_at": _utc_now(),
        "updated_at": _utc_now(),
    }
    _save_run_state(run_dir, run_state)
    with open(os.path.join(state_abs, "latest_run_id"), "w", encoding="utf-8") as stream:
        stream.write(run_id + "\n")

    try:
        return _execute_plan_items(
            run_dir=run_dir,
            run_state=run_state,
            manifest=manifest,
            exp=exp,
            frozen=frozen,
            suite_real=suite_real,
            cancel_after_attempts=cancel_after_attempts,
            cancel_after_rehearsals=cancel_after_rehearsals,
            cancel_event=cancel_event,
            clock_fn=clock_fn,
            sleep_fn=sleep_fn,
            _test_exec_duration_hook=_test_exec_duration_hook,
        )
    finally:
        if provider_lease and provider_lease.get("provider_id") == "local":
            LocalProvider().destroy(provider_lease, dry_run=False)


def resume_run(
    state_dir: str,
    *,
    run_id: str | None = None,
    cancel_after_attempts: int | None = None,
    cancel_after_rehearsals: int | None = None,
    cancel_event: threading.Event | None = None,
    clock_fn: Callable[[], float] | None = None,
    sleep_fn: Callable[[float], None] | None = None,
    _test_exec_duration_hook: Callable[[float], float] | None = None,
) -> dict[str, Any]:
    """ENV-07 + F05: Verify immutable input pins, then resume only missing slots in frozen order."""
    run_dir = _resolve_run_dir(state_dir, run_id)
    state_file = os.path.join(run_dir, "run-state.json")
    with open(state_file, encoding="utf-8") as stream:
        run_state = json.load(stream)
    exp = run_state["experiment"]
    suite_real, manifest = load_suite(run_state["suite_dir"])

    rel_fm = run_state.get("frozen_manifest_relpath") or os.path.join("ephemeral", "generated", "frozen-manifest.json")
    fm_path = os.path.join(run_dir, rel_fm)
    if not os.path.isfile(fm_path):
        fm_path = run_state["frozen_manifest_path"]
    if not os.path.isfile(fm_path):
        raise BenchError("resume_input_drift", "frozen-manifest.json", "frozen case manifest is missing", "Start a new run (cannot resume after ephemeral generated cases were deleted).")

    gen_dir = os.path.dirname(fm_path)
    with open(fm_path, encoding="utf-8") as stream:
        raw_frozen = json.load(stream)
    frozen = _resolve_frozen_case_paths(raw_frozen, gen_dir)

    # F05: Verify EVERY immutable input pin before ANY dispatch (even on duplicate resume!)
    verify_immutable_pins(
        run_dir=run_dir,
        run_state=run_state,
        suite_real=suite_real,
        frozen=frozen,
        gen_dir=gen_dir,
    )

    return _execute_plan_items(
        run_dir=run_dir,
        run_state=run_state,
        manifest=manifest,
        exp=exp,
        frozen=frozen,
        suite_real=suite_real,
        cancel_after_attempts=cancel_after_attempts,
        cancel_after_rehearsals=cancel_after_rehearsals,
        cancel_event=cancel_event,
        clock_fn=clock_fn,
        sleep_fn=sleep_fn,
        _test_exec_duration_hook=_test_exec_duration_hook,
    )


def report_run(state_dir: str, *, run_id: str | None = None) -> dict[str, Any]:
    """Generate human-readable, JSON, CSV, and DMZ-allowlisted telemetry reports."""
    run_dir = _resolve_run_dir(state_dir, run_id)
    with open(os.path.join(run_dir, "run-state.json"), encoding="utf-8") as stream:
        run_state = json.load(stream)
    rows = _read_jsonl(os.path.join(run_dir, "ledger.jsonl"))
    norm_rows = reclassify_legacy_grader_rows(rows, run_state=run_state)
    exp = run_state.get("experiment") or {}
    accounting = summarize_study_accounting(
        norm_rows,
        baseline_arm=exp.get("baseline_arm"),
        pricing_snapshot=exp.get("pricing_snapshot"),
        setup_effort_seconds=exp.get("setup_effort_seconds"),
        setup_cost_usd=exp.get("setup_cost_usd"),
    )

    # Compute 5-way eligibility separation per arm without inventing missing model observations
    arms_cfg_by_name = {
        a["name"]: a for a in (exp.get("arms") or ()) if isinstance(a, dict) and "name" in a
    }
    prov_arms = (run_state.get("provenance") or {}).get("arms") or {}
    reh_receipts = run_state.get("rehearsal_receipts") or {}
    baseline_name = exp.get("baseline_arm")
    base_prov = prov_arms.get(baseline_name) if baseline_name else None

    rows_by_arm: dict[str, list[dict[str, Any]]] = {}
    for r in rows:
        if not r.get("is_rehearsal", False):
            rows_by_arm.setdefault(str(r.get("arm") or "unknown"), []).append(r)

    for arm_name, summary in accounting["arms"].items():
        arm_cfg = arms_cfg_by_name.get(arm_name) or {}
        decl = extract_model_declaration(arm_cfg) if arm_cfg else {"policy": "harness_default"}
        policy = decl["policy"]
        arm_rows = rows_by_arm.get(arm_name, [])
        rcpt = reh_receipts.get(arm_name) if isinstance(reh_receipts, dict) else None
        reh_qualified = bool(isinstance(rcpt, dict) and rcpt.get("passed") is True)
        reh_reasons: list[str] = []
        if not reh_qualified:
            if not bool(exp.get("rehearse_before_run", True)):
                reh_reasons.append("rehearsal_disabled")
            else:
                reh_reasons.append("rehearsal_not_passed")

        infra_inv = int(summary.get("infra_invalid_attempts", 0))
        cleanup_err_atts = sum(1 for r in arm_rows if r.get("cleanup_errors"))
        infra_reasons: list[str] = []
        if infra_inv > 0:
            infra_reasons.append("infrastructure_failure_present")
        if cleanup_err_atts > 0:
            infra_reasons.append("credential_cleanup_failed")

        conf_levels = sorted({
            str((r.get("model_identity") or {}).get("confirmation_level") or "unconfirmed")
            for r in arm_rows
        })
        any_obs_model = any((r.get("model_identity") or {}).get("observed", {}).get("model") is not None for r in arm_rows)
        all_verified = bool(arm_rows) and all(bool((r.get("model_identity") or {}).get("verified_match")) for r in arm_rows)
        any_mismatch = any(bool((r.get("model_identity") or {}).get("mismatches")) for r in arm_rows)
        any_midturn = any(bool((r.get("model_identity") or {}).get("mid_turn_changes")) for r in arm_rows)

        mc_reasons: list[str] = []
        if policy == "not_applicable":
            mc_eligible = False
            mc_scope = "not_applicable"
            mc_reasons.append("deterministic_arm")
        elif policy == "verified_model":
            if not reh_qualified:
                mc_reasons.append("rehearsal_not_qualified")
            if infra_inv > 0:
                mc_reasons.append("infrastructure_failure_present")
            if any_mismatch or any_midturn:
                mc_reasons.append("model_identity_mismatch")
            elif not all_verified:
                mc_reasons.append("model_identity_unconfirmed")
            mc_eligible = len(mc_reasons) == 0 and all_verified
            mc_scope = "model_comparison" if mc_eligible else "harness_observation_only"
        else:
            if policy == "harness_default":
                mc_reasons.append("harness_default_policy")
            if not any_obs_model:
                mc_reasons.append("model_identity_unconfirmed")
            if any_mismatch or any_midturn:
                mc_reasons.append("model_identity_mismatch")
            if not reh_qualified:
                mc_reasons.append("rehearsal_not_qualified")
            if infra_inv > 0:
                mc_reasons.append("infrastructure_failure_present")
            mc_eligible = False
            mc_scope = "harness_observation_only"

        uncontrolled_diffs: list[dict[str, Any]] = []
        if base_prov and arm_name != baseline_name and isinstance(prov_arms.get(arm_name), dict):
            uncontrolled_diffs = detect_uncontrolled_differences(base_prov, prov_arms[arm_name])
            if uncontrolled_diffs and "uncontrolled_arm_differences" not in mc_reasons:
                mc_reasons.append("uncontrolled_arm_differences")

        cost_ok = bool(summary["cost"]["bargain_ranking_eligible"])
        summary["eligibility"] = {
            "task_verdict": {
                "eligible_attempts": summary["eligible_attempts"],
                "verified_successes": summary["verified_successes"],
                "product_failures": summary.get("product_failures", 0),
                "verified_success_rate": summary["verified_success_rate"],
            },
            "infrastructure_validity": {
                "valid": len(infra_reasons) == 0,
                "infra_invalid_attempts": infra_inv,
                "cleanup_error_attempts": cleanup_err_atts,
                "reason_codes": infra_reasons,
            },
            "rehearsal_qualification": {
                "qualified": reh_qualified,
                "reason_codes": reh_reasons,
            },
            "model_comparison": {
                "eligible": mc_eligible,
                "scope": mc_scope,
                "policy": policy,
                "confirmation_levels": conf_levels,
                "reason_codes": mc_reasons,
                "uncontrolled_differences": uncontrolled_diffs,
            },
            "cost_ranking": {
                "eligible": cost_ok,
                "simulation_ranking_eligible": bool(summary["cost"].get("simulation_ranking_eligible", False)),
                "simulation_only": bool(summary["cost"].get("simulation_only", False)),
                "reason_codes": list(summary["cost"].get("reason_codes") or ([] if cost_ok else ["cost_incomplete_or_unavailable"])),
            },
        }

    planted: list[str] = []
    rel_fm = run_state.get("frozen_manifest_relpath") or os.path.join("ephemeral", "generated", "frozen-manifest.json")
    fm_path = os.path.join(run_dir, rel_fm)
    if not os.path.isfile(fm_path):
        fm_path = run_state.get("frozen_manifest_path") or ""
    if fm_path and os.path.isfile(fm_path):
        with open(fm_path, encoding="utf-8") as f:
            raw_frozen = json.load(f)
        frozen = _resolve_frozen_case_paths(raw_frozen, os.path.dirname(fm_path))
        for c in frozen.get("cases") or ():
            if os.path.isdir(c.get("private_dir", "")):
                planted.extend(_extract_private_sentinels(c["private_dir"]))

    def _row_reconciled(r: dict[str, Any]) -> dict[str, Any]:
        existing = r.get("reconciled_usage")
        if isinstance(existing, dict) and isinstance(existing.get("cost"), dict) and "monetary" in existing["cost"]:
            return existing
        mi = r.get("model_identity") or {}
        defensible = bool(
            not isinstance(mi, dict)
            or mi.get("policy") == "not_applicable"
            or (mi.get("observed") or {}).get("model") is not None
        )
        return reconcile_event_tree(
            r.get("events") or (),
            pricing_snapshot=exp.get("pricing_snapshot"),
            model_identity_defensible=defensible,
        )

    reconciled_by_idx = [_row_reconciled(r) for r in norm_rows]

    report: dict[str, Any] = {
        "schema_version": REPORT_SCHEMA_VERSION,
        "accounting_model_version": ACCOUNTING_MODEL_VERSION,
        "run_id": run_state["run_id"],
        "linked_parent_run_id": run_state.get("linked_parent_run_id"),
        "experiment_id": run_state["experiment_id"],
        "suite_id": run_state["suite_id"],
        "suite_version": run_state["suite_version"],
        "suite_digest": run_state["suite_digest"],
        "immutable_pins_digest": run_state.get("immutable_pins_digest"),
        "seed": run_state["seed"],
        "clock": run_state["clock"],
        "status": run_state["status"],
        "trust_profile": run_state["trust_profile"],
        "promotion_eligible": False,
        "can_sign_promotion_verdict": False,
        "can_activate_protected_target": False,
        "comparison_qualified": bool(run_state.get("comparison_qualified", False)),
        "qualification_blockers": list(run_state.get("qualification_blockers") or ()),
        "rehearsal_receipts": run_state.get("rehearsal_receipts") or {},
        "provenance": run_state.get("provenance") or {"arms": {}},
        "schedule_strategy": run_state.get("schedule_strategy", "fixed"),
        "schedule_balance": run_state.get("schedule_balance") or {},
        "planned_schedule": run_state.get("planned_schedule") or [],
        "dispatched_order": run_state.get("dispatched_order") or [],
        "budget_state": run_state.get("budget_state") or {},
        "completed_slots": run_state.get("completed_slots", 0),
        "total_slots": run_state.get("total_slots", 0),
        "budget_warnings": run_state.get("budget_warnings", []),
        "budget_breaches": run_state.get("budget_breaches", []),
        "budget_integrity_errors": run_state.get("budget_integrity_errors", []),
        "arms": accounting["arms"],
        "paired_comparisons": accounting["paired_comparisons"],
        "by_family": accounting.get("by_family", {}),
        "study_accounting": accounting["study_totals"],
        "attempts": [
            {
                "slot_index": r.get("slot_index"),
                "phase": r.get("phase", "main"),
                "attempt_id": r["attempt_id"],
                "pair_id": r.get("pair_id"),
                "arm": r["arm"],
                "cache_profile": r.get("cache_profile"),
                "case_id": r["case_id"],
                "family_id": r.get("family_id"),
                "is_rehearsal": r.get("is_rehearsal", False),
                "eligible": r.get("eligible", True),
                "invalidation_reason": r.get("invalidation_reason"),
                "failure_classification": (
                    r.get("failure_classification")
                    or (
                        "rehearsal"
                        if r.get("is_rehearsal", False)
                        else (
                            "infrastructure"
                            if not r.get("eligible", True)
                            else ("none" if (r.get("verdict") or {}).get("passed") else "product")
                        )
                    )
                ),
                "infra_failure_reason": r.get("infra_failure_reason"),
                "cleanup_errors": r.get("cleanup_errors") or [],
                "provenance_digest": r.get("provenance_digest"),
                "model_identity": r.get("model_identity") or {
                    "policy": "harness_default",
                    "requested": {"provider": None, "model": None, "revision": None, "require_exact_revision": False, "effort": None},
                    "applied": {"model": None, "effort": None, "source": "none"},
                    "observed": {"provider": None, "model": None, "revision": None, "effort": None, "source": "none", "granularity": "none", "alias_vs_immutable": "unknown"},
                    "confirmation_level": "unconfirmed",
                    "verified_match": False,
                    "mismatches": [],
                    "mid_turn_changes": [],
                },
                "trajectory_summary": r.get("trajectory_summary"),
                "task_payload_bytes": r.get("task_payload_bytes"),
                "status": r["status"],
                "outcome_status": (r.get("verdict") or {}).get("outcome_status"),
                "passed": bool((r.get("verdict") or {}).get("passed")),
                "weighted_score": (r.get("verdict") or {}).get("weighted_score"),
                "hard_gates": (r.get("verdict") or {}).get("hard_gates"),
                "elapsed_ms": r.get("elapsed_ms"),
                "summed_effort_ms": r.get("summed_effort_ms", (r.get("reconciled_usage") or {}).get("latency", {}).get("accumulated_ms")),
                "accumulated_ms": (r.get("reconciled_usage") or {}).get("latency", {}).get("accumulated_ms"),
                "timing": {
                    "elapsed_ms": r.get("elapsed_ms"),
                    "accumulated_ms": (r.get("reconciled_usage") or {}).get("latency", {}).get("accumulated_ms"),
                    "per_turn_timing_status": (r.get("reconciled_usage") or {}).get("latency", {}).get("per_turn_timing_status", "unavailable"),
                    "first_useful_action_ms": (r.get("trajectory_summary") or {}).get("first_useful_action_ms"),
                },
                "counts": (r.get("trajectory_summary") or {}).get("counts"),
                "phases_ms": r.get("phases_ms"),
                "milestones_ms": r.get("milestones_ms"),
                "tries": r.get("tries") or [],
                "tokens_total": reconciled_by_idx[idx]["tokens"]["total_tokens"],
                "tokens_status": reconciled_by_idx[idx]["tokens"]["status"],
                "cost_usd": reconciled_by_idx[idx]["cost"]["confirmed_total_usd"],
                "known_monetary_subtotal_usd": reconciled_by_idx[idx]["cost"]["known_monetary_subtotal_usd"],
                "invoiced_usd": reconciled_by_idx[idx]["cost"]["monetary"]["invoice_actual_usd"],
                "local_incremental_compute_usd": reconciled_by_idx[idx]["cost"]["monetary"]["local_incremental_compute_usd"],
                "synthetic_cost_usd": reconciled_by_idx[idx]["cost"]["synthetic"]["total_usd"],
                "api_equivalent_cost_usd": reconciled_by_idx[idx]["cost"]["api_equivalent"]["total_usd"],
                "unclassified_legacy_cost_usd": reconciled_by_idx[idx]["cost"]["unclassified_legacy_usd"],
                "cost_status": reconciled_by_idx[idx]["cost"]["status"],
                "retry_count": r.get("retry_count", 0),
            }
            for idx, r in enumerate(norm_rows)
        ],
    }

    report_path = os.path.join(run_dir, "report.json")
    with open(report_path, "w", encoding="utf-8") as stream:
        json.dump(report, stream, indent=2, sort_keys=True)
        stream.write("\n")

    csv_buf = io.StringIO()
    fieldnames = [
        "slot_index", "phase", "attempt_id", "pair_id", "arm", "cache_profile", "case_id", "family_id",
        "is_rehearsal", "eligible", "failure_classification", "status", "outcome_status", "passed",
        "weighted_score", "elapsed_ms", "summed_effort_ms", "accumulated_ms", "tokens_total",
        "tokens_status", "cost_usd", "known_monetary_subtotal_usd", "invoiced_usd",
        "local_incremental_compute_usd", "synthetic_cost_usd",
        "api_equivalent_cost_usd", "unclassified_legacy_cost_usd", "cost_status", "retry_count",
    ]
    writer = csv.DictWriter(csv_buf, fieldnames=fieldnames)
    writer.writeheader()
    for att in report["attempts"]:
        writer.writerow({k: att.get(k) for k in fieldnames})
    csv_text = csv_buf.getvalue()
    csv_path = os.path.join(run_dir, "attempts.csv")
    with open(csv_path, "w", encoding="utf-8") as stream:
        stream.write(csv_text)

    dmz = export_telemetry(
        {
            "run_id": report["run_id"],
            "experiment_id": report["experiment_id"],
            "suite_id": report["suite_id"],
            "suite_version": report["suite_version"],
            "trust_profile": report["trust_profile"],
            "promotion_eligible": report["promotion_eligible"],
            "seed": report["seed"],
            "arms_summary": report["arms"],
            "study_totals": report["study_accounting"],
            "verdict_status": report["status"],
        },
        planted_markers=planted,
    )
    dmz_path = os.path.join(run_dir, "telemetry-export.json")
    with open(dmz_path, "w", encoding="utf-8") as stream:
        json.dump(dmz, stream, indent=2, sort_keys=True)
        stream.write("\n")

    report["artifacts"] = {
        "run_dir": run_dir,
        "report_json": report_path,
        "attempts_csv": csv_path,
        "telemetry_export_json": dmz_path,
        "ledger_jsonl": os.path.join(run_dir, "ledger.jsonl"),
        "immutable_pins_json": os.path.join(run_dir, "immutable-pins.json"),
    }
    report["csv"] = csv_text
    return report


def format_report_text(report: dict[str, Any]) -> str:
    lines = [
        f"scout bench report [{report['status']}]",
        f"  run_id:            {report['run_id']}",
        f"  experiment:        {report['experiment_id']} (suite={report['suite_id']}@{report['suite_version']}, seed={report['seed']})",
        f"  trust_profile:     {report['trust_profile']} (promotion_eligible={report['promotion_eligible']}, qualified={report.get('comparison_qualified')})",
        f"  schedule:          {report.get('schedule_strategy', 'fixed')} (slots={report['completed_slots']}/{report['total_slots']})",
    ]
    for arm_name, summary in sorted(report["arms"].items()):
        rate = summary["verified_success_rate"]
        rate_str = f"{rate:.3f}" if rate is not None else "n/a"
        tok_s = summary["tokens"]["per_verified_success"]
        cost_s = summary["cost"]["per_verified_success_usd"]
        lines.append(
            f"  arm {arm_name}: {summary['verified_successes']}/{summary['eligible_attempts']} "
            f"(rate={rate_str}, invalid={summary['invalid_attempts']}, "
            f"tokens/succ={tok_s if tok_s is not None else 'n/a'}, "
            f"usd/succ={cost_s if cost_s is not None else 'n/a'}, "
            f"elapsed_s={summary['latency']['total_attempt_seconds']:.3f})"
        )
    st = report["study_accounting"]
    sub_tag = " [partial]" if st.get("known_monetary_subtotal_partial") else ""
    lines.append(
        f"  study spend:       eligible_usd={st['eligible_study_cost_usd']}  "
        f"actual_usd={st['actual_study_cost_usd']}  "
        f"known_subtotal_usd={st.get('known_monetary_subtotal_usd')}{sub_tag}  "
        f"grading_usd={st['grading_cost_usd']}  rehearsal_usd={st['rehearsal_cost_usd']}"
    )
    syn_st = st.get("synthetic_study_cost") or {}
    if syn_st.get("whole_study_usd") is not None:
        lines.append(
            f"  synthetic (sim):   eligible_usd={syn_st.get('eligible_usd')}  "
            f"rehearsal_usd={syn_st.get('rehearsal_usd')}  "
            f"whole_study_usd={syn_st.get('whole_study_usd')} (simulation_only)"
        )
    api_st = st.get("api_equivalent_study_cost") or {}
    if api_st.get("known_subtotal_usd") is not None:
        lines.append(
            f"  api_equiv (est):   eligible_usd={api_st.get('eligible_usd')}  "
            f"whole_study_usd={api_st.get('whole_study_usd')}  "
            f"known_subtotal_usd={api_st.get('known_subtotal_usd')}"
        )
    if st.get("unclassified_legacy_cost_usd") is not None:
        lines.append(
            f"  legacy_unclass:    unclassified_legacy_cost_usd={st['unclassified_legacy_cost_usd']}"
        )
    for warn in report.get("budget_warnings") or ():
        lines.append(f"  warning:           {warn}")
    for ierr in report.get("budget_integrity_errors") or ():
        lines.append(f"  budget_integrity:  {ierr.get('code')}: {ierr.get('detail')}")
    for br in report.get("budget_breaches") or ():
        lines.append(f"  budget_halt:       {br}")
    return "\n".join(lines)


def clean_run(
    state_dir: str,
    *,
    run_id: str | None = None,
    dry_run: bool = False,
) -> dict[str, Any]:
    """ENV-07: Preview or remove ONLY run-owned ephemeral state while preserving evidence."""
    run_dir = _resolve_run_dir(state_dir, run_id)
    with open(os.path.join(run_dir, "run-state.json"), encoding="utf-8") as stream:
        run_state = json.load(stream)

    rel_owned = run_state.get("owned_ephemeral_relpaths") or ["ephemeral"]
    owned_paths = [
        os.path.join(run_dir, rel)
        for rel in rel_owned
        if os.path.realpath(os.path.join(run_dir, rel)).startswith(os.path.realpath(run_dir) + os.sep)
    ]
    preserved = [
        p for p in (
            os.path.join(run_dir, "run-state.json"),
            os.path.join(run_dir, "immutable-pins.json"),
            os.path.join(run_dir, "ledger.jsonl"),
            os.path.join(run_dir, "report.json"),
            os.path.join(run_dir, "attempts.csv"),
            os.path.join(run_dir, "telemetry-export.json"),
            os.path.join(run_dir, "provenance"),
            os.path.join(run_dir, "trajectories"),
        )
        if os.path.exists(p)
    ]

    lease = run_state.get("provider_lease")
    if dry_run:
        return {
            "run_id": run_state["run_id"],
            "dry_run": True,
            "would_remove_paths": [p for p in owned_paths if os.path.exists(p)],
            "would_preserve_evidence": preserved,
            "lease_preview": LocalProvider().destroy(lease, dry_run=True) if lease else None,
            "status": "preview",
        }

    lease_receipt = LocalProvider().destroy(lease, dry_run=False) if lease else None
    crash_recovery = reconcile_abrupt_termination(run_dir)
    removed: list[str] = []
    residuals: list[dict[str, str]] = [
        {"path": item["path"], "reason": item["error"]}
        for item in (crash_recovery.get("cleanup_failures") or ())
    ]
    for path in owned_paths:
        if not os.path.exists(path):
            continue
        try:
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
            shutil.rmtree(path)
            removed.append(path)
        except OSError as exc:
            residuals.append({"path": path, "reason": str(exc)})

    return {
        "run_id": run_state["run_id"],
        "dry_run": False,
        "removed_paths": removed,
        "preserved_evidence": preserved,
        "lease_receipt": lease_receipt,
        "residuals": residuals,
        "status": "cleaned" if not residuals else "partial_residual",
    }


def conform_suite(suite_dir: str) -> dict[str, Any]:
    """Offline conformance check for any external or bundled suite."""
    val = validate_suite(suite_dir)
    suite_real = val["suite_dir"]
    manifest = val["manifest"]
    checks: list[dict[str, Any]] = [
        {"check": "manifest_and_source_screening", "passed": True, "detail": f"{val['suite_id']}@{val['version']}"},
    ]

    with tempfile.TemporaryDirectory(prefix="scout-conform-") as tmp:
        seed1 = int(manifest["generator"].get("default_seed", 42))
        g1a = generate_cases(suite_real, seed=seed1, out_dir=os.path.join(tmp, "g1a"))
        g1b = generate_cases(suite_real, seed=seed1, out_dir=os.path.join(tmp, "g1b"))
        g2 = generate_cases(suite_real, seed=seed1 + 1, out_dir=os.path.join(tmp, "g2"))

        repro_ok = g1a["logical_case_digest"] == g1b["logical_case_digest"]
        checks.append({"check": "seeded_reproducibility", "passed": repro_ok, "detail": f"seed {seed1} digest match={repro_ok}"})

        seed_diff_ok = g1a["logical_case_digest"] != g2["logical_case_digest"]
        checks.append({"check": "seed_variation_changes_cases", "passed": seed_diff_ok, "detail": f"seed {seed1} != seed {seed1 + 1}: {seed_diff_ok}"})

    cal = calibrate_suite(suite_real, seed=seed1)
    checks.append({"check": "executable_calibration", "passed": cal["passed"], "detail": f"{sum(1 for c in cal['checks'] if c['passed'])}/{len(cal['checks'])} calibration checks passed"})

    all_ok = all(c["passed"] for c in checks)
    return {
        "suite_id": manifest["suite_id"],
        "suite_version": manifest["version"],
        "conformant": all_ok,
        "checks": checks,
        "calibration": cal,
    }


def inspect_run(
    state_dir: str,
    *,
    run_id: str | None = None,
    attempt_id: str | None = None,
) -> dict[str, Any]:
    """Strictly read-only drill-down inspection of a run's provenance, trajectories, and attribution."""
    run_dir = _resolve_run_dir(state_dir, run_id)
    with open(os.path.join(run_dir, "run-state.json"), encoding="utf-8") as stream:
        run_state = json.load(stream)
    rows = _read_jsonl(os.path.join(run_dir, "ledger.jsonl"))
    norm_rows = reclassify_legacy_grader_rows(rows, run_state=run_state)
    exp = run_state.get("experiment") or {}
    accounting = summarize_study_accounting(
        norm_rows,
        baseline_arm=exp.get("baseline_arm"),
        pricing_snapshot=exp.get("pricing_snapshot"),
        setup_effort_seconds=exp.get("setup_effort_seconds"),
        setup_cost_usd=exp.get("setup_cost_usd"),
    )

    traj_dir = os.path.join(run_dir, "trajectories")
    inspected_attempts: list[dict[str, Any]] = []
    for r in norm_rows:
        att_id = str(r.get("attempt_id") or "")
        if attempt_id and att_id != attempt_id:
            continue
        existing_rec = r.get("reconciled_usage")
        if isinstance(existing_rec, dict) and isinstance(existing_rec.get("cost"), dict) and "monetary" in existing_rec["cost"]:
            rec = existing_rec
        else:
            mi = r.get("model_identity") or {}
            defensible = bool(
                not isinstance(mi, dict)
                or mi.get("policy") == "not_applicable"
                or (mi.get("observed") or {}).get("model") is not None
            )
            rec = reconcile_event_tree(
                r.get("events") or (),
                pricing_snapshot=exp.get("pricing_snapshot"),
                model_identity_defensible=defensible,
            )
        rec_lat = rec.get("latency") or {}
        rec_tok = rec.get("tokens") or {}
        rec_cost = rec.get("cost") or {}
        traj_path = os.path.join(traj_dir, f"{att_id}.jsonl")
        traj_events = _read_jsonl(traj_path) if os.path.isfile(traj_path) else []
        tsum = r.get("trajectory_summary") or {}
        inspected_attempts.append({
            "attempt_key": f"{run_state['run_id']}:{att_id}",
            "attempt_id": att_id,
            "slot_index": r.get("slot_index"),
            "arm": r.get("arm"),
            "case_id": r.get("case_id"),
            "pair_id": r.get("pair_id"),
            "is_rehearsal": bool(r.get("is_rehearsal", False)),
            "eligible": bool(r.get("eligible", True)),
            "invalidation_reason": r.get("invalidation_reason"),
            "failure_classification": r.get("failure_classification"),
            "infra_failure_reason": r.get("infra_failure_reason"),
            "cleanup_errors": r.get("cleanup_errors") or [],
            "status": r.get("status"),
            "verdict": r.get("verdict") or {},
            "provenance_digest": r.get("provenance_digest"),
            "model_identity": r.get("model_identity") or {
                "policy": "harness_default",
                "observed": {"model": None, "revision": None, "source": "none"},
                "confirmation_level": "unconfirmed",
                "verified_match": False,
                "mismatches": [],
                "mid_turn_changes": [],
            },
            "elapsed_ms": r.get("elapsed_ms"),
            "accumulated_ms": rec_lat.get("accumulated_ms"),
            "timing": {
                "elapsed_ms": r.get("elapsed_ms"),
                "accumulated_ms": rec_lat.get("accumulated_ms"),
                "per_turn_timing_status": rec_lat.get("per_turn_timing_status", "unavailable"),
                "first_useful_action_ms": tsum.get("first_useful_action_ms"),
                "measured_tool_duration_ms": tsum.get("measured_tool_duration_ms"),
            },
            "tokens": rec_tok,
            "cost": rec_cost,
            "task_payload_bytes": r.get("task_payload_bytes"),
            "counts": tsum.get("counts"),
            "trajectory_summary": tsum,
            "trajectory_events_count": len(traj_events),
            "trajectory_events": traj_events if attempt_id else traj_events[:50],
        })

    if attempt_id and not inspected_attempts:
        raise BenchError(
            "attempt_not_found",
            "attempt_id",
            f"attempt {attempt_id!r} not found in run {run_state['run_id']!r}",
            "Pass an attempt_id present in `bin/lfd bench report`.",
        )

    return {
        "run_id": run_state["run_id"],
        "experiment_id": run_state.get("experiment_id"),
        "suite_id": run_state.get("suite_id"),
        "suite_version": run_state.get("suite_version"),
        "status": run_state.get("status"),
        "trust_profile": run_state.get("trust_profile"),
        "comparison_qualified": bool(run_state.get("comparison_qualified", False)),
        "provenance": run_state.get("provenance") or {"arms": {}},
        "rehearsal_receipts": run_state.get("rehearsal_receipts") or {},
        "study_accounting": accounting["study_totals"],
        "attempts": inspected_attempts,
    }


def format_inspect_text(doc: dict[str, Any]) -> str:
    lines = [
        f"scout bench inspect [{doc['status']}]",
        f"  run_id:      {doc['run_id']}",
        f"  experiment:  {doc['experiment_id']} (suite={doc['suite_id']}@{doc['suite_version']})",
        f"  attempts:    {len(doc['attempts'])}",
    ]
    for att in doc["attempts"]:
        tok = att.get("tokens") or {}
        mi = att.get("model_identity") or {}
        obs = mi.get("observed") or {}
        cnt = att.get("counts") or {}
        tools_c = (cnt.get("tool_calls") or {}).get("value")
        lines.append(
            f"  - {att['attempt_id']} [{att['arm']}/{att['case_id']}] "
            f"status={att['status']} class={att.get('failure_classification')} "
            f"model={obs.get('model') or 'unconfirmed'}({mi.get('confirmation_level')}) "
            f"tokens={tok.get('total_tokens')} (in={tok.get('input_tokens')}, cached={tok.get('cache_read')}, out={tok.get('output_tokens')}) "
            f"tools={tools_c} elapsed_ms={att.get('elapsed_ms')} per_turn={att['timing'].get('per_turn_timing_status')}"
        )
    return "\n".join(lines)


def replay_runs(
    source_run_dirs: Sequence[str],
    *,
    out_dir: str,
    transcript_mode: str = "metadata_only",
    evidence_manifest_path: str | None = None,
) -> dict[str, Any]:
    """Strictly read-only offline derivation of normalized trajectories & reconciliation from existing runs."""
    if not source_run_dirs:
        raise BenchError(
            "missing_source_runs",
            "source_run_dirs",
            "at least one --source-run-dir is required for offline replay",
            "Pass one or more existing run directories to `--source-run-dir`.",
        )
    if transcript_mode not in ("metadata_only", "sanitized_local"):
        raise BenchError(
            "invalid_transcript_mode",
            "transcript_mode",
            f"unsupported transcript_mode {transcript_mode!r}",
            "Use 'metadata_only' (default) or 'sanitized_local'.",
        )
    try:
        return derive_offline_replay(
            source_run_dirs,
            out_dir=out_dir,
            transcript_mode=transcript_mode,
            evidence_manifest_path=evidence_manifest_path,
        )
    except (ValueError, FileNotFoundError) as exc:
        msg = str(exc)
        if msg.startswith("run_id_conflict:"):
            code = "replay_run_id_conflict"
        elif msg.startswith("duplicate_source:"):
            code = "replay_duplicate_source"
        else:
            code = "replay_invalid_source"
        raise BenchError(
            code,
            "source_run_dirs",
            msg,
            "Provide distinct existing Scout run directories with unique run_ids and a disjoint --out directory.",
        ) from exc

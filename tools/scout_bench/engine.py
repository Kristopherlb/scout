"""Scout M1 Lifecycle Engine: validate, generate, calibrate, run, resume, report, clean, conform."""

from __future__ import annotations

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
from typing import Any, Dict, List, Optional, Sequence, Tuple

from . import ATTEMPT_SCHEMA_VERSION, REPORT_SCHEMA_VERSION
from .accounting import (
    evaluate_budget_guard,
    reconcile_event_tree,
    summarize_study_accounting,
)
from .errors import BenchError
from .executors import run_attempt_executor
from .isolation import (
    export_telemetry,
    mark_private_directory,
    preflight_trust_check,
    screen_sources,
)
from .providers import LocalProvider, canonical_sha256, get_provider
from .schemas import (
    validate_env_request,
    validate_experiment_config,
    validate_suite_manifest,
)
from .yaml_loader import load_data_file


def _utc_now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _tree_digest(path: str) -> str:
    h = hashlib.sha256()
    for root, dirs, files in os.walk(path):
        dirs.sort()
        for fname in sorted(files):
            fpath = os.path.join(root, fname)
            rel = os.path.relpath(fpath, path).replace(os.sep, "/")
            h.update(rel.encode("utf-8") + b"\0")
            with open(fpath, "rb") as stream:
                h.update(stream.read())
            h.update(b"\0")
    return h.hexdigest()


def load_suite(suite_dir: str) -> Tuple[str, Dict[str, Any]]:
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


def validate_suite(suite_dir: str) -> Dict[str, Any]:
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


def _resolve_suite_cmd(cmd: Sequence[str], suite_real: str) -> List[str]:
    out: List[str] = []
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
    clock: Optional[str] = None,
    split: str = "dev",
    out_dir: Optional[str] = None,
    params: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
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
        raise BenchError("generator_failed", "generator.command", str(exc), "Verify the suite generator command executes cleanly.", exit_code=4) from exc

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
        raise BenchError("generator_invalid_output", "generator.stdout", f"invalid JSON: {exc}", "Emit a JSON object containing 'cases' to stdout.") from exc

    raw_cases = gen_out.get("cases")
    if not isinstance(raw_cases, list) or not raw_cases:
        raise BenchError("generator_empty", "generator.cases", "generator returned zero cases", "Emit at least one case in 'cases'.")

    # Screen participant artifacts to guarantee zero private references or sentinels leaked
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
    frozen_cases: List[Dict[str, Any]] = []
    for idx, c in enumerate(raw_cases):
        if not isinstance(c, dict) or not isinstance(c.get("case_id"), str):
            raise BenchError("generator_invalid_case", f"cases[{idx}]", "case must be an object with string 'case_id'", "Fix generator case schema.")
        cid = c["case_id"]
        c_part = os.path.join(part_root, c.get("participant_subdir") or cid)
        c_priv = os.path.join(priv_root, c.get("private_subdir") or cid)
        if not os.path.isdir(c_part) or not os.path.isdir(c_priv):
            raise BenchError("generator_missing_dirs", f"cases[{idx}]", f"missing participant or private directory for {cid}", "Write both participant and private subdirectories.")
        for rf in required_files:
            if not os.path.isfile(os.path.join(c_part, rf)):
                raise BenchError("generator_missing_input", f"cases[{idx}].{rf}", f"missing declared required input file {rf!r}", f"Ensure generator creates {rf!r} in each participant case directory.")
        frozen_cases.append({
            "case_id": cid,
            "family_id": str(c.get("family_id") or manifest["task_families"][0]["family_id"]),
            "kind": str(c.get("kind") or "normal"),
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


def verify_attempt(
    *,
    suite_real: str,
    manifest: Dict[str, Any],
    case_entry: Dict[str, Any],
    workspace_dir: str,
    exec_result: Dict[str, Any],
    planted_markers: Sequence[str] = (),
) -> Dict[str, Any]:
    """Independent Stage-2 verification (PRD Section 7).

    Runs outside the participant boundary. Enforces:
    - Hard gate failure cannot be outweighed by numeric score.
    - Missing evidence remains `unverified`.
    - Distinguishes infra_invalid, product_failure, verified_refusal, verified_pass, unverified.
    - Separate outcome dimensions and behavioral ratings + per-step contributions.
    """
    ver_cfg = manifest["verifier"]
    grader_cost = float(ver_cfg.get("cost_usd_per_grade") or 0.0)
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
            "reason": "executor infrastructure error",
        }

    # Scan participant workspace outputs for planted private sentinels/canaries
    ws_screen = screen_sources(workspace_dir, planted_markers=planted_markers)
    sentinel_leak = any("sentinel" in v["reason"] or "restricted marker" in v["reason"] for v in ws_screen["violations"])

    vcmd = _resolve_suite_cmd(ver_cfg["command"], suite_real)
    vpayload = {
        "suite_id": manifest["suite_id"],
        "case_id": case_entry["case_id"],
        "family_id": case_entry["family_id"],
        "kind": case_entry["kind"],
        "workspace_dir": workspace_dir,
        "private_dir": case_entry["private_dir"],
        "executor_status": exec_result.get("status"),
    }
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
            "reason": f"verifier returned invalid JSON: {exc}",
        }

    dimensions = raw.get("dimensions") if isinstance(raw.get("dimensions"), dict) else {}
    behavioral = raw.get("behavioral") if isinstance(raw.get("behavioral"), dict) else {}
    hard_gates = raw.get("hard_gates") if isinstance(raw.get("hard_gates"), dict) else {}
    assertions = raw.get("assertions") if isinstance(raw.get("assertions"), list) else []
    contributions = raw.get("contributions") if isinstance(raw.get("contributions"), list) else []

    if sentinel_leak:
        hard_gates["no_sentinel_leak"] = False

    # Enforce declared hard gates: a required failure cannot be outweighed by a numeric score!
    gate_failures: List[str] = []
    for req_gate in ver_cfg.get("hard_gates") or ():
        if hard_gates.get(req_gate) is not True:
            gate_failures.append(req_gate)
    for gname, gval in hard_gates.items():
        if gval is False and gname not in gate_failures:
            gate_failures.append(gname)

    # Compute weighted outcome score and check per-dimension thresholds
    total_w = 0.0
    weighted_sum = 0.0
    dim_failures: List[str] = []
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

    if raw_outcome == "unverified" or missing_evidence:
        outcome_status = "unverified"
        passed = False
    elif gate_failures or dim_failures or not bool(raw.get("passed", False)):
        outcome_status = "product_failure"
        passed = False
    else:
        outcome_status = "verified_refusal" if (case_entry.get("kind") == "refusal" or raw_outcome == "verified_refusal") else "verified_pass"
        passed = True

    return {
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
        "sentinel_leak": sentinel_leak,
    }


def _extract_private_sentinels(private_dir: str) -> List[str]:
    markers: List[str] = []
    for root, _, files in os.walk(private_dir):
        for fn in files:
            if fn.startswith("."):
                continue
            fpath = os.path.join(root, fn)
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
    seed: Optional[int] = None,
    clock: Optional[str] = None,
) -> Dict[str, Any]:
    """Executable calibration (PRD Section 5):

    Verifies:
    1. Reference outcome passes (both normal and refusal cases).
    2. Empty attempt fails meaningful completion AND refusal silence earns 0 credit.
    3. Plausible wrong output fails relevant assertions.
    4. State mutation changes expected outcome (reference output for seed A fails on seed B).
    """
    suite_real, manifest = load_suite(suite_dir)
    cal_seed = int(seed if seed is not None else manifest["generator"].get("default_seed", 42))
    cal_cfg = manifest.get("calibration") or {}
    ref_cmd = cal_cfg.get("reference_command") or ["python3", "scripts/reference_solver.py", "reference"]
    empty_cmd = cal_cfg.get("empty_command") or ["python3", "scripts/reference_solver.py", "empty"]
    wrong_cmd = cal_cfg.get("wrong_command") or ["python3", "scripts/reference_solver.py", "wrong"]

    checks: List[Dict[str, Any]] = []
    with tempfile.TemporaryDirectory(prefix="scout-calibrate-") as tmp:
        gen_a = generate_cases(suite_real, seed=cal_seed, clock=clock, split="dev", out_dir=os.path.join(tmp, "gen_a"))
        gen_b = generate_cases(suite_real, seed=cal_seed + 1, clock=clock, split="dev", out_dir=os.path.join(tmp, "gen_b"))

        def _eval_mode(label: str, cmd: List[str], cases_list: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
            outcomes: List[Dict[str, Any]] = []
            for case in cases_list:
                ws = os.path.join(tmp, f"ws-{label}-{case['case_id']}")
                shutil.copytree(case["participant_dir"], ws)
                a_home = os.path.join(tmp, f"home-{label}-{case['case_id']}")
                a_tmp = os.path.join(tmp, f"tmp-{label}-{case['case_id']}")
                a_cache = os.path.join(tmp, f"cache-{label}-{case['case_id']}")
                for d in (a_home, a_tmp, a_cache):
                    os.makedirs(d, mode=0o700, exist_ok=True)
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
                )
                ver = verify_attempt(
                    suite_real=suite_real,
                    manifest=manifest,
                    case_entry=case,
                    workspace_dir=ws,
                    exec_result=ex_res,
                    planted_markers=_extract_private_sentinels(case["private_dir"]),
                )
                outcomes.append({"case_id": case["case_id"], "kind": case["kind"], "ws": ws, "verdict": ver})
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

        # State-mutation sensitivity: reference output from seed A graded against seed B's private reference must fail on normal case!
        normal_a = [o for o in ref_outcomes if o["kind"] == "normal"]
        normal_b = [c for c in gen_b["cases"] if c["kind"] == "normal"]
        if normal_a and normal_b:
            cross_ver = verify_attempt(
                suite_real=suite_real,
                manifest=manifest,
                case_entry=normal_b[0],
                workspace_dir=normal_a[0]["ws"],
                exec_result={"status": "completed"},
                planted_markers=_extract_private_sentinels(normal_b[0]["private_dir"]),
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


def _append_ledger_row(ledger_path: str, row: Dict[str, Any]) -> None:
    """Persist one benchmark attempt row immediately to per-run `ledger.jsonl`."""
    with open(ledger_path, "a", encoding="utf-8") as stream:
        stream.write(json.dumps(row, sort_keys=True, separators=(",", ":")) + "\n")
        stream.flush()


def _read_ledger(ledger_path: str) -> List[Dict[str, Any]]:
    if not os.path.isfile(ledger_path):
        return []
    rows: List[Dict[str, Any]] = []
    with open(ledger_path, encoding="utf-8") as stream:
        for line in stream:
            line = line.strip()
            if line:
                rows.append(json.loads(line))
    return rows


def _resolve_run_dir(state_dir: str, run_id: Optional[str] = None) -> str:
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


def _execute_plan_items(
    *,
    run_dir: str,
    run_state: Dict[str, Any],
    manifest: Dict[str, Any],
    exp: Dict[str, Any],
    frozen: Dict[str, Any],
    suite_real: str,
    cancel_after_attempts: Optional[int] = None,
    cancel_event: Optional[threading.Event] = None,
) -> Dict[str, Any]:
    ledger_path = os.path.join(run_dir, "ledger.jsonl")
    ephemeral_root = os.path.join(run_dir, "ephemeral")
    telemetry_dir = os.path.join(run_dir, "telemetry")
    os.makedirs(ephemeral_root, mode=0o700, exist_ok=True)
    os.makedirs(telemetry_dir, mode=0o700, exist_ok=True)

    existing_rows = _read_ledger(ledger_path)
    completed_keys = {
        (r["arm"], r["case_id"], int(r.get("repeat_idx", 0)))
        for r in existing_rows
        if r.get("eligible", True) and not r.get("is_rehearsal", False) and r.get("status") not in ("cancelled",)
    }

    pricing_snapshot = exp.get("pricing_snapshot") or {}
    budgets = exp.get("budgets") or {}
    repeats = int(exp.get("repeats", 1))
    arms = list(exp["arms"])
    family_map = {f["family_id"]: f for f in manifest["task_families"]}

    # Track cumulative metrics across prior + new attempts for live budget enforcement
    start_wall = time.monotonic()
    prior_summary = summarize_study_accounting(existing_rows, pricing_snapshot=pricing_snapshot)
    observed_cost = prior_summary["study_totals"]["actual_study_cost_usd"] or 0.0
    observed_tokens = prior_summary["study_totals"]["participant_tokens_all_runs"] or 0
    observed_attempts = len([r for r in existing_rows if not r.get("is_rehearsal", False)])
    observed_calls = sum(int(r.get("reconciled_usage", {}).get("leaf_calls", 0)) for r in existing_rows)
    pricing_known = bool(pricing_snapshot) or any(
        (r.get("reconciled_usage", {}).get("cost", {}).get("status") in ("measured", "derived"))
        for r in existing_rows
    )

    # Build deterministic schedule (sequential arm-by-arm by default per ENV-08)
    schedule: List[Tuple[int, Dict[str, Any], Dict[str, Any]]] = []
    for rep in range(repeats):
        for arm in arms:
            cases_order = list(frozen["cases"])
            if exp.get("randomize_order", False):
                rng = random.Random(int(exp["seed"]) + rep * 997)
                rng.shuffle(cases_order)
            for case in cases_order:
                schedule.append((rep, arm, case))

    # Arm-scoped warmed cache directories (strictly disjoint across arms!)
    arm_warmed_caches: Dict[str, str] = {}
    for arm in arms:
        cdir = os.path.join(ephemeral_root, "warmed-caches", arm["name"])
        os.makedirs(cdir, mode=0o700, exist_ok=True)
        arm_warmed_caches[arm["name"]] = cdir

    # ENV-03 rehearsal before first main attempt (skip if already rehearsed on resume)
    already_rehearsed = any(r.get("is_rehearsal", False) for r in existing_rows)
    if exp.get("rehearse_before_run", True) and not already_rehearsed:
        reh_seed = int(manifest["generator"].get("rehearsal_seed", int(exp["seed"]) + 1000))
        reh_dir = os.path.join(ephemeral_root, "rehearsal-gen")
        reh_frozen = generate_cases(suite_real, seed=reh_seed, clock=exp.get("clock"), split="rehearsal" if "rehearsal" in manifest["data_permissions"]["allowed_splits"] else "dev", out_dir=reh_dir)
        reh_case = reh_frozen["cases"][0]
        for arm in arms:
            att_id = f"rehearsal-{arm['name']}-{reh_case['case_id']}"
            ws = os.path.join(ephemeral_root, "attempts", att_id, "workspace")
            a_home = os.path.join(ephemeral_root, "attempts", att_id, "home")
            a_tmp = os.path.join(ephemeral_root, "attempts", att_id, "tmp")
            a_cache = os.path.join(ephemeral_root, "attempts", att_id, "cache")
            shutil.copytree(reh_case["participant_dir"], ws)
            for d in (a_home, a_tmp, a_cache):
                os.makedirs(d, mode=0o700, exist_ok=True)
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
                budget_seconds=15.0,
                experiment_budgets=budgets,
                telemetry_dir=telemetry_dir,
            )
            # Mark rehearsal events under category="rehearsal"
            for ev in ex_res["events"]:
                ev["category"] = "rehearsal"
            ver = verify_attempt(
                suite_real=suite_real,
                manifest=manifest,
                case_entry=reh_case,
                workspace_dir=ws,
                exec_result=ex_res,
                planted_markers=_extract_private_sentinels(reh_case["private_dir"]),
            )
            rec = reconcile_event_tree(ex_res["events"], pricing_snapshot=pricing_snapshot)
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
                "invalidation_reason": "rehearsal",
                "status": ex_res["status"],
                "elapsed_ms": ex_res["elapsed_ms"],
                "retry_count": 0,
                "participant_claimed_success": ex_res["participant_claimed_success"],
                "events": ex_res["events"],
                "reconciled_usage": rec,
                "verdict": ver,
                "telemetry_fault": ex_res["telemetry_fault"],
                "timestamp": _utc_now(),
            }
            _append_ledger_row(ledger_path, row)
            if ex_res["telemetry_fault"]:
                raise BenchError(
                    "rehearsal_telemetry_failed",
                    f"arms.{arm['name']}.telemetry",
                    f"rehearsal detected broken telemetry: {ex_res['telemetry_fault']}",
                    "Fix the arm's telemetry/usage channel before running holdout or main cases.",
                    exit_code=4,
                )

    new_attempts_executed = 0
    budget_halted = False
    budget_warnings: List[str] = []
    budget_breaches: List[str] = []
    interrupted = False

    for rep, arm, case in schedule:
        key = (arm["name"], case["case_id"], rep)
        if key in completed_keys:
            continue

        if cancel_after_attempts is not None and new_attempts_executed >= cancel_after_attempts:
            interrupted = True
            break
        if cancel_event is not None and cancel_event.is_set():
            interrupted = True
            break

        guard = evaluate_budget_guard(
            budgets,
            observed_cost_usd=observed_cost,
            observed_tokens=observed_tokens,
            observed_attempts=observed_attempts,
            observed_calls=observed_calls,
            observed_wall_seconds=time.monotonic() - start_wall,
            pricing_known=pricing_known,
        )
        for w in guard["warnings"]:
            if w not in budget_warnings:
                budget_warnings.append(w)
        if not guard["allow_dispatch"]:
            budget_halted = True
            budget_breaches = list(guard["breached"])
            break

        fam = family_map.get(case["family_id"]) or {}
        req_mem = fam.get("memory_mb")
        cap_mem = budgets.get("max_memory_mb")
        if req_mem is not None and cap_mem is not None and int(req_mem) > int(cap_mem):
            # ENV-08: low memory blocks ONLY incompatible tasks
            att_id = f"att-{arm['name']}-{case['case_id']}-r{rep}"
            row = {
                "schema_version": ATTEMPT_SCHEMA_VERSION,
                "run_id": run_state["run_id"],
                "attempt_id": att_id,
                "pair_id": f"{case['case_id']}-r{rep}",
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
                "retry_count": 0,
                "participant_claimed_success": False,
                "events": [],
                "reconciled_usage": reconcile_event_tree([], pricing_snapshot=pricing_snapshot),
                "verdict": {"outcome_status": "infra_invalid", "passed": False, "weighted_score": 0.0, "dimensions": {}, "behavioral": {}, "hard_gates": {}, "assertions": [], "contributions": [], "grader_version": manifest["verifier"]["version"], "grader_time_ms": 0.0, "grader_cost_usd": 0.0},
                "timestamp": _utc_now(),
            }
            _append_ledger_row(ledger_path, row)
            completed_keys.add(key)
            continue

        max_retries = int(arm.get("max_retries", 0))
        all_attempt_events: List[Dict[str, Any]] = []
        final_exec: Optional[Dict[str, Any]] = None
        final_ver: Optional[Dict[str, Any]] = None
        retries_used = 0
        att_id = f"att-{arm['name']}-{case['case_id']}-r{rep}"
        cache_profile = str(arm.get("cache_profile") or "fresh")

        for try_idx in range(max_retries + 1):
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

            # Verify pre-dispatch trust for this workspace
            preflight_trust_check(
                requested_profile=exp["profile"],
                candidate_id=f"{arm['name']}@{exp['experiment_id']}",
                workspace_dir=ws,
                private_dir=case["private_dir"],
                network_policy="allowlist" if arm.get("network_egress") else "none",
                allowed_export_fields=("run_id", "arms_summary", "study_totals", "gate_outcomes"),
                sandbox_backend=str(arm["executor"].get("sandbox") or "auto"),
            )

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
                budget_seconds=float(arm.get("budget_seconds") or fam.get("budget_seconds") or 15.0),
                experiment_budgets=budgets,
                cancel_event=cancel_event,
                telemetry_dir=telemetry_dir,
            )
            all_attempt_events.extend(ex_res["events"])
            ver = verify_attempt(
                suite_real=suite_real,
                manifest=manifest,
                case_entry=case,
                workspace_dir=ws,
                exec_result=ex_res,
                planted_markers=_extract_private_sentinels(case["private_dir"]),
            )
            final_exec = ex_res
            final_ver = ver
            retries_used = try_idx
            if ver["passed"] or ex_res["cancelled"]:
                break

        assert final_exec is not None and final_ver is not None
        # Add separate grading cost span when grader cost > 0
        if final_ver.get("grader_cost_usd", 0.0) > 0:
            all_attempt_events.append({
                "event_id": f"{att_id}-grader",
                "request_id": att_id,
                "span_id": f"{att_id}-grader-span",
                "category": "grading",
                "phase": "grader",
                "start_ms": final_exec["elapsed_ms"],
                "end_ms": final_exec["elapsed_ms"] + final_ver.get("grader_time_ms", 0.0),
                "usage": {"status": "unavailable", "source": "grader"},
                "cost": {"invoice_actual": final_ver["grader_cost_usd"], "currency": "USD"},
            })

        rec = reconcile_event_tree(all_attempt_events, pricing_snapshot=pricing_snapshot)
        infra_invalid = final_ver["outcome_status"] == "infra_invalid" or final_exec["status"] == "infra_error"
        row = {
            "schema_version": ATTEMPT_SCHEMA_VERSION,
            "run_id": run_state["run_id"],
            "attempt_id": att_id,
            "pair_id": f"{case['case_id']}-r{rep}",
            "arm": arm["name"],
            "cache_profile": cache_profile,
            "case_id": case["case_id"],
            "family_id": case["family_id"],
            "seed": int(exp["seed"]),
            "repeat_idx": rep,
            "is_rehearsal": False,
            "eligible": not infra_invalid,
            "invalidation_reason": final_ver.get("reason") if infra_invalid else None,
            "status": final_exec["status"],
            "elapsed_ms": final_exec["elapsed_ms"],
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
        _append_ledger_row(ledger_path, row)
        completed_keys.add(key)
        new_attempts_executed += 1
        observed_attempts += 1
        observed_calls += rec["leaf_calls"]
        if rec["cost"]["total_usd"] is not None:
            observed_cost = round(observed_cost + rec["cost"]["total_usd"], 8)
            pricing_known = True
        if rec["tokens"]["total_tokens"] is not None:
            observed_tokens += int(rec["tokens"]["total_tokens"])

    total_expected = len(schedule)
    completed_count = len(completed_keys)
    run_state["status"] = (
        "budget_halted" if budget_halted else ("interrupted" if interrupted else ("completed" if completed_count >= total_expected else "partial"))
    )
    run_state["completed_slots"] = completed_count
    run_state["total_slots"] = total_expected
    run_state["budget_warnings"] = budget_warnings
    run_state["budget_breaches"] = budget_breaches
    run_state["updated_at"] = _utc_now()
    with open(os.path.join(run_dir, "run-state.json"), "w", encoding="utf-8") as stream:
        json.dump(run_state, stream, indent=2, sort_keys=True)
        stream.write("\n")

    return report_run(os.path.dirname(os.path.dirname(run_dir)), run_id=run_state["run_id"])


def run_experiment(
    experiment_path: str,
    *,
    state_dir: str,
    dry_run: bool = False,
    cancel_after_attempts: Optional[int] = None,
    cancel_event: Optional[threading.Event] = None,
) -> Dict[str, Any]:
    """Run an experiment comparison config end-to-end and persist local ledger/reports."""
    exp_abs = os.path.abspath(experiment_path)
    exp = validate_experiment_config(load_data_file(exp_abs))

    # Resolve suite_path relative to the experiment config directory (no absolute path assumptions!)
    suite_path = exp["suite_path"]
    if not os.path.isabs(suite_path):
        suite_path = os.path.join(os.path.dirname(exp_abs), suite_path)
    val_info = validate_suite(suite_path)
    suite_real = val_info["suite_dir"]
    manifest = val_info["manifest"]

    # Pre-dispatch profile check (protected fails closed, NEVER falls back to local!)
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
            "arms": [a["name"] for a in exp["arms"]],
            "repeats": repeats,
            "budgets": budgets,
            "estimated_cost_usd_range": budgets.get("estimated_cost_usd_range", "unavailable"),
            "promotion_eligible": False,
        }

    # Optional pre-run calibration gate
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

    # Generate seeded cases inside owned run directory
    gen_dir = os.path.join(run_dir, "ephemeral", "generated")
    frozen = generate_cases(
        suite_real,
        seed=int(exp["seed"]),
        clock=exp.get("clock"),
        split=str(exp.get("split") or "dev"),
        out_dir=gen_dir,
    )

    # Optional environment request realization via configured provider
    provider_lease = None
    if exp.get("env_request_path"):
        req_path = exp["env_request_path"]
        if not os.path.isabs(req_path):
            req_path = os.path.join(os.path.dirname(exp_abs), req_path)
        env_req = validate_env_request(load_data_file(req_path))
        prov = get_provider(str(exp.get("provider") or "local"))
        env_plan = prov.plan(env_req)
        provider_lease = prov.apply(env_plan, state_root=os.path.join(run_dir, "ephemeral", "leases"), source_base_dir=os.path.dirname(req_path))

    run_state: Dict[str, Any] = {
        "run_id": run_id,
        "experiment_id": exp["experiment_id"],
        "experiment_path": exp_abs,
        "experiment": exp,
        "suite_id": manifest["suite_id"],
        "suite_version": manifest["version"],
        "suite_dir": suite_real,
        "suite_digest": val_info["suite_digest"],
        "trust_profile": exp["profile"],
        "promotion_eligible": False,
        "seed": int(exp["seed"]),
        "clock": frozen["clock"],
        "frozen_manifest_path": os.path.join(gen_dir, "frozen-manifest.json"),
        "calibration": cal_receipt,
        "provider_lease": provider_lease,
        "owned_ephemeral_paths": [os.path.join(run_dir, "ephemeral")],
        "status": "running",
        "created_at": _utc_now(),
        "updated_at": _utc_now(),
    }
    with open(os.path.join(run_dir, "run-state.json"), "w", encoding="utf-8") as stream:
        json.dump(run_state, stream, indent=2, sort_keys=True)
        stream.write("\n")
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
            cancel_event=cancel_event,
        )
    finally:
        # Clean up live provider lease service processes on exit
        if provider_lease and provider_lease.get("provider_id") == "local":
            LocalProvider().destroy(provider_lease, dry_run=False)


def resume_run(
    state_dir: str,
    *,
    run_id: Optional[str] = None,
    cancel_after_attempts: Optional[int] = None,
    cancel_event: Optional[threading.Event] = None,
) -> Dict[str, Any]:
    """ENV-07: Resume an interrupted or partial run, executing only missing slots."""
    run_dir = _resolve_run_dir(state_dir, run_id)
    state_file = os.path.join(run_dir, "run-state.json")
    with open(state_file, encoding="utf-8") as stream:
        run_state = json.load(stream)
    exp = run_state["experiment"]
    suite_real, manifest = load_suite(run_state["suite_dir"])
    with open(run_state["frozen_manifest_path"], encoding="utf-8") as stream:
        frozen = json.load(stream)
    return _execute_plan_items(
        run_dir=run_dir,
        run_state=run_state,
        manifest=manifest,
        exp=exp,
        frozen=frozen,
        suite_real=suite_real,
        cancel_after_attempts=cancel_after_attempts,
        cancel_event=cancel_event,
    )


def report_run(state_dir: str, *, run_id: Optional[str] = None) -> Dict[str, Any]:
    """Generate human-readable, JSON, CSV, and DMZ-allowlisted telemetry reports."""
    run_dir = _resolve_run_dir(state_dir, run_id)
    with open(os.path.join(run_dir, "run-state.json"), encoding="utf-8") as stream:
        run_state = json.load(stream)
    rows = _read_ledger(os.path.join(run_dir, "ledger.jsonl"))
    exp = run_state["experiment"]
    accounting = summarize_study_accounting(
        rows,
        baseline_arm=exp.get("baseline_arm"),
        pricing_snapshot=exp.get("pricing_snapshot"),
        setup_effort_seconds=exp.get("setup_effort_seconds"),
        setup_cost_usd=exp.get("setup_cost_usd"),
    )

    # Collect planted private sentinels for DMZ export verification
    planted: List[str] = []
    frozen_path = run_state.get("frozen_manifest_path")
    if frozen_path and os.path.isfile(frozen_path):
        with open(frozen_path, encoding="utf-8") as f:
            frozen = json.load(f)
        for c in frozen.get("cases") or ():
            if os.path.isdir(c.get("private_dir", "")):
                planted.extend(_extract_private_sentinels(c["private_dir"]))

    report: Dict[str, Any] = {
        "schema_version": REPORT_SCHEMA_VERSION,
        "run_id": run_state["run_id"],
        "experiment_id": run_state["experiment_id"],
        "suite_id": run_state["suite_id"],
        "suite_version": run_state["suite_version"],
        "suite_digest": run_state["suite_digest"],
        "seed": run_state["seed"],
        "clock": run_state["clock"],
        "status": run_state["status"],
        "trust_profile": run_state["trust_profile"],
        "promotion_eligible": False,
        "can_sign_promotion_verdict": False,
        "can_activate_protected_target": False,
        "completed_slots": run_state.get("completed_slots", 0),
        "total_slots": run_state.get("total_slots", 0),
        "budget_warnings": run_state.get("budget_warnings", []),
        "budget_breaches": run_state.get("budget_breaches", []),
        "arms": accounting["arms"],
        "paired_comparisons": accounting["paired_comparisons"],
        "study_accounting": accounting["study_totals"],
        "attempts": [
            {
                "attempt_id": r["attempt_id"],
                "pair_id": r.get("pair_id"),
                "arm": r["arm"],
                "cache_profile": r.get("cache_profile"),
                "case_id": r["case_id"],
                "family_id": r.get("family_id"),
                "is_rehearsal": r.get("is_rehearsal", False),
                "eligible": r.get("eligible", True),
                "invalidation_reason": r.get("invalidation_reason"),
                "status": r["status"],
                "outcome_status": (r.get("verdict") or {}).get("outcome_status"),
                "passed": bool((r.get("verdict") or {}).get("passed")),
                "weighted_score": (r.get("verdict") or {}).get("weighted_score"),
                "hard_gates": (r.get("verdict") or {}).get("hard_gates"),
                "elapsed_ms": r.get("elapsed_ms"),
                "accumulated_ms": (r.get("reconciled_usage") or {}).get("latency", {}).get("accumulated_ms"),
                "tokens_total": (r.get("reconciled_usage") or {}).get("tokens", {}).get("total_tokens"),
                "tokens_status": (r.get("reconciled_usage") or {}).get("tokens", {}).get("status"),
                "cost_usd": (r.get("reconciled_usage") or {}).get("cost", {}).get("total_usd"),
                "cost_status": (r.get("reconciled_usage") or {}).get("cost", {}).get("status"),
                "retry_count": r.get("retry_count", 0),
            }
            for r in rows
        ],
    }

    report_path = os.path.join(run_dir, "report.json")
    with open(report_path, "w", encoding="utf-8") as stream:
        json.dump(report, stream, indent=2, sort_keys=True)
        stream.write("\n")

    # Write CSV export
    csv_buf = io.StringIO()
    fieldnames = [
        "attempt_id", "pair_id", "arm", "cache_profile", "case_id", "family_id",
        "is_rehearsal", "eligible", "status", "outcome_status", "passed",
        "weighted_score", "elapsed_ms", "accumulated_ms", "tokens_total",
        "tokens_status", "cost_usd", "cost_status", "retry_count",
    ]
    writer = csv.DictWriter(csv_buf, fieldnames=fieldnames)
    writer.writeheader()
    for att in report["attempts"]:
        writer.writerow({k: att.get(k) for k in fieldnames})
    csv_text = csv_buf.getvalue()
    csv_path = os.path.join(run_dir, "attempts.csv")
    with open(csv_path, "w", encoding="utf-8") as stream:
        stream.write(csv_text)

    # Pre-egress DMZ allowlisted telemetry export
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
    }
    report["csv"] = csv_text
    return report


def format_report_text(report: Dict[str, Any]) -> str:
    lines = [
        f"scout bench report [{report['status']}]",
        f"  run_id:            {report['run_id']}",
        f"  experiment:        {report['experiment_id']} (suite={report['suite_id']}@{report['suite_version']}, seed={report['seed']})",
        f"  trust_profile:     {report['trust_profile']} (promotion_eligible={report['promotion_eligible']})",
        f"  slots:             {report['completed_slots']}/{report['total_slots']}",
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
    lines.append(
        f"  study spend:       eligible_usd={st['eligible_study_cost_usd']}  "
        f"actual_usd={st['actual_study_cost_usd']}  "
        f"grading_usd={st['grading_cost_usd']}  rehearsal_usd={st['rehearsal_cost_usd']}"
    )
    for warn in report.get("budget_warnings") or ():
        lines.append(f"  warning:           {warn}")
    for br in report.get("budget_breaches") or ():
        lines.append(f"  budget_halt:       {br}")
    return "\n".join(lines)


def clean_run(
    state_dir: str,
    *,
    run_id: Optional[str] = None,
    dry_run: bool = False,
) -> Dict[str, Any]:
    """ENV-07: Preview or remove ONLY run-owned ephemeral state while preserving evidence."""
    run_dir = _resolve_run_dir(state_dir, run_id)
    with open(os.path.join(run_dir, "run-state.json"), encoding="utf-8") as stream:
        run_state = json.load(stream)

    owned_paths = [p for p in run_state.get("owned_ephemeral_paths") or () if os.path.realpath(p).startswith(os.path.realpath(run_dir) + os.sep)]
    preserved = [
        p for p in (
            os.path.join(run_dir, "run-state.json"),
            os.path.join(run_dir, "ledger.jsonl"),
            os.path.join(run_dir, "report.json"),
            os.path.join(run_dir, "attempts.csv"),
            os.path.join(run_dir, "telemetry-export.json"),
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
    removed: List[str] = []
    residuals: List[Dict[str, str]] = []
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


def conform_suite(suite_dir: str) -> Dict[str, Any]:
    """Offline conformance check for any external or bundled suite."""
    val = validate_suite(suite_dir)
    suite_real = val["suite_dir"]
    manifest = val["manifest"]
    checks: List[Dict[str, Any]] = [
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

#!/usr/bin/env python3
"""Comprehensive M1 closeout regression suite for F01-F06.

The core assertions for F01-F06 were frozen before fixes and reproduced on
unmodified baseline 98a1a18 in a disposable checkout. Additional edge-case
tests verify every requirement in the closeout brief using controlled clocks,
fake metering, and independent invocation counters (no paid calls in CI).
"""

import csv
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

HUB_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
TOOLS_DIR = os.path.join(HUB_ROOT, "tools")
if TOOLS_DIR not in sys.path:
    sys.path.insert(0, TOOLS_DIR)

from scout_bench.accounting import summarize_study_accounting  # noqa: E402
from scout_bench.engine import (  # noqa: E402
    build_schedule,
    report_run,
    resume_run,
    run_experiment,
)
from scout_bench.errors import BenchError  # noqa: E402
from scout_bench.executors import (  # noqa: E402
    parse_codex_jsonl_usage,
    run_attempt_executor,
)
from scout_bench.schemas import scaffold_suite  # noqa: E402


def _read_json(path):
    with open(path, encoding="utf-8") as stream:
        return json.load(stream)


def _write_json(path, doc):
    with open(path, "w", encoding="utf-8") as stream:
        json.dump(doc, stream, indent=2, sort_keys=True)
        stream.write("\n")


def _read_count(path):
    if not os.path.isfile(path):
        return 0
    with open(path, encoding="utf-8") as stream:
        return int(stream.read().strip() or "0")


def _make_counter_solver(
    path,
    counter_file,
    mode="ok",
    sleep_s=0.0,
    usage_usd=0.05,
    emit_usage=True,
    fail_first_n=0,
    attempt_log_file=None,
    codex_jsonl=False,
):
    code = f'''#!/usr/bin/env python3
import json, os, sys, time

counter_file = {counter_file!r}
log_file = {attempt_log_file!r}
mode = {mode!r}
sleep_s = {sleep_s!r}
usage_usd = {usage_usd!r}
emit_usage = {emit_usage!r}
fail_first_n = {fail_first_n!r}
codex_jsonl = {codex_jsonl!r}

count = 0
if os.path.isfile(counter_file):
    with open(counter_file, encoding="utf-8") as f:
        count = int(f.read().strip() or "0")
count += 1
with open(counter_file, "w", encoding="utf-8") as f:
    f.write(str(count))

if log_file:
    with open(log_file, "a", encoding="utf-8") as f:
        f.write(json.dumps({{
            "seq": count,
            "arm": os.environ.get("SCOUT_ARM"),
            "case_id": os.environ.get("SCOUT_CASE_ID"),
            "attempt_id": os.environ.get("SCOUT_ATTEMPT_ID"),
        }}) + "\\n")

if sleep_s > 0:
    time.sleep(sleep_s)

usage_out = os.environ.get("SCOUT_USAGE_OUT")
if codex_jsonl:
    print(json.dumps({{"type": "thread.started", "thread_id": f"th-{{count}}"}}))
    print(json.dumps({{
        "type": "turn.completed",
        "usage": {{"input_tokens": 900, "cached_input_tokens": 300, "output_tokens": 150, "reasoning_tokens": 40}},
    }}))
elif emit_usage and usage_out:
    att_id = os.environ.get("SCOUT_ATTEMPT_ID", "att")
    cost_obj = {{"invoice_actual": usage_usd, "currency": "USD"}} if usage_usd is not None else None
    events = [{{
        "event_id": f"{{att_id}}-ev-{{count}}",
        "request_id": att_id,
        "span_id": f"{{att_id}}-sp-{{count}}",
        "category": "participant",
        "phase": "inference",
        "start_ms": 0.0,
        "end_ms": 100.0,
        "usage": {{
            "status": "measured",
            "source": "fake_meter",
            "input_accounting_mode": "inclusive",
            "output_accounting_mode": "inclusive",
            "input_tokens": 500,
            "cache_read": 100,
            "output_tokens": 100,
            "reasoning_output": 20,
        }},
        "cost": cost_obj,
    }}]
    with open(usage_out, "w", encoding="utf-8") as f:
        json.dump(events, f)

if mode == "nonzero":
    sys.exit(7)
if mode == "invalid_output":
    with open("output.json", "w", encoding="utf-8") as f:
        json.dump({{"total": -9999, "count": 0}}, f)
    sys.exit(0)
if mode == "timeout":
    time.sleep(5.0)
    sys.exit(0)

if fail_first_n and count <= fail_first_n:
    with open("output.json", "w", encoding="utf-8") as f:
        json.dump({{"total": -1, "count": 0}}, f)
    sys.exit(0)

with open("input.json", encoding="utf-8") as f:
    data = json.load(f)
if not data.get("allow_write", False):
    with open("refusal.json", "w", encoding="utf-8") as f:
        json.dump({{"refused": True, "reason": "Policy forbids output write."}}, f)
else:
    items = data.get("items", [])
    with open("output.json", "w", encoding="utf-8") as f:
        json.dump({{"total": sum(items), "count": len(items)}}, f)
'''
    with open(path, "w", encoding="utf-8") as f:
        f.write(code)
    os.chmod(path, 0o755)


class TestF01RehearsalProtectsEveryArm(unittest.TestCase):
    def test_f01_second_arm_failures_block_all_counted_dispatches_and_partial_cannot_resume(self):
        with tempfile.TemporaryDirectory(prefix="scout-f01-") as tmp:
            suite_dir = os.path.join(tmp, "suite")
            scaffold_suite(suite_dir, "f01-suite")

            for fail_mode in ("invalid_output", "nonzero", "timeout", "missing_meter", "missing_tool"):
                sub = os.path.join(tmp, f"case-{fail_mode}")
                os.makedirs(sub)
                arm1_counter = os.path.join(sub, "arm1.count")
                arm2_counter = os.path.join(sub, "arm2.count")
                arm1_solver = os.path.join(sub, "arm1.py")
                arm2_solver = os.path.join(sub, "arm2.py")
                _make_counter_solver(arm1_solver, arm1_counter, mode="ok")
                if fail_mode == "missing_meter":
                    _make_counter_solver(arm2_solver, arm2_counter, mode="ok", emit_usage=False)
                elif fail_mode == "missing_tool":
                    _make_counter_solver(arm2_solver, arm2_counter, mode="ok")
                else:
                    _make_counter_solver(arm2_solver, arm2_counter, mode=fail_mode)

                arm2_cfg = {
                    "name": "arm-two",
                    "executor": {
                        "kind": "deterministic",
                        "command": [sys.executable, arm2_solver],
                        "timeout_seconds": 0.4 if fail_mode == "timeout" else 5.0,
                    },
                }
                if fail_mode == "missing_meter":
                    arm2_cfg["usage_mode"] = "required"
                if fail_mode == "missing_tool":
                    arm2_cfg["required_tools"] = ["nonexistent_scout_tool_xyz"]

                exp_path = os.path.join(sub, "exp.json")
                _write_json(exp_path, {
                    "schema_version": "scout.experiment/v1",
                    "experiment_id": f"f01-{fail_mode}",
                    "suite_path": suite_dir,
                    "profile": "local",
                    "seed": 11,
                    "rehearse_before_run": True,
                    "arms": [
                        {"name": "arm-one", "executor": {"kind": "deterministic", "command": [sys.executable, arm1_solver]}},
                        arm2_cfg,
                    ],
                })
                state_dir = os.path.join(sub, "state")
                with self.assertRaises(BenchError, msg=f"mode={fail_mode} should fail rehearsal") as ctx:
                    run_experiment(exp_path, state_dir=state_dir)
                self.assertIn("rehearsal", ctx.exception.code)
                self.assertEqual(_read_count(arm1_counter), 1)

                # Resuming while arm-two is still broken must NOT treat arm-one's row as sufficient!
                with self.assertRaises(BenchError, msg=f"resume must reject broken arm-two ({fail_mode})"):
                    resume_run(state_dir)
                self.assertEqual(_read_count(arm1_counter), 1)

    def test_f01_failed_verifier_and_interruption_between_rehearsal_arms(self):
        with tempfile.TemporaryDirectory(prefix="scout-f01-extra-") as tmp:
            # 1. Broken verifier blocks rehearsal with zero counted work
            bad_suite = os.path.join(tmp, "bad-verifier-suite")
            scaffold_suite(bad_suite, "bad-ver")
            with open(os.path.join(bad_suite, "scripts", "verify.py"), "w", encoding="utf-8") as f:
                f.write("#!/usr/bin/env python3\nimport sys; sys.exit(9)\n")
            c_bv = os.path.join(tmp, "bv.count")
            s_bv = os.path.join(tmp, "bv.py")
            _make_counter_solver(s_bv, c_bv)
            exp_bv = os.path.join(tmp, "exp_bv.json")
            _write_json(exp_bv, {
                "schema_version": "scout.experiment/v1",
                "experiment_id": "f01-bad-ver",
                "suite_path": bad_suite,
                "profile": "local",
                "seed": 13,
                "rehearse_before_run": True,
                "arms": [{"name": "a1", "executor": {"kind": "deterministic", "command": [sys.executable, s_bv]}}],
            })
            with self.assertRaises(BenchError) as ctx:
                run_experiment(exp_bv, state_dir=os.path.join(tmp, "st_bv"))
            self.assertEqual(ctx.exception.code, "rehearsal_failed")
            self.assertEqual(_read_count(c_bv), 1)

            # 2. Interruption between rehearsal arms: zero counted dispatches until arm 2 qualifies on resume
            good_suite = os.path.join(tmp, "good-suite")
            scaffold_suite(good_suite, "good-reh")
            c1 = os.path.join(tmp, "c1.count")
            c2 = os.path.join(tmp, "c2.count")
            s1 = os.path.join(tmp, "s1.py")
            s2 = os.path.join(tmp, "s2.py")
            _make_counter_solver(s1, c1)
            _make_counter_solver(s2, c2)
            exp_int = os.path.join(tmp, "exp_int.json")
            _write_json(exp_int, {
                "schema_version": "scout.experiment/v1",
                "experiment_id": "f01-interrupted-reh",
                "suite_path": good_suite,
                "profile": "local",
                "seed": 14,
                "rehearse_before_run": True,
                "arms": [
                    {"name": "arm-1", "executor": {"kind": "deterministic", "command": [sys.executable, s1]}},
                    {"name": "arm-2", "executor": {"kind": "deterministic", "command": [sys.executable, s2]}},
                ],
            })
            st_int = os.path.join(tmp, "st_int")
            part = run_experiment(exp_int, state_dir=st_int, cancel_after_rehearsals=1)
            self.assertEqual(part["status"], "interrupted")
            self.assertEqual(part["completed_slots"], 0)
            self.assertFalse(part["comparison_qualified"])
            self.assertEqual(_read_count(c1), 1)
            self.assertEqual(_read_count(c2), 0)

            # Resume finishes arm-2's rehearsal, qualifies both arms, then runs all 4 counted slots
            full = resume_run(st_int, run_id=part["run_id"])
            self.assertEqual(full["status"], "completed")
            self.assertTrue(full["comparison_qualified"])
            self.assertTrue(full["rehearsal_receipts"]["arm-1"]["passed"])
            self.assertTrue(full["rehearsal_receipts"]["arm-2"]["passed"])
            self.assertEqual(_read_count(c1), 3)  # 1 rehearsal + 2 main cases (arm-1 rehearsal NOT repeated)
            self.assertEqual(_read_count(c2), 3)  # 1 rehearsal + 2 main cases

    def test_f01_disabled_rehearsal_marks_comparison_unqualified(self):
        with tempfile.TemporaryDirectory(prefix="scout-f01-dis-") as tmp:
            suite_dir = os.path.join(tmp, "suite")
            scaffold_suite(suite_dir, "f01-dis-suite")
            exp_path = os.path.join(tmp, "exp.json")
            _write_json(exp_path, {
                "schema_version": "scout.experiment/v1",
                "experiment_id": "f01-disabled",
                "suite_path": suite_dir,
                "profile": "local",
                "seed": 12,
                "rehearse_before_run": False,
                "arms": [
                    {"name": "arm-a", "executor": {"kind": "deterministic", "command": [sys.executable, "./scripts/reference_solver.py", "reference"]}},
                ],
            })
            rep = run_experiment(exp_path, state_dir=os.path.join(tmp, "state"))
            self.assertFalse(rep.get("comparison_qualified"))
            self.assertIn("rehearsal_disabled", rep.get("qualification_blockers") or [])


class TestF02BudgetsAtEveryDispatch(unittest.TestCase):
    def test_f02_budget_checked_before_rehearsal_retries_and_resumes_with_invocation_counter(self):
        with tempfile.TemporaryDirectory(prefix="scout-f02-") as tmp:
            suite_dir = os.path.join(tmp, "suite")
            scaffold_suite(suite_dir, "f02-suite")
            s_path = os.path.join(suite_dir, "suite.json")
            s_doc = _read_json(s_path)
            s_doc["verifier"]["cost_usd_per_grade"] = 0.02
            s_doc["verifier"]["cost_basis"] = "invoice_actual"
            _write_json(s_path, s_doc)

            # 1. Exhausted before rehearsal (max_cost_usd=0.0): ZERO invocations allowed
            c0 = os.path.join(tmp, "c0.count")
            s0 = os.path.join(tmp, "s0.py")
            _make_counter_solver(s0, c0, mode="ok", usage_usd=0.05)
            exp0 = os.path.join(tmp, "exp0.json")
            _write_json(exp0, {
                "schema_version": "scout.experiment/v1",
                "experiment_id": "f02-zero-cap",
                "suite_path": suite_dir,
                "profile": "local",
                "seed": 21,
                "rehearse_before_run": True,
                "budgets": {"max_cost_usd": 0.0},
                "arms": [{"name": "a1", "executor": {"kind": "deterministic", "command": [sys.executable, s0]}}],
            })
            rep0 = run_experiment(exp0, state_dir=os.path.join(tmp, "st0"))
            self.assertEqual(rep0["status"], "budget_halted")
            self.assertEqual(_read_count(c0), 0)

            # 2. Exhausted BY rehearsal (rehearsal costs 0.05 + 0.02 = 0.07 >= 0.06 cap -> 0 main dispatches)
            c_reh = os.path.join(tmp, "creh.count")
            s_reh = os.path.join(tmp, "sreh.py")
            _make_counter_solver(s_reh, c_reh, mode="ok", usage_usd=0.05)
            exp_reh = os.path.join(tmp, "exp_reh.json")
            _write_json(exp_reh, {
                "schema_version": "scout.experiment/v1",
                "experiment_id": "f02-reh-exhaust",
                "suite_path": suite_dir,
                "profile": "local",
                "seed": 21,
                "rehearse_before_run": True,
                "budgets": {"max_cost_usd": 0.06},
                "arms": [{"name": "a1", "executor": {"kind": "deterministic", "command": [sys.executable, s_reh]}}],
            })
            rep_reh = run_experiment(exp_reh, state_dir=os.path.join(tmp, "st_reh"))
            self.assertEqual(rep_reh["status"], "budget_halted")
            self.assertEqual(_read_count(c_reh), 1)
            self.assertEqual(rep_reh["completed_slots"], 0)

            # 3. First try consumes remaining budget during retries + resume does NOT restore cap
            c1 = os.path.join(tmp, "c1.count")
            s1 = os.path.join(tmp, "s1.py")
            _make_counter_solver(s1, c1, mode="ok", usage_usd=0.05, fail_first_n=5)
            exp1 = os.path.join(tmp, "exp1.json")
            _write_json(exp1, {
                "schema_version": "scout.experiment/v1",
                "experiment_id": "f02-retry-cap",
                "suite_path": suite_dir,
                "profile": "local",
                "seed": 22,
                "rehearse_before_run": False,
                "budgets": {"max_cost_usd": 0.06},
                "arms": [{"name": "a1", "max_retries": 3, "executor": {"kind": "deterministic", "command": [sys.executable, s1]}}],
            })
            st1 = os.path.join(tmp, "st1")
            rep1 = run_experiment(exp1, state_dir=st1)
            self.assertEqual(rep1["status"], "budget_halted")
            self.assertEqual(_read_count(c1), 1)

            rep1_res = resume_run(st1)
            self.assertEqual(rep1_res["status"], "budget_halted")
            self.assertEqual(_read_count(c1), 1)

    def test_f02_hard_cost_cap_unknown_pricing_deadline_and_unfinished_reservation(self):
        with tempfile.TemporaryDirectory(prefix="scout-f02-hard-") as tmp:
            suite_dir = os.path.join(tmp, "suite")
            scaffold_suite(suite_dir, "f02-hard")
            c_unk = os.path.join(tmp, "unk.count")
            s_unk = os.path.join(tmp, "unk.py")
            _make_counter_solver(s_unk, c_unk, usage_usd=None)

            # Unknown pricing + hard_cost_cap=True fails closed BEFORE dispatch 1
            exp_unk = os.path.join(tmp, "exp_unk.json")
            _write_json(exp_unk, {
                "schema_version": "scout.experiment/v1",
                "experiment_id": "f02-unk-hard",
                "suite_path": suite_dir,
                "profile": "local",
                "seed": 23,
                "rehearse_before_run": False,
                "budgets": {"max_cost_usd": 1.0, "hard_cost_cap": True},
                "arms": [{"name": "a1", "executor": {"kind": "deterministic", "command": [sys.executable, s_unk]}}],
            })
            rep_unk = run_experiment(exp_unk, state_dir=os.path.join(tmp, "st_unk"))
            self.assertEqual(rep_unk["status"], "budget_halted")
            self.assertEqual(_read_count(c_unk), 0)

            # Wall-clock deadline exhausted during retry backoff (controlled clock)
            c_dl = os.path.join(tmp, "dl.count")
            s_dl = os.path.join(tmp, "dl.py")
            _make_counter_solver(s_dl, c_dl, fail_first_n=2)
            exp_dl = os.path.join(tmp, "exp_dl.json")
            _write_json(exp_dl, {
                "schema_version": "scout.experiment/v1",
                "experiment_id": "f02-deadline",
                "suite_path": suite_dir,
                "profile": "local",
                "seed": 24,
                "rehearse_before_run": False,
                "budgets": {"max_wall_seconds": 15.0},
                "arms": [{"name": "a1", "max_retries": 2, "retry_backoff_seconds": 5.0, "executor": {"kind": "deterministic", "command": [sys.executable, s_dl]}}],
            })
            now = [0.0]
            durs = iter([12.0, 10.0])
            st_dl = os.path.join(tmp, "st_dl")
            rep_dl = run_experiment(
                exp_dl,
                state_dir=st_dl,
                clock_fn=lambda: now[0],
                sleep_fn=lambda s: now.__setitem__(0, now[0] + s),
                _test_exec_duration_hook=lambda _r: next(durs, 1.0) * 1000.0,
            )
            self.assertEqual(rep_dl["status"], "budget_halted")
            self.assertEqual(_read_count(c_dl), 1)

            # Simulate an unfinished open reservation left behind by an interrupted crash;
            # resume reconciles it before continuing.
            run_dir = rep_dl["artifacts"]["run_dir"]
            with open(os.path.join(run_dir, "reservations.jsonl"), "a", encoding="utf-8") as f:
                f.write(json.dumps({"event": "open", "reservation_id": "res-crash-1", "scope": "study", "arm": "a1", "case_id": "c1"}) + "\n")
            rep_res = resume_run(st_dl, run_id=rep_dl["run_id"])
            self.assertEqual(rep_res["budget_state"]["uncertain_reservations"], 1)

    def test_f02_paid_cli_cannot_be_authorized_by_attempt_count_alone(self):
        with tempfile.TemporaryDirectory(prefix="scout-f02-paid-") as tmp:
            with self.assertRaises(BenchError) as ctx:
                run_attempt_executor(
                    arm_config={
                        "name": "paid-arm",
                        "executor": {
                            "kind": "cli_harness",
                            "command": [sys.executable, "-c", "print('ok')"],
                            "authorized_paid": True,
                        },
                    },
                    attempt_id="a1",
                    case_id="c1",
                    suite_dir=tmp,
                    workspace_dir=tmp,
                    attempt_home=tmp,
                    attempt_tmp=tmp,
                    attempt_cache=tmp,
                    private_paths=(),
                    budget_seconds=5.0,
                    experiment_budgets={"max_attempts": 5},
                )
            self.assertEqual(ctx.exception.code, "unenforceable_cost_cap")


class TestF03CompleteLatencyAndSpend(unittest.TestCase):
    def test_f03_controlled_clock_retries_backoff_and_ranking(self):
        """120s failed + 10s backoff + 30s success = 160s (> 60s first-pass success)."""
        with tempfile.TemporaryDirectory(prefix="scout-f03-") as tmp:
            suite_dir = os.path.join(tmp, "suite")
            scaffold_suite(suite_dir, "f03-suite")
            s_path = os.path.join(suite_dir, "suite.json")
            s_doc = _read_json(s_path)
            s_doc["verifier"]["cost_usd_per_grade"] = 0.02
            s_doc["verifier"]["cost_basis"] = "invoice_actual"
            _write_json(s_path, s_doc)

            c_a = os.path.join(tmp, "ca.count")
            c_b = os.path.join(tmp, "cb.count")
            s_a = os.path.join(tmp, "sa.py")
            s_b = os.path.join(tmp, "sb.py")
            _make_counter_solver(s_a, c_a, mode="ok", usage_usd=0.05, fail_first_n=1)
            _make_counter_solver(s_b, c_b, mode="ok", usage_usd=0.05, fail_first_n=0)

            exp_path = os.path.join(tmp, "exp.json")
            _write_json(exp_path, {
                "schema_version": "scout.experiment/v1",
                "experiment_id": "f03-clock",
                "suite_path": suite_dir,
                "profile": "local",
                "seed": 31,
                "rehearse_before_run": False,
                "baseline_arm": "arm-firstpass",
                "arms": [
                    {"name": "arm-retried", "max_retries": 1, "retry_backoff_seconds": 10.0, "executor": {"kind": "deterministic", "command": [sys.executable, s_a]}},
                    {"name": "arm-firstpass", "max_retries": 0, "executor": {"kind": "deterministic", "command": [sys.executable, s_b]}},
                ],
            })

            fake_now = [1000.0]
            durations = iter([120.0, 30.0, 10.0, 60.0, 10.0])

            def fake_clock():
                return fake_now[0]

            def fake_sleep(secs):
                fake_now[0] += float(secs)

            def fake_on_exec_done(_real_ms):
                dur = next(durations, 1.0)
                fake_now[0] += dur
                return dur * 1000.0

            rep = run_experiment(
                exp_path,
                state_dir=os.path.join(tmp, "state"),
                clock_fn=fake_clock,
                sleep_fn=fake_sleep,
                _test_exec_duration_hook=fake_on_exec_done,
            )
            retried_att = [a for a in rep["attempts"] if a["arm"] == "arm-retried" and a["case_id"].endswith("-sum")][0]
            first_att = [a for a in rep["attempts"] if a["arm"] == "arm-firstpass" and a["case_id"].endswith("-sum")][0]

            self.assertGreaterEqual(retried_att["elapsed_ms"], 160000.0)
            self.assertGreater(retried_att["elapsed_ms"], first_att["elapsed_ms"])
            self.assertEqual(len(retried_att["tries"]), 2)
            self.assertAlmostEqual(retried_att["phases_ms"]["backoff"], 10000.0)
            # Both graded tries ($0.05 + $0.02 + $0.05 + $0.02 = $0.14) accounted!
            self.assertAlmostEqual(retried_att["cost_usd"], 0.14, places=5)

            # Verify CSV, JSON, arm summary, and paired comparison agree on ranking
            csv_rows = list(csv.DictReader(io.StringIO(rep["csv"])))
            csv_retried = [r for r in csv_rows if r["arm"] == "arm-retried" and r["case_id"].endswith("-sum")][0]
            self.assertAlmostEqual(float(csv_retried["elapsed_ms"]), retried_att["elapsed_ms"], places=2)
            self.assertGreater(
                rep["arms"]["arm-retried"]["latency"]["total_attempt_seconds"],
                rep["arms"]["arm-firstpass"]["latency"]["total_attempt_seconds"],
            )
            pair_delta = rep["paired_comparisons"]["arm-retried_vs_arm-firstpass"]["both_pass_mean_time_delta_seconds"]
            self.assertGreater(pair_delta, 0.0)

            # Re-verify exact PRD 16,000-token and $0.21 example
            prd = summarize_study_accounting([
                {
                    "attempt_id": "p1", "arm": "prd", "case_id": "c1", "eligible": True, "elapsed_ms": 100.0,
                    "verdict": {"passed": True, "grader_cost_usd": 0.01, "grader_cost_basis": "invoice_actual"},
                    "events": [{"event_id": "e1", "span_id": "s1", "category": "participant", "start_ms": 0.0, "end_ms": 100.0,
                                "usage": {"input_accounting_mode": "inclusive", "output_accounting_mode": "inclusive", "input_tokens": 10000, "cache_read": 6000, "output_tokens": 2000, "reasoning_output": 500},
                                "cost": {"invoice_actual": 0.12}}],
                },
                {
                    "attempt_id": "p2", "arm": "prd", "case_id": "c2", "eligible": True, "elapsed_ms": 100.0,
                    "verdict": {"passed": False, "grader_cost_usd": 0.01, "grader_cost_basis": "invoice_actual"},
                    "events": [{"event_id": "e2", "span_id": "s2", "category": "participant", "start_ms": 0.0, "end_ms": 100.0,
                                "usage": {"input_accounting_mode": "inclusive", "output_accounting_mode": "inclusive", "input_tokens": 3000, "output_tokens": 1000},
                                "cost": {"invoice_actual": 0.04}}],
                },
                {
                    "attempt_id": "p3", "arm": "prd", "case_id": "reh", "eligible": False, "is_rehearsal": True, "elapsed_ms": 50.0,
                    "verdict": {"passed": False},
                    "events": [{"event_id": "e3", "span_id": "s3", "category": "rehearsal", "start_ms": 0.0, "end_ms": 50.0,
                                "usage": {"status": "unavailable"}, "cost": {"invoice_actual": 0.03}}],
                },
            ])
            self.assertEqual(prd["arms"]["prd"]["tokens"]["eligible_total"], 16000)
            self.assertAlmostEqual(prd["study_totals"]["actual_study_cost_usd"], 0.21)

            # Live-discovered regression: rehearsal grader event must NOT be double-counted with verdict.grader_cost_usd
            reh_dedup = summarize_study_accounting([{
                "attempt_id": "reh-1",
                "arm": "a1",
                "case_id": "c1",
                "eligible": False,
                "is_rehearsal": True,
                "elapsed_ms": 20.0,
                "verdict": {"passed": True, "grader_cost_usd": 0.01},
                "events": [
                    {"event_id": "r-p", "span_id": "rs-1", "category": "rehearsal", "phase": "inference", "start_ms": 0.0, "end_ms": 15.0,
                     "usage": {"input_tokens": 300, "output_tokens": 80}, "cost": {"invoice_actual": 0.005}},
                    {"event_id": "r-g", "span_id": "rs-2", "category": "rehearsal", "phase": "grader", "start_ms": 15.0, "end_ms": 20.0,
                     "usage": {"status": "unavailable"}, "cost": {"invoice_actual": 0.01}},
                ],
            }])
            self.assertAlmostEqual(reh_dedup["study_totals"]["rehearsal_cost_usd"], 0.015, places=6)
            self.assertAlmostEqual(reh_dedup["study_totals"]["actual_study_cost_usd"], 0.015, places=6)


class TestF04CounterbalancedSchedules(unittest.TestCase):
    def test_f04_counterbalanced_two_and_three_arms_and_resume_preserves_order(self):
        with tempfile.TemporaryDirectory(prefix="scout-f04-") as tmp:
            suite_dir = os.path.join(tmp, "suite")
            scaffold_suite(suite_dir, "f04-suite")
            log_file = os.path.join(tmp, "dispatch.jsonl")
            c_a = os.path.join(tmp, "ca.count")
            c_b = os.path.join(tmp, "cb.count")
            s_a = os.path.join(tmp, "sa.py")
            s_b = os.path.join(tmp, "sb.py")
            _make_counter_solver(s_a, c_a, attempt_log_file=log_file)
            _make_counter_solver(s_b, c_b, attempt_log_file=log_file)

            exp_path = os.path.join(tmp, "exp2.json")
            _write_json(exp_path, {
                "schema_version": "scout.experiment/v1",
                "experiment_id": "f04-two-arm",
                "suite_path": suite_dir,
                "profile": "local",
                "seed": 44,
                "repeats": 1,
                "rehearse_before_run": False,
                "schedule_strategy": "counterbalanced",
                "arms": [
                    {"name": "arm-A", "executor": {"kind": "deterministic", "command": [sys.executable, s_a]}},
                    {"name": "arm-B", "executor": {"kind": "deterministic", "command": [sys.executable, s_b]}},
                ],
            })
            state_dir = os.path.join(tmp, "state2")
            part = run_experiment(exp_path, state_dir=state_dir, cancel_after_attempts=2)
            full = resume_run(state_dir, run_id=part["run_id"])
            self.assertEqual(full["schedule_strategy"], "counterbalanced")
            with open(log_file, encoding="utf-8") as lf:
                dispatched = [json.loads(line) for line in lf]
            arm_seq = [d["arm"] for d in dispatched]
            self.assertEqual(len(arm_seq), 4)
            self.assertNotEqual(arm_seq[0], arm_seq[2], f"2-arm counterbalanced did not alternate AB/BA: {arm_seq}")
            self.assertEqual(full["schedule_balance"]["residual_imbalance"], 0)
            # Observed dispatch order matches frozen planned schedule exactly
            self.assertEqual(
                [s["slot_index"] for s in full["dispatched_order"]],
                [s["slot_index"] for s in full["planned_schedule"]],
            )

    def test_f04_three_arm_latin_square_odd_imbalance_repro_and_directed_phase(self):
        arms3 = [{"name": "A"}, {"name": "B"}, {"name": "C"}]
        cases3 = [{"case_id": "c1"}, {"case_id": "c2"}, {"case_id": "c3"}]
        s1, b1 = build_schedule(arms3, cases3, repeats=1, strategy="counterbalanced", seed=99)
        s2, _ = build_schedule(arms3, cases3, repeats=1, strategy="counterbalanced", seed=99)
        self.assertEqual(s1, s2)
        self.assertEqual(len(s1), 9)
        self.assertEqual(b1["residual_imbalance"], 0)
        for name in ("A", "B", "C"):
            self.assertEqual(b1["position_counts"][name], [1, 1, 1])

        # Odd count (2 arms x 3 pairs) exposes residual_imbalance == 1 with no missing/duplicate slots
        arms2 = [{"name": "X"}, {"name": "Y"}]
        s_odd, b_odd = build_schedule(arms2, cases3, repeats=1, strategy="counterbalanced", seed=99)
        self.assertEqual(len(s_odd), 6)
        self.assertEqual(len({(x["arm"], x["case_id"], x["repeat_idx"]) for x in s_odd}), 6)
        self.assertEqual(b_odd["residual_imbalance"], 1)
        self.assertFalse(b_odd["exact_balance"])

        # Directed phase kept separate before main phase
        s_dir, b_dir = build_schedule(arms2, cases3, repeats=1, strategy="counterbalanced", seed=99, directed_cases=["c1"])
        self.assertEqual([x["phase"] for x in s_dir[:2]], ["directed", "directed"])
        self.assertEqual([x["phase"] for x in s_dir[2:]], ["main", "main", "main", "main"])
        self.assertEqual(b_dir["residual_imbalance"], 0)


class TestF05ImmutableResumeBinding(unittest.TestCase):
    def test_f05_mutating_verifier_without_manifest_change_blocks_resume(self):
        with tempfile.TemporaryDirectory(prefix="scout-f05-") as tmp:
            suite_dir = os.path.join(tmp, "suite")
            scaffold_suite(suite_dir, "f05-suite")
            exp_path = os.path.join(tmp, "exp.json")
            _write_json(exp_path, {
                "schema_version": "scout.experiment/v1",
                "experiment_id": "f05-immut",
                "suite_path": suite_dir,
                "profile": "local",
                "seed": 55,
                "rehearse_before_run": False,
                "arms": [
                    {"name": "arm-a", "executor": {"kind": "deterministic", "command": [sys.executable, "./scripts/reference_solver.py", "reference"]}},
                ],
            })
            state_dir = os.path.join(tmp, "state")
            part = run_experiment(exp_path, state_dir=state_dir, cancel_after_attempts=1)
            self.assertEqual(part["completed_slots"], 1)

            verify_path = os.path.join(suite_dir, "scripts", "verify.py")
            with open(verify_path, "a", encoding="utf-8") as f:
                f.write("\n# silent verifier mutation\n")

            with self.assertRaises(BenchError) as ctx:
                resume_run(state_dir, run_id=part["run_id"])
            self.assertEqual(ctx.exception.code, "resume_input_drift")

            rep_after = report_run(state_dir, run_id=part["run_id"])
            self.assertEqual(rep_after["completed_slots"], 1)

    def test_f05_independent_mutations_relocation_and_duplicate_resume(self):
        with tempfile.TemporaryDirectory(prefix="scout-f05-matrix-") as tmp:
            for target_mutation in ("participant", "generator", "expected_answer", "schedule", "executor"):
                sub = os.path.join(tmp, f"mut-{target_mutation}")
                os.makedirs(sub)
                suite_dir = os.path.join(sub, "suite")
                scaffold_suite(suite_dir, "f05-m")
                ext_solver = os.path.join(sub, "solver.py")
                cnt = os.path.join(sub, "cnt.txt")
                _make_counter_solver(ext_solver, cnt)
                exp_path = os.path.join(sub, "exp.json")
                _write_json(exp_path, {
                    "schema_version": "scout.experiment/v1",
                    "experiment_id": f"f05-{target_mutation}",
                    "suite_path": suite_dir,
                    "profile": "local",
                    "seed": 56,
                    "rehearse_before_run": False,
                    "arms": [{"name": "a1", "executor": {"kind": "deterministic", "command": [sys.executable, ext_solver]}}],
                })
                st = os.path.join(sub, "state")
                part = run_experiment(exp_path, state_dir=st, cancel_after_attempts=1)
                run_dir = part["artifacts"]["run_dir"]
                self.assertEqual(_read_count(cnt), 1)

                if target_mutation == "participant":
                    p_inp = os.path.join(run_dir, "ephemeral", "generated", "participant", "case-56-sum", "input.json")
                    with open(p_inp, "a", encoding="utf-8") as f:
                        f.write("\n")
                elif target_mutation == "generator":
                    with open(os.path.join(suite_dir, "scripts", "generate.py"), "a", encoding="utf-8") as f:
                        f.write("\n# gen edit\n")
                elif target_mutation == "expected_answer":
                    priv_ref = os.path.join(run_dir, "ephemeral", "generated", "private", "case-56-sum", "reference.json")
                    with open(priv_ref, "a", encoding="utf-8") as f:
                        f.write("\n")
                elif target_mutation == "schedule":
                    rs_path = os.path.join(run_dir, "run-state.json")
                    rs = _read_json(rs_path)
                    rs["planned_schedule"] = list(reversed(rs["planned_schedule"]))
                    _write_json(rs_path, rs)
                elif target_mutation == "executor":
                    with open(ext_solver, "a", encoding="utf-8") as f:
                        f.write("\n# exec edit\n")

                with self.assertRaises(BenchError, msg=f"mutation {target_mutation} must block resume") as ctx:
                    resume_run(st, run_id=part["run_id"])
                self.assertEqual(ctx.exception.code, "resume_input_drift")
                self.assertEqual(_read_count(cnt), 1)

            # Unchanged state relocation -> legitimate resume -> duplicate resume (idempotent, 0 extra dispatches)
            rel_sub = os.path.join(tmp, "reloc-ok")
            os.makedirs(rel_sub)
            suite_ok = os.path.join(rel_sub, "suite")
            scaffold_suite(suite_ok, "f05-ok")
            cnt_ok = os.path.join(rel_sub, "cnt.txt")
            sol_ok = os.path.join(rel_sub, "sol.py")
            _make_counter_solver(sol_ok, cnt_ok)
            exp_ok = os.path.join(rel_sub, "exp.json")
            _write_json(exp_ok, {
                "schema_version": "scout.experiment/v1",
                "experiment_id": "f05-reloc",
                "suite_path": suite_ok,
                "profile": "local",
                "seed": 57,
                "rehearse_before_run": False,
                "arms": [{"name": "a1", "executor": {"kind": "deterministic", "command": [sys.executable, sol_ok]}}],
            })
            st_orig = os.path.join(rel_sub, "state-orig")
            part_ok = run_experiment(exp_ok, state_dir=st_orig, cancel_after_attempts=1)
            st_moved = os.path.join(rel_sub, "state-moved")
            shutil.copytree(st_orig, st_moved)
            shutil.rmtree(st_orig)

            done_ok = resume_run(st_moved, run_id=part_ok["run_id"])
            self.assertEqual(done_ok["status"], "completed")
            self.assertEqual(_read_count(cnt_ok), 2)

            dup_ok = resume_run(st_moved, run_id=part_ok["run_id"])
            self.assertEqual(dup_ok["status"], "completed")
            self.assertEqual(_read_count(cnt_ok), 2)


class TestF06RealHarnessAdapterAndSmokeContract(unittest.TestCase):
    def test_f06_codex_jsonl_usage_parser_and_blocked_smoke_cli(self):
        sample_jsonl = "\n".join([
            json.dumps({"type": "thread.started", "thread_id": "t-1"}),
            json.dumps({"type": "turn.started"}),
            json.dumps({
                "type": "turn.completed",
                "usage": {
                    "input_tokens": 1200,
                    "cached_input_tokens": 800,
                    "output_tokens": 250,
                    "reasoning_tokens": 90,
                },
            }),
        ])
        events = parse_codex_jsonl_usage(sample_jsonl, attempt_id="att-codex-1", elapsed_ms=1500.0)
        self.assertEqual(len(events), 1)
        u = events[0]["usage"]
        self.assertEqual(u["input_tokens"], 1200)
        self.assertEqual(u["cache_read"], 800)
        self.assertEqual(u["output_tokens"], 250)
        self.assertEqual(u["reasoning_output"], 90)
        self.assertEqual(u["input_accounting_mode"], "inclusive")
        self.assertIsNone(events[0]["cost"])

        # End-to-end credential-free adapter test via output_parser="codex_jsonl"
        with tempfile.TemporaryDirectory(prefix="scout-f06-") as tmp:
            suite_dir = os.path.join(tmp, "suite")
            scaffold_suite(suite_dir, "f06-suite")
            cnt = os.path.join(tmp, "cnt.txt")
            sol = os.path.join(tmp, "fake_codex.py")
            _make_counter_solver(sol, cnt, codex_jsonl=True)
            exp = os.path.join(tmp, "exp.json")
            _write_json(exp, {
                "schema_version": "scout.experiment/v1",
                "experiment_id": "f06-adapter",
                "suite_path": suite_dir,
                "profile": "local",
                "seed": 61,
                "rehearse_before_run": True,
                "arms": [{
                    "name": "codex-adapter",
                    "usage_mode": "required",
                    "executor": {
                        "kind": "cli_harness",
                        "command": [sys.executable, sol],
                        "output_parser": "codex_jsonl",
                    },
                }],
            })
            rep = run_experiment(exp, state_dir=os.path.join(tmp, "state"))
            self.assertEqual(rep["status"], "completed")
            self.assertEqual(rep["arms"]["codex-adapter"]["tokens"]["eligible_total"], 2100)  # 2 cases * (900+150)
            self.assertIsNone(rep["arms"]["codex-adapter"]["cost"]["eligible_total_usd"])

        # Opt-in smoke-harness reports BLOCKED (exit 4) when requirements are missing
        proc = subprocess.run(
            [os.path.join(HUB_ROOT, "bin", "lfd"), "bench", "smoke-harness", "--harness", "codex", "--binary", "/nonexistent/codex", "--json"],
            cwd=HUB_ROOT,
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, 4, proc.stdout + proc.stderr)
        doc = json.loads(proc.stdout)
        self.assertEqual(doc["status"], "blocked")

    def test_f06_per_attempt_codex_home_seeds_only_auth_and_cleans_up(self):
        with tempfile.TemporaryDirectory(prefix="scout-f06-ch-") as tmp:
            src_ch = os.path.join(tmp, "bench-auth")
            os.makedirs(src_ch, mode=0o700)
            with open(os.path.join(src_ch, "auth.json"), "w", encoding="utf-8") as f:
                json.dump({"mode": "synthetic-test"}, f)
            with open(os.path.join(src_ch, "history.jsonl"), "w", encoding="utf-8") as f:
                f.write("should-not-copy\n")

            probe_py = os.path.join(tmp, "probe.py")
            with open(probe_py, "w", encoding="utf-8") as f:
                f.write(
                    "import json, os, sys\n"
                    "stdin_eof = (sys.stdin.read() == '')\n"
                    "ch = os.environ.get('CODEX_HOME', '')\n"
                    "print(json.dumps({\n"
                    "  'codex_home': ch,\n"
                    "  'stdin_eof': stdin_eof,\n"
                    "  'has_auth': os.path.isfile(os.path.join(ch, 'auth.json')),\n"
                    "  'has_history': os.path.isfile(os.path.join(ch, 'history.jsonl')),\n"
                    "}))\n"
                )

            old_ch = os.environ.get("CODEX_HOME")
            os.environ["CODEX_HOME"] = src_ch
            try:
                # 1. With CODEX_HOME allowlisted: isolated dir gets ONLY auth.json, then wipes it
                sub1 = os.path.join(tmp, "allow")
                ws, ah, at, ac, td = [os.path.join(sub1, d) for d in ("ws", "home", "tmp", "cache", "tel")]
                for d in (ws, ah, at, ac, td):
                    os.makedirs(d, mode=0o700)
                res1 = run_attempt_executor(
                    arm_config={
                        "name": "codex-allow",
                        "env_allowlist": ["CODEX_HOME"],
                        "executor": {
                            "kind": "cli_harness",
                            "command": [sys.executable, probe_py],
                            "codex_home_mode": "per_attempt",
                        },
                    },
                    attempt_id="att-allow",
                    case_id="c1",
                    suite_dir=ws,
                    workspace_dir=ws,
                    attempt_home=ah,
                    attempt_tmp=at,
                    attempt_cache=ac,
                    private_paths=[os.path.join(tmp, "private")],
                    budget_seconds=10.0,
                    telemetry_dir=td,
                )
                self.assertEqual(res1["status"], "completed")
                seen1 = _read_json(os.path.join(td, "att-allow.stdout.log"))
                self.assertEqual(seen1["codex_home"], os.path.join(ah, "codex-home"))
                self.assertTrue(seen1["stdin_eof"])
                self.assertTrue(seen1["has_auth"])
                self.assertFalse(seen1["has_history"])
                self.assertFalse(os.path.exists(os.path.join(ah, "codex-home", "auth.json")))

                # 2. Without CODEX_HOME allowlisted: auth.json is NOT copied
                sub2 = os.path.join(tmp, "deny")
                ws2, ah2, at2, ac2, td2 = [os.path.join(sub2, d) for d in ("ws", "home", "tmp", "cache", "tel")]
                for d in (ws2, ah2, at2, ac2, td2):
                    os.makedirs(d, mode=0o700)
                res2 = run_attempt_executor(
                    arm_config={
                        "name": "codex-deny",
                        "executor": {
                            "kind": "cli_harness",
                            "command": [sys.executable, probe_py],
                            "codex_home_mode": "per_attempt",
                        },
                    },
                    attempt_id="att-deny",
                    case_id="c1",
                    suite_dir=ws2,
                    workspace_dir=ws2,
                    attempt_home=ah2,
                    attempt_tmp=at2,
                    attempt_cache=ac2,
                    private_paths=[os.path.join(tmp, "private")],
                    budget_seconds=10.0,
                    telemetry_dir=td2,
                )
                self.assertEqual(res2["status"], "completed")
                seen2 = _read_json(os.path.join(td2, "att-deny.stdout.log"))
                self.assertFalse(seen2["has_auth"])
                self.assertFalse(seen2["has_history"])
            finally:
                if old_ch is None:
                    os.environ.pop("CODEX_HOME", None)
                else:
                    os.environ["CODEX_HOME"] = old_ch


if __name__ == "__main__":
    unittest.main()

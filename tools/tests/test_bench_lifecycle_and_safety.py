#!/usr/bin/env python3
"""End-to-end tests for Scout M1 ENV-01..08, safety negatives, external suite 3, and legacy isolation."""

import json
import os
import shutil
import sys
import tempfile
import threading
import time
import unittest

HUB_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
TOOLS_DIR = os.path.join(HUB_ROOT, "tools")
if TOOLS_DIR not in sys.path:
    sys.path.insert(0, TOOLS_DIR)

from scout_bench.bundle import pack_bundle, verify_bundle  # noqa: E402
from scout_bench.engine import (  # noqa: E402
    clean_run,
    conform_suite,
    report_run,
    resume_run,
    run_experiment,
    validate_suite,
)
from scout_bench.errors import BenchError  # noqa: E402
from scout_bench.executors import run_attempt_executor  # noqa: E402
from scout_bench.isolation import (  # noqa: E402
    assert_cannot_promote_or_activate,
    doctor_host,
    export_telemetry,
    mark_private_directory,
    preflight_trust_check,
    screen_sources,
    scrub_participant_env,
)
from scout_bench.schemas import scaffold_suite, validate_suite_manifest  # noqa: E402


class TestBenchLifecycleAndSafety(unittest.TestCase):
    def test_env01_relocatable_bundle_tamper_rejection_and_rebuild_identity(self):
        suite_src = os.path.join(HUB_ROOT, "examples", "suites", "record_transform")
        exp_src = os.path.join(suite_src, "comparison.yaml")
        with tempfile.TemporaryDirectory(prefix="scout-env01-") as tmp:
            built_dir = os.path.join(tmp, "build-area", "bundle")
            bm1 = pack_bundle(suite_src, built_dir, experiment_path=exp_src)

            # Relocate bundle to an unrelated directory and delete the original build directory
            relocated = os.path.join(tmp, "moved-elsewhere", "relocated-bundle")
            shutil.copytree(built_dir, relocated)
            shutil.rmtree(os.path.join(tmp, "build-area"))

            verified = verify_bundle(relocated, expected_digest=bm1["bundle_digest"])
            self.assertTrue(verified["verified"])
            self.assertEqual(verified["bundle_digest"], bm1["bundle_digest"])

            # Run relocated bundle end-to-end with zero reference to original worktree
            state_dir = os.path.join(tmp, "state")
            rep = run_experiment(verified["experiment_path"], state_dir=state_dir)
            self.assertEqual(rep["status"], "completed")
            self.assertEqual(rep["arms"]["fresh-deterministic"]["verified_successes"], 4)

            # Tampering any bundled artifact is rejected fail-closed
            tampered_file = os.path.join(relocated, "suite", "suite.json")
            with open(tampered_file, "a", encoding="utf-8") as f:
                f.write("\n")
            with self.assertRaises(BenchError) as ctx:
                verify_bundle(relocated, expected_digest=bm1["bundle_digest"])
            self.assertEqual(ctx.exception.code, "bundle_tampered")

            # Rebuild after a legitimate change produces a new bundle identity digest
            copied_suite = os.path.join(tmp, "suite-v2")
            shutil.copytree(suite_src, copied_suite)
            s_path = os.path.join(copied_suite, "suite.json")
            with open(s_path, encoding="utf-8") as f:
                sdoc = json.load(f)
            sdoc["version"] = "1.0.1"
            with open(s_path, "w", encoding="utf-8") as f:
                json.dump(sdoc, f, indent=2)
            bm2 = pack_bundle(copied_suite, os.path.join(tmp, "bundle-v2"))
            self.assertNotEqual(bm1["bundle_digest"], bm2["bundle_digest"])
            self.assertNotEqual(bm1["bundle_id"], bm2["bundle_id"])

    def test_env02_doctor_hides_secret_values_and_reports_profiles_honestly(self):
        secret_sentinel = "SUPER_SECRET_NEVER_PRINT_991188"
        old = os.environ.get("OPENAI_API_KEY")
        os.environ["OPENAI_API_KEY"] = secret_sentinel
        try:
            doc_local = doctor_host(profile="local")
            serialized = json.dumps(doc_local)
            self.assertIn("OPENAI_API_KEY", doc_local["credential_references"])
            self.assertNotIn(secret_sentinel, serialized)
            self.assertFalse(doc_local["trust_guarantees"]["promotion_verdict_allowed"])
            self.assertFalse(doc_local["trust_guarantees"]["protected_target_activation_allowed"])

            doc_prot = doctor_host(profile="protected")
            self.assertIn(doc_prot["overall_status"], ("blocked", "degraded", "ok"))
            self.assertFalse(doc_prot["trust_guarantees"]["protected_eval_qualified"])
        finally:
            if old is None:
                os.environ.pop("OPENAI_API_KEY", None)
            else:
                os.environ["OPENAI_API_KEY"] = old

    def test_env03_broken_telemetry_fails_rehearsal_preflight(self):
        suite_src = os.path.join(HUB_ROOT, "examples", "suites", "record_transform")
        with tempfile.TemporaryDirectory(prefix="scout-env03-") as tmp:
            exp_path = os.path.join(tmp, "broken-telemetry.yaml")
            with open(exp_path, "w", encoding="utf-8") as f:
                json.dump({
                    "schema_version": "scout.experiment/v1",
                    "experiment_id": "broken-tel",
                    "suite_path": suite_src,
                    "profile": "local",
                    "seed": 42,
                    "rehearse_before_run": True,
                    "arms": [{
                        "name": "bad-tel-arm",
                        "usage_mode": "broken_telemetry",
                        "executor": {"kind": "deterministic", "command": ["python3", "./scripts/reference_solver.py", "reference"]},
                    }],
                }, f)
            with self.assertRaises(BenchError) as ctx:
                run_experiment(exp_path, state_dir=os.path.join(tmp, "state"))
            self.assertEqual(ctx.exception.code, "rehearsal_telemetry_failed")

    def test_env04_and_env07_cross_run_cache_separation_midpair_resume_and_clean(self):
        suite_src = os.path.join(HUB_ROOT, "examples", "suites", "record_transform")
        exp_src = os.path.join(suite_src, "comparison.yaml")
        with tempfile.TemporaryDirectory(prefix="scout-env0407-") as tmp:
            state_dir = os.path.join(tmp, "state")
            # Interrupt halfway through (after 3 of 8 main slots)
            partial = run_experiment(exp_src, state_dir=state_dir, cancel_after_attempts=3)
            self.assertEqual(partial["status"], "interrupted")
            self.assertEqual(partial["completed_slots"], 3)
            self.assertEqual(partial["total_slots"], 8)

            # Resume executes ONLY the remaining 5 slots and retains rehearsal + earlier spend
            resumed = resume_run(state_dir, run_id=partial["run_id"])
            self.assertEqual(resumed["status"], "completed")
            self.assertEqual(resumed["completed_slots"], 8)
            self.assertEqual(resumed["arms"]["fresh-deterministic"]["verified_successes"], 4)
            self.assertEqual(resumed["arms"]["warmed-cli-harness"]["verified_successes"], 4)
            # Fresh vs warmed state comparison: record-transform is a synthetic fixture suite,
            # so real-money ranking is ineligible and simulation comparison lives in synthetic channel
            self.assertIsNone(resumed["arms"]["warmed-cli-harness"]["cost"]["per_verified_success_usd"])
            self.assertFalse(resumed["arms"]["warmed-cli-harness"]["cost"]["bargain_ranking_eligible"])
            self.assertTrue(resumed["arms"]["warmed-cli-harness"]["cost"]["simulation_only"])
            self.assertLess(
                resumed["arms"]["warmed-cli-harness"]["cost"]["synthetic"]["per_verified_success_usd"],
                resumed["arms"]["fresh-deterministic"]["cost"]["synthetic"]["per_verified_success_usd"],
            )

            # Clean dry-run previews owned ephemeral paths without deleting them
            preview = clean_run(state_dir, run_id=resumed["run_id"], dry_run=True)
            self.assertEqual(preview["status"], "preview")
            self.assertEqual(len(preview["would_remove_paths"]), 1)

            # Clean removes ephemeral dirs while preserving ledger, report, csv, telemetry export
            cleaned = clean_run(state_dir, run_id=resumed["run_id"], dry_run=False)
            self.assertEqual(cleaned["status"], "cleaned")
            self.assertEqual(cleaned["residuals"], [])
            self.assertTrue(os.path.isfile(resumed["artifacts"]["ledger_jsonl"]))
            self.assertTrue(os.path.isfile(resumed["artifacts"]["report_json"]))
            self.assertTrue(os.path.isfile(resumed["artifacts"]["attempts_csv"]))
            self.assertTrue(os.path.isfile(resumed["artifacts"]["telemetry_export_json"]))

            # Report still works after cleanup because evidence was preserved
            after_rep = report_run(state_dir, run_id=resumed["run_id"])
            self.assertEqual(after_rep["run_id"], resumed["run_id"])

    def test_env06_contaminated_sources_rejected(self):
        with tempfile.TemporaryDirectory(prefix="scout-env06-") as tmp:
            os.makedirs(os.path.join(tmp, ".git"))
            with open(os.path.join(tmp, "reference.json"), "w", encoding="utf-8") as f:
                f.write("{}\n")
            with open(os.path.join(tmp, "leaked.txt"), "w", encoding="utf-8") as f:
                f.write("secret " + "SCOUT" + "-SENTINEL-LEAK-99\n")
            res = screen_sources(tmp)
            self.assertFalse(res["passed"])
            reasons = " ".join(v["reason"] for v in res["violations"])
            self.assertIn(".git", reasons)
            self.assertIn("reference.json", reasons)
            self.assertIn("sentinel", reasons)

    def test_env08_budget_stop_and_selective_memory_blocking(self):
        suite_src = os.path.join(HUB_ROOT, "examples", "suites", "record_transform")
        with tempfile.TemporaryDirectory(prefix="scout-env08-") as tmp:
            # 1. Explicit attempt cap halts cleanly and preserves partial results
            exp_cap = os.path.join(tmp, "cap.json")
            with open(exp_cap, "w", encoding="utf-8") as f:
                json.dump({
                    "schema_version": "scout.experiment/v1",
                    "experiment_id": "cap-test",
                    "suite_path": suite_src,
                    "profile": "local",
                    "seed": 42,
                    "rehearse_before_run": False,
                    "budgets": {"max_attempts": 1},
                    "arms": [{
                        "name": "arm-1",
                        "executor": {"kind": "deterministic", "command": ["python3", "./scripts/reference_solver.py", "reference"]},
                    }],
                }, f)
            rep = run_experiment(exp_cap, state_dir=os.path.join(tmp, "s1"))
            self.assertEqual(rep["status"], "budget_halted")
            self.assertEqual(rep["completed_slots"], 1)
            self.assertTrue(rep["budget_breaches"])

            # 2. Low memory ceiling blocks incompatible 128MB family without crashing
            exp_mem = os.path.join(tmp, "mem.json")
            with open(exp_mem, "w", encoding="utf-8") as f:
                json.dump({
                    "schema_version": "scout.experiment/v1",
                    "experiment_id": "mem-test",
                    "suite_path": suite_src,
                    "profile": "local",
                    "seed": 42,
                    "rehearse_before_run": False,
                    "budgets": {"max_memory_mb": 64},
                    "arms": [{
                        "name": "arm-mem",
                        "executor": {"kind": "deterministic", "command": ["python3", "./scripts/reference_solver.py", "reference"]},
                    }],
                }, f)
            rep_mem = run_experiment(exp_mem, state_dir=os.path.join(tmp, "s2"))
            self.assertEqual(rep_mem["arms"]["arm-mem"]["eligible_attempts"], 0)
            self.assertEqual(rep_mem["arms"]["arm-mem"]["invalid_attempts"], 2)

    def test_safety_negatives_preflight_dmz_env_scrub_cancellation_and_no_promotion(self):
        with tempfile.TemporaryDirectory(prefix="scout-safety-") as tmp:
            ws = os.path.join(tmp, "ws")
            priv = os.path.join(tmp, "priv")
            os.makedirs(ws, mode=0o700)
            mark_private_directory(priv)

            # 1. Protected preflight fails closed on same-UID host and NEVER falls back to local
            with self.assertRaises(BenchError) as ctx:
                preflight_trust_check(
                    requested_profile="protected",
                    candidate_id="cand-1",
                    workspace_dir=ws,
                    private_dir=priv,
                    network_policy="none",
                    allowed_export_fields=("run_id", "study_totals"),
                    sandbox_backend="docker",
                )
            self.assertEqual(ctx.exception.code, "protected_preflight_failed")
            self.assertFalse(ctx.exception.details["fallback_to_local"])
            self.assertTrue(ctx.exception.details["local_dev_usable"])

            # 2. Provider self-claim alone is rejected
            with self.assertRaises(BenchError) as ctx:
                preflight_trust_check(
                    requested_profile="local",
                    candidate_id="cand-1",
                    workspace_dir=ws,
                    private_dir=priv,
                    network_policy="none",
                    allowed_export_fields=("run_id",),
                    provider_claim_only=True,
                )
            self.assertEqual(ctx.exception.code, "unverified_provider_claim")

            # 3. Overlapping private dir is rejected
            with self.assertRaises(BenchError) as ctx:
                preflight_trust_check(
                    requested_profile="local",
                    candidate_id="cand-1",
                    workspace_dir=ws,
                    private_dir=os.path.join(ws, "nested-priv"),
                    network_policy="none",
                    allowed_export_fields=("run_id",),
                )
            self.assertEqual(ctx.exception.code, "boundary_violation")

            # 4. Env scrubbing strips inherited credentials & blocks private path injection
            scrubbed = scrub_participant_env(
                {"PATH": "/usr/bin", "AWS_SECRET_ACCESS_KEY": "nope", "GITHUB_TOKEN": "nope", "SAFE_ALLOW": "yes"},
                attempt_home=ws,
                attempt_tmp=ws,
                attempt_cache=ws,
                allowlist=("SAFE_ALLOW",),
                private_paths=(priv,),
            )
            self.assertNotIn("AWS_SECRET_ACCESS_KEY", scrubbed)
            self.assertNotIn("GITHUB_TOKEN", scrubbed)
            self.assertEqual(scrubbed["SAFE_ALLOW"], "yes")

            with self.assertRaises(BenchError) as ctx:
                scrub_participant_env(
                    {},
                    attempt_home=ws,
                    attempt_tmp=ws,
                    attempt_cache=ws,
                    extra_env={"BAD_PATH": os.path.join(priv, "reference.json")},
                    private_paths=(priv,),
                )
            self.assertEqual(ctx.exception.code, "private_path_leak")

            # 5. Telemetry DMZ filters non-allowlisted fields and blocks planted sentinel markers
            planted = "SCOUT" + "-SENTINEL-PLANTED-77"
            dmz = export_telemetry(
                {
                    "run_id": "run-1",
                    "trust_profile": "local",
                    "raw_prompt": "private prompt",
                    "arms_summary": {"arm-a": {"note": f"leaked {planted}"}},
                    "study_totals": {"actual_study_cost_usd": 0.12},
                },
                planted_markers=[planted],
            )
            self.assertNotIn("raw_prompt", dmz["allowlisted_metrics"])
            self.assertNotIn("arms_summary", dmz["allowlisted_metrics"])
            self.assertIn("study_totals", dmz["allowlisted_metrics"])
            self.assertFalse(dmz["sentinel_scan"]["clean"])
            self.assertFalse(dmz["training_export_allowed"])

            # 6. Worker cancellation kills child process group cleanly (zero survivors)
            pid_file = os.path.join(ws, "child.pid")
            cancel_ev = threading.Event()
            timer = threading.Timer(0.25, cancel_ev.set)
            timer.start()
            try:
                res = run_attempt_executor(
                    arm_config={
                        "name": "cancel-arm",
                        "executor": {
                            "kind": "deterministic",
                            "command": [
                                sys.executable, "-c",
                                f"import os, subprocess, sys, time; p = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)']); open({pid_file!r}, 'w').write(str(p.pid)); time.sleep(30)",
                            ],
                            "timeout_seconds": 10.0,
                        },
                    },
                    attempt_id="att-cancel",
                    case_id="c-cancel",
                    suite_dir=ws,
                    workspace_dir=ws,
                    attempt_home=ws,
                    attempt_tmp=ws,
                    attempt_cache=ws,
                    private_paths=(priv,),
                    budget_seconds=10.0,
                    cancel_event=cancel_ev,
                )
            finally:
                timer.cancel()
            self.assertTrue(res["cancelled"])
            self.assertEqual(res["status"], "cancelled")
            if os.path.isfile(pid_file):
                with open(pid_file, encoding="utf-8") as pf:
                    child_pid = int(pf.read().strip())
                time.sleep(0.1)
                still_running = True
                try:
                    os.kill(child_pid, 0)
                except OSError:
                    still_running = False
                if still_running and os.path.isfile(f"/proc/{child_pid}/stat"):
                    with open(f"/proc/{child_pid}/stat", encoding="utf-8") as sf:
                        stat_parts = sf.read().split()
                    if len(stat_parts) > 2 and stat_parts[2] == "Z":
                        still_running = False
                self.assertFalse(still_running, f"grandchild pid {child_pid} survived cancellation")

            # 7. Local profile CANNOT sign a promotion verdict or activate a protected target
            with self.assertRaises(BenchError) as ctx:
                assert_cannot_promote_or_activate("local", "sign_promotion_verdict")
            self.assertEqual(ctx.exception.code, "promotion_forbidden_in_local_profile")
            with self.assertRaises(BenchError) as ctx:
                assert_cannot_promote_or_activate("local", "activate_protected_target")
            self.assertEqual(ctx.exception.code, "promotion_forbidden_in_local_profile")

    def test_third_external_suite_outside_scout_custom_arms_executor_switch_and_independent_grading(self):
        """Release test: unrelated consumer authors a 3rd suite OUTSIDE Scout with zero source edits."""
        with tempfile.TemporaryDirectory(prefix="external-consumer-suite-") as ext_root:
            suite_dir = os.path.join(ext_root, "third-suite")
            scaffold_suite(suite_dir, "third-external-suite")

            # Verify validation, generation, calibration, and conformance work completely outside Scout
            val = validate_suite(suite_dir)
            self.assertTrue(val["valid"])
            conf = conform_suite(suite_dir)
            self.assertTrue(conf["conformant"])

            # Author a custom comparison experiment switching executors (deterministic vs cli_harness)
            # and custom arm names without touching Scout source
            exp_path = os.path.join(ext_root, "custom-comparison.yaml")
            with open(exp_path, "w", encoding="utf-8") as f:
                f.write(
                    "schema_version: scout.experiment/v1\n"
                    "experiment_id: external-third-exp\n"
                    "suite_path: ./third-suite\n"
                    "profile: local\n"
                    "seed: 109\n"
                    "rehearse_before_run: true\n"
                    "calibrate_before_run: true\n"
                    "baseline_arm: custom-det-arm\n"
                    "arms:\n"
                    "  - name: custom-det-arm\n"
                    "    executor:\n"
                    "      kind: deterministic\n"
                    "      command: [python3, ./scripts/reference_solver.py, reference]\n"
                    "  - name: custom-cli-arm\n"
                    "    usage_mode: unavailable\n"
                    "    executor:\n"
                    "      kind: cli_harness\n"
                    "      command: [python3, ./scripts/reference_solver.py, reference]\n"
                    "  - name: custom-failing-arm\n"
                    "    rehearsal_command: [python3, ./scripts/reference_solver.py, reference]\n"
                    "    executor:\n"
                    "      kind: deterministic\n"
                    "      command: [python3, ./scripts/reference_solver.py, wrong]\n"
                )
            state_dir = os.path.join(ext_root, "state")
            rep = run_experiment(exp_path, state_dir=state_dir)
            self.assertEqual(rep["status"], "completed")
            self.assertEqual(rep["arms"]["custom-det-arm"]["verified_success_rate"], 1.0)
            self.assertEqual(rep["arms"]["custom-cli-arm"]["verified_success_rate"], 1.0)
            self.assertIsNone(rep["arms"]["custom-cli-arm"]["cost"]["eligible_total_usd"])
            self.assertEqual(rep["arms"]["custom-failing-arm"]["verified_success_rate"], 0.0)
            self.assertEqual(rep["arms"]["custom-failing-arm"]["outcome_status"], "no_successful_outcome")

    def test_paid_cli_harness_refused_without_budget_and_contract_errors_actionable(self):
        # Unknown required feature blocks launch with field + reason + correction
        with self.assertRaises(BenchError) as ctx:
            validate_suite_manifest({
                "schema_version": "scout.suite/v1",
                "suite_id": "bad-feat",
                "version": "1.0.0",
                "description": "test",
                "compatible_scout_versions": [">=1.0.0"],
                "required_features": ["quantum_hypervisor_v9"],
                "data_permissions": {"classification": "synthetic", "allowed_splits": ["dev"], "network_egress_allowed": False, "training_eligible": False},
                "input_schema": {"schema_version": "1.0", "artifact_format": "json", "required_files": ["input.json"]},
                "task_families": [{"family_id": "f1", "role": "r", "allowed_actions": ["a"], "budget_seconds": 5}],
                "generator": {"version": "1.0", "command": ["python3"], "deterministic": True},
                "verifier": {"version": "1.0", "type": "external_command", "command": ["python3"], "score_dimensions": [{"name": "s", "weight": 1.0, "min_pass": 1.0}], "hard_gates": []},
                "cleanup": {"reset_mode": "per_attempt_dir", "preserve_evidence": True},
            })
        err = ctx.exception.to_dict()
        self.assertEqual(err["code"], "unsupported_feature")
        self.assertEqual(err["field"], "$.required_features")
        self.assertTrue(err["reason"])
        self.assertTrue(err["correction"])

        # Paid CLI harness run without established budget is refused fail-closed
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(BenchError) as ctx:
                run_attempt_executor(
                    arm_config={
                        "name": "paid-arm",
                        "executor": {
                            "kind": "cli_harness",
                            "command": ["python3", "-c", "print('hi')"],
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
                    experiment_budgets={},
                )
            self.assertEqual(ctx.exception.code, "paid_run_missing_budget")


if __name__ == "__main__":
    unittest.main()

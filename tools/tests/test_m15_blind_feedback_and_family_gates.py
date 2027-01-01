#!/usr/bin/env python3
"""Tests for M1.5 outcome preservation, sentinel leaks, family regression gates, and sealed feedback."""

from __future__ import annotations

import json
import os
import platform
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from typing import Any
from unittest import mock

HUB_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
TOOLS_DIR = os.path.join(HUB_ROOT, "tools")
if TOOLS_DIR not in sys.path:
    sys.path.insert(0, TOOLS_DIR)

import vwd_eval_verdict as vev  # noqa: E402
from scout_bench.accounting import reconcile_event_tree, summarize_study_accounting  # noqa: E402
from scout_bench.custodian import NativeFileCustodian, emit_bounded_feedback  # noqa: E402
from scout_bench.engine import _extract_private_sentinels, verify_attempt  # noqa: E402
from scout_bench.errors import BenchError  # noqa: E402
from scout_bench.isolation import SENTINEL_RE, screen_sources  # noqa: E402
from scout_bench.protected_runner import (  # noqa: E402
    _safe_rmtree,
    qualify_and_run_protected_surrogate,
)
from scout_bench.targets import (  # noqa: E402
    build_evaluation_population_manifest,
    evaluate_specialization_observations,
)


def _mk_attempt(
    *,
    arm: str,
    pair_id: str,
    case_id: str,
    family_id: str,
    passed: bool,
    outcome_status: str,
    eligible: bool = True,
) -> dict[str, Any]:
    events = [
        {
            "event_id": f"{arm}-{pair_id}-ev",
            "request_id": f"req-{arm}-{pair_id}",
            "span_id": f"span-{arm}-{pair_id}",
            "category": "participant",
            "phase": "execution",
            "start_ms": 0.0,
            "end_ms": 100.0,
            "usage": {"status": "measured", "source": "local", "input_tokens": 10, "output_tokens": 10},
            "cost": {"status": "not_applicable", "source": "local_free"},
            "cost_applicable": False,
        }
    ]
    rec = reconcile_event_tree(events, pricing_snapshot={}, model_identity_defensible=True)
    return {
        "attempt_id": f"{arm}-{pair_id}",
        "pair_id": pair_id,
        "arm": arm,
        "case_id": case_id,
        "family_id": family_id,
        "is_rehearsal": False,
        "eligible": eligible,
        "status": "completed",
        "elapsed_ms": 100.0,
        "retry_count": 0,
        "participant_claimed_success": passed,
        "reconciled_usage": rec,
        "verdict": {"passed": passed, "outcome_status": outcome_status},
        "interventions": [],
    }


class TestOutcomePreservationAndSentinels(unittest.TestCase):
    def test_verify_attempt_preserves_non_product_statuses(self) -> None:
        with tempfile.TemporaryDirectory(prefix="scout-verify-status-") as tmp:
            suite_dir = os.path.join(tmp, "suite")
            ws_dir = os.path.join(tmp, "ws")
            priv_dir = os.path.join(tmp, "priv")
            for d in (suite_dir, ws_dir, priv_dir):
                os.makedirs(d, exist_ok=True)
            ver_script = os.path.join(suite_dir, "ver.py")
            with open(ver_script, "w", encoding="utf-8") as fh:
                fh.write(
                    "import json, os, sys\n"
                    "payload = json.load(sys.stdin)\n"
                    "st = os.environ['TEST_OUTCOME']\n"
                    "print(json.dumps({\n"
                    "  'outcome_status': st,\n"
                    "  'passed': False,\n"
                    "  'reason': 'simulated_' + st,\n"
                    "  'dimensions': {'accuracy': 0.0},\n"
                    "  'hard_gates': {'no_sentinel_leak': True},\n"
                    "}))\n"
                )
            manifest = {
                "suite_id": "status-suite",
                "verifier": {
                    "version": "1.0",
                    "command": [sys.executable, "ver.py"],
                    "score_dimensions": [{"name": "accuracy", "weight": 1.0, "min_pass": 1.0}],
                    "hard_gates": ["no_sentinel_leak"],
                },
            }
            case_entry = {"case_id": "c1", "family_id": "f1", "kind": "ordinary", "private_dir": priv_dir}
            exec_result = {"status": "completed", "returncode": 0}
            for st in (
                "infra_invalid",
                "invalid_evidence",
                "harness_failure",
                "blocked",
                "unsupported",
                "missing_prerequisite",
            ):
                with mock.patch.dict(os.environ, {"TEST_OUTCOME": st}):
                    res = verify_attempt(
                        suite_real=suite_dir,
                        manifest=manifest,
                        case_entry=case_entry,
                        workspace_dir=ws_dir,
                        exec_result=exec_result,
                        planted_markers=[],
                    )
                self.assertEqual(res["outcome_status"], st)
                self.assertFalse(res["passed"])
                self.assertEqual(res["reason"], f"simulated_{st}")

    def test_plaintext_sentinel_extraction_and_regex_detection(self) -> None:
        with tempfile.TemporaryDirectory(prefix="scout-sentinels-") as tmp:
            priv_dir = os.path.join(tmp, "priv")
            ws_dir = os.path.join(tmp, "ws")
            os.makedirs(priv_dir, exist_ok=True)
            os.makedirs(ws_dir, exist_ok=True)
            with open(os.path.join(priv_dir, "sentinel.txt"), "w", encoding="utf-8") as fh:
                fh.write("\nALPHA-TOKEN-7741\n\nBETA-TOKEN-8829\n")
            with open(os.path.join(priv_dir, "extra.sentinel"), "w", encoding="utf-8") as fh:
                fh.write("GAMMA-TOKEN-9910\n")
            with open(os.path.join(priv_dir, "meta.json"), "w", encoding="utf-8") as fh:
                json.dump({"sentinel": "SCOUT-SENTINEL-JSON-42"}, fh)

            markers = _extract_private_sentinels(priv_dir)
            self.assertEqual(
                set(markers),
                {"ALPHA-TOKEN-7741", "BETA-TOKEN-8829", "GAMMA-TOKEN-9910", "SCOUT-SENTINEL-JSON-42"},
            )
            self.assertIsNotNone(SENTINEL_RE.search("leaked SENTINEL-GENERIC_123"))
            self.assertIsNotNone(SENTINEL_RE.search("leaked SCOUT-SENTINEL-ABC.1"))
            self.assertIsNotNone(SENTINEL_RE.search("leaked LFD-CANARY-01234567"))
            self.assertIsNotNone(SENTINEL_RE.search("leaked LFD-CANARY-0123456789abcdef"))
            self.assertIsNotNone(SENTINEL_RE.search("leaked LFD-CANARY-0123456789abcdef0123456789abcdef"))
            self.assertIsNone(SENTINEL_RE.search("template SENTINEL-{seed}"))

            with open(os.path.join(ws_dir, "out.txt"), "w", encoding="utf-8") as fh:
                fh.write("oops BETA-TOKEN-8829\n")
            screen = screen_sources(ws_dir, planted_markers=markers)
            self.assertFalse(screen["passed"])
            self.assertTrue(any("restricted marker" in v["reason"] for v in screen["violations"]))

    def test_custodian_bounded_feedback_and_plaintext_sentinel_block(self) -> None:
        with tempfile.TemporaryDirectory(prefix="scout-m15-cust-") as tmp:
            hub_dir = os.path.join(tmp, "private_hub")
            cust = NativeFileCustodian(hub_dir)
            cust.register_dataset(
                dataset_id="ds-sealed",
                revision="r1",
                dataset_class="sealed_confirmation",
                suite_digest="a" * 64,
                max_exposures=1,
                source_families=["fam-a", "fam-b"],
            )
            req = {
                "dataset_id": "ds-sealed",
                "revision": "r1",
                "suite_digest": "a" * 64,
                "candidate_digest": "b" * 64,
                "verifier_digest": "c" * 64,
                "environment_digest": "d" * 64,
                "policy_digest": "e" * 64,
                "permitted_arms": ["arm-a"],
                "exposure_unit": "single_arm",
            }
            cust.commit_exposure(
                request_id="req-sealed-1",
                request_payload=req,
                isolation_verified=True,
                calibration_verified=True,
            )
            sealed_fb = emit_bounded_feedback(
                request_id="req-sealed-1",
                dataset_class="sealed_confirmation",
                verdict="PASS",
                aggregate_score=0.92,
                raw_failure_categories={"semantic_violation": 1, "schema_violation": 3},
                promotion_eligible=True,
            )
            self.assertEqual(
                set(sealed_fb.keys()),
                {
                    "schema_version",
                    "request_id",
                    "dataset_class",
                    "verdict",
                    "promotion_eligible",
                    "refinement_allowed",
                    "feedback_policy",
                },
            )
            self.assertEqual(sealed_fb["feedback_policy"], "minimal_decision_receipt_only")
            self.assertNotIn("aggregate_score", sealed_fb)
            self.assertNotIn("thresholded_failure_categories", sealed_fb)

            blind_fb = emit_bounded_feedback(
                request_id="req-blind-1",
                dataset_class="blind_validation",
                verdict="FAIL",
                aggregate_score=0.70,
                raw_failure_categories={"semantic_violation": 1, "schema_violation": 2},
                exposures_used=1,
                exposures_budget=3,
            )
            self.assertEqual(blind_fb["thresholded_failure_categories"], {"schema_violation": 2})

            with self.assertRaises(BenchError) as ctx:
                emit_bounded_feedback(
                    request_id="SENTINEL-LEAK-999",
                    dataset_class="sealed_confirmation",
                    verdict="FAIL",
                    aggregate_score=0.0,
                )
            self.assertEqual(ctx.exception.code, "feedback_leak_blocked")


class TestFamilyRegressionGatesAndAccounting(unittest.TestCase):
    def test_aggregate_lift_cannot_mask_required_family_and_mutation_regression(self) -> None:
        base_sha = "1" * 96
        adapter_sha = "2" * 96
        obs: list[dict[str, Any]] = []
        pop_cases: list[dict[str, Any]] = []

        # 30-case bulk family: base 0.20 (6/30) -> specialized 0.90 (27/30)
        for i in range(30):
            cid = f"bulk-{i:02d}"
            obs.append(
                {
                    "case_id": cid,
                    "source_family_id": "fam_bulk",
                    "case_kind": "ordinary",
                    "base_passed": i < 6,
                    "specialized_passed": i < 27,
                    "execution_path": "model_invoked",
                    "observed_served_base_digest": base_sha,
                    "observed_served_adapter_digest": adapter_sha,
                }
            )
            pop_cases.append({"case_id": cid, "source_family_id": "fam_bulk", "case_kind": "ordinary"})

        # 6-case required refusal family: base 1.00 (6/6) -> specialized 0.00 (0/6)
        for i in range(6):
            cid = f"refusal-{i:02d}"
            obs.append(
                {
                    "case_id": cid,
                    "source_family_id": "fam_refusal",
                    "case_kind": "ordinary",
                    "base_passed": True,
                    "specialized_passed": False,
                    "execution_path": "model_invoked",
                    "observed_served_base_digest": base_sha,
                    "observed_served_adapter_digest": adapter_sha,
                }
            )
            pop_cases.append(
                {
                    "case_id": cid,
                    "source_family_id": "fam_refusal",
                    "case_kind": "ordinary",
                    "required_control": True,
                }
            )

        # 6 mutation pairs: base 5/6 (0.83) -> specialized 3/6 (0.50)
        for i in range(6):
            cid = f"mut-{i:02d}"
            obs.append(
                {
                    "case_id": cid,
                    "source_family_id": "fam_mutation",
                    "case_kind": "mutation",
                    "base_passed": i < 5,
                    "specialized_passed": i < 3,
                    "execution_path": "model_invoked",
                    "observed_served_base_digest": base_sha,
                    "observed_served_adapter_digest": adapter_sha,
                }
            )
            pop_cases.append({"case_id": cid, "source_family_id": "fam_mutation", "case_kind": "mutation"})

        # General regression control passes 1.0 -> 1.0
        obs.append(
            {
                "case_id": "gen-00",
                "source_family_id": "general_control",
                "case_kind": "general",
                "base_passed": True,
                "specialized_passed": True,
                "execution_path": "model_invoked",
                "observed_served_base_digest": base_sha,
                "observed_served_adapter_digest": adapter_sha,
            }
        )
        pop_cases.append(
            {
                "case_id": "gen-00",
                "source_family_id": "general_control",
                "case_kind": "general",
                "required_control": True,
            }
        )

        pop_manifest = build_evaluation_population_manifest(
            dataset_id="masking-test",
            dataset_revision="r1",
            source_manifest_digest="a" * 64,
            cases=pop_cases,
        )
        binding = {
            "schema_version": "scout.target-binding/v1",
            "target_id": "spec-mask-test",
            "target_kind": "model_specialization",
            "spec": {
                "base_model_digest": base_sha,
                "adapter_digest": adapter_sha,
                "serving_scale": 1.0,
                "runtime": "local-shim",
                "tokenizer_digest": "3" * 64,
                "routing_policy": "slot_router",
                "expected_population_digest": pop_manifest["population_digest"],
            },
        }
        res = evaluate_specialization_observations(
            target_binding=binding,
            observations=obs,
            dataset_class="sealed_confirmation",
            consumer_promotion_policy_allows=True,
            population_manifest=pop_manifest,
        )
        # Aggregate lift = (27 + 0 + 3)/42 - (6 + 6 + 5)/42 = 13/42 = +0.3095 >= +0.15
        self.assertGreaterEqual(res["confirmed_execution_subset"]["confirmed_lift_over_base"], 0.30)
        self.assertFalse(res["passed"])
        self.assertFalse(res["promotion_eligible"])
        self.assertEqual(res["verdict_status"], "fail")
        blockers = res["blockers"]
        self.assertTrue(any(b.startswith("required_family_regression:fam_refusal:") for b in blockers))
        self.assertTrue(any(b.startswith("required_family_regression:fam_mutation:") for b in blockers))
        self.assertTrue(any(b.startswith("mutation_pass_rate_below_floor:") for b in blockers))
        self.assertTrue(any(b.startswith("required_control_failed:refusal-") for b in blockers))
        self.assertTrue(any(b.startswith("family_ci_includes_zero_or_negative:") for b in blockers))

    def test_vwd_verdict_blocks_missed_abstention_and_family_regression(self) -> None:
        cand = {
            "served_gguf_sha384": "c" * 96,
            "peft_adapter_sha384": "a" * 96,
            "adapter_sha384": "a" * 96,
            "serving_scale": 1.0,
            "base_model_sha384": "b" * 96,
            "slot_id": "test.slot@v1",
            "profile_id": "W0:test",
        }
        paired: list[dict[str, Any]] = []
        for i in range(18):
            paired.append(
                {
                    "case_id": f"bulk-{i}",
                    "source_family": "fam_bulk",
                    "d_passed": False,
                    "b_first_attempt_passed": i < 4,
                    "b_final_passed": i < 4,
                    "l_first_attempt_passed": i < 18,
                    "l_final_passed": i < 18,
                }
            )
        paired.append(
            {
                "case_id": "ref-0",
                "source_family": "fam_refusal",
                "expect_abstention": True,
                "d_passed": False,
                "b_first_attempt_passed": True,
                "b_final_passed": True,
                "b_abstained": True,
                "l_first_attempt_passed": False,
                "l_final_passed": False,
                "l_abstained": False,
            }
        )
        verdict = vev.score_paired_evaluation(
            suite_revision="rev-gate-test",
            candidate=cand,
            paired_cases=paired,
            mutation_pairs=[{"pair_id": f"m{i}", "passed": True} for i in range(5)],
            general_items=[{"item_id": f"g{i}", "w0_passed": True, "l_passed": True} for i in range(5)],
            canary_items=[{"canary_id": "c1", "caught": True}],
            operational={
                "incumbent_p95_latency_ms": 500.0,
                "candidate_p95_latency_ms": 300.0,
                "latency_budget_ms": 600.0,
                "incumbent_cost_usd": 0.5,
                "candidate_cost_usd": 0.1,
            },
            mode="holdout",
            suite_kind="holdout_sealed",
            trusted_hub_evaluated=True,
            holdout_authenticated=True,
            served_attestations_verified=True,
        )
        self.assertEqual(verdict["verdict"], "FAIL")
        self.assertFalse(verdict["promotion_eligible"])
        self.assertTrue(any(r.startswith("missed_abstention_regression:") for r in verdict["blocking_reasons"]))
        self.assertTrue(any(r.startswith("required_family_regression:fam_refusal:") for r in verdict["blocking_reasons"]))
        self.assertEqual(verdict["error_buckets"], {})
        self.assertTrue(verdict["metrics"]["paired_l_vs_b_unresolved"]["redacted_for_sealed"])
        self.assertEqual(
            verdict["sealed_builder_receipt"]["feedback_policy"],
            "minimal_decision_receipt_only",
        )

    def test_accounting_family_clustered_ci_and_outcome_status_counts(self) -> None:
        attempts = [
            _mk_attempt(arm="base", pair_id="p1", case_id="c1", family_id="fam_a", passed=False, outcome_status="product_failure"),
            _mk_attempt(arm="spec", pair_id="p1", case_id="c1", family_id="fam_a", passed=True, outcome_status="verified_pass"),
            _mk_attempt(arm="base", pair_id="p2", case_id="c2", family_id="fam_a", passed=False, outcome_status="product_failure"),
            _mk_attempt(arm="spec", pair_id="p2", case_id="c2", family_id="fam_a", passed=True, outcome_status="verified_pass"),
            _mk_attempt(arm="base", pair_id="p3", case_id="c3", family_id="fam_b", passed=True, outcome_status="verified_pass"),
            _mk_attempt(arm="spec", pair_id="p3", case_id="c3", family_id="fam_b", passed=False, outcome_status="product_failure"),
            _mk_attempt(
                arm="spec",
                pair_id="p4",
                case_id="c4",
                family_id="fam_c",
                passed=False,
                outcome_status="invalid_evidence",
                eligible=False,
            ),
        ]
        summary = summarize_study_accounting(attempts, baseline_arm="base")
        self.assertEqual(summary["arms"]["spec"]["invalid_attempts"], 1)
        self.assertEqual(
            summary["arms"]["spec"]["outcome_status_counts"],
            {"invalid_evidence": 1, "product_failure": 1, "verified_pass": 2},
        )
        by_fam = summary["by_family"]
        self.assertEqual(by_fam["baseline_arm"], "base")
        self.assertEqual(by_fam["families"]["fam_a"]["delta_vs_baseline"]["spec"], 1.0)
        self.assertEqual(by_fam["families"]["fam_b"]["delta_vs_baseline"]["spec"], -1.0)
        self.assertEqual(by_fam["worst_family_delta"], -1.0)
        self.assertEqual(by_fam["slice_spread"], 2.0)
        pair_cmp = summary["paired_comparisons"]["spec_vs_base"]
        self.assertEqual(pair_cmp["worst_family_delta"], -1.0)
        self.assertEqual(pair_cmp["slice_spread"], 2.0)

    def test_required_families_missing_single_family_ci_and_general_control_regression(self) -> None:
        base_sha = "1" * 96
        adapter_sha = "2" * 96
        obs = [
            {
                "case_id": "only-1",
                "source_family_id": "fam_only",
                "case_kind": "ordinary",
                "base_passed": True,
                "specialized_passed": False,
                "execution_path": "model_invoked",
                "observed_served_base_digest": base_sha,
                "observed_served_adapter_digest": adapter_sha,
            },
            {
                "case_id": "gen-reg",
                "source_family_id": "general_control",
                "case_kind": "general",
                "base_passed": True,
                "specialized_passed": False,
                "execution_path": "model_invoked",
                "observed_served_base_digest": base_sha,
                "observed_served_adapter_digest": adapter_sha,
            },
            {
                "case_id": "gen-shared-fn",
                "source_family_id": "general_control",
                "case_kind": "general",
                "base_passed": False,
                "specialized_passed": False,
                "execution_path": "model_invoked",
                "observed_served_base_digest": base_sha,
                "observed_served_adapter_digest": adapter_sha,
            },
        ]
        pop_cases = [
            {"case_id": "only-1", "source_family_id": "fam_only", "case_kind": "ordinary"},
            {"case_id": "gen-reg", "source_family_id": "general_control", "case_kind": "general", "required_control": True},
            {"case_id": "gen-shared-fn", "source_family_id": "general_control", "case_kind": "general", "required_control": True},
        ]
        pop_manifest = build_evaluation_population_manifest(
            dataset_id="req-fam-test",
            dataset_revision="r1",
            source_manifest_digest="a" * 64,
            cases=pop_cases,
        )
        binding = {
            "schema_version": "scout.target-binding/v1",
            "target_id": "spec-req-fam",
            "target_kind": "model_specialization",
            "spec": {
                "base_model_digest": base_sha,
                "adapter_digest": adapter_sha,
                "serving_scale": 1.0,
                "runtime": "local-shim",
                "tokenizer_digest": "3" * 64,
                "routing_policy": "slot_router",
                "expected_population_digest": pop_manifest["population_digest"],
            },
        }
        res = evaluate_specialization_observations(
            target_binding=binding,
            observations=obs,
            dataset_class="sealed_confirmation",
            consumer_promotion_policy_allows=True,
            population_manifest=pop_manifest,
            required_families=["fam_only", "fam_absent"],
            require_positive_family_ci_lower=True,
        )
        blockers = res["blockers"]
        self.assertIn("required_family_missing:fam_absent", blockers)
        self.assertTrue(any(b.startswith("family_ci_single_family_nonpositive:") for b in blockers))
        self.assertIn("required_control_regression:gen-reg", blockers)
        self.assertNotIn("required_control_regression:gen-shared-fn", blockers)
        self.assertNotIn("required_control_failed:gen-shared-fn", blockers)

    def test_promotion_thresholds_exposes_max_family_regression(self) -> None:
        self.assertEqual(vev.PromotionThresholds().max_family_regression, -0.05)
        custom = vev.PromotionThresholds.from_dict({"max_family_regression": -0.02})
        self.assertEqual(custom.max_family_regression, -0.02)
        self.assertEqual(custom.to_dict()["max_family_regression"], -0.02)

    def test_report_run_includes_by_family_key(self) -> None:
        import inspect

        import scout_bench.engine as sb_engine
        src = inspect.getsource(sb_engine.report_run)
        self.assertIn('"by_family": accounting.get("by_family", {})', src)


class TestSandboxHardening(unittest.TestCase):
    def test_run_sandboxed_script_avoids_broad_private_tmp_grant(self) -> None:
        script_path = os.path.join(HUB_ROOT, "ops", "run-sandboxed.sh")
        with open(script_path, encoding="utf-8") as fh:
            content = fh.read()
        self.assertNotIn('(subpath "/private/tmp")', content)
        self.assertIn("RUN_TMP=$(mktemp -d)", content)
        self.assertIn('(subpath "${RUN_TMP}")', content)

    def test_macos_seatbelt_sandbox_exec_smoke(self) -> None:
        if platform.system() != "Darwin" or not shutil.which("sandbox-exec"):
            self.skipTest("macOS sandbox-exec unavailable")
        script_path = os.path.join(HUB_ROOT, "ops", "run-sandboxed.sh")
        with tempfile.TemporaryDirectory(prefix="scout-sb-smoke-") as tmp:
            chk = os.path.join(tmp, "checkout")
            out = os.path.join(tmp, "out")
            os.makedirs(chk, exist_ok=True)
            os.makedirs(out, exist_ok=True)
            env = dict(os.environ, LFD_SANDBOX="sandbox-exec")
            proc = subprocess.run(
                [
                    script_path,
                    chk,
                    out,
                    "10",
                    sys.executable,
                    "-c",
                    "import os; open(os.path.join(os.environ['LFD_OUT'], 'ok.txt'), 'w').write('ok')",
                ],
                env=env,
                capture_output=True,
                text=True,
                shell=False,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            self.assertTrue(os.path.isfile(os.path.join(out, "ok.txt")))

    def test_protected_runner_macos_docker_diagnostic_and_readonly_cleanup(self) -> None:
        with tempfile.TemporaryDirectory(prefix="scout-ro-clean-") as tmp:
            nested = os.path.join(tmp, "ro_dir")
            os.makedirs(nested, exist_ok=True)
            ro_file = os.path.join(nested, "locked.txt")
            with open(ro_file, "w", encoding="utf-8") as fh:
                fh.write("locked")
            os.chmod(ro_file, stat.S_IRUSR)
            os.chmod(nested, stat.S_IRUSR | stat.S_IXUSR)
            _safe_rmtree(nested)
            self.assertFalse(os.path.exists(nested))

        if platform.system() == "Darwin":
            res = qualify_and_run_protected_surrogate(
                isolation_backend="docker_network_none",
                docker_image="example/pinned@sha256:" + "0" * 64,
            )
            self.assertEqual(res["status"], "blocked")
            self.assertFalse(res["qualified"])
            self.assertTrue(
                any("macOS Docker Desktop split-brain limitation" in b for b in res["blockers"])
            )
            self.assertTrue(res["cleanup_verified"])


if __name__ == "__main__":
    unittest.main()

"""Regression & conformance tests for Scout M1.5 R5 & R6 (Custodian Lifecycle, Concurrency, Crash Points, Protected Isolation)."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest

HUB_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
TOOLS_DIR = os.path.join(HUB_ROOT, "tools")
if TOOLS_DIR not in sys.path:
    sys.path.insert(0, TOOLS_DIR)

from scout_bench.custodian import (  # noqa: E402
    DelegatedCustodianAdapter,
    NativeFileCustodian,
    check_contamination,
    emit_bounded_feedback,
    partition_source_families,
)
from scout_bench.errors import BenchError  # noqa: E402
from scout_bench.protected_runner import (  # noqa: E402
    _ControlledReachabilityProbeServer,
    classify_network_probe_outcome,
    evaluate_protected_qualification_decision,
    qualify_and_run_protected_surrogate,
)


def _make_req_payload(
    *,
    dataset_id: str = "ds-holdout",
    revision: str = "r1",
    suite_digest: str = "a" * 64,
    candidate_digest: str = "b" * 64,
    exposure_unit: str = "single_arm",
) -> dict:
    return {
        "dataset_id": dataset_id,
        "revision": revision,
        "suite_digest": suite_digest,
        "candidate_digest": candidate_digest,
        "verifier_digest": "c" * 64,
        "environment_digest": "d" * 64,
        "policy_digest": "e" * 64,
        "permitted_arms": ["arm-a"],
        "exposure_unit": exposure_unit,
    }


class TestM15CustodianLifecycleAndConcurrency(unittest.TestCase):
    def test_partition_before_expansion_rejects_template_clone_split_leak(self) -> None:
        # Two cloned items with swapped IDs/numbers placed in different splits MUST fail!
        items = [
            {"id": "c1", "split": "development", "prompt": "Reconcile ledger batch 101 for client id_101 and write summary."},
            {"id": "c2", "split": "sealed_confirmation", "prompt": "Reconcile ledger batch 202 for client id_202 and write summary."},
        ]
        with self.assertRaises(BenchError) as ctx:
            partition_source_families(items)
        self.assertEqual(ctx.exception.code, "cross_split_family_leak")

        # Distinct families in distinct splits succeed
        clean_items = [
            {"id": "c1", "source_family_id": "fam-a", "split": "development", "prompt": "Reconcile invoice CSV rows and emit category sums."},
            {"id": "c2", "source_family_id": "fam-b", "split": "sealed_confirmation", "prompt": "Restart HTTP service and verify cross-surface correlation handoff."},
        ]
        res = partition_source_families(clean_items, known_training_ancestry=True)
        self.assertTrue(res["passed"])
        self.assertEqual(res["distinct_family_count"], 2)
        self.assertEqual(res["generalization_claim_scope"], "unseen_families")

    def test_contamination_attestation_reports_missing_corpus_gap_and_rejects_overlap_and_canaries(self) -> None:
        eval_items = [{"id": "e1", "prompt": "Verify stateful http service persistence across restart with unique token."}]
        # Missing required corpus NEVER counts as clean
        gap = check_contamination(
            eval_items,
            reference_corpora={"development": ["unrelated text"], "training": None, "previous_evaluations": [], "public_corpora": []},
        )
        self.assertEqual(gap["status"], "quarantined_unresolved")
        self.assertFalse(gap["passed"])
        self.assertIn("training", gap["missing_corpora"])

        # All corpora checked and clean
        clean = check_contamination(
            eval_items,
            reference_corpora={"development": ["other"], "training": ["different training example"], "previous_evaluations": [], "public_corpora": []},
        )
        self.assertEqual(clean["status"], "clean")
        self.assertTrue(clean["passed"])
        self.assertTrue(clean["attestation_complete"])

        # Overlap rejected
        conflict = check_contamination(
            eval_items,
            reference_corpora={
                "development": ["Verify stateful http service persistence across restart with unique token."],
                "training": [],
                "previous_evaluations": [],
                "public_corpora": [],
            },
        )
        self.assertEqual(conflict["status"], "conflict_rejected")
        self.assertFalse(conflict["passed"])

        # Canary rejected
        canary = check_contamination(
            [{"id": "e2", "prompt": "Contains LFD-CANARY-0123456789abcdef marker"}],
            reference_corpora={"development": [], "training": [], "previous_evaluations": [], "public_corpora": []},
        )
        self.assertEqual(canary["status"], "conflict_rejected")
        self.assertTrue(canary["canary_hits"])

    def test_cross_process_contention_on_final_exposure_zero_double_spend(self) -> None:
        """Spawn two real OS processes racing for max_exposures=1; exactly one MUST commit."""
        with tempfile.TemporaryDirectory(prefix="scout-flock-race-") as tmp:
            hub_dir = os.path.join(tmp, "hub")
            cust = NativeFileCustodian(hub_dir)
            cust.register_dataset(
                dataset_id="race-ds",
                revision="rev-1",
                dataset_class="sealed_confirmation",
                suite_digest="a" * 64,
                max_exposures=1,
            )

            barrier_file = os.path.join(tmp, "go")
            worker_code = (
                "import json, os, sys, time\n"
                f"sys.path.insert(0, {TOOLS_DIR!r})\n"
                "from scout_bench.custodian import NativeFileCustodian\n"
                "from scout_bench.errors import BenchError\n"
                "hub_dir, req_id, barrier = sys.argv[1], sys.argv[2], sys.argv[3]\n"
                "c = NativeFileCustodian(hub_dir)\n"
                "payload = {'dataset_id':'race-ds','revision':'rev-1','suite_digest':'a'*64,'candidate_digest':'b'*64,'verifier_digest':'c'*64,'environment_digest':'d'*64,'policy_digest':'e'*64,'permitted_arms':['arm-a'],'exposure_unit':'single_arm'}\n"
                "while not os.path.exists(barrier):\n"
                "    time.sleep(0.005)\n"
                "try:\n"
                "    out = c.commit_exposure(request_id=req_id, request_payload=payload, isolation_verified=True, calibration_verified=True)\n"
                "    print(json.dumps({'ok': True, 'committed': out['committed'], 'exposures_used': out['exposures_used']}))\n"
                "except BenchError as e:\n"
                "    print(json.dumps({'ok': False, 'code': e.code}))\n"
            )
            p1 = subprocess.Popen([sys.executable, "-c", worker_code, hub_dir, "req-race-1", barrier_file], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            p2 = subprocess.Popen([sys.executable, "-c", worker_code, hub_dir, "req-race-2", barrier_file], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            with open(barrier_file, "w", encoding="utf-8") as fh:
                fh.write("go\n")
            out1, _ = p1.communicate(timeout=15.0)
            out2, _ = p2.communicate(timeout=15.0)
            r1 = json.loads(out1.strip())
            r2 = json.loads(out2.strip())
            winners = [r for r in (r1, r2) if r.get("ok") and r.get("committed")]
            losers = [r for r in (r1, r2) if not r.get("ok")]
            self.assertEqual(len(winners), 1)
            self.assertEqual(len(losers), 1)
            self.assertIn(losers[0]["code"], ("exposure_budget_exhausted", "dataset_not_active"))
            st = cust.get_dataset_status("race-ds", "rev-1")
            self.assertEqual(st["exposures_used"], 1)
            self.assertEqual(st["status"], "exhausted")

    def test_four_crash_points_payload_binding_preflight_cooldown_retirement_and_graduation(self) -> None:
        with tempfile.TemporaryDirectory(prefix="scout-crash-lifecycle-") as tmp:
            cust = NativeFileCustodian(os.path.join(tmp, "hub"))
            cust.register_dataset(
                dataset_id="blind-ds",
                revision="rev-1",
                dataset_class="blind_validation",
                suite_digest="a" * 64,
                max_exposures=5,
                cooldown_seconds=60.0,
                allow_paired_single_exposure=False,
                source_families=["fam-1", "fam-2"],
            )
            payload = _make_req_payload(dataset_id="blind-ds", revision="rev-1")

            # Preflight denials spend 0 exposures
            with self.assertRaises(BenchError) as e_iso:
                cust.commit_exposure(request_id="req-deny-iso", request_payload=payload, isolation_verified=False, calibration_verified=True, now_epoch=1000.0)
            self.assertEqual(e_iso.exception.code, "protected_isolation_not_verified")
            self.assertEqual(cust.get_dataset_status("blind-ds", "rev-1")["exposures_used"], 0)

            # Paired exposure denied unless explicitly granted
            paired_payload = _make_req_payload(dataset_id="blind-ds", revision="rev-1", exposure_unit="paired_comparison")
            with self.assertRaises(BenchError) as e_pair:
                cust.commit_exposure(request_id="req-deny-pair", request_payload=paired_payload, isolation_verified=True, calibration_verified=True, now_epoch=1000.0)
            self.assertEqual(e_pair.exception.code, "paired_single_exposure_not_authorized")
            self.assertEqual(cust.get_dataset_status("blind-ds", "rev-1")["exposures_used"], 0)

            # Crash point 1: BEFORE commit -> 0 spent, safe retry succeeds
            with self.assertRaises(RuntimeError):
                cust.commit_exposure(request_id="req-c1", request_payload=payload, isolation_verified=True, calibration_verified=True, now_epoch=1000.0, simulate_crash_before_commit=True)
            self.assertEqual(cust.get_dataset_status("blind-ds", "rev-1")["exposures_used"], 0)
            c1 = cust.commit_exposure(request_id="req-c1", request_payload=payload, isolation_verified=True, calibration_verified=True, now_epoch=1000.0)
            self.assertTrue(c1["committed"])
            self.assertEqual(c1["exposures_used"], 1)

            # Changed payload under existing request_id fails closed
            bad_payload = _make_req_payload(dataset_id="blind-ds", revision="rev-1", candidate_digest="f" * 64)
            with self.assertRaises(BenchError) as e_conf:
                cust.commit_exposure(request_id="req-c1", request_payload=bad_payload, isolation_verified=True, calibration_verified=True, now_epoch=1005.0)
            self.assertEqual(e_conf.exception.code, "request_payload_conflict")

            # Crash point 2: AFTER commit & BEFORE disclosure -> retry does NOT redisclose, reconcile suspends without refund
            retry_c1 = cust.commit_exposure(request_id="req-c1", request_payload=payload, isolation_verified=True, calibration_verified=True, now_epoch=1005.0)
            self.assertTrue(retry_c1["idempotent_replay"])
            self.assertFalse(retry_c1["redisclosure_permitted"])
            rec_c1 = cust.reconcile_request("req-c1")
            self.assertEqual(rec_c1["state"], "reconciled_suspended")
            self.assertFalse(rec_c1["refunded"])
            self.assertEqual(cust.get_dataset_status("blind-ds", "rev-1")["exposures_used"], 1)

            # Cooldown enforcement
            with self.assertRaises(BenchError) as e_cool:
                cust.commit_exposure(request_id="req-cool", request_payload=payload, isolation_verified=True, calibration_verified=True, now_epoch=1020.0)
            self.assertEqual(e_cool.exception.code, "cooldown_active")

            # Crash point 3: DURING execution (`disclosed_executing`) -> reconcile interrupts without refund/redisclosure
            cust.commit_exposure(request_id="req-c3", request_payload=payload, isolation_verified=True, calibration_verified=True, now_epoch=1100.0)
            cust.transition_request("req-c3", new_state="disclosed_executing")
            rec_c3 = cust.reconcile_request("req-c3")
            self.assertEqual(rec_c3["state"], "reconciled_interrupted")
            self.assertFalse(rec_c3["refunded"])
            self.assertFalse(rec_c3["redisclosure_permitted"])

            # Crash point 4: BEFORE terminal persistence (`executed_unpersisted`)
            cust.commit_exposure(request_id="req-c4", request_payload=payload, isolation_verified=True, calibration_verified=True, now_epoch=1200.0)
            cust.transition_request("req-c4", new_state="disclosed_executing")
            cust.transition_request("req-c4", new_state="executed_unpersisted")
            rec_c4 = cust.reconcile_request("req-c4")
            self.assertEqual(rec_c4["state"], "reconciled_interrupted")
            self.assertEqual(cust.get_dataset_status("blind-ds", "rev-1")["exposures_used"], 3)

            # Execution spend ledger stays separate from dataset exposures
            cust.record_execution_spend(request_id="req-c4", category="participant", cost_usd=0.05, wall_seconds=1.2)
            self.assertTrue(os.path.isfile(cust.spend_ledger_path))

            # Cannot graduate while active
            with self.assertRaises(BenchError) as e_grad:
                cust.graduate_to_development("blind-ds", "rev-1", new_dev_dataset_id="dev-reg", reviewed=True, authorized=True, new_suite_digest="1" * 64)
            self.assertEqual(e_grad.exception.code, "graduation_active_denied")

            # Retire permanently -> cannot commit again; authorized+reviewed graduation succeeds
            cust.retire_dataset("blind-ds", "rev-1", reason="rotation_complete")
            with self.assertRaises(BenchError) as e_ret:
                cust.commit_exposure(request_id="req-after-retire", request_payload=payload, isolation_verified=True, calibration_verified=True, now_epoch=2000.0)
            self.assertEqual(e_ret.exception.code, "dataset_not_active")
            grad = cust.graduate_to_development("blind-ds", "rev-1", new_dev_dataset_id="dev-reg", reviewed=True, authorized=True, new_suite_digest="1" * 64)
            self.assertEqual(grad["dataset_class"], "development")
            self.assertTrue(grad["auto_training_conversion_blocked"])

    def test_sealed_feedback_leaks_zero_categories_and_blind_thresholds_and_diminishing_returns(self) -> None:
        sealed = emit_bounded_feedback(
            request_id="req-s1",
            dataset_class="sealed_confirmation",
            verdict="FAIL",
            aggregate_score=0.4,
            raw_failure_categories={"schema_violation": 5, "stale_state": 3},
            promotion_eligible=False,
        )
        self.assertNotIn("failure_categories", sealed)
        self.assertNotIn("thresholded_failure_categories", sealed)
        self.assertNotIn("aggregate_score", sealed)
        self.assertEqual(sealed["feedback_policy"], "minimal_decision_receipt_only")

        blind = emit_bounded_feedback(
            request_id="req-b1",
            dataset_class="blind_validation",
            verdict="FAIL",
            aggregate_score=0.71,
            raw_failure_categories={"schema_violation": 3, "stale_state": 1},
            prior_scores=[0.69, 0.70],
            exposures_used=3,
            exposures_budget=5,
        )
        # Count=1 suppressed, count>=2 preserved
        self.assertEqual(blind["thresholded_failure_categories"], {"schema_violation": 3})
        self.assertTrue(blind["diminishing_returns_detected"])
        self.assertFalse(blind["refinement_allowed"])

        # Canary leak blocked fail-closed
        with self.assertRaises(BenchError) as ctx:
            emit_bounded_feedback(
                request_id="req-d1",
                dataset_class="development",
                verdict="FAIL",
                aggregate_score=0.0,
                diagnostics={"note": "LFD-CANARY-0123456789abcdef"},
            )
        self.assertEqual(ctx.exception.code, "feedback_leak_blocked")

    def test_delegated_custodian_maintains_zero_local_counter(self) -> None:
        with tempfile.TemporaryDirectory(prefix="scout-delegated-") as tmp:
            ext_cli = os.path.join(tmp, "mock_ext_custodian.py")
            ext_state = os.path.join(tmp, "ext_state.json")
            with open(ext_state, "w", encoding="utf-8") as fh:
                json.dump({"exposures": 0}, fh)
            with open(ext_cli, "w", encoding="utf-8") as fh:
                fh.write(
                    "import json, sys\n"
                    f"st_path = {ext_state!r}\n"
                    "req = json.load(sys.stdin)\n"
                    "st = json.load(open(st_path))\n"
                    "if req['action'] == 'commit_exposure':\n"
                    "    st['exposures'] += 1\n"
                    "    json.dump(st, open(st_path, 'w'))\n"
                    "print(json.dumps({'authority': 'external_consumer', 'action': req['action'], 'exposures': st['exposures']}))\n"
                )
            adapter = DelegatedCustodianAdapter(
                adapter_command=[sys.executable, ext_cli],
                spend_ledger_path=os.path.join(tmp, "spend.jsonl"),
            )
            self.assertFalse(adapter.local_exposure_counter_maintained)
            res = adapter.commit_exposure({"request_id": "req-del-1"})
            self.assertEqual(res["exposures"], 1)
            with open(ext_state, encoding="utf-8") as fh:
                self.assertEqual(json.load(fh)["exposures"], 1)


class TestM15ProtectedIsolationContract(unittest.TestCase):
    def test_unqualified_same_user_host_fails_closed_without_spending_exposure_or_fallback(self) -> None:
        # Passing no distinct candidate_user guarantees unqualified fail-closed denial on any host
        res = qualify_and_run_protected_surrogate(candidate_user=None)
        self.assertEqual(res["status"], "blocked")
        self.assertFalse(res["qualified"])
        self.assertFalse(res["fallback_to_local"])
        self.assertTrue(res["denial_before_exposure_verified"])
        self.assertEqual(res["exposures_spent"], 0)
        self.assertEqual(res["candidate_invocations"], 0)
        self.assertTrue(res["cleanup_verified"])

    def test_f06_protected_qualification_decision_enforces_exec_obs_and_cleanup(self) -> None:
        """F06 regression: qualification requires agreement across exec_obs UID/GID/egress/jail-visibility AND cleanup_verified."""
        base_obs = {
            "euid": 1050,
            "egid": 1050,
            "egress_denied": True,
            "private_hub_visible_in_jail": False,
        }
        good = evaluate_protected_qualification_decision(
            evaluator_uid=1000,
            expected_candidate_uid=1050,
            expected_candidate_gid=1050,
            denial_before_exposure_verified=True,
            positive_output_passed=True,
            exec_returncode=0,
            exec_obs=base_obs,
            receipt_clean=True,
            cleanup_verified=True,
        )
        self.assertTrue(good["qualified"])
        self.assertEqual(good["status"], "qualified_pass")
        self.assertEqual(good["execution_failures"], [])

        # Contradictory execution observations or failed cleanup MUST disqualify!
        cases = [
            ("same_uid", {"exec_obs": dict(base_obs, euid=1000)}, "execution_uid_mismatch"),
            ("wrong_gid", {"exec_obs": dict(base_obs, egid=1000)}, "execution_gid_mismatch"),
            ("egress_not_denied", {"exec_obs": dict(base_obs, egress_denied=False)}, "execution_egress_denial_not_observed"),
            ("private_hub_visible", {"exec_obs": dict(base_obs, private_hub_visible_in_jail=True)}, "execution_private_hub_exposed_in_jail"),
            ("cleanup_failed", {"cleanup_verified": False}, "owned_workspace_cleanup_failed"),
            ("missing_exec_obs", {"exec_obs": {}}, "execution_uid_mismatch"),
        ]
        for label, overrides, expected_failure in cases:
            kwargs = {
                "evaluator_uid": 1000,
                "expected_candidate_uid": 1050,
                "expected_candidate_gid": 1050,
                "denial_before_exposure_verified": True,
                "positive_output_passed": True,
                "exec_returncode": 0,
                "exec_obs": base_obs,
                "receipt_clean": True,
                "cleanup_verified": True,
            }
            kwargs.update(overrides)
            dec = evaluate_protected_qualification_decision(**kwargs)
            self.assertFalse(dec["qualified"], label)
            self.assertEqual(dec["status"], "failed", label)
            self.assertTrue(any(expected_failure in b for b in dec["execution_failures"]), (label, dec["execution_failures"]))

    def test_m15_r05_controlled_network_probe_rejects_ambiguous_failures_outages_and_disagreements(self) -> None:
        """M15-R05: Controlled endpoint must be reachable pre/post; reject timeout, ECONNREFUSED, DNS, outage, reachability, wrong UID/GID, disagreement, unreadable evidence, failed cleanup."""
        # 1. Disposable controlled reachability server responds with nonce from control context
        srv = _ControlledReachabilityProbeServer("127.0.0.1")
        srv.start()
        try:
            pre = srv.verify_from_control_context()
            post = srv.verify_from_control_context()
            self.assertTrue(pre["reachable"])
            self.assertTrue(post["reachable"])
            self.assertEqual(srv.authorized_hits, 2)
            self.assertEqual(srv.unexpected_hits, 0)
        finally:
            srv.stop()

        # 2. Only ENETUNREACH/EHOSTUNREACH/ENETDOWN with reachable pre+post control & 0 unexpected hits passes!
        good_np = {"connected": False, "timed_out": False, "dns_error": False, "errno_name": "ENETUNREACH"}
        cls_ok = classify_network_probe_outcome(good_np, control_pre_reachable=True, control_post_reachable=True, unexpected_endpoint_hits=0)
        self.assertTrue(cls_ok["isolated"])
        self.assertEqual(cls_ok["classification"], "isolated_network_unreachable")

        good_obs = {
            "euid": 1050,
            "egid": 1050,
            "egress_denied": True,
            "private_hub_visible_in_jail": False,
            "network_probe": good_np,
        }
        ok_dec = evaluate_protected_qualification_decision(
            evaluator_uid=1000,
            expected_candidate_uid=1050,
            expected_candidate_gid=1050,
            denial_before_exposure_verified=True,
            positive_output_passed=True,
            exec_returncode=0,
            exec_obs=good_obs,
            preflight_obs=good_obs,
            receipt_clean=True,
            cleanup_verified=True,
            control_endpoint_pre_ok=True,
            control_endpoint_post_ok=True,
            unexpected_endpoint_hits=0,
            evidence_readable=True,
            require_controlled_network_probe=True,
        )
        self.assertTrue(ok_dec["qualified"])
        self.assertEqual(ok_dec["status"], "qualified_pass")

        # 3. Exhaustive negative cases: every ambiguous/contradictory condition MUST disqualify!
        bad_cases = [
            ("timeout", {"exec_obs": dict(good_obs, network_probe={"connected": False, "timed_out": True, "dns_error": False, "errno_name": "ETIMEDOUT"})}, "ambiguous_timeout"),
            ("conn_refused", {"exec_obs": dict(good_obs, network_probe={"connected": False, "timed_out": False, "dns_error": False, "errno_name": "ECONNREFUSED"})}, "ambiguous_connection_refused"),
            ("dns_failure", {"exec_obs": dict(good_obs, network_probe={"connected": False, "timed_out": False, "dns_error": True, "errno_name": None})}, "ambiguous_dns_failure"),
            ("endpoint_outage_pre", {"control_endpoint_pre_ok": False}, "control_endpoint_outage"),
            ("endpoint_outage_post", {"control_endpoint_post_ok": False}, "control_endpoint_outage"),
            ("unexpected_connected", {"exec_obs": dict(good_obs, network_probe={"connected": True, "timed_out": False, "dns_error": False, "errno_name": None})}, "unexpected_reachability"),
            ("unexpected_hits", {"unexpected_endpoint_hits": 1}, "unexpected_reachability"),
            ("wrong_uid", {"exec_obs": dict(good_obs, euid=1000)}, "execution_uid_mismatch"),
            ("wrong_gid", {"exec_obs": dict(good_obs, egid=9999)}, "execution_gid_mismatch"),
            ("preflight_exec_disagree", {"preflight_obs": dict(good_obs, euid=1051)}, "preflight_vs_execution_disagreement"),
            ("unreadable_evidence", {"evidence_readable": False}, "unreadable_execution_evidence"),
            ("cleanup_failed", {"cleanup_verified": False}, "owned_workspace_cleanup_failed"),
        ]
        for label, overrides, expected_token in bad_cases:
            kw = {
                "evaluator_uid": 1000,
                "expected_candidate_uid": 1050,
                "expected_candidate_gid": 1050,
                "denial_before_exposure_verified": True,
                "positive_output_passed": True,
                "exec_returncode": 0,
                "exec_obs": good_obs,
                "preflight_obs": good_obs,
                "receipt_clean": True,
                "cleanup_verified": True,
                "control_endpoint_pre_ok": True,
                "control_endpoint_post_ok": True,
                "unexpected_endpoint_hits": 0,
                "evidence_readable": True,
                "require_controlled_network_probe": True,
            }
            kw.update(overrides)
            dec = evaluate_protected_qualification_decision(**kw)
            self.assertFalse(dec["qualified"], label)
            self.assertEqual(dec["status"], "failed", label)
            self.assertTrue(any(expected_token in f for f in dec["execution_failures"]), (label, dec["execution_failures"]))


if __name__ == "__main__":
    unittest.main()

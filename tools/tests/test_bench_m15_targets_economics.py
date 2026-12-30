"""Regression & conformance tests for Scout M1.5 R7, R8, G7, G8, G9."""

from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest

HUB_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
TOOLS_DIR = os.path.join(HUB_ROOT, "tools")
if TOOLS_DIR not in sys.path:
    sys.path.insert(0, TOOLS_DIR)

from scout_bench.schemas import export_schemas, get_schemas  # noqa: E402
from scout_bench.targets import (  # noqa: E402
    build_evidence_reference,
    evaluate_specialization_observations,
    summarize_m15_economics,
    validate_target_binding,
)


class TestM15TargetsAndSpecialization(unittest.TestCase):
    def test_all_five_target_kinds_validate_under_one_contract(self) -> None:
        bindings = [
            {
                "schema_version": "scout.target-binding/v1",
                "target_id": "sw-1",
                "target_kind": "software",
                "spec": {"package_digest": "a" * 64, "interface": "cli", "configuration": {"mode": "strict"}},
            },
            {
                "schema_version": "scout.target-binding/v1",
                "target_id": "fh-1",
                "target_kind": "frontier_harness",
                "spec": {"harness_version": "1.0", "available_tools": ["fs"], "role": "solver", "model_policy": "requested_model"},
            },
            {
                "schema_version": "scout.target-binding/v1",
                "target_id": "li-1",
                "target_kind": "local_inference",
                "spec": {"model_artifact_digest": "b" * 64, "runtime": "llama.cpp", "decoding_policy": {"temp": 0.0}},
            },
            {
                "schema_version": "scout.target-binding/v1",
                "target_id": "sp-1",
                "target_kind": "model_specialization",
                "spec": {
                    "base_model_digest": "1" * 96,
                    "adapter_digest": "2" * 96,
                    "serving_scale": 1.0,
                    "runtime": "local-shim",
                    "tokenizer_digest": "3" * 64,
                    "routing_policy": "explicit_slot",
                },
            },
            {
                "schema_version": "scout.target-binding/v1",
                "target_id": "rl-1",
                "target_kind": "rl_policy_contract",
                "spec": {"candidate_identity": "pol-v0", "environment_revision": "env-1", "named_outcome_metrics": ["exact_state"]},
            },
        ]
        for b in bindings:
            v = validate_target_binding(b)
            self.assertEqual(v["target_id"], b["target_id"])
            self.assertEqual(len(v["binding_digest"]), 64)
            if b["target_kind"] == "rl_policy_contract":
                self.assertTrue(v["synthetic_contract_only"])
                self.assertTrue(v["training_external"])

    def test_specialization_confirmed_serving_wrong_adapter_bypass_regression_and_promotion_denial(self) -> None:
        base_sha = "1" * 96
        adapter_sha = "2" * 96
        wrong_sha = "9" * 96
        binding = {
            "schema_version": "scout.target-binding/v1",
            "target_id": "spec-adapter-v1",
            "target_kind": "model_specialization",
            "spec": {
                "base_model_digest": base_sha,
                "adapter_digest": adapter_sha,
                "serving_scale": 1.0,
                "runtime": "local-shim",
                "tokenizer_digest": "3" * 64,
                "routing_policy": "slot_router",
            },
        }

        # 1. Valid served specialization + deterministic bypass separated + calibration cannot promote
        obs_good = [
            {"case_id": "t1", "source_family_id": "fam-a", "case_kind": "ordinary", "base_passed": False, "specialized_passed": True, "execution_path": "model_invoked", "observed_served_base_digest": base_sha, "observed_served_adapter_digest": adapter_sha},
            {"case_id": "t2", "source_family_id": "fam-b", "case_kind": "mutation", "base_passed": False, "specialized_passed": True, "execution_path": "model_invoked", "observed_served_base_digest": base_sha, "observed_served_adapter_digest": adapter_sha},
            {"case_id": "t3", "source_family_id": "fam-a", "case_kind": "ordinary", "base_passed": True, "specialized_passed": True, "execution_path": "deterministic_bypass", "observed_served_base_digest": None, "observed_served_adapter_digest": None},
            {"case_id": "g1", "source_family_id": "fam-gen", "case_kind": "general", "base_passed": True, "specialized_passed": True, "execution_path": "model_invoked", "observed_served_base_digest": base_sha, "observed_served_adapter_digest": adapter_sha},
        ]
        res_good = evaluate_specialization_observations(target_binding=binding, observations=obs_good, dataset_class="development")
        self.assertEqual(res_good["verdict_status"], "pass")
        self.assertTrue(res_good["passed"])
        self.assertFalse(res_good["promotion_eligible"])  # calibration/dev NEVER promotes!
        self.assertEqual(res_good["attribution"]["deterministic_bypass_count"], 1)
        self.assertEqual(res_good["attribution"]["confirmed_adapter_served_count"], 3)
        self.assertEqual(res_good["confirmed_execution_subset"]["confirmed_lift_over_base"], 1.0)

        # 2. Wrong adapter loaded -> invalid_evidence
        obs_wrong = list(obs_good)
        obs_wrong[0] = dict(obs_wrong[0], observed_served_adapter_digest=wrong_sha)
        res_wrong = evaluate_specialization_observations(target_binding=binding, observations=obs_wrong)
        self.assertEqual(res_wrong["verdict_status"], "invalid_evidence")
        self.assertFalse(res_wrong["passed"])
        self.assertEqual(res_wrong["attribution"]["wrong_adapter_count"], 1)

        # 3. Configured-only (missing observed serving attestation) -> invalid_evidence
        obs_unconfirmed = list(obs_good)
        obs_unconfirmed[0] = dict(obs_unconfirmed[0], observed_served_adapter_digest=None)
        res_unc = evaluate_specialization_observations(target_binding=binding, observations=obs_unconfirmed)
        self.assertEqual(res_unc["verdict_status"], "invalid_evidence")
        self.assertEqual(res_unc["attribution"]["configured_only_unconfirmed_count"], 1)

        # 4. Mandatory unrelated general regression blocks pass even with +100% target lift!
        obs_reg = list(obs_good)
        obs_reg[3] = dict(obs_reg[3], base_passed=True, specialized_passed=False)
        res_reg = evaluate_specialization_observations(target_binding=binding, observations=obs_reg)
        self.assertEqual(res_reg["verdict_status"], "fail")
        self.assertFalse(res_reg["passed"])
        self.assertTrue(any("mandatory_general_regression" in b for b in res_reg["blockers"]))

    def test_f01_calibration_exploit_and_missing_evidence_rejected_fail_closed(self) -> None:
        """F01 regression: calibration-only binding + missing artifacts/base/baseline/general + duplicate case_ids MUST NEVER pass or promote."""
        base_sha = "1" * 96
        adapter_sha = "2" * 96
        cal_binding = {
            "schema_version": "scout.target-binding/v1",
            "target_id": "harmony.capability_manifest@v1:W0:oscal",
            "target_kind": "model_specialization",
            "spec": {
                "base_model_digest": base_sha,
                "adapter_digest": adapter_sha,
                "serving_scale": 0.75,
                "runtime": "vwd-shim+llama-server",
                "tokenizer_digest": "3" * 96,
                "routing_policy": "capability_slot:harmony.capability_manifest@v1",
                "calibration_only_non_promotable": True,
                "verified_on_disk": {
                    "base_model_present": False,
                    "adapter_present": False,
                    "calibration_manifest_present": False,
                    "base_digest_verified": False,
                    "adapter_digest_verified": False,
                    "manifest_digest_verified": False,
                },
            },
        }
        # Exact F01 exploit payload: missing base digest, missing baseline outcome, missing general cases, duplicate case_id!
        exploit_obs = [
            {
                "case_id": "dup-case-1",
                "source_family_id": "fam-a",
                "case_kind": "ordinary",
                "base_passed": None,
                "specialized_passed": True,
                "execution_path": "model_invoked",
                "observed_served_base_digest": None,
                "observed_served_adapter_digest": adapter_sha,
            },
            {
                "case_id": "dup-case-1",
                "source_family_id": "fam-b",
                "case_kind": "ordinary",
                "base_passed": None,
                "specialized_passed": True,
                "execution_path": "model_invoked",
                "observed_served_base_digest": None,
                "observed_served_adapter_digest": adapter_sha,
            },
        ]
        res_exploit = evaluate_specialization_observations(
            target_binding=cal_binding,
            observations=exploit_obs,
            dataset_class="sealed_confirmation",
            consumer_promotion_policy_allows=True,
        )
        self.assertEqual(res_exploit["verdict_status"], "invalid_evidence")
        self.assertFalse(res_exploit["passed"])
        self.assertFalse(res_exploit["promotion_eligible"])
        reasons_joined = " ".join(res_exploit["invalid_reasons"])
        self.assertIn("unverified_target_artifacts", reasons_joined)
        self.assertIn("duplicate_case_ids", reasons_joined)
        self.assertIn("missing_paired_outcomes", reasons_joined)
        self.assertIn("missing_general_regression_coverage", reasons_joined)

        # Even with 100% valid, complete, attested observations + verified_on_disk + sealed_confirmation + affirmative consumer policy,
        # calibration_only_non_promotable=True MUST remain monotonically non-promotable!
        verified_cal_binding = json.loads(json.dumps(cal_binding))
        verified_cal_binding["spec"]["verified_on_disk"] = {k: True for k in cal_binding["spec"]["verified_on_disk"]}
        complete_obs = [
            {"case_id": "c1", "source_family_id": "fam-a", "case_kind": "ordinary", "base_passed": False, "specialized_passed": True, "execution_path": "model_invoked", "observed_served_base_digest": base_sha, "observed_served_adapter_digest": adapter_sha},
            {"case_id": "c2", "source_family_id": "fam-b", "case_kind": "ordinary", "base_passed": False, "specialized_passed": True, "execution_path": "model_invoked", "observed_served_base_digest": base_sha, "observed_served_adapter_digest": adapter_sha},
            {"case_id": "g1", "source_family_id": "fam-gen", "case_kind": "general", "base_passed": True, "specialized_passed": True, "execution_path": "model_invoked", "observed_served_base_digest": base_sha, "observed_served_adapter_digest": adapter_sha},
        ]
        res_cal_sealed = evaluate_specialization_observations(
            target_binding=verified_cal_binding,
            observations=complete_obs,
            dataset_class="sealed_confirmation",
            consumer_promotion_policy_allows=True,
            expected_case_ids=["c1", "c2", "g1"],
        )
        self.assertEqual(res_cal_sealed["verdict_status"], "pass")
        self.assertTrue(res_cal_sealed["passed"])
        self.assertFalse(res_cal_sealed["promotion_eligible"])
        self.assertTrue(res_cal_sealed["calibration_only_non_promotable"])

        # Missing base digest on an otherwise valid binding -> invalid_evidence
        missing_base_obs = list(complete_obs)
        missing_base_obs[0] = dict(missing_base_obs[0], observed_served_base_digest=None)
        res_no_base = evaluate_specialization_observations(
            target_binding=verified_cal_binding,
            observations=missing_base_obs,
            dataset_class="development",
        )
        self.assertEqual(res_no_base["verdict_status"], "invalid_evidence")
        self.assertEqual(res_no_base["attribution"]["unconfirmed_base_model_count"], 1)

        # Immutable dataset membership mismatch -> invalid_evidence
        res_membership = evaluate_specialization_observations(
            target_binding=verified_cal_binding,
            observations=complete_obs,
            dataset_class="development",
            expected_case_ids=["c1", "c2", "g1", "c-missing"],
        )
        self.assertEqual(res_membership["verdict_status"], "invalid_evidence")
        self.assertTrue(any("dataset_membership_missing_cases" in r for r in res_membership["invalid_reasons"]))


class TestM15EconomicsAndEvidenceRefs(unittest.TestCase):
    def test_economics_separates_authoring_rejected_unknown_and_rerun_marginal_cost(self) -> None:
        econ = summarize_m15_economics(
            authoring_events=[
                {"category": "authoring_planner", "cost_usd": 0.10, "wall_seconds": 12.0, "cost_channel": "invoiced"},
                {"category": "authoring_creator", "cost_usd": 0.40, "wall_seconds": 30.0, "cost_channel": "invoiced"},
                {"category": "authoring_rejected", "cost_usd": 0.25, "wall_seconds": 18.0, "cost_channel": "invoiced"},
                {"category": "environment_creation", "cost_usd": 0.0, "wall_seconds": 2.0, "cost_channel": "synthetic"},
            ],
            evaluation_events=[
                {"category": "calibration", "cost_usd": 0.0, "wall_seconds": 1.5, "cost_channel": "synthetic"},
                {"category": "participant", "cost_usd": None, "wall_seconds": 3.0, "cost_channel": "subscription"},
                {"category": "verification", "cost_usd": 0.0, "wall_seconds": 0.5, "cost_channel": "synthetic"},
            ],
            accepted_suites=1,
            generated_suites=2,
            rejection_reasons={"gui_only": 1},
            unique_families=["fam-a", "fam-b", "fam-a"],
            time_to_first_valid_suite_seconds=44.0,
        )
        self.assertEqual(econ["totals"]["cost_completeness"], "partial_unknown_preserved")
        self.assertEqual(econ["totals"]["unknown_cost_events"], 1)
        self.assertAlmostEqual(econ["authoring_yield"]["cost_per_accepted_environment_usd"], 0.75, places=6)
        self.assertEqual(econ["authoring_yield"]["unique_family_coverage"], 2)
        self.assertEqual(econ["authoring_yield"]["marginal_cost_per_rerun_usd"], 0.0)
        self.assertFalse(econ["authoring_yield"]["requires_model_for_deterministic_replay"])

    def test_scoped_evidence_references_keep_protected_cases_opaque(self) -> None:
        pub_ref = build_evidence_reference(
            requirement_id="REQ-LEDGER-001",
            case_id="ledger-normal",
            control_id="ctrl-good",
            observation_source="independent_fs_read:summary.json",
            verdict_status="pass",
            dataset_class="development",
            eligible_audience="public",
            artifact_digest="a" * 64,
        )
        self.assertEqual(pub_ref["eligible_audience"], "public")
        self.assertEqual(pub_ref["case_ref"], "ledger-normal")

        prot_ref = build_evidence_reference(
            requirement_id="REQ-SEALED-001",
            case_id="secret-case-042",
            control_id="ctrl-sealed",
            observation_source="private_hub:/secret/truth.json",
            verdict_status="pass",
            dataset_class="sealed_confirmation",
            eligible_audience="public",  # Forced to custodian_private!
            artifact_digest="b" * 64,
            custodian_handle="cust-handle-01",
        )
        self.assertEqual(prot_ref["eligible_audience"], "custodian_private")
        self.assertNotIn("secret-case-042", json.dumps(prot_ref))
        self.assertNotIn("/secret/", json.dumps(prot_ref))
        self.assertTrue(prot_ref["case_ref"].startswith("opaque-"))

    def test_m15_schemas_discoverable_and_exportable(self) -> None:
        schemas = get_schemas()
        for expected in (
            "authoring_plan.schema.json",
            "declarative_spec.schema.json",
            "harbor_import.schema.json",
            "custodian.schema.json",
            "target_binding.schema.json",
            "evidence_ref.schema.json",
            "software_acceptance.schema.json",
        ):
            self.assertIn(expected, schemas)
        with tempfile.TemporaryDirectory(prefix="scout-schemas-") as tmp:
            written = export_schemas(tmp)
            self.assertEqual(len(written), len(schemas))


if __name__ == "__main__":
    unittest.main()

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
    build_evaluation_population_manifest,
    build_evidence_reference,
    evaluate_specialization_observations,
    summarize_m15_economics,
    validate_evaluation_population_manifest,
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
        cal_pop_manifest = build_evaluation_population_manifest(
            dataset_id="cal-sealed-test",
            dataset_revision="v1",
            cases=[
                {"case_id": "c1", "source_family_id": "fam-a", "case_kind": "ordinary", "required_control": False},
                {"case_id": "c2", "source_family_id": "fam-b", "case_kind": "ordinary", "required_control": False},
                {"case_id": "g1", "source_family_id": "fam-gen", "case_kind": "general", "required_control": True},
            ],
            source_manifest_digest="d" * 96,
            frozen_before_execution=True,
        )
        res_cal_sealed = evaluate_specialization_observations(
            target_binding=verified_cal_binding,
            observations=complete_obs,
            dataset_class="sealed_confirmation",
            consumer_promotion_policy_allows=True,
            population_manifest=cal_pop_manifest,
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

    def test_m15_r04_authoritative_population_manifest_all_membership_invariants_and_cli(self) -> None:
        """M15-R04: Enforce authoritative population manifest across Python + CLI for drop, dup, extra, swap, partial, control, reorder & replacement."""
        import subprocess

        base_sha = "1" * 96
        adapter_sha = "2" * 96
        pop_cases = [
            {"case_id": "c1", "source_family_id": "fam-a", "case_kind": "ordinary", "required_control": False},
            {"case_id": "c2", "source_family_id": "fam-b", "case_kind": "ordinary", "required_control": False},
            {"case_id": "m1", "source_family_id": "fam-c", "case_kind": "mutation", "required_control": False},
            {"case_id": "g1", "source_family_id": "general_control", "case_kind": "general", "required_control": True},
        ]
        pop_manifest = build_evaluation_population_manifest(
            dataset_id="public-contract-fixture",
            dataset_revision="v1",
            cases=pop_cases,
            source_manifest_digest="a" * 96,
            frozen_before_execution=True,
        )
        vpop = validate_evaluation_population_manifest(pop_manifest)
        self.assertEqual(vpop["case_count"], 4)

        binding = {
            "schema_version": "scout.target-binding/v1",
            "target_id": "spec-pop-test",
            "target_kind": "model_specialization",
            "spec": {
                "base_model_digest": base_sha,
                "adapter_digest": adapter_sha,
                "serving_scale": 1.0,
                "runtime": "local-shim",
                "tokenizer_digest": "3" * 64,
                "routing_policy": "slot_router",
                "calibration_only_non_promotable": True,
                "expected_population_digest": pop_manifest["population_digest"],
            },
        }
        good_obs = [
            {"case_id": "c1", "source_family_id": "fam-a", "case_kind": "ordinary", "base_passed": False, "specialized_passed": True, "execution_path": "model_invoked", "observed_served_base_digest": base_sha, "observed_served_adapter_digest": adapter_sha},
            {"case_id": "c2", "source_family_id": "fam-b", "case_kind": "ordinary", "base_passed": False, "specialized_passed": True, "execution_path": "model_invoked", "observed_served_base_digest": base_sha, "observed_served_adapter_digest": adapter_sha},
            {"case_id": "m1", "source_family_id": "fam-c", "case_kind": "mutation", "base_passed": False, "specialized_passed": True, "execution_path": "model_invoked", "observed_served_base_digest": base_sha, "observed_served_adapter_digest": adapter_sha},
            {"case_id": "g1", "source_family_id": "general_control", "case_kind": "general", "base_passed": True, "specialized_passed": True, "execution_path": "model_invoked", "observed_served_base_digest": base_sha, "observed_served_adapter_digest": adapter_sha},
        ]

        # 1. Exact authoritative population passes (qualifying=True, promotion_eligible=False due to calibration_only)
        res_ok = evaluate_specialization_observations(
            target_binding=binding,
            observations=good_obs,
            population_manifest=pop_manifest,
            dataset_class="sealed_confirmation",
            consumer_promotion_policy_allows=True,
        )
        self.assertEqual(res_ok["verdict_status"], "pass")
        self.assertTrue(res_ok["qualifying"])
        self.assertFalse(res_ok["promotion_eligible"])
        self.assertTrue(res_ok["population_membership"]["authoritative_manifest_verified"])

        # 2. Pure reordering preserves exact verdict & metrics
        res_reord = evaluate_specialization_observations(
            target_binding=binding,
            observations=list(reversed(good_obs)),
            population_manifest=pop_manifest,
            dataset_class="development",
        )
        self.assertEqual(res_reord["verdict_status"], "pass")
        self.assertEqual(res_reord["confirmed_execution_subset"], res_ok["confirmed_execution_subset"])
        self.assertEqual(res_reord["family_clustered_paired"], res_ok["family_clustered_paired"])

        # 3. Dropped 1 case -> invalid_evidence
        res_drop = evaluate_specialization_observations(target_binding=binding, observations=good_obs[:-1], population_manifest=pop_manifest)
        self.assertEqual(res_drop["verdict_status"], "invalid_evidence")
        self.assertTrue(any("dataset_membership_missing_cases" in r for r in res_drop["invalid_reasons"]))

        # 4. Duplicate case -> invalid_evidence
        res_dup = evaluate_specialization_observations(target_binding=binding, observations=good_obs + [good_obs[0]], population_manifest=pop_manifest)
        self.assertEqual(res_dup["verdict_status"], "invalid_evidence")
        self.assertTrue(any("duplicate_case_ids" in r for r in res_dup["invalid_reasons"]))

        # 5. Extra case -> invalid_evidence
        extra = dict(good_obs[0], case_id="c-extra")
        res_extra = evaluate_specialization_observations(target_binding=binding, observations=good_obs + [extra], population_manifest=pop_manifest)
        self.assertEqual(res_extra["verdict_status"], "invalid_evidence")
        self.assertTrue(any("dataset_membership_unexpected_cases" in r for r in res_extra["invalid_reasons"]))

        # 6. Swapped / relabeled family -> invalid_evidence
        swapped = list(good_obs)
        swapped[0] = dict(good_obs[0], source_family_id="fam-b")
        swapped[1] = dict(good_obs[1], source_family_id="fam-a")
        res_swap = evaluate_specialization_observations(target_binding=binding, observations=swapped, population_manifest=pop_manifest)
        self.assertEqual(res_swap["verdict_status"], "invalid_evidence")
        self.assertTrue(any("dataset_membership_family_mismatch" in r for r in res_swap["invalid_reasons"]))

        # 7. Partial pair (missing baseline) -> invalid_evidence
        partial = list(good_obs)
        partial[0] = dict(good_obs[0], base_passed=None)
        res_part = evaluate_specialization_observations(target_binding=binding, observations=partial, population_manifest=pop_manifest)
        self.assertEqual(res_part["verdict_status"], "invalid_evidence")
        self.assertTrue(any("missing_paired_outcomes" in r for r in res_part["invalid_reasons"]))

        # 8. Omitted/unconfirmed required control -> invalid_evidence
        unconf_ctrl = list(good_obs)
        unconf_ctrl[3] = dict(good_obs[3], observed_served_adapter_digest=None)
        res_ctrl = evaluate_specialization_observations(target_binding=binding, observations=unconf_ctrl, population_manifest=pop_manifest)
        self.assertEqual(res_ctrl["verdict_status"], "invalid_evidence")
        self.assertTrue(any("dataset_membership_missing_required_control" in r for r in res_ctrl["invalid_reasons"]))

        # 9. Replacement manifest derived from truncated observations -> digest mismatch!
        trunc_manifest = build_evaluation_population_manifest(
            dataset_id="public-contract-fixture",
            dataset_revision="v1",
            cases=pop_cases[:3],
            source_manifest_digest="a" * 96,
            frozen_before_execution=True,
        )
        res_repl = evaluate_specialization_observations(
            target_binding=binding,
            observations=good_obs[:3],
            population_manifest=trunc_manifest,
        )
        self.assertEqual(res_repl["verdict_status"], "invalid_evidence")
        self.assertTrue(any("population_manifest_digest_mismatch" in r for r in res_repl["invalid_reasons"]))

        # 10. CLI enforcement: missing manifest -> nonzero; valid manifest -> 0; truncated -> nonzero; replacement -> nonzero; exploratory -> non-qualifying
        lfd_bin = os.path.join(HUB_ROOT, "bin", "lfd")
        with tempfile.TemporaryDirectory(prefix="scout-cli-pop-") as tmp:
            b_p = os.path.join(tmp, "b.json")
            o_ok = os.path.join(tmp, "o_ok.json")
            o_drop = os.path.join(tmp, "o_drop.json")
            m_ok = os.path.join(tmp, "m_ok.json")
            m_repl = os.path.join(tmp, "m_repl.json")
            for p, d in ((b_p, binding), (o_ok, {"observations": good_obs}), (o_drop, {"observations": good_obs[:-1]}), (m_ok, pop_manifest), (m_repl, trunc_manifest)):
                with open(p, "w", encoding="utf-8") as fh:
                    json.dump(d, fh)

            p_no_man = subprocess.run([lfd_bin, "bench", "eval-target", "--binding", b_p, "--observations", o_ok, "--json"], capture_output=True, text=True)
            self.assertNotEqual(p_no_man.returncode, 0)

            p_ok = subprocess.run([lfd_bin, "bench", "eval-target", "--binding", b_p, "--observations", o_ok, "--population-manifest", m_ok, "--json"], capture_output=True, text=True)
            self.assertEqual(p_ok.returncode, 0, p_ok.stdout + p_ok.stderr)

            p_drop = subprocess.run([lfd_bin, "bench", "eval-target", "--binding", b_p, "--observations", o_drop, "--population-manifest", m_ok, "--json"], capture_output=True, text=True)
            self.assertNotEqual(p_drop.returncode, 0)

            p_repl = subprocess.run([lfd_bin, "bench", "eval-target", "--binding", b_p, "--observations", o_drop, "--population-manifest", m_repl, "--json"], capture_output=True, text=True)
            self.assertNotEqual(p_repl.returncode, 0)

            p_expl = subprocess.run([lfd_bin, "bench", "eval-target", "--binding", b_p, "--observations", o_ok, "--exploratory-unqualified", "--json"], capture_output=True, text=True)
            self.assertEqual(p_expl.returncode, 0, p_expl.stdout + p_expl.stderr)
            expl_doc = json.loads(p_expl.stdout)["artifacts"][0]
            self.assertFalse(expl_doc["qualifying"])
            self.assertFalse(expl_doc["promotion_eligible"])

    def test_f1_frozen_population_digest_cannot_be_overridden_by_cli_or_caller(self) -> None:
        """F1 regression: explicit expected_population_digest & legacy expected_case_ids cannot override a frozen binding pin."""
        import subprocess

        base_sha = "1" * 96
        adapter_sha = "2" * 96
        pop_cases = [
            {"case_id": "c1", "source_family_id": "fam-a", "case_kind": "ordinary", "required_control": False},
            {"case_id": "c2", "source_family_id": "fam-b", "case_kind": "ordinary", "required_control": False},
            {"case_id": "m1", "source_family_id": "fam-c", "case_kind": "mutation", "required_control": False},
            {"case_id": "g1", "source_family_id": "general_control", "case_kind": "general", "required_control": True},
        ]
        orig_manifest = build_evaluation_population_manifest(
            dataset_id="neutral-f1-pop",
            dataset_revision="v1",
            cases=pop_cases,
            source_manifest_digest="e" * 96,
            frozen_before_execution=True,
        )
        orig_digest = orig_manifest["population_digest"]

        # Internally consistent replacement manifest dropping one ordinary case
        repl_manifest = build_evaluation_population_manifest(
            dataset_id="neutral-f1-pop",
            dataset_revision="v1",
            cases=pop_cases[1:],
            source_manifest_digest="e" * 96,
            frozen_before_execution=True,
        )
        repl_digest = repl_manifest["population_digest"]
        self.assertNotEqual(orig_digest, repl_digest)

        pinned_binding = {
            "schema_version": "scout.target-binding/v1",
            "target_id": "neutral-f1-cal-binding",
            "target_kind": "model_specialization",
            "spec": {
                "base_model_digest": base_sha,
                "adapter_digest": adapter_sha,
                "serving_scale": 1.0,
                "runtime": "local-runtime",
                "tokenizer_digest": "3" * 64,
                "routing_policy": "explicit",
                "calibration_only_non_promotable": True,
                "expected_population_digest": orig_digest,
            },
        }
        unpinned_binding = json.loads(json.dumps(pinned_binding))
        del unpinned_binding["spec"]["expected_population_digest"]

        orig_obs = [
            {"case_id": c["case_id"], "source_family_id": c["source_family_id"], "case_kind": c["case_kind"],
             "base_passed": (c["case_kind"] == "general"), "specialized_passed": True,
             "execution_path": "model_invoked", "observed_served_base_digest": base_sha,
             "observed_served_adapter_digest": adapter_sha}
            for c in pop_cases
        ]
        trunc_obs = orig_obs[1:]

        lfd_bin = os.path.join(HUB_ROOT, "bin", "lfd")
        with tempfile.TemporaryDirectory(prefix="scout-f1-pop-") as tmp:
            b_pin_p = os.path.join(tmp, "b_pin.json")
            b_unpin_p = os.path.join(tmp, "b_unpin.json")
            o_orig_p = os.path.join(tmp, "o_orig.json")
            o_reord_p = os.path.join(tmp, "o_reord.json")
            o_trunc_p = os.path.join(tmp, "o_trunc.json")
            m_orig_p = os.path.join(tmp, "m_orig.json")
            m_repl_p = os.path.join(tmp, "m_repl.json")
            for p, d in (
                (b_pin_p, pinned_binding),
                (b_unpin_p, unpinned_binding),
                (o_orig_p, {"observations": orig_obs}),
                (o_reord_p, {"observations": list(reversed(orig_obs))}),
                (o_trunc_p, {"observations": trunc_obs}),
                (m_orig_p, orig_manifest),
                (m_repl_p, repl_manifest),
            ):
                with open(p, "w", encoding="utf-8") as fh:
                    json.dump(d, fh)

            def _cli(*extra: str) -> tuple[int, dict]:
                proc = subprocess.run([lfd_bin, "bench", "eval-target", "--json", *extra], capture_output=True, text=True)
                art = json.loads(proc.stdout)["artifacts"][0]
                return proc.returncode, art

            # 1. Original population, original manifest, matching pins -> valid non-promotable calibration
            r1 = evaluate_specialization_observations(
                target_binding=pinned_binding, observations=orig_obs,
                population_manifest=orig_manifest, expected_population_digest=orig_digest,
                dataset_class="sealed_confirmation", consumer_promotion_policy_allows=True,
            )
            self.assertEqual(r1["verdict_status"], "pass")
            self.assertTrue(r1["qualifying"])
            self.assertFalse(r1["promotion_eligible"])
            rc1, c1 = _cli("--binding", b_pin_p, "--observations", o_orig_p, "--population-manifest", m_orig_p, "--expected-population-digest", orig_digest)
            self.assertEqual(rc1, 0)
            self.assertEqual(c1["verdict_status"], "pass")
            self.assertTrue(c1["qualifying"])
            self.assertFalse(c1["promotion_eligible"])

            # 2. Same complete population reordered -> same outcome
            r2 = evaluate_specialization_observations(
                target_binding=pinned_binding, observations=list(reversed(orig_obs)),
                population_manifest=orig_manifest, expected_population_digest=orig_digest,
            )
            self.assertEqual(r2["verdict_status"], "pass")
            self.assertTrue(r2["qualifying"])
            self.assertFalse(r2["promotion_eligible"])
            rc2, c2 = _cli("--binding", b_pin_p, "--observations", o_reord_p, "--population-manifest", m_orig_p, "--expected-population-digest", orig_digest)
            self.assertEqual(rc2, 0)
            self.assertEqual(c2["verdict_status"], "pass")

            # 3. Truncated observations with original manifest -> invalid_evidence, exit 4
            r3 = evaluate_specialization_observations(
                target_binding=pinned_binding, observations=trunc_obs, population_manifest=orig_manifest,
            )
            self.assertEqual(r3["verdict_status"], "invalid_evidence")
            self.assertFalse(r3["qualifying"])
            self.assertFalse(r3["promotion_eligible"])
            rc3, c3 = _cli("--binding", b_pin_p, "--observations", o_trunc_p, "--population-manifest", m_orig_p)
            self.assertEqual(rc3, 4)
            self.assertEqual(c3["verdict_status"], "invalid_evidence")

            # 4. Truncated observations + replacement manifest, no override -> invalid_evidence, exit 4
            r4 = evaluate_specialization_observations(
                target_binding=pinned_binding, observations=trunc_obs, population_manifest=repl_manifest,
            )
            self.assertEqual(r4["verdict_status"], "invalid_evidence")
            self.assertFalse(r4["qualifying"])
            self.assertFalse(r4["promotion_eligible"])
            rc4, c4 = _cli("--binding", b_pin_p, "--observations", o_trunc_p, "--population-manifest", m_repl_p)
            self.assertEqual(rc4, 4)
            self.assertEqual(c4["verdict_status"], "invalid_evidence")

            # 5. Truncated observations + replacement manifest + matching replacement CLI digest vs unchanged binding -> MUST FAIL!
            r5 = evaluate_specialization_observations(
                target_binding=pinned_binding, observations=trunc_obs,
                population_manifest=repl_manifest, expected_population_digest=repl_digest,
            )
            self.assertEqual(r5["verdict_status"], "invalid_evidence")
            self.assertFalse(r5["qualifying"])
            self.assertFalse(r5["promotion_eligible"])
            self.assertTrue(any("population_digest_pin_conflict" in r for r in r5["invalid_reasons"]))
            self.assertTrue(any("binding_population_manifest_digest_mismatch" in r for r in r5["invalid_reasons"]))
            rc5, c5 = _cli("--binding", b_pin_p, "--observations", o_trunc_p, "--population-manifest", m_repl_p, "--expected-population-digest", repl_digest)
            self.assertEqual(rc5, 4)
            self.assertEqual(c5["verdict_status"], "invalid_evidence")
            self.assertFalse(c5["qualifying"])
            self.assertFalse(c5["promotion_eligible"])

            # 6. Original manifest + binding + conflicting explicit digest -> invalid_evidence, exit 4
            r6 = evaluate_specialization_observations(
                target_binding=pinned_binding, observations=orig_obs,
                population_manifest=orig_manifest, expected_population_digest=repl_digest,
            )
            self.assertEqual(r6["verdict_status"], "invalid_evidence")
            self.assertFalse(r6["qualifying"])
            self.assertFalse(r6["promotion_eligible"])
            self.assertTrue(any("population_digest_pin_conflict" in r for r in r6["invalid_reasons"]))
            self.assertTrue(any("explicit_population_manifest_digest_mismatch" in r for r in r6["invalid_reasons"]))
            rc6, c6 = _cli("--binding", b_pin_p, "--observations", o_orig_p, "--population-manifest", m_orig_p, "--expected-population-digest", repl_digest)
            self.assertEqual(rc6, 4)
            self.assertEqual(c6["verdict_status"], "invalid_evidence")

            # 7. Required manifest missing, even with caller-supplied expected_case_ids -> cannot qualify (invalid_evidence, exit 4)
            r7 = evaluate_specialization_observations(
                target_binding=pinned_binding, observations=orig_obs,
                expected_case_ids=[c["case_id"] for c in pop_cases],
            )
            self.assertEqual(r7["verdict_status"], "invalid_evidence")
            self.assertFalse(r7["qualifying"])
            self.assertFalse(r7["promotion_eligible"])
            self.assertIn("missing_authoritative_population_manifest", r7["invalid_reasons"])
            rc7, c7 = _cli("--binding", b_pin_p, "--observations", o_orig_p)
            self.assertEqual(rc7, 4)
            self.assertEqual(c7["verdict_status"], "invalid_evidence")
            self.assertFalse(c7["qualifying"])
            self.assertFalse(c7["promotion_eligible"])

            # 7b. Legacy expected_case_ids on unpinned development binding still CANNOT qualify
            r7_legacy = evaluate_specialization_observations(
                target_binding=unpinned_binding, observations=orig_obs,
                dataset_class="development",
                expected_case_ids=[c["case_id"] for c in pop_cases],
            )
            self.assertFalse(r7_legacy["qualifying"])
            self.assertFalse(r7_legacy["promotion_eligible"])

            # 8. External-pin workflow when binding has NO digest pin -> preserved
            rc8_ok, c8_ok = _cli("--binding", b_unpin_p, "--observations", o_orig_p, "--population-manifest", m_orig_p, "--expected-population-digest", orig_digest)
            self.assertEqual(rc8_ok, 0)
            self.assertEqual(c8_ok["verdict_status"], "pass")
            self.assertTrue(c8_ok["qualifying"])
            rc8_bad, c8_bad = _cli("--binding", b_unpin_p, "--observations", o_orig_p, "--population-manifest", m_orig_p, "--expected-population-digest", repl_digest)
            self.assertEqual(rc8_bad, 4)
            self.assertEqual(c8_bad["verdict_status"], "invalid_evidence")

            # 9. Conflicting pin cannot be silently downgraded to exploratory mode
            rc9, c9 = _cli("--binding", b_pin_p, "--observations", o_trunc_p, "--population-manifest", m_repl_p, "--expected-population-digest", repl_digest, "--exploratory-unqualified")
            self.assertEqual(rc9, 4)
            self.assertEqual(c9["verdict_status"], "invalid_evidence")
            self.assertFalse(c9["qualifying"])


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

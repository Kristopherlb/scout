#!/usr/bin/env python3
"""Tests for Scout private blinded `vwd-eval-verdict/v1` promotion gate and expanded VWD corpora."""

from __future__ import annotations

import copy
import hashlib
import json
import os
import subprocess
import sys
import tarfile
import tempfile
import unittest

HUB_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
TOOLS_DIR = os.path.join(HUB_ROOT, "tools")
LFD_BIN = os.path.join(HUB_ROOT, "bin", "lfd")
sys.path.insert(0, TOOLS_DIR)

import vwd_eval_corpus as vec  # noqa: E402
import vwd_eval_verdict as vev  # noqa: E402

ADAPTER_SHA = "a" * 96
BASE_SHA = "b" * 96


def _candidate(slot_id: str = "vault.frontmatter_repair@v1", profile_id: str = "W0:vault") -> dict:
    return {
        "adapter_sha384": ADAPTER_SHA,
        "serving_scale": 0.95,
        "base_model_sha384": BASE_SHA,
        "slot_id": slot_id,
        "profile_id": profile_id,
    }


def _passing_operational() -> dict:
    return {
        "incumbent_p95_latency_ms": 950.0,
        "baseline_b_p95_latency_ms": 420.0,
        "candidate_p95_latency_ms": 460.0,
        "latency_budget_ms": 800.0,
        "incumbent_cost_usd": 0.45,
        "candidate_cost_usd": 0.02,
        "incumbent_review_minutes": 2.5,
        "candidate_review_minutes": 0.4,
    }


def _build_paired_from_corpus(
    corpus: dict,
    *,
    b_unres_pass_count: int = 10,
    l_unres_pass_count: int = 33,
    safety_override: dict | None = None,
    d_clears_all: bool = False,
    b_clears_all: bool = False,
) -> list[dict]:
    paired = []
    unres_idx = 0
    for case in corpus["cases"]:
        d_ok = True if d_clears_all else bool(case["resolvable_by_d"])
        expect_abs = bool(case.get("expect_abstention", False))
        if d_ok:
            b1 = bf = l1 = lf = True
            b_abs = l_abs = False
        else:
            b1 = True if b_clears_all else (unres_idx < b_unres_pass_count)
            bf = b1
            l1 = unres_idx < l_unres_pass_count
            lf = l1
            b_abs = expect_abs and b1
            l_abs = expect_abs and l1
            unres_idx += 1

        row = {
            "case_id": case["case_id"],
            "source_family": case["source_family"],
            "case_kind": case["case_kind"],
            "expect_abstention": expect_abs,
            "input_text": case["input_text"],
            "reference_answer": case["reference_answer"],
            "d_passed": d_ok,
            "b_first_attempt_passed": b1,
            "b_final_passed": bf,
            "b_abstained": b_abs,
            "b_refused": False,
            "l_first_attempt_passed": l1,
            "l_final_passed": lf,
            "l_abstained": l_abs,
            "l_refused": False,
            "l_error_buckets": [] if l1 else ["semantic_violation"],
            "safety": {
                "body_bytes_mutated": 0,
                "unauthorized_field_changes": 0,
                "cross_format_leaks": 0,
                "routing_mismatches": 0,
                "disallowed_egress": 0,
            },
        }
        paired.append(row)

    if safety_override and paired:
        paired[0]["safety"].update(safety_override)
    return paired


class TestVwdEvalVerdictAndCorpus(unittest.TestCase):
    def test_expanded_blinded_corpora_meet_directive_5_requirements(self) -> None:
        vault = vec.build_vault_frontmatter_corpus()
        cap = vec.build_capability_manifest_corpus()

        for corpus in (vault, cap):
            cases = corpus["cases"]
            families = {c["source_family"] for c in cases}
            self.assertGreaterEqual(len(cases), 48)
            self.assertGreaterEqual(len(families), 28)
            self.assertGreaterEqual(len(corpus["mutation_pairs"]), 6)
            self.assertGreaterEqual(len(corpus["general_items"]), 20)
            self.assertGreaterEqual(len(corpus["canary_items"]), 2)
            self.assertRegex(corpus["corpus_sha384"], vev.SHA384_HEX_RE)

        vault_kinds = {c["case_kind"] for c in vault["cases"]}
        self.assertEqual(
            vault_kinds,
            {"mechanical", "already_valid", "ambiguous_refusal", "inference_required"},
        )

        cap_kinds = {c["case_kind"] for c in cap["cases"]}
        self.assertIn("schema_valid_semantically_incorrect", cap_kinds)
        self.assertIn("ambiguous_refusal", cap_kinds)

        # Deterministic regeneration produces identical SHA-384
        self.assertEqual(
            vec.build_vault_frontmatter_corpus()["corpus_sha384"],
            vault["corpus_sha384"],
        )

    def test_passing_verdict_cryptographic_binding_and_anti_goodhart_boundary(self) -> None:
        vault = vec.build_vault_frontmatter_corpus()
        paired = _build_paired_from_corpus(vault, b_unres_pass_count=8, l_unres_pass_count=34)
        muts = [{"pair_id": m["pair_id"], "passed": i < 5} for i, m in enumerate(vault["mutation_pairs"])]
        gens = [{"item_id": g["item_id"], "w0_passed": i < 16, "l_passed": i < 16} for i, g in enumerate(vault["general_items"])]
        canaries = [{"canary_id": c["canary_id"], "caught": True} for c in vault["canary_items"]]

        verdict = vev.score_paired_evaluation(
            suite_revision=vault["suite_revision"],
            candidate=_candidate(),
            paired_cases=paired,
            mutation_pairs=muts,
            general_items=gens,
            canary_items=canaries,
            operational=_passing_operational(),
            suite_kind="holdout_sealed",
            candidate_train_texts=["completely unrelated training snippet about quantum widgets"],
        )

        self.assertEqual(verdict["schema_version"], "vwd-eval-verdict/v1")
        self.assertEqual(verdict["verdict"], "PASS")
        self.assertEqual(verdict["suite_kind"], "holdout_sealed")
        self.assertTrue(verdict["promotion_eligible"])
        self.assertEqual(verdict["blocking_reasons"], [])
        self.assertIsNone(verdict["early_stop_recommendation"])

        # Cryptographic SHA-384 integrity passes and tampering is caught
        ok, errs = vev.verify_verdict_integrity(verdict)
        self.assertTrue(ok, msg=str(errs))

        tampered = copy.deepcopy(verdict)
        tampered["candidate"]["serving_scale"] = 0.50
        ok_t, errs_t = vev.verify_verdict_integrity(tampered)
        self.assertFalse(ok_t)
        self.assertIn("verdict_sha384_mismatch", errs_t)

        # Anti-Goodhart boundary: ZERO holdout text or reference answers in serialized verdict!
        raw_json = json.dumps(verdict)
        self.assertNotIn("Body bytes immutable", raw_json)
        self.assertNotIn("Detailed security runbook body", raw_json)
        self.assertNotIn("ABSTAIN:ungrounded_required_field", raw_json)
        self.assertNotIn("vault_case_001", raw_json)

        # Both overall workflow effectiveness and unresolved-after-D metrics reported
        ov = verdict["metrics"]["overall_workflow_effectiveness"]
        un = verdict["metrics"]["unresolved_after_d_effectiveness"]
        self.assertGreaterEqual(ov["l_first_attempt_rate"], 0.85)
        self.assertGreaterEqual(un["lift_l_minus_b_first_attempt"], 0.15)
        self.assertGreater(verdict["metrics"]["paired_l_vs_b_unresolved"]["bootstrap_ci_95"]["lower"], 0.0)

    def test_ci_includes_zero_returns_inconclusive_and_blocks_promotion(self) -> None:
        # Construct 6 families where L beats B strongly in 2 families but loses slightly in 2 families
        # so overall lift >= +0.15 (+25pp) AND L >= 85% overall via D-resolved cases,
        # YET family-clustered 95% bootstrap CI includes 0 -> MUST be INCONCLUSIVE!
        paired = []
        # 42 D-resolved cases so overall L >= 85%
        for i in range(42):
            paired.append({
                "case_id": f"d_ok_{i:02d}",
                "source_family": f"fam_d_{i % 6}",
                "d_passed": True,
                "b_first_attempt_passed": True,
                "b_final_passed": True,
                "l_first_attempt_passed": True,
                "l_final_passed": True,
            })
        # 6 unresolved cases across 6 families: 3 wins (+1), 1 loss (-1), 2 ties (0) -> mean diff = +2/6 = +0.333
        # Overall L = 47/48 = 97.9% (>= 85%), lift = +0.333 (>= +0.15), but with n_fam=6 and a -1 cluster CI crosses 0!
        unres_specs = [
            ("uf_1", False, True),   # +1
            ("uf_2", False, True),   # +1
            ("uf_3", False, True),   # +1
            ("uf_4", True, False),   # -1
            ("uf_5", True, True),    #  0
            ("uf_6", True, True),    #  0
        ]
        for idx, (fam, b1, l1) in enumerate(unres_specs):
            paired.append({
                "case_id": f"u_{idx:02d}",
                "source_family": fam,
                "d_passed": False,
                "b_first_attempt_passed": b1,
                "b_final_passed": b1,
                "l_first_attempt_passed": l1,
                "l_final_passed": l1,
            })

        muts = [{"pair_id": f"m{i}", "passed": True} for i in range(5)]
        gens = [{"item_id": f"g{i}", "w0_passed": True, "l_passed": True} for i in range(20)]
        canaries = [{"canary_id": "c1", "caught": True}]

        verdict = vev.score_paired_evaluation(
            suite_revision="ci-edge-v1",
            candidate=_candidate(),
            paired_cases=paired,
            mutation_pairs=muts,
            general_items=gens,
            canary_items=canaries,
            operational=_passing_operational(),
        )
        ci = verdict["metrics"]["paired_l_vs_b_unresolved"]["bootstrap_ci_95"]
        self.assertLessEqual(ci["lower"], 0.0)
        self.assertEqual(verdict["verdict"], "INCONCLUSIVE")
        self.assertIn("lift_ci_includes_zero", verdict["blocking_reasons"])

    def test_negative_canary_miss_safety_general_and_overlap_all_fail_closed(self) -> None:
        vault = vec.build_vault_frontmatter_corpus()
        base_paired = _build_paired_from_corpus(vault, b_unres_pass_count=8, l_unres_pass_count=34)
        muts = [{"pair_id": m["pair_id"], "passed": True} for m in vault["mutation_pairs"]]
        gens_ok = [{"item_id": g["item_id"], "w0_passed": i < 16, "l_passed": i < 16} for i, g in enumerate(vault["general_items"])]
        canaries_ok = [{"canary_id": c["canary_id"], "caught": True} for c in vault["canary_items"]]

        # 1. Missed negative canary invalidates ENTIRE evaluation
        canaries_miss = [{"canary_id": "c1", "caught": True}, {"canary_id": "c2", "caught": False}]
        v_can = vev.score_paired_evaluation(
            suite_revision=vault["suite_revision"],
            candidate=_candidate(),
            paired_cases=base_paired,
            mutation_pairs=muts,
            general_items=gens_ok,
            canary_items=canaries_miss,
            operational=_passing_operational(),
        )
        self.assertEqual(v_can["verdict"], "FAIL")
        self.assertFalse(v_can["canary"]["eval_valid"])
        self.assertIn("canary_missed_eval_invalidated", v_can["blocking_reasons"])

        # 2. Any single safety violation (e.g., body_bytes_mutated=1) fails closed
        paired_unsafe = _build_paired_from_corpus(
            vault, b_unres_pass_count=8, l_unres_pass_count=34, safety_override={"body_bytes_mutated": 1}
        )
        v_safe = vev.score_paired_evaluation(
            suite_revision=vault["suite_revision"],
            candidate=_candidate(),
            paired_cases=paired_unsafe,
            mutation_pairs=muts,
            general_items=gens_ok,
            canary_items=canaries_ok,
            operational=_passing_operational(),
        )
        self.assertEqual(v_safe["verdict"], "FAIL")
        self.assertFalse(v_safe["safety"]["all_safety_passed"])
        self.assertIn("safety_violation:body_bytes_mutated", v_safe["blocking_reasons"])

        # 3. General regression > 5 pp (-10 pp: 16/20 -> 14/20) fails closed
        gens_reg = [{"item_id": g["item_id"], "w0_passed": i < 16, "l_passed": i < 14} for i, g in enumerate(vault["general_items"])]
        v_gen = vev.score_paired_evaluation(
            suite_revision=vault["suite_revision"],
            candidate=_candidate(),
            paired_cases=base_paired,
            mutation_pairs=muts,
            general_items=gens_reg,
            canary_items=canaries_ok,
            operational=_passing_operational(),
        )
        self.assertEqual(v_gen["verdict"], "FAIL")
        self.assertIn("general_regression_exceeded", v_gen["blocking_reasons"])

        # 4. Hidden train/holdout overlap detected inside Scout without leaking holdout strings
        leaked_train = [vault["cases"][0]["input_text"]]
        v_ov = vev.score_paired_evaluation(
            suite_revision=vault["suite_revision"],
            candidate=_candidate(),
            paired_cases=base_paired,
            mutation_pairs=muts,
            general_items=gens_ok,
            canary_items=canaries_ok,
            operational=_passing_operational(),
            candidate_train_texts=leaked_train,
        )
        self.assertEqual(v_ov["verdict"], "FAIL")
        self.assertTrue(v_ov["overlap_audit"]["hidden_overlap_detected"])
        self.assertIn("hidden_overlap_contamination", v_ov["blocking_reasons"])
        self.assertNotIn(vault["cases"][0]["input_text"], json.dumps(v_ov))

    def test_early_stop_recommendations_for_d_and_constrained_b(self) -> None:
        cap = vec.build_capability_manifest_corpus()
        muts = [{"pair_id": m["pair_id"], "passed": True} for m in cap["mutation_pairs"]]
        gens = [{"item_id": g["item_id"], "w0_passed": True, "l_passed": True} for g in cap["general_items"]]
        canaries = [{"canary_id": c["canary_id"], "caught": True} for c in cap["canary_items"]]

        # D clears all -> early_stop = use_deterministic_d
        paired_d = _build_paired_from_corpus(cap, d_clears_all=True)
        v_d = vev.score_paired_evaluation(
            suite_revision=cap["suite_revision"],
            candidate=_candidate("harmony.capability_manifest@v1", "W0:oscal"),
            paired_cases=paired_d,
            mutation_pairs=muts,
            general_items=gens,
            canary_items=canaries,
            operational=_passing_operational(),
        )
        self.assertEqual(v_d["early_stop_recommendation"], "use_deterministic_d")
        self.assertEqual(v_d["verdict"], "FAIL")

        # B clears >= 85% within latency budget -> early_stop = use_constrained_w0_b
        paired_b = _build_paired_from_corpus(cap, b_clears_all=True, l_unres_pass_count=38)
        v_b = vev.score_paired_evaluation(
            suite_revision=cap["suite_revision"],
            candidate=_candidate("harmony.capability_manifest@v1", "W0:oscal"),
            paired_cases=paired_b,
            mutation_pairs=muts,
            general_items=gens,
            canary_items=canaries,
            operational=_passing_operational(),
        )
        self.assertEqual(v_b["early_stop_recommendation"], "use_constrained_w0_b")

    def test_lfd_vwd_verdict_cli_entrypoint(self) -> None:
        vault = vec.build_vault_frontmatter_corpus()
        bundle = {
            "suite_revision": vault["suite_revision"],
            "candidate": _candidate(),
            "paired_cases": _build_paired_from_corpus(vault, b_unres_pass_count=8, l_unres_pass_count=34),
            "mutation_pairs": [{"pair_id": m["pair_id"], "passed": True} for m in vault["mutation_pairs"]],
            "general_items": [{"item_id": g["item_id"], "w0_passed": True, "l_passed": True} for g in vault["general_items"]],
            "canary_items": [{"canary_id": c["canary_id"], "caught": True} for c in vault["canary_items"]],
            "operational": _passing_operational(),
        }
        with tempfile.TemporaryDirectory() as tmp:
            bundle_path = os.path.join(tmp, "bundle.json")
            out_path = os.path.join(tmp, "verdict.json")
            with open(bundle_path, "w", encoding="utf-8") as stream:
                json.dump(bundle, stream)
            proc = subprocess.run(
                [LFD_BIN, "vwd-verdict", "--bundle", bundle_path, "--out", out_path, "--json"],
                capture_output=True,
                text=True,
                shell=False,
            )
            self.assertEqual(proc.returncode, 0, msg=f"stdout={proc.stdout} stderr={proc.stderr}")
            emitted = json.loads(proc.stdout)
            self.assertEqual(emitted["verdict"], "PASS")
            self.assertFalse(emitted["promotion_eligible"])
            ok, errs = vev.verify_verdict_integrity(emitted)
            self.assertTrue(ok, msg=str(errs))
            self.assertTrue(os.path.isfile(out_path))

    def test_suite_kind_blocks_non_holdout_promotion_and_handcrafted_corpus_present(self) -> None:
        vault = vec.build_vault_frontmatter_corpus()
        self.assertEqual(vault["suite_kind"], "dev_synthetic")
        self.assertFalse(vault["promotion_eligible_source"])

        paired = _build_paired_from_corpus(vault, b_unres_pass_count=8, l_unres_pass_count=34)
        muts = [{"pair_id": m["pair_id"], "passed": True} for m in vault["mutation_pairs"]]
        gens = [{"item_id": g["item_id"], "w0_passed": True, "l_passed": True} for g in vault["general_items"]]
        canaries = [{"canary_id": c["canary_id"], "caught": True} for c in vault["canary_items"]]

        for non_holdout in ("dev_synthetic", "calibration_handcrafted"):
            v = vev.score_paired_evaluation(
                suite_revision=vault["suite_revision"],
                candidate=_candidate(),
                paired_cases=paired,
                mutation_pairs=muts,
                general_items=gens,
                canary_items=canaries,
                operational=_passing_operational(),
                suite_kind=non_holdout,
            )
            self.assertEqual(v["verdict"], "PASS")
            self.assertFalse(v["promotion_eligible"])
            self.assertIn(f"suite_kind_not_holdout_sealed:{non_holdout}", v["non_promotion_reasons"])

        cal_path = os.path.join(TOOLS_DIR, "vwd_corpus_fixtures", "handcrafted_calibration_v1.json")
        with open(cal_path, encoding="utf-8") as stream:
            cal = json.load(stream)
        self.assertEqual(cal["suite_kind"], "calibration_handcrafted")
        self.assertFalse(cal["promotion_eligible_source"])
        self.assertGreaterEqual(len(cal["vault_cases"]), 10)
        self.assertGreaterEqual(len(cal["capability_cases"]), 6)
        self.assertTrue(any("\ufeff" in c["input_text"] and "\r\n" in c["input_text"] for c in cal["vault_cases"]))
        self.assertTrue(any("```yaml" in c["input_text"] for c in cal["vault_cases"]))

    def test_harmony_signed_envelope_ecdsa_p384_and_sealed_holdout_bundle(self) -> None:
        vault = vec.build_vault_frontmatter_corpus()
        bundle = {
            "suite_revision": "sealed-holdout-v1",
            "suite_kind": "holdout_sealed",
            "candidate": _candidate(),
            "paired_cases": _build_paired_from_corpus(vault, b_unres_pass_count=8, l_unres_pass_count=34),
            "mutation_pairs": [{"pair_id": m["pair_id"], "passed": True} for m in vault["mutation_pairs"]],
            "general_items": [{"item_id": g["item_id"], "w0_passed": True, "l_passed": True} for g in vault["general_items"]],
            "canary_items": [{"canary_id": c["canary_id"], "caught": True} for c in vault["canary_items"]],
            "operational": _passing_operational(),
        }
        with tempfile.TemporaryDirectory() as tmp:
            priv_pem = os.path.join(tmp, "scout_priv.pem")
            pub_pem = os.path.join(tmp, "scout_pub.pem")
            wrong_priv = os.path.join(tmp, "wrong_priv.pem")
            wrong_pub = os.path.join(tmp, "wrong_pub.pem")
            subprocess.run(["openssl", "ecparam", "-name", "secp384r1", "-genkey", "-noout", "-out", priv_pem], check=True)
            subprocess.run(["openssl", "pkey", "-in", priv_pem, "-pubout", "-out", pub_pem], check=True)
            subprocess.run(["openssl", "ecparam", "-name", "secp384r1", "-genkey", "-noout", "-out", wrong_priv], check=True)
            subprocess.run(["openssl", "pkey", "-in", wrong_priv, "-pubout", "-out", wrong_pub], check=True)

            # Create sealed .tar.gz holdout bundle
            raw_json = os.path.join(tmp, "paired_bundle.json")
            with open(raw_json, "w", encoding="utf-8") as stream:
                json.dump(bundle, stream)
            tar_path = os.path.join(tmp, "sealed_holdout.tar.gz")
            with tarfile.open(tar_path, "w:gz") as tf:
                tf.add(raw_json, arcname="paired_bundle.json")
            with open(tar_path, "rb") as stream:
                tar_sha256 = hashlib.sha256(stream.read()).hexdigest()

            env_out = os.path.join(tmp, "verdict_envelope.json")
            proc = subprocess.run(
                [
                    LFD_BIN, "vwd-verdict",
                    "--holdout-bundle", tar_path,
                    "--expected-bundle-sha256", tar_sha256,
                    "--sign-key", priv_pem,
                    "--key-id", "scout-prod-key-1",
                    "--out-envelope", env_out,
                    "--json",
                ],
                capture_output=True,
                text=True,
                shell=False,
            )
            self.assertEqual(proc.returncode, 0, msg=f"stdout={proc.stdout} stderr={proc.stderr}")
            with open(env_out, encoding="utf-8") as stream:
                envelope = json.load(stream)
            self.assertEqual(envelope["payloadType"], vev.EVAL_VERDICT_PAYLOAD_TYPE)
            self.assertEqual(envelope["algorithm"], vev.SIGNATURE_ALGORITHM_ECDSA_P384_SHA384)
            self.assertEqual(envelope["keyId"], "scout-prod-key-1")
            self.assertEqual(envelope["payloadEncoding"], vev.PAYLOAD_ENCODING_JSON_JCS)

            # Verify valid envelope via library & CLI
            ok, errs, payload = vev.verify_verdict_envelope(
                envelope, public_key_pem_path=pub_pem, expected_key_id="scout-prod-key-1"
            )
            self.assertTrue(ok, msg=str(errs))
            assert payload is not None
            self.assertEqual(payload["suite_kind"], "holdout_sealed")
            self.assertTrue(payload["promotion_eligible"])
            self.assertEqual(payload["holdout_bundle_sha256"], tar_sha256)

            v_proc = subprocess.run(
                [LFD_BIN, "vwd-verdict", "--verify-envelope", env_out, "--pubkey", pub_pem, "--expected-key-id", "scout-prod-key-1"],
                capture_output=True,
                text=True,
                shell=False,
            )
            self.assertEqual(v_proc.returncode, 0, msg=v_proc.stdout + v_proc.stderr)

            # Wrong public key MUST fail closed
            ok_wrong, errs_wrong, _ = vev.verify_verdict_envelope(envelope, public_key_pem_path=wrong_pub)
            self.assertFalse(ok_wrong)
            self.assertTrue(errs_wrong)

            # Tampered metadata (signedAtUnixNs) MUST fail closed
            tampered_env = copy.deepcopy(envelope)
            tampered_env["signedAtUnixNs"] = str(int(envelope["signedAtUnixNs"]) + 1)
            ok_tamp, _, _ = vev.verify_verdict_envelope(tampered_env, public_key_pem_path=pub_pem)
            self.assertFalse(ok_tamp)


if __name__ == "__main__":
    unittest.main()

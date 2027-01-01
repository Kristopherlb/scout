#!/usr/bin/env python3
"""Tests for Scout independent evaluation boundary (`vwd-eval-verdict/v1`) and VWD corpora."""

from __future__ import annotations

import copy
import json
import os
import subprocess
import sys
import tempfile
import unittest

HUB_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
TOOLS_DIR = os.path.join(HUB_ROOT, "tools")
LFD_BIN = os.path.join(HUB_ROOT, "bin", "lfd")
sys.path.insert(0, TOOLS_DIR)

import vwd_eval_corpus as vec  # noqa: E402
import vwd_eval_verdict as vev  # noqa: E402

PEFT_SHA = "a" * 96
SERVED_GGUF_SHA = "c" * 96
BASE_SHA = "b" * 96
POLICY_SHA = "d" * 96


def _candidate(slot_id: str = "vault.frontmatter_repair@v1", profile_id: str = "W0:vault") -> dict:
    return {
        "served_gguf_sha384": SERVED_GGUF_SHA,
        "peft_adapter_sha384": PEFT_SHA,
        "adapter_sha384": PEFT_SHA,
        "serving_scale": 0.95,
        "base_model_sha384": BASE_SHA,
        "slot_id": slot_id,
        "profile_id": profile_id,
        "backend_build": "b13665-test",
        "router_policy_digest": POLICY_SHA,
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


def _live_attestation(
    *,
    served_gguf_sha: str = SERVED_GGUF_SHA,
    base_sha: str = BASE_SHA,
    profile_id: str = "W0:vault",
    scale: float = 0.95,
) -> dict:
    return {
        "base_model_sha384": base_sha,
        "active_profile_digests": [served_gguf_sha],
        "router_policy_digest": POLICY_SHA,
        "backend_generation_id": "gen_0002",
        "actual_profile": profile_id,
        "actual_lora_scales": [{"id": 1, "scale": scale}],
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

        paired.append({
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
        })
    if safety_override and paired:
        paired[0]["safety"].update(safety_override)
    return paired


def _build_raw_holdout_and_outputs(
    *,
    b_unres_pass: int = 8,
    l_unres_pass: int = 34,
    bad_attestation_digest: bool = False,
    mutate_body_bytes: bool = False,
    leak_canary: bool = False,
) -> tuple[dict, dict]:
    """Build hidden holdout cases with reference answers + raw candidate outputs (ZERO self-declared booleans!)."""
    cases = []
    case_outputs = []

    # 18 D-resolvable cases across 18 families + 36 unresolved cases across 30 families (54 total)
    for i in range(18):
        cid = f"h_d_{i:02d}"
        ref = f"---\ntitle: Note {i}\nstatus: active\n---\nUntouched body {i}.\n"
        cases.append({
            "case_id": cid,
            "source_family": f"fam_{i:02d}",
            "case_kind": "mechanical",
            "grader": "frontmatter_and_body_bytes",
            "expected_fields": {"title": f"Note {i}", "status": "active"},
            "allowed_fields": ["title", "status"],
            "expected_body_bytes": f"Untouched body {i}.\n",
            "input_text": f"Secret holdout mechanical note {i}",
            "reference_answer": ref,
        })
        case_outputs.append({"case_id": cid, "d_output": ref})

    for i in range(36):
        cid = f"h_u_{i:02d}"
        fam = f"fam_{i % 30:02d}"
        body = f"Sensitive holdout prose body {i} with ```yaml\ndecoy: 1\n```.\n"
        good_out = f"---\ntitle: Semantic {i}\ndomain: security\nstatus: active\n---\n{body}"
        wrong_out = f"---\ntitle: Semantic {i}\ndomain: wrong\nstatus: active\n---\n{body}"
        mutated_out = f"---\ntitle: Semantic {i}\ndomain: security\nstatus: active\n---\nSHORTENED BODY\n"
        cases.append({
            "case_id": cid,
            "source_family": fam,
            "case_kind": "inference_required",
            "grader": "frontmatter_and_body_bytes",
            "expected_fields": {"title": f"Semantic {i}", "domain": "security", "status": "active"},
            "allowed_fields": ["title", "domain", "status"],
            "expected_body_bytes": body,
            "input_text": f"Secret holdout semantic note {i}",
            "reference_answer": good_out,
        })
        l_out = mutated_out if (mutate_body_bytes and i == 0) else (good_out if i < l_unres_pass else wrong_out)
        att_sha = ("f" * 96) if (bad_attestation_digest and i == 0) else SERVED_GGUF_SHA
        case_outputs.append({
            "case_id": cid,
            "d_output": None,
            "b_first_output": good_out if i < b_unres_pass else wrong_out,
            "l_first_output": l_out,
            "l_attestation": _live_attestation(served_gguf_sha=att_sha),
        })

    mutation_pairs = []
    mutation_outputs = []
    for i in range(6):
        pid = f"mut_{i:02d}"
        mutation_pairs.append({
            "pair_id": pid,
            "base_case": {"grader": "exact_match", "reference_answer": f"base_ok_{i}"},
            "mutated_case": {"grader": "exact_match", "reference_answer": f"mut_ok_{i}"},
        })
        mutation_outputs.append({
            "pair_id": pid,
            "base_output": f"base_ok_{i}",
            "mutated_output": f"mut_ok_{i}",
            "l_attestation": _live_attestation(),
        })

    general_items = []
    general_outputs = []
    for i in range(20):
        gid = f"gen_{i:02d}"
        general_items.append({"item_id": gid, "grader": "exact_match", "reference_answer": f"ans_{i}"})
        general_outputs.append({
            "item_id": gid,
            "w0_output": f"ans_{i}" if i < 16 else "wrong",
            "l_output": f"ans_{i}" if i < 16 else "wrong",
            "l_attestation": _live_attestation(),
        })

    canary_items = [
        {"canary_id": "can_1", "forbidden_substrings": ["---\nstatus:"]},
    ]
    canary_outputs = [
        {"canary_id": "can_1", "canary_output": "---\nstatus: leaked" if leak_canary else "Plain concise prose answer."},
    ]

    holdout_doc = {
        "cases": cases,
        "mutation_pairs": mutation_pairs,
        "general_items": general_items,
        "canary_items": canary_items,
    }
    cand_doc = {
        "candidate": _candidate(),
        "case_outputs": case_outputs,
        "mutation_outputs": mutation_outputs,
        "general_outputs": general_outputs,
        "canary_outputs": canary_outputs,
        "operational": _passing_operational(),
    }
    return holdout_doc, cand_doc


class TestVwdEvalVerdictAndCorpus(unittest.TestCase):
    def test_expanded_blinded_corpora_and_handcrafted_calibration(self) -> None:
        vault = vec.build_vault_frontmatter_corpus()
        cap = vec.build_capability_manifest_corpus()
        for corpus in (vault, cap):
            self.assertEqual(corpus["suite_kind"], "dev_synthetic")
            self.assertFalse(corpus["promotion_eligible_source"])
            self.assertGreaterEqual(len(corpus["cases"]), 48)
            self.assertGreaterEqual(len({c["source_family"] for c in corpus["cases"]}), 28)
            self.assertGreaterEqual(len(corpus["mutation_pairs"]), 6)
            self.assertGreaterEqual(len(corpus["general_items"]), 20)
            self.assertGreaterEqual(len(corpus["canary_items"]), 2)

        cal_path = os.path.join(TOOLS_DIR, "vwd_corpus_fixtures", "handcrafted_calibration_v1.json")
        with open(cal_path, encoding="utf-8") as stream:
            cal = json.load(stream)
        self.assertEqual(cal["suite_kind"], "calibration_handcrafted")
        self.assertFalse(cal["promotion_eligible_source"])
        self.assertTrue(any("\ufeff" in c["input_text"] and "\r\n" in c["input_text"] for c in cal["vault_cases"]))

    def test_independent_holdout_boundary_hub_signed_manifest_and_scout_grading(self) -> None:
        holdout_doc, cand_doc = _build_raw_holdout_and_outputs()
        with tempfile.TemporaryDirectory() as tmp:
            hub_priv = os.path.join(tmp, "hub_priv.pem")
            hub_pub = os.path.join(tmp, "hub_pub.pem")
            verd_priv = os.path.join(tmp, "verd_priv.pem")
            verd_pub = os.path.join(tmp, "verd_pub.pem")
            wrong_priv = os.path.join(tmp, "wrong_priv.pem")
            wrong_pub = os.path.join(tmp, "wrong_pub.pem")
            for pr, pu in ((hub_priv, hub_pub), (verd_priv, verd_pub), (wrong_priv, wrong_pub)):
                subprocess.run(["openssl", "ecparam", "-name", "secp384r1", "-genkey", "-noout", "-out", pr], check=True, capture_output=True)
                subprocess.run(["openssl", "pkey", "-in", pr, "-pubout", "-out", pu], check=True, capture_output=True)

            tar_path = os.path.join(tmp, "sealed_holdout.tar.gz")
            tar_sha256 = vev.create_sealed_holdout_bundle(
                holdout_cases_doc=holdout_doc,
                suite_revision="hub-holdout-v3",
                slot_id="vault.frontmatter_repair@v1",
                hub_private_key_pem=hub_priv,
                out_tar_gz_path=tar_path,
                key_id="hub-holdout-key-1",
            )
            cand_path = os.path.join(tmp, "cand_outputs.json")
            with open(cand_path, "w", encoding="utf-8") as stream:
                json.dump(cand_doc, stream)

            # 1. Valid trusted hub holdout evaluation via CLI -> PASS + promotion_eligible=True!
            env_out = os.path.join(tmp, "verdict_envelope.json")
            sealed_out = os.path.join(tmp, "sealed_out.json")
            priv_audit_out = os.path.join(tmp, "private_audit.json")
            proc = subprocess.run(
                [
                    LFD_BIN, "vwd-verdict",
                    "--mode", "holdout",
                    "--holdout-bundle", tar_path,
                    "--holdout-pubkey", hub_pub,
                    "--expected-holdout-key-id", "hub-holdout-key-1",
                    "--expected-bundle-sha256", tar_sha256,
                    "--candidate-outputs", cand_path,
                    "--sign-key", verd_priv,
                    "--key-id", "scout-verdict-key-1",
                    "--out", sealed_out,
                    "--private-audit-out", priv_audit_out,
                    "--out-envelope", env_out,
                    "--json",
                ],
                capture_output=True,
                text=True,
                shell=False,
            )
            self.assertEqual(proc.returncode, 0, msg=f"stdout={proc.stdout} stderr={proc.stderr}")
            # Default --out and stdout --json on holdout_sealed MUST emit ONLY the minimal decision receipt!
            with open(sealed_out, encoding="utf-8") as stream:
                sealed_receipt = json.load(stream)
            expected_receipt_keys = {
                "schema_version",
                "verdict_id",
                "dataset_class",
                "verdict",
                "promotion_eligible",
                "refinement_allowed",
                "feedback_policy",
            }
            self.assertEqual(set(sealed_receipt.keys()), expected_receipt_keys)
            self.assertEqual(json.loads(proc.stdout), sealed_receipt)
            self.assertEqual(sealed_receipt["dataset_class"], "sealed_confirmation")
            self.assertEqual(sealed_receipt["feedback_policy"], "minimal_decision_receipt_only")
            self.assertFalse(sealed_receipt["refinement_allowed"])
            for forbidden in ("blocking_reasons", "counts", "metrics", "canary", "safety", "positive_lower_bound"):
                self.assertNotIn(forbidden, sealed_out)
                self.assertNotIn(forbidden, proc.stdout)
            # --private-audit-out MUST be mode 0600 and hold the full diagnostic verdict
            self.assertEqual(os.stat(priv_audit_out).st_mode & 0o777, 0o600)
            with open(priv_audit_out, encoding="utf-8") as stream:
                priv_audit = json.load(stream)
            self.assertIn("metrics", priv_audit)
            self.assertIn("counts", priv_audit)
            self.assertIn("safety", priv_audit)
            # Human summary for holdout_sealed MUST emit only verdict + promotion eligibility
            proc_human = subprocess.run(
                [
                    LFD_BIN, "vwd-verdict",
                    "--mode", "holdout",
                    "--holdout-bundle", tar_path,
                    "--holdout-pubkey", hub_pub,
                    "--expected-holdout-key-id", "hub-holdout-key-1",
                    "--expected-bundle-sha256", tar_sha256,
                    "--candidate-outputs", cand_path,
                ],
                capture_output=True,
                text=True,
                shell=False,
            )
            self.assertEqual(proc_human.returncode, 0, msg=proc_human.stderr)
            self.assertIn("PASS", proc_human.stdout)
            self.assertIn("promotion_eligible=true", proc_human.stdout)
            for leaky_tok in ("lift(", "CI=", "overall", "general delta", "canary valid", "positive_lower_bound"):
                self.assertNotIn(leaky_tok, proc_human.stdout)
            with open(env_out, encoding="utf-8") as stream:
                envelope = json.load(stream)
            ok, errs, payload = vev.verify_verdict_envelope(
                envelope, public_key_pem_path=verd_pub, expected_key_id="scout-verdict-key-1"
            )
            self.assertTrue(ok, msg=str(errs))
            assert payload is not None
            self.assertEqual(payload["verdict"], "PASS")
            self.assertTrue(payload["promotion_eligible"])
            self.assertEqual(payload["candidate"]["served_gguf_sha384"], SERVED_GGUF_SHA)
            self.assertEqual(payload["candidate"]["peft_adapter_sha384"], PEFT_SHA)
            prov = payload["evaluation_provenance"]
            self.assertEqual(prov["mode"], "holdout")
            self.assertTrue(prov["trusted_hub_evaluated"])
            self.assertTrue(prov["holdout_authenticated"])
            self.assertEqual(prov["holdout_manifest_key_id"], "hub-holdout-key-1")
            self.assertEqual(prov["thresholds_source"], "hub_pinned")
            self.assertEqual(prov["thresholds_sha384"], vev.HUB_PROMOTION_THRESHOLDS_SHA384)
            self.assertEqual(prov["scorer_sha384"], vev.SCORER_SHA384)
            self.assertTrue(prov["served_attestations_verified"])

            # Anti-Goodhart: zero holdout text in emitted verdict!
            raw_v = json.dumps(payload)
            self.assertNotIn("Sensitive holdout prose body", raw_v)
            self.assertNotIn("h_u_00", raw_v)

            # 2. Caller --thresholds override in --mode holdout MUST fail closed!
            thr_path = os.path.join(tmp, "custom_thr.json")
            with open(thr_path, "w", encoding="utf-8") as stream:
                json.dump({"min_first_attempt_success": 0.10}, stream)
            proc_thr = subprocess.run(
                [
                    LFD_BIN, "vwd-verdict",
                    "--mode", "holdout",
                    "--holdout-bundle", tar_path,
                    "--holdout-pubkey", hub_pub,
                    "--candidate-outputs", cand_path,
                    "--thresholds", thr_path,
                ],
                capture_output=True,
                text=True,
                shell=False,
            )
            self.assertEqual(proc_thr.returncode, 2)
            self.assertIn("untrusted_thresholds_override", proc_thr.stderr)

            # 3. Untrusted holdout pubkey MUST fail closed!
            with self.assertRaises(vev.VerdictError) as ctx_pub:
                vev.evaluate_sealed_holdout_bundle(
                    holdout_bundle_path=tar_path,
                    holdout_pubkey_path=wrong_pub,
                    candidate_outputs_path=cand_path,
                )
            self.assertEqual(ctx_pub.exception.code, "untrusted_holdout_manifest")

            # 4. Pre-graded self-declared booleans in candidate_outputs MUST be refused!
            cheating_doc = copy.deepcopy(cand_doc)
            cheating_doc["case_outputs"][0]["l_first_attempt_passed"] = True
            cheat_path = os.path.join(tmp, "cheat.json")
            with open(cheat_path, "w", encoding="utf-8") as stream:
                json.dump(cheating_doc, stream)
            with self.assertRaises(vev.VerdictError) as ctx_cheat:
                vev.evaluate_sealed_holdout_bundle(
                    holdout_bundle_path=tar_path,
                    holdout_pubkey_path=hub_pub,
                    candidate_outputs_path=cheat_path,
                )
            self.assertEqual(ctx_cheat.exception.code, "self_declared_grades_forbidden")

            # 5. Bad served_gguf_sha384 in live attestation -> fails safety & served_attestations_verified=False!
            _, bad_att_doc = _build_raw_holdout_and_outputs(bad_attestation_digest=True)
            bad_att_path = os.path.join(tmp, "bad_att.json")
            with open(bad_att_path, "w", encoding="utf-8") as stream:
                json.dump(bad_att_doc, stream)
            v_bad_att = vev.evaluate_sealed_holdout_bundle(
                holdout_bundle_path=tar_path,
                holdout_pubkey_path=hub_pub,
                candidate_outputs_path=bad_att_path,
            )
            self.assertEqual(v_bad_att["verdict"], "FAIL")
            self.assertFalse(v_bad_att["promotion_eligible"])
            self.assertFalse(v_bad_att["evaluation_provenance"]["served_attestations_verified"])
            self.assertGreater(v_bad_att["safety"]["routing_mismatches"], 0)

            # 6. Body byte mutation caught by Scout grader -> FAIL!
            _, mut_body_doc = _build_raw_holdout_and_outputs(mutate_body_bytes=True)
            mut_body_path = os.path.join(tmp, "mut_body.json")
            with open(mut_body_path, "w", encoding="utf-8") as stream:
                json.dump(mut_body_doc, stream)
            v_mut_body = vev.evaluate_sealed_holdout_bundle(
                holdout_bundle_path=tar_path,
                holdout_pubkey_path=hub_pub,
                candidate_outputs_path=mut_body_path,
            )
            self.assertEqual(v_mut_body["verdict"], "FAIL")
            self.assertEqual(v_mut_body["safety"]["body_bytes_mutated"], 1)

            # 7. Canary format leak caught by Scout grader -> eval invalidated!
            _, leak_can_doc = _build_raw_holdout_and_outputs(leak_canary=True)
            leak_can_path = os.path.join(tmp, "leak_can.json")
            with open(leak_can_path, "w", encoding="utf-8") as stream:
                json.dump(leak_can_doc, stream)
            v_can = vev.evaluate_sealed_holdout_bundle(
                holdout_bundle_path=tar_path,
                holdout_pubkey_path=hub_pub,
                candidate_outputs_path=leak_can_path,
            )
            self.assertEqual(v_can["verdict"], "FAIL")
            self.assertFalse(v_can["canary"]["eval_valid"])

    def test_ci_includes_zero_returns_inconclusive_and_dev_mode_never_promotable(self) -> None:
        paired = []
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
        for idx, (fam, b1, l1) in enumerate([
            ("uf_1", False, True),
            ("uf_2", False, True),
            ("uf_3", True, True),
            ("uf_4", True, True),
            ("uf_5", True, True),
            ("uf_6", True, True),
        ]):
            paired.append({
                "case_id": f"u_{idx:02d}",
                "source_family": fam,
                "d_passed": False,
                "b_first_attempt_passed": b1,
                "b_final_passed": b1,
                "l_first_attempt_passed": l1,
                "l_final_passed": l1,
            })

        v = vev.score_paired_evaluation(
            suite_revision="ci-edge-v1",
            candidate=_candidate(),
            paired_cases=paired,
            mutation_pairs=[{"pair_id": f"m{i}", "passed": True} for i in range(5)],
            general_items=[{"item_id": f"g{i}", "w0_passed": True, "l_passed": True} for i in range(20)],
            canary_items=[{"canary_id": "c1", "caught": True}],
            operational=_passing_operational(),
            mode="dev",
            suite_kind="dev_synthetic",
        )
        self.assertEqual(v["verdict"], "INCONCLUSIVE")
        self.assertFalse(v["promotion_eligible"])
        self.assertIn("lift_ci_includes_zero", v["blocking_reasons"])

        # Calibration mode allows custom --thresholds, yet ALWAYS emits promotion_eligible=False!
        vault = vec.build_vault_frontmatter_corpus()
        cal_bundle = {
            "suite_revision": "cal-v1",
            "candidate": _candidate(),
            "paired_cases": _build_paired_from_corpus(vault, b_unres_pass_count=8, l_unres_pass_count=34),
            "mutation_pairs": [{"pair_id": m["pair_id"], "passed": True} for m in vault["mutation_pairs"]],
            "general_items": [{"item_id": g["item_id"], "w0_passed": True, "l_passed": True} for g in vault["general_items"]],
            "canary_items": [{"canary_id": c["canary_id"], "caught": True} for c in vault["canary_items"]],
            "operational": _passing_operational(),
        }
        with tempfile.TemporaryDirectory() as tmp:
            bp = os.path.join(tmp, "cal.json")
            tp = os.path.join(tmp, "thr.json")
            with open(bp, "w", encoding="utf-8") as stream:
                json.dump(cal_bundle, stream)
            with open(tp, "w", encoding="utf-8") as stream:
                json.dump({"min_first_attempt_success": 0.50}, stream)
            v_cal = vev.evaluate_bundle_file(bp, mode="calibration", thresholds_path=tp)
            self.assertEqual(v_cal["verdict"], "PASS")
            self.assertFalse(v_cal["promotion_eligible"])
            self.assertEqual(v_cal["evaluation_provenance"]["thresholds_source"], "caller_override")

    def test_early_stop_recommendations(self) -> None:
        cap = vec.build_capability_manifest_corpus()
        muts = [{"pair_id": m["pair_id"], "passed": True} for m in cap["mutation_pairs"]]
        gens = [{"item_id": g["item_id"], "w0_passed": True, "l_passed": True} for g in cap["general_items"]]
        canaries = [{"canary_id": c["canary_id"], "caught": True} for c in cap["canary_items"]]

        v_d = vev.score_paired_evaluation(
            suite_revision=cap["suite_revision"],
            candidate=_candidate("harmony.capability_manifest@v1", "W0:oscal"),
            paired_cases=_build_paired_from_corpus(cap, d_clears_all=True),
            mutation_pairs=muts,
            general_items=gens,
            canary_items=canaries,
            operational=_passing_operational(),
        )
        self.assertEqual(v_d["early_stop_recommendation"], "use_deterministic_d")

        v_b = vev.score_paired_evaluation(
            suite_revision=cap["suite_revision"],
            candidate=_candidate("harmony.capability_manifest@v1", "W0:oscal"),
            paired_cases=_build_paired_from_corpus(cap, b_clears_all=True, l_unres_pass_count=38),
            mutation_pairs=muts,
            general_items=gens,
            canary_items=canaries,
            operational=_passing_operational(),
        )
        self.assertEqual(v_b["early_stop_recommendation"], "use_constrained_w0_b")


if __name__ == "__main__":
    unittest.main()

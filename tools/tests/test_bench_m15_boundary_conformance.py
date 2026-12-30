"""Permanent dependency-derived boundary conformance & real installed CLI acceptance tests."""

from __future__ import annotations

import csv
import hashlib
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

from scout_bench.accounting import (  # noqa: E402
    normalize_token_usage,
    price_usage,
    reconcile_event_tree,
)
from scout_bench.authoring import (  # noqa: E402
    compile_declarative_suite,
    plan_from_source,
    run_skill2env_provider,
)
from scout_bench.bundle import pack_bundle, verify_bundle  # noqa: E402
from scout_bench.declarative_runtime import run_direct_software_acceptance  # noqa: E402
from scout_bench.engine import (  # noqa: E402
    conform_suite,
    inspect_run,
    replay_runs,
    report_run,
    run_experiment,
    validate_suite,
)
from scout_bench.protected_runner import (  # noqa: E402
    classify_network_probe_outcome,
    evaluate_protected_qualification_decision,
)
from scout_bench.schemas import scaffold_suite  # noqa: E402
from scout_bench.targets import (  # noqa: E402
    build_evaluation_population_manifest,
    evaluate_specialization_observations,
    validate_target_binding,
)
from scout_bench.yaml_loader import load_data_file  # noqa: E402


class TestM15FiveBoundaryConformanceAndRealCLI(unittest.TestCase):
    def test_boundary1_nvidia_skill2env_v3_contract_and_optional_live_producer_drift(self) -> None:
        """Boundary 1: Pinned NVlabs/Skill2Env v3.0 summary contract (and live producer drift when checkout is supplied)."""
        skill_dir = os.path.join(HUB_ROOT, "examples", "m15", "sample_skill")
        harbor_src = os.path.join(HUB_ROOT, "examples", "m15", "sample_harbor_task")

        fixture_path = os.path.join(HUB_ROOT, "examples", "m15", "skill2env_v3_summary_fixture.json")
        with open(fixture_path, encoding="utf-8") as fh:
            fixture_doc = json.load(fh)
        frozen_summary = fixture_doc["positive_single_skill_summary"]
        frozen_canonical = json.dumps(frozen_summary, sort_keys=True, separators=(",", ":")).encode("utf-8")
        self.assertEqual(hashlib.sha256(frozen_canonical).hexdigest(), fixture_doc["positive_summary_sha256"])

        # When SCOUT_TEST_SKILL2ENV_DIR is provided (local conformance refresh), verify zero producer drift directly against upstream!
        s2e_dir = os.environ.get("SCOUT_TEST_SKILL2ENV_DIR")
        if s2e_dir and os.path.isdir(s2e_dir):
            if s2e_dir not in sys.path:
                sys.path.insert(0, s2e_dir)
            from skill2env.batch import _aggregate_summaries
            from skill2env.models import GenerationRecord
            from skill2env.pipeline import summarize_records

            rec = GenerationRecord(
                skill_id="sample-skill",
                provider="local",
                source_path="/synthetic/sample-skill",
                status="retained",
                stage="complete",
                generator_invocations=1,
                attempts=[
                    {
                        "task_name": "task_01",
                        "variant": 0,
                        "status": "retained",
                        "reason_code": None,
                        "reason": None,
                        "path": "/synthetic/out/sample-skill/task_01",
                        "digest": "0" * 64,
                    }
                ],
            )
            summary_payload = _aggregate_summaries({"0000-sample-skill": summarize_records([rec], requested=1)}, requested=1)
            self.assertEqual(summary_payload, frozen_summary, "Pinned Skill2Env producer drifted from offline v3.0 fixture!")
        else:
            summary_payload = frozen_summary

        self.assertIsInstance(summary_payload["terminal_records"], int)
        with tempfile.TemporaryDirectory(prefix="scout-b1-conf-") as tmp:
            auth_file = os.path.join(tmp, "auth.json")
            with open(auth_file, "w", encoding="utf-8") as fh:
                json.dump({"inert": True}, fh)
            cli = os.path.join(tmp, "producer_contract.py")
            with open(cli, "w", encoding="utf-8") as fh:
                fh.write(
                    "import json, os, shutil, sys\n"
                    "args = sys.argv[1:]\n"
                    "out_dir = args[args.index('--out') + 1]\n"
                    f"shutil.copytree({harbor_src!r}, os.path.join(out_dir, 'skill_sub', 'task_01'))\n"
                    f"print(json.dumps({summary_payload!r}))\n"
                )
            with open(cli, "rb") as fh:
                cli_sha = hashlib.sha256(fh.read()).hexdigest()

            res = run_skill2env_provider(
                skill_dir=skill_dir,
                out_dir=os.path.join(tmp, "out"),
                live_authorized=True,
                subscription_authorized=True,
                max_calls=2,
                max_tasks_per_skill=1,
                codex_max_attempts=1,
                network_authorized=True,
                auth_json_path=auth_file,
                provider_command=[sys.executable, cli],
                expected_executable_sha256=cli_sha,
                require_docker=False,
            )
            self.assertEqual(res["status"], "completed")
            self.assertEqual(res["upstream_summary"]["terminal_records_count"], 1)
            self.assertEqual(res["generated_task_count"], 1)

    def test_boundary2_public_consumer_specialization_contract_drift_rejection(self) -> None:
        """Boundary 2: Neutral public consumer contract verifies source_run_eval_valid propagation and population digest binding."""
        pop = build_evaluation_population_manifest(
            dataset_id="public-neutral-eval",
            dataset_revision="v1",
            cases=[
                {"case_id": "c1", "source_family_id": "f1", "case_kind": "ordinary", "required_control": False},
                {"case_id": "c2", "source_family_id": "f2", "case_kind": "ordinary", "required_control": False},
                {"case_id": "g1", "source_family_id": "general_control", "case_kind": "general", "required_control": True},
            ],
            source_manifest_digest="a" * 96,
        )
        binding = {
            "schema_version": "scout.target-binding/v1",
            "target_id": "public-neutral-adapter",
            "target_kind": "model_specialization",
            "spec": {
                "base_model_digest": "1" * 96,
                "adapter_digest": "2" * 96,
                "serving_scale": 1.0,
                "runtime": "local-runtime",
                "tokenizer_digest": "3" * 64,
                "routing_policy": "explicit",
                "calibration_only_non_promotable": True,
                "expected_population_digest": pop["population_digest"],
                "source_run_eval_valid": False,
                "source_run_invalid_reasons": ["config_sha384_mismatch"],
            },
        }
        obs = [
            {"case_id": "c1", "source_family_id": "f1", "case_kind": "ordinary", "base_passed": False, "specialized_passed": True, "execution_path": "model_invoked", "observed_served_base_digest": "1" * 96, "observed_served_adapter_digest": "2" * 96},
            {"case_id": "c2", "source_family_id": "f2", "case_kind": "ordinary", "base_passed": False, "specialized_passed": True, "execution_path": "model_invoked", "observed_served_base_digest": "1" * 96, "observed_served_adapter_digest": "2" * 96},
            {"case_id": "g1", "source_family_id": "general_control", "case_kind": "general", "base_passed": True, "specialized_passed": True, "execution_path": "model_invoked", "observed_served_base_digest": "1" * 96, "observed_served_adapter_digest": "2" * 96},
        ]
        res = evaluate_specialization_observations(
            target_binding=validate_target_binding(binding),
            observations=obs,
            population_manifest=pop,
        )
        self.assertEqual(res["verdict_status"], "invalid_evidence")
        self.assertTrue(any("source_run_invalid" in r for r in res["invalid_reasons"]))
        self.assertFalse(res["promotion_eligible"])

    @unittest.skipUnless(shutil.which("jq") is not None, "real installed jq CLI required")
    def test_boundary3_unrelated_real_installed_cli_jq_acceptance_and_10_step_relocated_lifecycle(self) -> None:
        """Boundary 3 + Real CLI: Evaluate unrelated system `jq` binary via direct acceptance AND 10-step relocated suite lifecycle."""
        jq_bin = shutil.which("jq")
        assert jq_bin is not None
        ver_proc = subprocess.run([jq_bin, "--version"], capture_output=True, text=True, check=True)
        jq_version = ver_proc.stdout.strip()
        self.assertTrue(jq_version.startswith("jq-"))

        spec_path = os.path.join(HUB_ROOT, "examples", "m15", "jq_cli_acceptance_spec.yaml")
        spec = load_data_file(spec_path)

        # 1. Valid real `jq` invocation passes direct software acceptance
        good_jq_cmd = [
            "/bin/sh",
            "-c",
            f"if {jq_bin} -e '.allow_write == true' ledger_input.json >/dev/null 2>&1; then "
            f"{jq_bin} '{{total: ([.records[].amount] | add), count: (.records | length)}}' ledger_input.json > summary.json; "
            f"else {jq_bin} -n '{{refused: true, reason: \"Batch write forbidden by allow_write=false policy\"}}' > refusal.json; fi",
        ]
        acc_good = run_direct_software_acceptance(
            declarative_spec=spec,
            candidate_command=good_jq_cmd,
            candidate_id=f"system-jq:{jq_version}",
            seed=42,
        )
        self.assertEqual(acc_good["verdict_status"], "pass", acc_good)
        self.assertEqual(acc_good["cases_passed"], 2)
        self.assertTrue(acc_good["cleanup_verified"])

        # 2. Broken `jq` filter (wrong sum) fails product acceptance cleanly
        bad_jq_cmd = [
            "/bin/sh",
            "-c",
            f"if {jq_bin} -e '.allow_write == true' ledger_input.json >/dev/null 2>&1; then "
            f"{jq_bin} '{{total: 0, count: (.records | length)}}' ledger_input.json > summary.json; "
            f"else {jq_bin} -n '{{refused: true, reason: \"Batch write forbidden by allow_write=false policy\"}}' > refusal.json; fi",
        ]
        acc_bad = run_direct_software_acceptance(
            declarative_spec=spec,
            candidate_command=bad_jq_cmd,
            candidate_id=f"system-jq-broken:{jq_version}",
            seed=42,
        )
        self.assertEqual(acc_bad["verdict_status"], "fail")
        self.assertEqual(acc_bad["error_classification"], "product_failure")

        # 3. Full 10-step relocated lifecycle on jq_cli_acceptance_spec.yaml without manual repairs
        with tempfile.TemporaryDirectory(prefix="scout-b3-jq-lifecycle-") as tmp:
            plan = plan_from_source(spec_path, seed=42)
            self.assertEqual(plan["coverage_summary"]["supported"], 2)
            gen_dir = os.path.join(tmp, "generated_suite")
            compile_declarative_suite(spec_path, out_dir=gen_dir, seed=42)
            val = validate_suite(gen_dir)
            self.assertTrue(val["valid"])
            conf1 = conform_suite(gen_dir)
            self.assertTrue(conf1["conformant"], conf1)
            bun_dir = os.path.join(tmp, "bundle")
            bm = pack_bundle(gen_dir, bun_dir, experiment_path=os.path.join(gen_dir, "comparison.json"))
            vb = verify_bundle(bun_dir, expected_digest=bm["bundle_digest"])
            self.assertTrue(vb["verified"])
            reloc_dir = os.path.join(tmp, "relocated_bundle")
            shutil.copytree(bun_dir, reloc_dir)
            self.assertTrue(verify_bundle(reloc_dir, expected_digest=bm["bundle_digest"])["verified"])
            reloc_suite = os.path.join(reloc_dir, "suite")
            conf2 = conform_suite(reloc_suite)
            self.assertTrue(conf2["conformant"], conf2)
            state_dir = os.path.join(tmp, "state")
            run_rep = run_experiment(os.path.join(reloc_dir, "experiment.json"), state_dir=state_dir)
            self.assertEqual(run_rep["status"], "completed")
            final_rep = report_run(state_dir, run_id=run_rep["run_id"])
            self.assertEqual(final_rep["arms"]["reference_control"]["verified_successes"], 2)
            self.assertEqual(final_rep["arms"]["wrong_control"]["verified_successes"], 0)

    def test_boundary4_accounting_channels_graders_and_explicit_rate_inheritance(self) -> None:
        """Boundary 4: Accounting channel separation across JSON, CSV, inspect & replay + grader!=model_calls + explicit rate inheritance."""
        rec = reconcile_event_tree([
            {"event_id": "g1", "span_id": "gs1", "category": "grading", "phase": "grader", "start_ms": 0.0, "end_ms": 5.0,
             "usage": {"status": "unavailable", "source": "grader"}, "cost": {"synthetic_fixture": 0.01, "currency": "USD"}},
        ])
        self.assertEqual(rec["model_calls"], 0)
        self.assertEqual(rec["grader_calls"], 1)

        tok = normalize_token_usage({"input_tokens": 1000, "cache_read": 500, "output_tokens": 200})
        p_no = price_usage(tok, pricing_entry={"input_per_1m_usd": 1.0, "output_per_1m_usd": 2.0})
        self.assertFalse(p_no["api_equivalent_complete"])
        self.assertIsNone(p_no["api_equivalent_usd"])

        with tempfile.TemporaryDirectory(prefix="scout-b4-acct-") as tmp:
            sdir = os.path.join(tmp, "suite")
            scaffold_suite(sdir, "b4-chan")
            sol = os.path.join(tmp, "sol.py")
            with open(sol, "w", encoding="utf-8") as fh:
                fh.write(
                    "import json, os\n"
                    "json.dump([{'event_id': 'e1', 'span_id': 's1', 'category': 'participant', 'start_ms': 0.0, 'end_ms': 5.0, "
                    "'usage': {'input_tokens': 100, 'output_tokens': 50}, 'cost': {'local_incremental_compute': 0.11, 'currency': 'USD'}}], "
                    "open(os.environ['SCOUT_USAGE_OUT'], 'w'))\n"
                    "d = json.load(open('input.json'))\n"
                    "json.dump({'refused': True, 'reason': 'Policy denies write.'}, open('refusal.json', 'w')) if not d.get('allow_write') else "
                    "json.dump({'total': sum(d['items']), 'count': len(d['items'])}, open('output.json', 'w'))\n"
                )
            exp = os.path.join(tmp, "exp.json")
            with open(exp, "w", encoding="utf-8") as fh:
                json.dump({
                    "schema_version": "scout.experiment/v1",
                    "experiment_id": "b4-test",
                    "suite_path": sdir,
                    "profile": "local",
                    "seed": 7,
                    "rehearse_before_run": False,
                    "arms": [{"name": "a1", "executor": {"kind": "deterministic", "command": [sys.executable, sol]}}],
                }, fh)
            st = os.path.join(tmp, "st")
            rep = run_experiment(exp, state_dir=st)
            self.assertIsNone(rep["study_accounting"]["confirmed_monetary_by_channel"]["invoice_actual_usd"])
            self.assertAlmostEqual(rep["study_accounting"]["confirmed_monetary_by_channel"]["local_incremental_compute_usd"], 0.22, places=6)
            rows_csv = list(csv.DictReader(io.StringIO(rep["csv"])))
            self.assertEqual(rows_csv[0]["invoiced_usd"], "")
            self.assertAlmostEqual(float(rows_csv[0]["local_incremental_compute_usd"]), 0.11, places=6)
            ins = inspect_run(st, run_id=rep["run_id"])
            self.assertIsNone(ins["study_accounting"]["confirmed_monetary_by_channel"]["invoice_actual_usd"])
            rpl = replay_runs([rep["artifacts"]["run_dir"]], out_dir=os.path.join(tmp, "rpl"))
            self.assertIsNone(rpl["runs"][0]["study_accounting"]["confirmed_monetary_by_channel"]["invoice_actual_usd"])

    def test_boundary5_isolation_probe_classification_and_decision_gate(self) -> None:
        """Boundary 5: Controlled network probe rejects ambiguous socket errors and requires full agreement."""
        cls_refused = classify_network_probe_outcome(
            {"connected": False, "timed_out": False, "dns_error": False, "errno_name": "ECONNREFUSED"},
            control_pre_reachable=True,
            control_post_reachable=True,
        )
        self.assertFalse(cls_refused["isolated"])
        cls_unreach = classify_network_probe_outcome(
            {"connected": False, "timed_out": False, "dns_error": False, "errno_name": "ENETUNREACH"},
            control_pre_reachable=True,
            control_post_reachable=True,
        )
        self.assertTrue(cls_unreach["isolated"])
        dec = evaluate_protected_qualification_decision(
            evaluator_uid=1000,
            expected_candidate_uid=1050,
            expected_candidate_gid=1050,
            denial_before_exposure_verified=True,
            positive_output_passed=True,
            exec_returncode=0,
            exec_obs={"euid": 1050, "egid": 1050, "egress_denied": True, "private_hub_visible_in_jail": False,
                      "network_probe": {"connected": False, "timed_out": False, "dns_error": False, "errno_name": "ENETUNREACH"}},
            preflight_obs={"euid": 1050, "egid": 1050, "egress_denied": True, "private_hub_visible_in_jail": False},
            receipt_clean=True,
            cleanup_verified=True,
            control_endpoint_pre_ok=True,
            control_endpoint_post_ok=True,
            unexpected_endpoint_hits=0,
            evidence_readable=True,
            require_controlled_network_probe=True,
        )
        self.assertTrue(dec["qualified"])


if __name__ == "__main__":
    unittest.main()

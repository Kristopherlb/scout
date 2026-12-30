"""Regression & conformance tests for Scout M1.5 R1 & R2 (Authoring, Harbor Import, Skill2Env)."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import stat
import sys
import tempfile
import unittest

HUB_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
TOOLS_DIR = os.path.join(HUB_ROOT, "tools")
if TOOLS_DIR not in sys.path:
    sys.path.insert(0, TOOLS_DIR)

from scout_bench.authoring import (  # noqa: E402
    PINNED_SKILL2ENV_LICENSE,
    PINNED_SKILL2ENV_REVISION,
    compile_declarative_suite,
    discover_source,
    import_harbor_package,
    plan_from_source,
    run_skill2env_provider,
    sample_variation_axes,
)
from scout_bench.engine import generate_cases, validate_suite  # noqa: E402
from scout_bench.errors import BenchError  # noqa: E402


class TestM15SourceDiscoveryAndPlanning(unittest.TestCase):
    def test_inert_discovery_hashes_assets_and_executes_nothing(self) -> None:
        skill_dir = os.path.join(HUB_ROOT, "examples", "m15", "sample_skill")
        disc = discover_source(skill_dir)
        self.assertFalse(disc["executed_source_code"])
        self.assertEqual(disc["source_kind"], "skill_directory")
        self.assertEqual(disc["entry_document"], "SKILL.md")
        self.assertEqual(disc["rights"]["spdx_or_label"], "Apache-2.0")
        self.assertIn("loopback_http", disc["capability_needs"])
        self.assertGreaterEqual(disc["asset_count"], 2)

    def test_discovery_rejects_escaping_symlink_and_markdown_link_and_unknown_feature(self) -> None:
        with tempfile.TemporaryDirectory(prefix="scout-disc-neg-") as tmp:
            # 1. Escaping symlink
            outside = os.path.join(tmp, "outside.txt")
            with open(outside, "w", encoding="utf-8") as fh:
                fh.write("secret\n")
            sdir = os.path.join(tmp, "skill_escape")
            os.makedirs(sdir)
            with open(os.path.join(sdir, "SKILL.md"), "w", encoding="utf-8") as fh:
                fh.write("# Test\n")
            os.symlink(outside, os.path.join(sdir, "leak.txt"))
            with self.assertRaises(BenchError) as ctx:
                discover_source(sdir)
            self.assertEqual(ctx.exception.code, "escaping_source_reference")

            # 2. Escaping markdown link
            md_path = os.path.join(tmp, "bad_req.md")
            with open(md_path, "w", encoding="utf-8") as fh:
                fh.write("- [REQ-1] Read [parent](../outside.txt)\n")
            with self.assertRaises(BenchError) as ctx2:
                discover_source(md_path)
            self.assertEqual(ctx2.exception.code, "escaping_source_reference")

            # 3. Unknown required feature
            contract_path = os.path.join(tmp, "unknown_feat.json")
            with open(contract_path, "w", encoding="utf-8") as fh:
                json.dump({"schema_version": "scout.declarative-spec/v1", "required_features": ["quantum_oracle_v9"]}, fh)
            with self.assertRaises(BenchError) as ctx3:
                discover_source(contract_path)
            self.assertEqual(ctx3.exception.code, "unknown_required_feature")

    def test_prose_plan_honestly_flags_ambiguous_and_unsupported_clauses(self) -> None:
        prose_path = os.path.join(HUB_ROOT, "examples", "m15", "unfamiliar_requirements.md")
        plan = plan_from_source(prose_path, seed=42)
        self.assertTrue(plan["manual_interpretation_required"])
        self.assertFalse(plan["planner_interpretation_bound_as_mandatory"])
        cov = plan["coverage_summary"]
        self.assertEqual(cov["total_clauses"], 4)
        self.assertEqual(cov["supported"], 0)
        self.assertGreaterEqual(cov["ambiguous"], 2)
        self.assertGreaterEqual(cov["unsupported"], 1)
        self.assertEqual(len(plan["unsupported_clauses"]), 4)

    def test_declarative_plan_retains_unsupported_clause_in_denominator(self) -> None:
        spec_path = os.path.join(HUB_ROOT, "examples", "m15", "ledger_reconcile_spec.yaml")
        plan = plan_from_source(spec_path, seed=42)
        cov = plan["coverage_summary"]
        self.assertEqual(cov["total_clauses"], 4)
        self.assertEqual(cov["supported"], 3)
        self.assertEqual(cov["unsupported"], 1)
        self.assertAlmostEqual(cov["coverage_ratio"], 0.75, places=4)
        self.assertEqual(plan["unsupported_clauses"][0]["clause_id"], "REQ-LEDGER-004")

    def test_host_variation_sampler_deterministic_and_rejects_incompatible_combos(self) -> None:
        s1 = sample_variation_axes(seed=99, count=3)
        s2 = sample_variation_axes(seed=99, count=3)
        self.assertEqual(s1["selected_combinations"], s2["selected_combinations"])
        # Force incompatible pair to verify rejection tracking
        s_bad = sample_variation_axes(
            seed=7,
            count=2,
            allowed_overrides={"complexity": ["complex"], "expertise": ["novice"]},
        )
        self.assertEqual(len(s_bad["selected_combinations"]), 0)
        self.assertGreater(len(s_bad["rejected_combinations"]), 0)


class TestM15GenerationAndHarborImport(unittest.TestCase):
    def test_route1_declarative_compile_freeze_order_relocation_and_source_change_sensitivity(self) -> None:
        spec_path = os.path.join(HUB_ROOT, "examples", "m15", "ledger_reconcile_spec.yaml")
        with tempfile.TemporaryDirectory(prefix="scout-r2-route1-") as tmp:
            suite_a = os.path.join(tmp, "suite_a")
            res_a = compile_declarative_suite(spec_path, out_dir=suite_a, seed=42)
            self.assertEqual(res_a["route"], "offline_declarative_primitives")
            self.assertTrue(res_a["provenance"]["freeze_order"]["authoring_order_verified"])
            stages = res_a["provenance"]["freeze_order"]["stages"]
            self.assertEqual([s["name"] for s in stages], ["world_and_task", "checks_and_rubric", "reference_and_controls"])
            self.assertFalse(res_a["manifest"]["metadata"]["operator_custom_generator_code"])
            self.assertFalse(res_a["manifest"]["metadata"]["operator_custom_grader_code"])

            # Validate and generate from relocated copy outside Scout
            reloc = os.path.join(tmp, "relocated_suite")
            shutil.copytree(suite_a, reloc)
            val = validate_suite(reloc)
            self.assertTrue(val["valid"])
            gen1 = generate_cases(reloc, seed=42, split="dev", out_dir=os.path.join(tmp, "gen1"))
            self.assertEqual(len(gen1["cases"]), 2)

            # Mutating the requirements source changes generated task, expected truth, and digests!
            modified_spec = os.path.join(tmp, "modified_spec.yaml")
            with open(spec_path, encoding="utf-8") as fh:
                raw = fh.read().replace("count: 5", "count: 8")
            with open(modified_spec, "w", encoding="utf-8") as fh:
                fh.write(raw)
            suite_b = os.path.join(tmp, "suite_b")
            res_b = compile_declarative_suite(modified_spec, out_dir=suite_b, seed=42)
            self.assertNotEqual(res_a["evidence_id"], res_b["evidence_id"])
            gen2 = generate_cases(suite_b, seed=42, split="dev", out_dir=os.path.join(tmp, "gen2"))
            self.assertNotEqual(gen1["logical_case_digest"], gen2["logical_case_digest"])
            with open(os.path.join(gen1["cases"][0]["private_dir"], "truth.json"), encoding="utf-8") as fh:
                t1 = json.load(fh)
            with open(os.path.join(gen2["cases"][0]["private_dir"], "truth.json"), encoding="utf-8") as fh:
                t2 = json.load(fh)
            self.assertEqual(t1["derived"]["invoices.count"], 5)
            self.assertEqual(t2["derived"]["invoices.count"], 8)

    def test_route2_harbor_import_quarantine_no_execution_and_unsafe_rejection(self) -> None:
        harbor_src = os.path.join(HUB_ROOT, "examples", "m15", "sample_harbor_task")
        with tempfile.TemporaryDirectory(prefix="scout-r2-harbor-") as tmp:
            q_out = os.path.join(tmp, "quarantine")
            imp = import_harbor_package(harbor_src, quarantine_out_dir=q_out)
            self.assertFalse(imp["executed_on_import"])
            self.assertEqual(imp["route"], "offline_harbor_import")
            self.assertFalse(imp["provenance"]["authoring_order_verified"])
            self.assertEqual(imp["provenance"]["provenance_completeness"], "incomplete_import")
            self.assertEqual(imp["provenance"]["dataset_class"], "development")
            self.assertFalse(imp["provenance"]["counts_as_live_generation"])
            self.assertTrue(imp["dockerfile_audit"]["passed"])
            self.assertEqual(imp["license"]["spdx_or_label"], "Apache-2.0")
            self.assertEqual(imp["review"]["quarantine_status"], "quarantined_unapproved")
            # Quarantined verifier has execute bits stripped
            test_sh_mode = stat.S_IMODE(os.stat(os.path.join(q_out, "quarantined_verifier", "test.sh")).st_mode)
            self.assertEqual(test_sh_mode & 0o111, 0)

            # With explicit reviewer approval, quarantine transitions to dev calibration approval
            q_rev = os.path.join(tmp, "quarantine_reviewed")
            imp_rev = import_harbor_package(
                harbor_src,
                quarantine_out_dir=q_rev,
                reviewer="independent-examiner",
                review_notes="Checked Dockerfile digest pin and rubric separation.",
                approve_quarantined_verifier=True,
            )
            self.assertEqual(imp_rev["review"]["quarantine_status"], "approved_for_dev_calibration")
            self.assertTrue(imp_rev["review"]["verifier_execution_permitted"])

            # Contaminated Harbor package carrying a sentinel is rejected before quarantine
            bad_harbor = os.path.join(tmp, "bad_harbor")
            shutil.copytree(harbor_src, bad_harbor)
            with open(os.path.join(bad_harbor, "instruction.md"), "a", encoding="utf-8") as fh:
                fh.write("\nLeaked marker: SCOUT-SENTINEL-BAD-1234\n")
            with self.assertRaises(BenchError) as ctx:
                import_harbor_package(bad_harbor, quarantine_out_dir=os.path.join(tmp, "bad_q"))
            self.assertEqual(ctx.exception.code, "harbor_quarantine_rejected")

    def test_route3_skill2env_preflight_blocked_and_external_ceiling_enforcement(self) -> None:
        skill_dir = os.path.join(HUB_ROOT, "examples", "m15", "sample_skill")
        harbor_src = os.path.join(HUB_ROOT, "examples", "m15", "sample_harbor_task")
        with tempfile.TemporaryDirectory(prefix="scout-r2-s2e-") as tmp:
            # 1. Without explicit authorization/budget/auth, fails closed as blocked with 0 calls/spend
            blocked = run_skill2env_provider(skill_dir=skill_dir, out_dir=os.path.join(tmp, "blk"))
            self.assertEqual(blocked["status"], "blocked")
            self.assertEqual(blocked["upstream"]["pinned_revision"], PINNED_SKILL2ENV_REVISION)
            self.assertEqual(blocked["upstream"]["license"], PINNED_SKILL2ENV_LICENSE)
            self.assertEqual(blocked["invocations"]["total_calls"], 0)
            self.assertEqual(blocked["spend"]["known_invoiced_usd"], 0.0)
            self.assertIn("explicit_live_authoring_authorization_required", blocked["missing_prerequisites"])

            # 2. Fake out-of-process provider CLI verifying quarantine + external ceiling enforcement
            auth_file = os.path.join(tmp, "scoped_auth.json")
            with open(auth_file, "w", encoding="utf-8") as fh:
                json.dump({"scoped": True}, fh)
            fake_cli = os.path.join(tmp, "fake_skill2env.py")
            with open(fake_cli, "w", encoding="utf-8") as fh:
                fh.write(
                    "import json, os, shutil, sys\n"
                    "args = sys.argv[1:]\n"
                    "out_dir = args[args.index('--out') + 1]\n"
                    f"shutil.copytree({harbor_src!r}, os.path.join(out_dir, 'task_query_00000001'))\n"
                    "mode = os.environ.get('FAKE_COST_MODE', 'ok')\n"
                    "cost = 99.0 if mode == 'over_budget' else 0.12\n"
                    "print(json.dumps({'planner_calls': 1, 'creator_calls': 1, 'retries': 0, 'cost_usd': cost, 'rejected_tasks': [{'id': 't-skip', 'reason': 'gui_only'}]}))\n"
                )
            with open(fake_cli, "rb") as fh:
                fake_cli_sha = hashlib.sha256(fh.read()).hexdigest()

            # Without provenance pin, fails closed as blocked
            unpinned = run_skill2env_provider(
                skill_dir=skill_dir,
                out_dir=os.path.join(tmp, "unpinned_out"),
                live_authorized=True,
                budget_usd=1.0,
                max_calls=5,
                network_authorized=True,
                auth_json_path=auth_file,
                provider_command=[sys.executable, fake_cli],
                require_docker=False,
            )
            self.assertEqual(unpinned["status"], "blocked")
            self.assertTrue(any("unverified_skill2env_executable_provenance" in m for m in unpinned["missing_prerequisites"]))

            ok_run = run_skill2env_provider(
                skill_dir=skill_dir,
                out_dir=os.path.join(tmp, "ok_out"),
                live_authorized=True,
                budget_usd=1.0,
                max_calls=5,
                network_authorized=True,
                auth_json_path=auth_file,
                provider_command=[sys.executable, fake_cli],
                expected_executable_sha256=fake_cli_sha,
                require_docker=False,
            )
            self.assertEqual(ok_run["status"], "completed")
            self.assertTrue(ok_run["upstream"]["provenance_verified"])
            self.assertTrue(ok_run["reservation"]["reserved"])
            self.assertEqual(ok_run["generated_task_count"], 1)
            self.assertEqual(ok_run["invocations"]["total_calls"], 2)
            self.assertFalse(ok_run["grader_secrets_mounted"])
            self.assertFalse(ok_run["host_isolation_relaxed"])
            self.assertEqual(ok_run["quarantined_imports"][0]["route"], "offline_harbor_import")

            # Exceeding max_calls caught EXTERNALLY
            over_calls = run_skill2env_provider(
                skill_dir=skill_dir,
                out_dir=os.path.join(tmp, "over_out"),
                live_authorized=True,
                budget_usd=1.0,
                max_calls=1,
                max_tasks_per_skill=1,
                codex_max_attempts=1,
                network_authorized=True,
                auth_json_path=auth_file,
                provider_command=[sys.executable, fake_cli],
                expected_executable_sha256=fake_cli_sha,
                require_docker=False,
            )
            self.assertEqual(over_calls["status"], "ceiling_exceeded")
            self.assertTrue(any("call_ceiling_exceeded" in v for v in over_calls["spend"]["ceiling_violations"]))

    def test_f02_nvidia_summary_contract_boundary_shim_subscription_and_pre_dispatch_bound(self) -> None:
        """F02 regression: enforce NVIDIA v3.0 accounting, invocation-boundary shim, subscription mode & pre-dispatch bounds."""
        skill_dir = os.path.join(HUB_ROOT, "examples", "m15", "sample_skill")
        harbor_src = os.path.join(HUB_ROOT, "examples", "m15", "sample_harbor_task")
        with tempfile.TemporaryDirectory(prefix="scout-f02-s2e-") as tmp:
            auth_file = os.path.join(tmp, "scoped_auth.json")
            with open(auth_file, "w", encoding="utf-8") as fh:
                json.dump({"scoped": True}, fh)

            # 1. Exact F02 probe: provider emits NVIDIA's actual batch.py v3.0 summary with generator_invocations=5 vs max_calls=1
            nv_cli = os.path.join(tmp, "nvidia_format_s2e.py")
            with open(nv_cli, "w", encoding="utf-8") as fh:
                fh.write(
                    "import json, os, shutil, sys\n"
                    "args = sys.argv[1:]\n"
                    "out_dir = args[args.index('--out') + 1]\n"
                    f"shutil.copytree({harbor_src!r}, os.path.join(out_dir, 'task_nv_01'))\n"
                    "print(json.dumps({\n"
                    "    'schema_version': '3.0',\n"
                    "    'generator_invocations': 5,\n"
                    "    'attempts': [{'i': i} for i in range(5)],\n"
                    "    'retained_tasks': 1,\n"
                    "    'terminal_records': [{'skill': 's1', 'status': 'retained'}],\n"
                    "    'status_counts': {'retained': 1},\n"
                    "    'acceptance_gate': {'passed': True},\n"
                    "}))\n"
                )
            with open(nv_cli, "rb") as fh:
                nv_sha = hashlib.sha256(fh.read()).hexdigest()

            nv_over = run_skill2env_provider(
                skill_dir=skill_dir,
                out_dir=os.path.join(tmp, "nv_over"),
                live_authorized=True,
                subscription_authorized=True,  # subscription-only without budget_usd!
                max_calls=1,
                max_tasks_per_skill=1,
                codex_max_attempts=1,
                network_authorized=True,
                auth_json_path=auth_file,
                provider_command=[sys.executable, nv_cli],
                expected_executable_sha256=nv_sha,
                require_docker=False,
            )
            self.assertEqual(nv_over["status"], "ceiling_exceeded")
            self.assertEqual(nv_over["invocations"]["generator_invocations"], 5)
            self.assertEqual(nv_over["invocations"]["attempts_count"], 5)
            self.assertEqual(nv_over["invocations"]["total_calls"], 5)
            self.assertEqual(nv_over["spend"]["authorization_mode"], "subscription_only")
            self.assertIsNone(nv_over["spend"]["known_invoiced_usd"])
            self.assertTrue(nv_over["spend"]["subscription_billed_externally"])
            self.assertTrue(any("call_ceiling_exceeded:5>1" in v for v in nv_over["spend"]["ceiling_violations"]))
            # Durable reservation reconciled on disk
            with open(nv_over["reservation"]["reservation_path"], encoding="utf-8") as fh:
                res_doc = json.load(fh)
            self.assertEqual(res_doc["status"], "ceiling_exceeded")
            self.assertEqual(res_doc["observed_total_calls"], 5)

            # 2. Pre-dispatch bound blocks when max_tasks_per_skill * codex_max_attempts > max_calls
            pre_blk = run_skill2env_provider(
                skill_dir=skill_dir,
                out_dir=os.path.join(tmp, "pre_blk"),
                live_authorized=True,
                subscription_authorized=True,
                max_calls=2,
                max_tasks_per_skill=2,
                codex_max_attempts=2,
                network_authorized=True,
                auth_json_path=auth_file,
                provider_command=[sys.executable, nv_cli],
                expected_executable_sha256=nv_sha,
                require_docker=False,
            )
            self.assertEqual(pre_blk["status"], "blocked")
            self.assertTrue(any("pre_dispatch_call_ceiling_insufficient" in m for m in pre_blk["missing_prerequisites"]))
            self.assertEqual(pre_blk["invocations"]["total_calls"], 0)

            # 3. Invocation-boundary PATH shim physically blocks real subprocess retries exceeding max_calls
            real_mock_codex = os.path.join(tmp, "real_mock_codex.py")
            with open(real_mock_codex, "w", encoding="utf-8") as fh:
                fh.write("#!/usr/bin/env python3\nimport sys\nprint('codex-ok')\n")
            os.chmod(real_mock_codex, 0o755)

            retrying_cli = os.path.join(tmp, "retrying_s2e.py")
            with open(retrying_cli, "w", encoding="utf-8") as fh:
                fh.write(
                    "import json, os, shutil, subprocess, sys\n"
                    "args = sys.argv[1:]\n"
                    "out_dir = args[args.index('--out') + 1]\n"
                    "rcs = []\n"
                    "for _ in range(4):\n"
                    "    p = subprocess.run(['mock_codex', 'exec'], capture_output=True, text=True)\n"
                    "    rcs.append(p.returncode)\n"
                    f"shutil.copytree({harbor_src!r}, os.path.join(out_dir, 'task_retry_01'))\n"
                    "# Even if provider lies and reports 1 call, Scout's boundary shim catches all 4 attempts!\n"
                    "print(json.dumps({'schema_version': '3.0', 'generator_invocations': 1, 'retained_tasks': 1, 'rcs': rcs}))\n"
                )
            with open(retrying_cli, "rb") as fh:
                retry_sha = hashlib.sha256(fh.read()).hexdigest()

            shim_res = run_skill2env_provider(
                skill_dir=skill_dir,
                out_dir=os.path.join(tmp, "shim_out"),
                live_authorized=True,
                subscription_authorized=True,
                max_calls=2,
                max_tasks_per_skill=1,
                codex_max_attempts=1,
                network_authorized=True,
                auth_json_path=auth_file,
                provider_command=[sys.executable, retrying_cli],
                expected_executable_sha256=retry_sha,
                require_docker=False,
                guarded_binary_name="mock_codex",
                guarded_binary_path=real_mock_codex,
            )
            self.assertEqual(shim_res["status"], "ceiling_exceeded")
            self.assertTrue(shim_res["reservation"]["boundary_guard_active"])
            self.assertEqual(shim_res["invocations"]["boundary_dispatches"], 2)
            self.assertEqual(shim_res["invocations"]["boundary_blocked"], 2)
            self.assertTrue(any("boundary_call_ceiling_enforced" in v for v in shim_res["spend"]["ceiling_violations"]))


if __name__ == "__main__":
    unittest.main()

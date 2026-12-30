"""Regression & conformance tests for Scout M1.5 R1 & R2 (Authoring, Harbor Import, Skill2Env)."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import stat
import subprocess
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
                summary_contract="legacy",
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
                summary_contract="legacy",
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

    def test_m15_r01_r02_nvidia_v3_summary_docker_container_boundary_and_provenance(self) -> None:
        """M15-R01 & M15-R02: Real v3.0 int terminal_records, nested layout, Docker container boundary, workers, provenance, repeated run, and timeout cleanup."""
        skill_dir = os.path.join(HUB_ROOT, "examples", "m15", "sample_skill")
        harbor_src = os.path.join(HUB_ROOT, "examples", "m15", "sample_harbor_task")
        with tempfile.TemporaryDirectory(prefix="scout-m15-r01-r02-") as tmp:
            auth_file = os.path.join(tmp, "scoped_auth.json")
            with open(auth_file, "w", encoding="utf-8") as fh:
                json.dump({"scoped": True}, fh)

            # 1. M15-R01: Exact pinned NVlabs/Skill2Env@8cef4aee v3.0 summary with int terminal_records,
            #    progress logs before JSON, and nested <skill>/<task>/task.toml output layout.
            nv3_cli = os.path.join(tmp, "nv3_nested_s2e.py")
            with open(nv3_cli, "w", encoding="utf-8") as fh:
                fh.write(
                    "import json, os, shutil, sys\n"
                    "args = sys.argv[1:]\n"
                    "out_dir = args[args.index('--out') + 1]\n"
                    "nested = os.path.join(out_dir, 'sample_skill', 'task_nested_01')\n"
                    "os.makedirs(os.path.dirname(nested), exist_ok=True)\n"
                    f"shutil.copytree({harbor_src!r}, nested)\n"
                    "print('[skill2env] starting batch generation for 1 skill...')\n"
                    "print('[skill2env] skill=sample_skill status=retained')\n"
                    "print(json.dumps({\n"
                    "    'schema_version': '3.0',\n"
                    "    'requested_skills': 1,\n"
                    "    'terminal_records': 1,\n"
                    "    'status_counts': {'retained': 1},\n"
                    "    'retained_tasks': 1,\n"
                    "    'attempts': [{'task_name': 'task_nested_01', 'variant': 0, 'status': 'retained', 'path': nested}],\n"
                    "    'generator_invocations': 1,\n"
                    "    'acceptance_gate': {'all_retained_tasks_host_accepted': True, 'no_generation_failures': True, 'passed': True},\n"
                    "}))\n"
                )
            with open(nv3_cli, "rb") as fh:
                nv3_sha = hashlib.sha256(fh.read()).hexdigest()

            r01_ok = run_skill2env_provider(
                skill_dir=skill_dir,
                out_dir=os.path.join(tmp, "r01_ok"),
                live_authorized=True,
                subscription_authorized=True,
                max_calls=2,
                max_tasks_per_skill=1,
                codex_max_attempts=1,
                network_authorized=True,
                auth_json_path=auth_file,
                provider_command=[sys.executable, nv3_cli],
                expected_executable_sha256=nv3_sha,
                require_docker=False,
            )
            self.assertEqual(r01_ok["status"], "completed")
            self.assertEqual(r01_ok["upstream_summary"]["terminal_records_count"], 1)
            self.assertEqual(r01_ok["upstream_summary"]["requested_skills"], 1)
            self.assertEqual(r01_ok["generated_task_count"], 1)

            # Failing acceptance_gate or malformed summary never produces completed status
            bad_gate_cli = os.path.join(tmp, "nv3_bad_gate.py")
            with open(bad_gate_cli, "w", encoding="utf-8") as fh:
                fh.write(
                    "import json, os, shutil, sys\n"
                    "args = sys.argv[1:]\n"
                    "out_dir = args[args.index('--out') + 1]\n"
                    f"shutil.copytree({harbor_src!r}, os.path.join(out_dir, 't1'))\n"
                    "print(json.dumps({'schema_version': '3.0', 'requested_skills': 1, 'terminal_records': 1, "
                    "'retained_tasks': 1, 'attempts': 1, 'generator_invocations': 1, 'acceptance_gate': {'passed': False}}))\n"
                )
            with open(bad_gate_cli, "rb") as fh:
                bad_gate_sha = hashlib.sha256(fh.read()).hexdigest()
            r01_gate = run_skill2env_provider(
                skill_dir=skill_dir,
                out_dir=os.path.join(tmp, "r01_bad_gate"),
                live_authorized=True,
                subscription_authorized=True,
                max_calls=2,
                max_tasks_per_skill=1,
                codex_max_attempts=1,
                network_authorized=True,
                auth_json_path=auth_file,
                provider_command=[sys.executable, bad_gate_cli],
                expected_executable_sha256=bad_gate_sha,
                require_docker=False,
            )
            self.assertEqual(r01_gate["status"], "failed")
            self.assertIn("acceptance_gate_failed", r01_gate["failure_reasons"])

            malformed_cli = os.path.join(tmp, "nv3_malformed.py")
            with open(malformed_cli, "w", encoding="utf-8") as fh:
                fh.write("print('not-json-at-all {{broken')\n")
            with open(malformed_cli, "rb") as fh:
                mal_sha = hashlib.sha256(fh.read()).hexdigest()
            r01_mal = run_skill2env_provider(
                skill_dir=skill_dir,
                out_dir=os.path.join(tmp, "r01_malformed"),
                live_authorized=True,
                subscription_authorized=True,
                max_calls=2,
                max_tasks_per_skill=1,
                codex_max_attempts=1,
                network_authorized=True,
                auth_json_path=auth_file,
                provider_command=[sys.executable, malformed_cli],
                expected_executable_sha256=mal_sha,
                require_docker=False,
            )
            self.assertNotEqual(r01_mal["status"], "completed")
            self.assertEqual(r01_mal["upstream_summary"]["summary_parse_error"], "malformed_provider_summary_json")
            self.assertTrue(os.path.isfile(r01_mal["reservation"]["reservation_path"]))

            # 2. M15-R02: Docker container invocation boundary enforces planner + creator + retries + parallel workers
            docker_log = os.path.join(tmp, "docker_invocations.jsonl")
            fake_docker = os.path.join(tmp, "fake_docker.py")
            with open(fake_docker, "w", encoding="utf-8") as fh:
                fh.write(
                    "#!/usr/bin/env python3\n"
                    "import json, os, sys, time\n"
                    f"LOG = {docker_log!r}\n"
                    "args = sys.argv[1:]\n"
                    "with open(LOG, 'a', encoding='utf-8') as f:\n"
                    "    f.write(json.dumps(args) + '\\n')\n"
                    "if args and args[0] == 'info':\n"
                    "    sys.exit(0)\n"
                    "if args and args[0] == 'rm':\n"
                    "    sys.exit(0)\n"
                    "if '--version' in args:\n"
                    "    print('codex 0.1.0-inert')\n"
                    "    sys.exit(0)\n"
                    "if 'SLEEP_HANG' in args:\n"
                    "    time.sleep(30)\n"
                    "print('inert-container-exec-ok')\n"
                )
            os.chmod(fake_docker, 0o755)

            # Provider simulates real NVIDIA ContainerizedCodexRunner: 1x --version probe + 1x planner + 3x parallel workers
            docker_provider = os.path.join(tmp, "docker_s2e_provider.py")
            with open(docker_provider, "w", encoding="utf-8") as fh:
                fh.write(
                    "import concurrent.futures, json, os, shutil, subprocess, sys\n"
                    "args = sys.argv[1:]\n"
                    "out_dir = args[args.index('--out') + 1]\n"
                    "img = args[args.index('--generator-image') + 1]\n"
                    "# 1. Readiness probe (--version) must not consume model call budget\n"
                    "p_ver = subprocess.run(['docker', 'run', '--rm', '--entrypoint', 'codex', img, '--version'], capture_output=True, text=True)\n"
                    "# 2. Planner container call (analyze)\n"
                    "p_plan = subprocess.run(['docker', 'run', '--rm', '--interactive', img, '--sandbox', 'workspace-write', 'exec', 'analyze'], capture_output=True, text=True)\n"
                    "# 3. Three concurrent creator/retry container calls racing against max_calls=2\n"
                    "def _creator(i):\n"
                    "    p = subprocess.run(['docker', 'run', '--rm', '--interactive', img, '--sandbox', 'workspace-write', 'exec', f'create-{i}'], capture_output=True, text=True)\n"
                    "    return p.returncode\n"
                    "with concurrent.futures.ThreadPoolExecutor(max_workers=3) as ex:\n"
                    "    rcs = list(ex.map(_creator, range(3)))\n"
                    "# 4. Bypass attempts (docker exec & wrong image) must be denied (exit 96)\n"
                    "p_exec_bypass = subprocess.run(['docker', 'exec', 'any', 'codex'], capture_output=True, text=True)\n"
                    "p_bad_img = subprocess.run(['docker', 'run', '--rm', 'evil/unpinned:latest', 'exec'], capture_output=True, text=True)\n"
                    "print(json.dumps({\n"
                    "    'schema_version': '3.0', 'requested_skills': 1, 'terminal_records': 1, 'retained_tasks': 0,\n"
                    "    'attempts': 1, 'generator_invocations': 1, 'acceptance_gate': {'passed': True},\n"
                    "    'ver_rc': p_ver.returncode, 'plan_rc': p_plan.returncode, 'creator_rcs': rcs,\n"
                    "    'exec_bypass_rc': p_exec_bypass.returncode, 'bad_img_rc': p_bad_img.returncode,\n"
                    "}))\n"
                )
            with open(docker_provider, "rb") as fh:
                dp_sha = hashlib.sha256(fh.read()).hexdigest()

            pinned_img = "ghcr.io/nvlabs/skill2env-codex@sha256:" + ("a" * 64)
            docker_out_dir = os.path.join(tmp, "docker_boundary_out")
            # Deterministic controlled PATH guaranteed to contain NO `codex` executable (independent of host PATH!)
            clean_bin_dir = os.path.join(tmp, "clean_host_path")
            os.makedirs(clean_bin_dir, exist_ok=True)
            controlled_clean_path = f"{clean_bin_dir}{os.pathsep}{os.path.dirname(sys.executable)}"

            r02_res = run_skill2env_provider(
                skill_dir=skill_dir,
                out_dir=docker_out_dir,
                live_authorized=True,
                subscription_authorized=True,
                max_calls=2,
                max_tasks_per_skill=1,
                codex_max_attempts=1,
                max_parallel_workers=3,
                network_authorized=True,
                auth_json_path=auth_file,
                provider_command=[sys.executable, docker_provider],
                expected_executable_sha256=dp_sha,
                require_docker=True,
                generator_image=pinned_img,
                expected_generator_image_digest="sha256:" + ("a" * 64),
                guarded_docker_path=fake_docker,
                host_path=controlled_clean_path,
            )
            self.assertEqual(r02_res["status"], "ceiling_exceeded")
            self.assertEqual(r02_res["reservation"]["boundary_guard_kind"], "docker_container_boundary")
            self.assertEqual(r02_res["invocations"]["boundary_dispatches"], 2)
            self.assertEqual(r02_res["invocations"]["boundary_blocked"], 2)
            # Trusted control dir is strictly outside raw_provider_output & provider_run_state
            self.assertIn(".scout_trusted_control", r02_res["reservation"]["reservation_path"])
            # Real fake_docker saw ONLY: 1 info + 1 --version probe + 2 admitted model runs (NOT the 2 blocked calls or bypasses!)
            with open(docker_log, encoding="utf-8") as dl:
                docker_calls = [json.loads(ln) for ln in dl if ln.strip()]
            exec_launches = [c for c in docker_calls if "exec" in c and c[0] == "run"]
            self.assertEqual(len(exec_launches), 2, f"expected strictly 2 container model launches, got {exec_launches}")

            # 3. Repeated invocation in SAME out_dir MUST NOT reset capacity!
            r02_repeat = run_skill2env_provider(
                skill_dir=skill_dir,
                out_dir=docker_out_dir,
                live_authorized=True,
                subscription_authorized=True,
                max_calls=2,
                max_tasks_per_skill=1,
                codex_max_attempts=1,
                network_authorized=True,
                auth_json_path=auth_file,
                provider_command=[sys.executable, docker_provider],
                expected_executable_sha256=dp_sha,
                require_docker=True,
                generator_image=pinned_img,
                expected_generator_image_digest="sha256:" + ("a" * 64),
                guarded_docker_path=fake_docker,
                host_path=controlled_clean_path,
            )
            self.assertEqual(r02_repeat["status"], "ceiling_exceeded")
            self.assertEqual(r02_repeat["reservation"]["boundary_guard_kind"], "prior_reservation_exhausted")
            # Zero additional docker exec launches occurred!
            with open(docker_log, encoding="utf-8") as dl:
                docker_calls_after = [json.loads(ln) for ln in dl if ln.strip()]
            self.assertEqual(len([c for c in docker_calls_after if "exec" in c and c[0] == "run"]), 2)

            # 4. Image digest mismatch blocks BEFORE dispatch
            r02_bad_img = run_skill2env_provider(
                skill_dir=skill_dir,
                out_dir=os.path.join(tmp, "bad_img_out"),
                live_authorized=True,
                subscription_authorized=True,
                max_calls=2,
                max_tasks_per_skill=1,
                codex_max_attempts=1,
                network_authorized=True,
                auth_json_path=auth_file,
                provider_command=[sys.executable, docker_provider],
                expected_executable_sha256=dp_sha,
                require_docker=True,
                generator_image=pinned_img,
                expected_generator_image_digest="sha256:" + ("b" * 64),
                guarded_docker_path=fake_docker,
                host_path=controlled_clean_path,
            )
            self.assertEqual(r02_bad_img["status"], "blocked")
            self.assertTrue(any("unverified_generator_image_provenance" in m for m in r02_bad_img["missing_prerequisites"]))

            # 5. Wall timeout kills hanging container AND calls `docker rm -f <tracked_name>` (zero orphaned containers!)
            hang_provider = os.path.join(tmp, "hang_docker_provider.py")
            with open(hang_provider, "w", encoding="utf-8") as fh:
                fh.write(
                    "import subprocess, sys\n"
                    "args = sys.argv[1:]\n"
                    "img = args[args.index('--generator-image') + 1]\n"
                    "subprocess.run(['docker', 'run', '--rm', img, 'exec', 'SLEEP_HANG'])\n"
                )
            with open(hang_provider, "rb") as fh:
                hang_sha = hashlib.sha256(fh.read()).hexdigest()
            r02_timeout = run_skill2env_provider(
                skill_dir=skill_dir,
                out_dir=os.path.join(tmp, "timeout_out"),
                live_authorized=True,
                subscription_authorized=True,
                max_calls=2,
                max_wall_seconds=1.2,
                max_tasks_per_skill=1,
                codex_max_attempts=1,
                network_authorized=True,
                auth_json_path=auth_file,
                provider_command=[sys.executable, hang_provider],
                expected_executable_sha256=hang_sha,
                require_docker=True,
                generator_image=pinned_img,
                expected_generator_image_digest="sha256:" + ("a" * 64),
                guarded_docker_path=fake_docker,
                host_path=controlled_clean_path,
            )
            self.assertTrue(r02_timeout["timed_out"])
            self.assertEqual(r02_timeout["status"], "ceiling_exceeded")
            self.assertEqual(r02_timeout["reservation"]["boundary_guard_kind"], "docker_container_boundary")
            with open(docker_log, encoding="utf-8") as dl:
                all_dcalls = [json.loads(ln) for ln in dl if ln.strip()]
            self.assertTrue(
                any(len(c) >= 3 and c[0] == "rm" and c[1] == "-f" and c[2].startswith("scout-s2e-") for c in all_dcalls),
                f"expected forced container cleanup via docker rm -f, got {all_dcalls}",
            )

            # 5b. F4 deterministic combined mode: Docker + inert host `codex` on controlled PATH -> `docker_and_host_cli_boundary`
            combined_bin_dir = os.path.join(tmp, "combined_host_path")
            os.makedirs(combined_bin_dir, exist_ok=True)
            host_codex_log = os.path.join(tmp, "inert_host_codex.jsonl")
            inert_host_codex = os.path.join(combined_bin_dir, "codex")
            with open(inert_host_codex, "w", encoding="utf-8") as fh:
                fh.write(
                    "#!/usr/bin/env python3\n"
                    "import json, sys\n"
                    f"with open({host_codex_log!r}, 'a', encoding='utf-8') as f:\n"
                    "    f.write(json.dumps(sys.argv[1:]) + '\\n')\n"
                    "print('inert-host-codex-ok')\n"
                )
            os.chmod(inert_host_codex, 0o755)
            controlled_combined_path = f"{combined_bin_dir}{os.pathsep}{os.path.dirname(sys.executable)}"

            combined_provider = os.path.join(tmp, "combined_provider.py")
            with open(combined_provider, "w", encoding="utf-8") as fh:
                fh.write(
                    "import json, subprocess, sys\n"
                    "args = sys.argv[1:]\n"
                    "img = args[args.index('--generator-image') + 1]\n"
                    "p1 = subprocess.run(['docker', 'run', '--rm', img, 'exec', 'from-docker'], capture_output=True, text=True)\n"
                    "p2 = subprocess.run(['codex', 'exec', 'from-host-1'], capture_output=True, text=True)\n"
                    "p3 = subprocess.run(['codex', 'exec', 'from-host-2-over-cap'], capture_output=True, text=True)\n"
                    "p4 = subprocess.run(['docker', 'run', '--rm', img, 'exec', 'from-docker-over-cap'], capture_output=True, text=True)\n"
                    "print(json.dumps({'rcs': [p1.returncode, p2.returncode, p3.returncode, p4.returncode]}))\n"
                )
            with open(combined_provider, "rb") as fh:
                comb_sha = hashlib.sha256(fh.read()).hexdigest()

            comb_out = os.path.join(tmp, "combined_boundary_out")
            r_comb = run_skill2env_provider(
                skill_dir=skill_dir,
                out_dir=comb_out,
                live_authorized=True,
                subscription_authorized=True,
                max_calls=2,
                max_tasks_per_skill=1,
                codex_max_attempts=1,
                network_authorized=True,
                auth_json_path=auth_file,
                provider_command=[sys.executable, combined_provider],
                expected_executable_sha256=comb_sha,
                require_docker=True,
                generator_image=pinned_img,
                expected_generator_image_digest="sha256:" + ("a" * 64),
                guarded_docker_path=fake_docker,
                host_path=controlled_combined_path,
            )
            self.assertEqual(r_comb["status"], "ceiling_exceeded")
            self.assertEqual(r_comb["reservation"]["boundary_guard_kind"], "docker_and_host_cli_boundary")
            self.assertEqual(r_comb["invocations"]["boundary_dispatches"], 2)
            self.assertEqual(r_comb["invocations"]["boundary_blocked"], 2)
            with open(host_codex_log, encoding="utf-8") as hcl:
                host_codex_calls = [json.loads(ln) for ln in hcl if ln.strip()]
            self.assertEqual(len(host_codex_calls), 1, f"expected strictly 1 admitted inert host codex call, got {host_codex_calls}")

            # Restart in same combined out_dir stays exhausted (0 extra dispatches)
            r_comb_rep = run_skill2env_provider(
                skill_dir=skill_dir,
                out_dir=comb_out,
                live_authorized=True,
                subscription_authorized=True,
                max_calls=2,
                max_tasks_per_skill=1,
                codex_max_attempts=1,
                network_authorized=True,
                auth_json_path=auth_file,
                provider_command=[sys.executable, combined_provider],
                expected_executable_sha256=comb_sha,
                require_docker=True,
                generator_image=pinned_img,
                expected_generator_image_digest="sha256:" + ("a" * 64),
                guarded_docker_path=fake_docker,
                host_path=controlled_combined_path,
            )
            self.assertEqual(r_comb_rep["status"], "ceiling_exceeded")
            self.assertEqual(r_comb_rep["reservation"]["boundary_guard_kind"], "prior_reservation_exhausted")
            with open(host_codex_log, encoding="utf-8") as hcl:
                self.assertEqual(len([ln for ln in hcl if ln.strip()]), 1)

            # Timeout cleanup in combined mode also cleans up container cleanly
            r_comb_to = run_skill2env_provider(
                skill_dir=skill_dir,
                out_dir=os.path.join(tmp, "combined_timeout_out"),
                live_authorized=True,
                subscription_authorized=True,
                max_calls=2,
                max_wall_seconds=1.2,
                max_tasks_per_skill=1,
                codex_max_attempts=1,
                network_authorized=True,
                auth_json_path=auth_file,
                provider_command=[sys.executable, hang_provider],
                expected_executable_sha256=hang_sha,
                require_docker=True,
                generator_image=pinned_img,
                expected_generator_image_digest="sha256:" + ("a" * 64),
                guarded_docker_path=fake_docker,
                host_path=controlled_combined_path,
            )
            self.assertTrue(r_comb_to["timed_out"])
            self.assertEqual(r_comb_to["reservation"]["boundary_guard_kind"], "docker_and_host_cli_boundary")
            self.assertTrue(any("wall_timeout_exceeded" in v for v in r_comb_to["spend"]["ceiling_violations"]))

            # 6. Provenance rejects unrelated executable even when an adjacent repo checkout has matching HEAD
            fake_repo = os.path.join(tmp, "fake_repo")
            os.makedirs(fake_repo)
            subprocess.run(["git", "-C", fake_repo, "init", "-q"], check=True)
            subprocess.run(["git", "-C", fake_repo, "config", "user.email", "t@example.com"], check=True)
            subprocess.run(["git", "-C", fake_repo, "config", "user.name", "T"], check=True)
            with open(os.path.join(fake_repo, "README.md"), "w", encoding="utf-8") as fh:
                fh.write("x\n")
            subprocess.run(["git", "-C", fake_repo, "add", "README.md"], check=True)
            subprocess.run(["git", "-C", fake_repo, "commit", "-q", "-m", "init"], check=True)
            r02_unrel = run_skill2env_provider(
                skill_dir=skill_dir,
                out_dir=os.path.join(tmp, "unrel_out"),
                live_authorized=True,
                subscription_authorized=True,
                max_calls=2,
                max_tasks_per_skill=1,
                codex_max_attempts=1,
                network_authorized=True,
                auth_json_path=auth_file,
                provider_command=[sys.executable, nv3_cli],
                skill2env_repo_dir=fake_repo,
                require_docker=False,
            )
            self.assertEqual(r02_unrel["status"], "blocked")
            self.assertTrue(any("unverified_skill2env_executable_provenance" in m for m in r02_unrel["missing_prerequisites"]))

    def test_f3_reject_contradictory_skill2env_v3_results_and_preserve_quarantine(self) -> None:
        """F3 regression: reject every contradictory/incomplete Skill2Env v3.0 summary, preserve quarantine & accounting, and accept valid multi-task nested output."""
        skill_dir = os.path.join(HUB_ROOT, "examples", "m15", "sample_skill")
        harbor_src = os.path.join(HUB_ROOT, "examples", "m15", "sample_harbor_task")
        fixture_path = os.path.join(HUB_ROOT, "examples", "m15", "skill2env_v3_summary_fixture.json")
        with open(fixture_path, encoding="utf-8") as fh:
            fixture = json.load(fh)
        pos_summary = fixture["positive_single_skill_summary"]
        rej_summary = fixture["rejected_batch_summary"]

        with tempfile.TemporaryDirectory(prefix="scout-f3-s2e-") as tmp:
            auth_file = os.path.join(tmp, "auth.json")
            with open(auth_file, "w", encoding="utf-8") as fh:
                json.dump({"inert": True}, fh)
            clean_bin = os.path.join(tmp, "clean_bin")
            os.makedirs(clean_bin, exist_ok=True)
            clean_path = f"{clean_bin}{os.pathsep}{os.path.dirname(sys.executable)}"

            def _run_case(name: str, summary_obj: object, task_rel_dirs: list[str], *, raw_stdout: str | None = None, max_calls: int = 4) -> dict:
                cli = os.path.join(tmp, f"cli_{name}.py")
                lines = [
                    "import json, os, shutil, sys",
                    "args = sys.argv[1:]",
                    "out_dir = args[args.index('--out') + 1]",
                ]
                for rel in task_rel_dirs:
                    lines.append(f"dest = os.path.join(out_dir, {rel!r})")
                    lines.append("os.makedirs(os.path.dirname(dest), exist_ok=True)")
                    lines.append(f"shutil.copytree({harbor_src!r}, dest)")
                if raw_stdout is not None:
                    lines.append(f"print({raw_stdout!r})")
                else:
                    lines.append(f"print(json.dumps({summary_obj!r}))")
                with open(cli, "w", encoding="utf-8") as fh:
                    fh.write("\n".join(lines) + "\n")
                with open(cli, "rb") as fh:
                    sha = hashlib.sha256(fh.read()).hexdigest()
                return run_skill2env_provider(
                    skill_dir=skill_dir,
                    out_dir=os.path.join(tmp, f"out_{name}"),
                    live_authorized=True,
                    subscription_authorized=True,
                    max_calls=max_calls,
                    max_tasks_per_skill=2,
                    codex_max_attempts=1,
                    network_authorized=True,
                    auth_json_path=auth_file,
                    provider_command=[sys.executable, cli],
                    expected_executable_sha256=sha,
                    require_docker=False,
                    host_path=clean_path,
                )

            # 1. Valid positive v3.0 fixture derived from pinned NVlabs/Skill2Env@8cef4aee -> completed
            ok_1 = _run_case("pos_fixture", pos_summary, ["sample_skill/task_01"])
            self.assertEqual(ok_1["status"], "completed", ok_1)
            self.assertEqual(ok_1["failure_reasons"], [])
            self.assertEqual(ok_1["generated_task_count"], 1)

            # 2. Valid multi-task nested output (1 skill -> 2 retained tasks, 3 invocations) respects skills vs tasks vs invocations!
            multi_summary = {
                "schema_version": "3.0",
                "requested_skills": 1,
                "terminal_records": 1,
                "status_counts": {"retained": 1},
                "retained_tasks": 2,
                "generator_invocations": 3,
                "attempts": [
                    {"task_name": "task_01", "variant": 0, "status": "retained", "path": "/out/s/task_01"},
                    {"task_name": "task_02", "variant": 1, "status": "retained", "path": "/out/s/task_02"},
                ],
                "acceptance_gate": {
                    "all_retained_tasks_host_accepted": True,
                    "no_generation_failures": True,
                    "passed": True,
                },
            }
            ok_multi = _run_case("multi_nested", multi_summary, ["sample_skill/task_01", "sample_skill/task_02"])
            self.assertEqual(ok_multi["status"], "completed", ok_multi)
            self.assertEqual(ok_multi["generated_task_count"], 2)
            self.assertEqual(ok_multi["invocations"]["generator_invocations"], 3)

            # 3. Exact F3 contradictory case: 0-exit, 1 skill, 0 terminal_records, 0 retained_tasks, no acceptance_gate, 1 task dir
            f3_exact = _run_case(
                "f3_exact",
                {"schema_version": "3.0", "requested_skills": 1, "terminal_records": 0, "retained_tasks": 0, "generator_invocations": 1},
                ["sample_skill/task_01"],
            )
            self.assertEqual(f3_exact["status"], "failed")
            self.assertEqual(f3_exact["invocations"]["generator_invocations"], 1)
            self.assertEqual(len(f3_exact["quarantined_imports"]), 1)
            self.assertIn("v3_missing_or_invalid_field:acceptance_gate", f3_exact["failure_reasons"])
            self.assertIn("v3_terminal_records_insufficient:0<1", f3_exact["failure_reasons"])
            self.assertIn("v3_no_retained_tasks", f3_exact["failure_reasons"])
            self.assertIn("v3_retained_tasks_inventory_mismatch:summary=0!=disk=1", f3_exact["failure_reasons"])

            # 4. Independent inconsistency matrix (each single defect rejected with specific reason!)
            inconsistencies = [
                ("missing_gate", {k: v for k, v in pos_summary.items() if k != "acceptance_gate"}, ["sample_skill/task_01"], "v3_missing_or_invalid_field:acceptance_gate"),
                ("gate_host_false", {**pos_summary, "acceptance_gate": {"all_retained_tasks_host_accepted": False, "no_generation_failures": True, "passed": True}}, ["sample_skill/task_01"], "acceptance_gate_host_acceptance_false"),
                ("gate_gen_fail", {**pos_summary, "acceptance_gate": {"all_retained_tasks_host_accepted": True, "no_generation_failures": False, "passed": True}}, ["sample_skill/task_01"], "acceptance_gate_generation_failures_present"),
                ("disk_count_mismatch", {**pos_summary, "retained_tasks": 2, "attempts": pos_summary["attempts"] * 2, "generator_invocations": 2}, ["sample_skill/task_01"], "v3_retained_tasks_inventory_mismatch:summary=2!=disk=1"),
                ("status_counts_mismatch", {**pos_summary, "status_counts": {"retained": 2}}, ["sample_skill/task_01"], "v3_status_counts_mismatch_terminal_records:2!=1"),
                ("attempts_not_list", {**pos_summary, "attempts": 1}, ["sample_skill/task_01"], "v3_missing_or_invalid_field:attempts"),
                ("attempts_retained_mismatch", {**pos_summary, "attempts": [{"task_name": "t1", "status": "skipped"}]}, ["sample_skill/task_01"], "v3_attempts_retained_mismatch"),
                ("attempts_failed_present", {**pos_summary, "attempts": pos_summary["attempts"] + [{"task_name": "t2", "status": "failed"}]}, ["sample_skill/task_01"], "v3_failed_attempts_present:1"),
                ("invocations_less_than_retained", {**pos_summary, "generator_invocations": 0}, ["sample_skill/task_01"], "v3_invocations_insufficient:0<1"),
                ("wrong_terminal_type", {**pos_summary, "terminal_records": [1]}, ["sample_skill/task_01"], "v3_missing_or_invalid_field:terminal_records"),
                ("wrong_schema_version", {**pos_summary, "schema_version": "2.0"}, ["sample_skill/task_01"], "v3_invalid_schema_version"),
            ]
            for cname, sobj, dirs, expected_reason_substr in inconsistencies:
                res = _run_case(cname, sobj, dirs)
                self.assertEqual(res["status"], "failed", f"{cname} should fail, got {res}")
                self.assertTrue(
                    any(expected_reason_substr in r for r in res["failure_reasons"]),
                    f"{cname} expected {expected_reason_substr!r} in {res['failure_reasons']}",
                )
                self.assertEqual(len(res["quarantined_imports"]), len(dirs))

            # 5. Rejected batch fixture (0 retained, failed acceptance_gate, 0 dirs) -> failed with preserved accounting
            rej_res = _run_case("rejected_batch", rej_summary, [])
            self.assertEqual(rej_res["status"], "failed")
            self.assertIn("acceptance_gate_failed", rej_res["failure_reasons"])
            self.assertEqual(rej_res["invocations"]["generator_invocations"], 1)

            # 6. Malformed output preserves diagnostics & quarantine
            mal_res = _run_case("malformed", {}, ["sample_skill/task_01"], raw_stdout="corrupt {{json")
            self.assertEqual(mal_res["status"], "ceiling_exceeded")  # unaccounted_provider_invocations with 0 boundary dispatches
            self.assertIn("malformed_provider_summary_json", mal_res["failure_reasons"])
            self.assertEqual(len(mal_res["quarantined_imports"]), 1)


if __name__ == "__main__":
    unittest.main()

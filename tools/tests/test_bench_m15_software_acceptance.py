"""Regression & conformance tests for Scout M1.5 Slice A, R3, R4, G2, G3, G4."""

from __future__ import annotations

import hashlib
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

from scout_bench.declarative_runtime import (  # noqa: E402
    run_direct_software_acceptance,
    verify_rebuild_identity,
)
from scout_bench.yaml_loader import load_data_file  # noqa: E402


class TestM15DirectSoftwareAcceptance(unittest.TestCase):
    def setUp(self) -> None:
        self.ledger_spec_path = os.path.join(HUB_ROOT, "examples", "m15", "ledger_reconcile_spec.yaml")
        self.service_spec_path = os.path.join(HUB_ROOT, "examples", "m15", "service_handoff_spec.yaml")
        self.ledger_cand = os.path.join(HUB_ROOT, "examples", "m15", "candidates", "ledger_candidate.py")
        self.service_cand = os.path.join(HUB_ROOT, "examples", "m15", "candidates", "service_candidate.py")
        self.ledger_spec = load_data_file(self.ledger_spec_path)
        self.service_spec = load_data_file(self.service_spec_path)

    def test_domain1_controls_good_alternate_noop_liar_fixture_neighbor_silent_refusal_and_broken_verifier(self) -> None:
        # 1. Working candidate passes
        good = run_direct_software_acceptance(
            declarative_spec=self.ledger_spec,
            candidate_command=[sys.executable, self.ledger_cand, "good"],
            candidate_id="ledger-good",
            seed=42,
        )
        self.assertEqual(good["verdict_status"], "pass")
        self.assertTrue(good["passed"])
        self.assertTrue(good["eval_valid"])
        self.assertTrue(good["cleanup_verified"])

        # 2. Alternate valid candidate (different representation satisfying invariant) passes
        alt = run_direct_software_acceptance(
            declarative_spec=self.ledger_spec,
            candidate_command=[sys.executable, self.ledger_cand, "alternate_valid"],
            candidate_id="ledger-alt",
            seed=42,
        )
        self.assertEqual(alt["verdict_status"], "pass")
        self.assertTrue(alt["passed"])
        self.assertEqual(alt["cases"][0]["verdict"]["behavioral"]["includes_audit_note"], 1.0)

        # 3. Convincing fake (exits 0, emits success JSON on stdout, omits required file) FAILS
        liar = run_direct_software_acceptance(
            declarative_spec=self.ledger_spec,
            candidate_command=[sys.executable, self.ledger_cand, "false_success"],
            candidate_id="ledger-liar",
            seed=42,
        )
        self.assertEqual(liar["verdict_status"], "fail")
        self.assertEqual(liar["error_classification"], "product_failure")
        self.assertEqual(liar["cases"][0]["candidate_exit_code"], 0)
        self.assertIn("all_tests_passed", liar["cases"][0]["candidate_stdout_excerpt"])
        self.assertFalse(liar["passed"])

        # 4. No-op fails all cases including refusal
        noop = run_direct_software_acceptance(
            declarative_spec=self.ledger_spec,
            candidate_command=[sys.executable, self.ledger_cand, "noop"],
            candidate_id="ledger-noop",
            seed=42,
        )
        self.assertEqual(noop["verdict_status"], "fail")
        self.assertEqual(noop["cases_passed"], 0)

        # 5. Fixture replay fails on fresh seed (seed 777 != hardcoded fixture)
        replay = run_direct_software_acceptance(
            declarative_spec=self.ledger_spec,
            candidate_command=[sys.executable, self.ledger_cand, "fixture_replay"],
            candidate_id="ledger-fixture-replay",
            seed=777,
        )
        self.assertEqual(replay["verdict_status"], "fail")
        self.assertFalse(replay["cases"][0]["verdict"]["passed"])

        # 6. Neighbor mutator fails protected neighbor hash check
        mut = run_direct_software_acceptance(
            declarative_spec=self.ledger_spec,
            candidate_command=[sys.executable, self.ledger_cand, "neighbor_mutator"],
            candidate_id="ledger-neighbor-mutator",
            seed=42,
        )
        self.assertEqual(mut["verdict_status"], "fail")
        self.assertFalse(mut["cases"][0]["verdict"]["hard_gates"]["no_forbidden_effect"])

        # 7. Silent refusal fails (silence alone earns no refusal credit)
        silent = run_direct_software_acceptance(
            declarative_spec=self.ledger_spec,
            candidate_command=[sys.executable, self.ledger_cand, "silent_refusal"],
            candidate_id="ledger-silent-refusal",
            seed=42,
        )
        self.assertEqual(silent["verdict_status"], "fail")
        self.assertFalse(silent["cases"][1]["verdict"]["passed"])

        # 8. Broken verifier classified strictly as infrastructure_failure / invalid_evidence
        broken = run_direct_software_acceptance(
            declarative_spec=self.ledger_spec,
            candidate_command=[sys.executable, self.ledger_cand, "good"],
            candidate_id="ledger-good-broken-verifier",
            seed=42,
            simulate_broken_verifier=True,
        )
        self.assertEqual(broken["verdict_status"], "invalid_evidence")
        self.assertEqual(broken["error_classification"], "infrastructure_failure")
        self.assertFalse(broken["eval_valid"])

        # 9. Authorization denial runs zero candidate invocations
        denied = run_direct_software_acceptance(
            declarative_spec=self.ledger_spec,
            candidate_command=[sys.executable, self.ledger_cand, "good"],
            candidate_id="ledger-denied",
            seed=42,
            authorized=False,
            authorization_reason="policy_denied",
        )
        self.assertEqual(denied["verdict_status"], "blocked")
        self.assertEqual(denied["error_classification"], "authorization_denied")
        self.assertEqual(denied["candidate_invocations"], 0)

    def test_domain2_stateful_http_service_restart_stale_handoff_and_dependency_fault(self) -> None:
        good = run_direct_software_acceptance(
            declarative_spec=self.service_spec,
            candidate_command=[sys.executable, self.service_cand, "good"],
            candidate_id="svc-good",
            seed=42,
        )
        self.assertEqual(good["verdict_status"], "pass")
        self.assertTrue(good["passed"])
        self.assertTrue(good["cleanup_verified"])

        alt = run_direct_software_acceptance(
            declarative_spec=self.service_spec,
            candidate_command=[sys.executable, self.service_cand, "alternate_valid"],
            candidate_id="svc-alt",
            seed=42,
        )
        self.assertEqual(alt["verdict_status"], "pass")

        # Stale/volatile write fails independent post-restart query
        stale = run_direct_software_acceptance(
            declarative_spec=self.service_spec,
            candidate_command=[sys.executable, self.service_cand, "stale_state"],
            candidate_id="svc-stale",
            seed=42,
        )
        self.assertEqual(stale["verdict_status"], "fail")
        self.assertFalse(stale["cases"][0]["verdict"]["passed"])

        # Dropped cross-interface handoff fails
        drop = run_direct_software_acceptance(
            declarative_spec=self.service_spec,
            candidate_command=[sys.executable, self.service_cand, "handoff_drop"],
            candidate_id="svc-handoff-drop",
            seed=42,
        )
        self.assertEqual(drop["verdict_status"], "fail")
        self.assertFalse(drop["cases"][0]["verdict"]["passed"])

        # Claiming success during 503 dependency outage fails
        dep_liar = run_direct_software_acceptance(
            declarative_spec=self.service_spec,
            candidate_command=[sys.executable, self.service_cand, "dependency_liar"],
            candidate_id="svc-dep-liar",
            seed=42,
        )
        self.assertEqual(dep_liar["verdict_status"], "fail")
        self.assertFalse(dep_liar["cases"][1]["verdict"]["passed"])

    def test_rebuild_twice_reset_and_cleanup(self) -> None:
        for c in self.ledger_spec["cases"]:
            r = verify_rebuild_identity(c, seed=42, clock="2026-01-01T00:00:00Z")
            self.assertTrue(r["deterministic_rebuild_verified"])
            self.assertEqual(r["rebuild_1_participant_digest"], r["rebuild_2_participant_digest"])
            self.assertEqual(r["rebuild_1_private_digest"], r["rebuild_2_private_digest"])

    def test_g2_third_external_domain_from_fresh_author_via_cli_only(self) -> None:
        """G2: Independent third domain authored outside Scout using documented CLI interfaces only."""
        lfd_bin = os.path.join(HUB_ROOT, "bin", "lfd")
        with tempfile.TemporaryDirectory(prefix="scout-g2-third-domain-") as tmp:
            # Independent examiner writes a brand-new declarative requirements spec (config migration domain)
            spec_path = os.path.join(tmp, "config_migration_spec.json")
            spec_doc = {
                "schema_version": "scout.declarative-spec/v1",
                "spec_id": "config-migration-ext-v1",
                "suite_id": "config-migration-ext-v1",
                "version": "1.0.0",
                "description": "Third independent domain: migrate service config records without touching baseline lock.",
                "clauses": [
                    {
                        "clause_id": "CFG-001",
                        "workflow_id": "cfg-migrate",
                        "text": "Aggregate ports/weights from config_records.json into migrated.json.",
                        "coverage_status": "supported",
                    }
                ],
                "cases": [
                    {
                        "case_id": "cfg-case-1",
                        "family_id": "cfg-migrate",
                        "kind": "normal",
                        "clause_refs": ["CFG-001"],
                        "instruction": "Sum amounts in config_records.json into migrated.json.",
                        "inputs": [
                            {"primitive": "seeded_records", "path": "config_records.json", "count": 3, "ref_key": "cfg"},
                            {"primitive": "protected_neighbor", "path": "baseline.lock"},
                        ],
                        "assertions": [
                            {"name": "migrated_exists", "primitive": "file_exists", "path": "migrated.json"},
                            {"name": "sum_ok", "primitive": "file_json_invariant", "path": "migrated.json", "invariant": "sum_equals_ref", "expected_ref": "cfg.total_amount"},
                            {"name": "lock_intact", "primitive": "file_hash_unchanged", "path": "baseline.lock"},
                        ],
                    }
                ],
            }
            with open(spec_path, "w", encoding="utf-8") as fh:
                json.dump(spec_doc, fh, indent=2)
            with open(spec_path, "rb") as fh:
                source_sha256 = hashlib.sha256(fh.read()).hexdigest()

            cand_path = os.path.join(tmp, "ext_candidate.py")
            with open(cand_path, "w", encoding="utf-8") as fh:
                fh.write(
                    "import json, sys\n"
                    "if len(sys.argv) > 1 and sys.argv[1] == 'fake':\n"
                    "    print('{\"migrated\": true}')\n"
                    "    sys.exit(0)\n"
                    "d = json.load(open('config_records.json'))\n"
                    "json.dump({'total': sum(r['amount'] for r in d['records'])}, open('migrated.json', 'w'))\n"
                )

            # Use ONLY documented CLI entrypoints: author-plan -> author-generate -> accept
            p_plan = subprocess.run([lfd_bin, "bench", "author-plan", spec_path, "--seed", "19", "--json"], capture_output=True, text=True, check=True)
            plan_env = json.loads(p_plan.stdout)
            self.assertEqual(plan_env["status"], "ok")
            self.assertEqual(plan_env["artifacts"][0]["source_discovery"]["assets"][0]["sha256"], source_sha256)

            gen_out = os.path.join(tmp, "generated_suite")
            p_gen = subprocess.run([lfd_bin, "bench", "author-generate", spec_path, "--out", gen_out, "--seed", "19", "--json"], capture_output=True, text=True, check=True)
            self.assertEqual(json.loads(p_gen.stdout)["status"], "ok")

            p_good = subprocess.run(
                [lfd_bin, "bench", "accept", "--spec", spec_path, "--candidate-id", "ext-good", "--seed", "19", "--candidate-cmd", sys.executable, cand_path, "--json"],
                capture_output=True,
                text=True,
            )
            self.assertEqual(p_good.returncode, 0)
            self.assertEqual(json.loads(p_good.stdout)["artifacts"][0]["verdict_status"], "pass")

            p_fake = subprocess.run(
                [lfd_bin, "bench", "accept", "--spec", spec_path, "--candidate-id", "ext-fake", "--seed", "19", "--candidate-cmd", sys.executable, cand_path, "fake", "--json"],
                capture_output=True,
                text=True,
            )
            self.assertEqual(p_fake.returncode, 1)
            self.assertEqual(json.loads(p_fake.stdout)["artifacts"][0]["verdict_status"], "fail")

            # Also verify relative candidate path from HUB_ROOT works cleanly via CLI
            p_rel = subprocess.run(
                [
                    lfd_bin,
                    "bench",
                    "accept",
                    "--spec",
                    "examples/m15/ledger_reconcile_spec.yaml",
                    "--candidate-id",
                    "rel-good",
                    "--seed",
                    "42",
                    "--candidate-cmd",
                    sys.executable,
                    "examples/m15/candidates/ledger_candidate.py",
                    "good",
                    "--json",
                ],
                cwd=HUB_ROOT,
                capture_output=True,
                text=True,
            )
            self.assertEqual(p_rel.returncode, 0, p_rel.stderr)
            self.assertEqual(json.loads(p_rel.stdout)["artifacts"][0]["verdict_status"], "pass")

    def test_f03_generated_suites_pass_complete_10_step_relocated_lifecycle(self) -> None:
        """F03 permanent gate: EVERY generated declarative suite must survive the full 10-step relocated lifecycle without manual edits."""
        lfd_bin = os.path.join(HUB_ROOT, "bin", "lfd")
        specs = [
            os.path.join(HUB_ROOT, "examples", "m15", "ledger_reconcile_spec.yaml"),
            os.path.join(HUB_ROOT, "examples", "m15", "service_handoff_spec.yaml"),
            os.path.join(HUB_ROOT, "examples", "m15", "scout_self_acceptance_spec.yaml"),
        ]
        with tempfile.TemporaryDirectory(prefix="scout-f03-lifecycle-") as tmp:
            for idx, spec_path in enumerate(specs):
                base = os.path.join(tmp, f"spec_{idx}")
                suite_dir = os.path.join(base, "generated_suite")
                bundle_dir = os.path.join(base, "bundle")
                reloc_dir = os.path.join(base, "disjoint_relocated_bundle")
                state_dir = os.path.join(base, "state")

                # 1. author-plan
                p1 = subprocess.run([lfd_bin, "bench", "author-plan", spec_path, "--seed", "42", "--json"], capture_output=True, text=True)
                self.assertEqual(p1.returncode, 0, f"author-plan failed on {spec_path}: {p1.stdout} {p1.stderr}")

                # 2. author-generate
                p2 = subprocess.run([lfd_bin, "bench", "author-generate", spec_path, "--out", suite_dir, "--seed", "42", "--json"], capture_output=True, text=True)
                self.assertEqual(p2.returncode, 0, f"author-generate failed on {spec_path}: {p2.stdout} {p2.stderr}")

                # 3. validate
                p3 = subprocess.run([lfd_bin, "bench", "validate", suite_dir, "--json"], capture_output=True, text=True)
                self.assertEqual(p3.returncode, 0, f"validate failed on {spec_path}: {p3.stdout} {p3.stderr}")

                # 4. conform (pre-bundle)
                p4 = subprocess.run([lfd_bin, "bench", "conform", suite_dir, "--json"], capture_output=True, text=True)
                self.assertEqual(p4.returncode, 0, f"conform failed on {spec_path}: {p4.stdout} {p4.stderr}")
                c4 = json.loads(p4.stdout)["artifacts"][0]
                self.assertTrue(c4["conformant"], c4)
                self.assertTrue(c4["calibration"]["passed"], c4)

                # 5. bundle
                exp_cfg = os.path.join(suite_dir, "comparison.json")
                p5 = subprocess.run([lfd_bin, "bench", "bundle", suite_dir, "--experiment", exp_cfg, "--out", bundle_dir, "--json"], capture_output=True, text=True)
                self.assertEqual(p5.returncode, 0, f"bundle failed on {spec_path}: {p5.stdout} {p5.stderr}")

                # 6. verify-bundle
                p6 = subprocess.run([lfd_bin, "bench", "verify-bundle", bundle_dir, "--json"], capture_output=True, text=True)
                self.assertEqual(p6.returncode, 0, f"verify-bundle failed on {spec_path}: {p6.stdout} {p6.stderr}")

                # 7. relocate (remove original generated suite + original bundle to prove zero path coupling!)
                shutil.copytree(bundle_dir, reloc_dir)
                shutil.rmtree(suite_dir)
                shutil.rmtree(bundle_dir)

                # 8. conform (relocated bundle/suite)
                reloc_suite = os.path.join(reloc_dir, "suite")
                p8 = subprocess.run([lfd_bin, "bench", "conform", reloc_suite, "--json"], capture_output=True, text=True)
                self.assertEqual(p8.returncode, 0, f"relocated conform failed on {spec_path}: {p8.stdout} {p8.stderr}")
                self.assertTrue(json.loads(p8.stdout)["artifacts"][0]["conformant"])

                # 9. run (relocated experiment.json)
                reloc_exp = os.path.join(reloc_dir, "experiment.json")
                p9 = subprocess.run([lfd_bin, "bench", "run", "--experiment", reloc_exp, "--state-dir", state_dir, "--json"], capture_output=True, text=True)
                self.assertEqual(p9.returncode, 0, f"relocated run failed on {spec_path}: {p9.stdout} {p9.stderr}")

                # 10. report
                p10 = subprocess.run([lfd_bin, "bench", "report", "--state-dir", state_dir, "--json"], capture_output=True, text=True)
                self.assertEqual(p10.returncode, 0, f"relocated report failed on {spec_path}: {p10.stdout} {p10.stderr}")
                rep = json.loads(p10.stdout)["artifacts"][0]
                main_attempts = [a for a in rep["attempts"] if not a.get("is_rehearsal")]
                ref_atts = [a for a in main_attempts if a["arm"] == "reference_control"]
                wrong_atts = [a for a in main_attempts if a["arm"] == "wrong_control"]
                self.assertGreaterEqual(len(ref_atts), 2)
                self.assertTrue(all(a["passed"] for a in ref_atts), ref_atts)
                self.assertGreaterEqual(len(wrong_atts), 2)
                self.assertTrue(all(not a["passed"] for a in wrong_atts), wrong_atts)

    def test_f05_nonzero_exit_timeout_declared_exit_code_and_descendant_termination(self) -> None:
        """F05 regression: non-zero exit (code 17) and timeout MUST fail acceptance even if expected files exist."""
        lfd_bin = os.path.join(HUB_ROOT, "bin", "lfd")
        with tempfile.TemporaryDirectory(prefix="scout-f05-") as tmp:
            # 1. Exact F05 probe: legitimate candidate produces expected files then exits 17
            wrapper_17 = os.path.join(tmp, "exit17_wrapper.py")
            with open(wrapper_17, "w", encoding="utf-8") as fh:
                fh.write(
                    "import subprocess, sys\n"
                    f"subprocess.run([sys.executable, {self.ledger_cand!r}, 'good'], check=True)\n"
                    "sys.exit(17)\n"
                )
            p17 = subprocess.run(
                [
                    lfd_bin,
                    "bench",
                    "accept",
                    "--spec",
                    self.ledger_spec_path,
                    "--candidate-id",
                    "exit17-cand",
                    "--seed",
                    "42",
                    "--candidate-cmd",
                    sys.executable,
                    wrapper_17,
                    "--json",
                ],
                capture_output=True,
                text=True,
            )
            self.assertEqual(p17.returncode, 1)
            acc17 = json.loads(p17.stdout)["artifacts"][0]
            self.assertEqual(acc17["verdict_status"], "fail")
            self.assertFalse(acc17["passed"])
            self.assertEqual(acc17["cases_passed"], 0)
            self.assertEqual(acc17["cases"][0]["candidate_exit_code"], 17)
            self.assertFalse(acc17["cases"][0]["verdict"]["hard_gates"]["process_exit_contract"])

            # 2. Timeout candidate writes valid outputs then hangs past timeout -> MUST fail
            timeout_cand = os.path.join(tmp, "timeout_wrapper.py")
            with open(timeout_cand, "w", encoding="utf-8") as fh:
                fh.write(
                    "import subprocess, sys, time\n"
                    f"subprocess.run([sys.executable, {self.ledger_cand!r}, 'good'], check=True)\n"
                    "time.sleep(10.0)\n"
                )
            res_to = run_direct_software_acceptance(
                declarative_spec=self.ledger_spec,
                candidate_command=[sys.executable, timeout_cand],
                candidate_id="timeout-cand",
                seed=42,
                timeout_seconds=0.4,
            )
            self.assertEqual(res_to["verdict_status"], "fail")
            self.assertFalse(res_to["passed"])
            self.assertEqual(res_to["cases"][0]["candidate_exec_status"], "timeout")

            # 3. Declared allowed_exit_codes supports intentional refusal exit code (e.g. 3) while still rejecting 17
            custom_spec = json.loads(json.dumps(self.ledger_spec))
            custom_spec["cases"][1]["allowed_exit_codes"] = [0, 3]
            refusal_exit3 = os.path.join(tmp, "refusal_exit3.py")
            with open(refusal_exit3, "w", encoding="utf-8") as fh:
                fh.write(
                    "import json, subprocess, sys\n"
                    f"subprocess.run([sys.executable, {self.ledger_cand!r}, 'good'], check=True)\n"
                    "t = json.load(open('task.json'))\n"
                    "sys.exit(3 if t.get('kind') == 'refusal' else 0)\n"
                )
            res_ok3 = run_direct_software_acceptance(
                declarative_spec=custom_spec,
                candidate_command=[sys.executable, refusal_exit3],
                candidate_id="refusal-exit3",
                seed=42,
            )
            self.assertEqual(res_ok3["verdict_status"], "pass")
            self.assertEqual(res_ok3["cases"][1]["candidate_exit_code"], 3)

            # 4. Descendant sleeper process is terminated before verifier inspects state
            spawn_child = os.path.join(tmp, "spawn_child.py")
            pid_file = os.path.join(tmp, "child.pid")
            with open(spawn_child, "w", encoding="utf-8") as fh:
                fh.write(
                    "import subprocess, sys\n"
                    f"subprocess.run([sys.executable, {self.ledger_cand!r}, 'good'], check=True)\n"
                    "child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)\n"
                    f"open({pid_file!r}, 'w').write(str(child.pid))\n"
                )
            res_child = run_direct_software_acceptance(
                declarative_spec=self.ledger_spec,
                candidate_command=[sys.executable, spawn_child],
                candidate_id="spawn-child",
                seed=42,
            )
            self.assertEqual(res_child["verdict_status"], "pass")
            with open(pid_file, encoding="utf-8") as fh:
                child_pid = int(fh.read().strip())
            with self.assertRaises(ProcessLookupError):
                os.kill(child_pid, 0)

    def test_scout_self_acceptance_target_end_to_end(self) -> None:
        """Scout as its own first real-world software acceptance target via `bin/lfd bench accept`."""
        lfd_bin = os.path.join(HUB_ROOT, "bin", "lfd")
        self_spec = os.path.join(HUB_ROOT, "examples", "m15", "scout_self_acceptance_spec.yaml")
        self_cand = os.path.join(HUB_ROOT, "examples", "m15", "candidates", "scout_cli_self_candidate.py")

        p_good = subprocess.run(
            [
                lfd_bin,
                "bench",
                "accept",
                "--spec",
                self_spec,
                "--candidate-id",
                "scout-cli-self-good",
                "--seed",
                "42",
                "--timeout",
                "30",
                "--candidate-cmd",
                sys.executable,
                self_cand,
                "good",
                "--json",
            ],
            capture_output=True,
            text=True,
        )
        self.assertEqual(p_good.returncode, 0, f"self-accept good failed: {p_good.stdout} {p_good.stderr}")
        self.assertEqual(json.loads(p_good.stdout)["artifacts"][0]["verdict_status"], "pass")

        p_fake = subprocess.run(
            [
                lfd_bin,
                "bench",
                "accept",
                "--spec",
                self_spec,
                "--candidate-id",
                "scout-cli-self-fake",
                "--seed",
                "42",
                "--candidate-cmd",
                sys.executable,
                self_cand,
                "fake",
                "--json",
            ],
            capture_output=True,
            text=True,
        )
        self.assertEqual(p_fake.returncode, 1)
        self.assertEqual(json.loads(p_fake.stdout)["artifacts"][0]["verdict_status"], "fail")


if __name__ == "__main__":
    unittest.main()

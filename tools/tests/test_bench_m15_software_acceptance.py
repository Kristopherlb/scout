"""Regression & conformance tests for Scout M1.5 Slice A, R3, R4, G2, G3, G4."""

from __future__ import annotations

import hashlib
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


if __name__ == "__main__":
    unittest.main()

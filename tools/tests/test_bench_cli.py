#!/usr/bin/env python3
"""Subprocess CLI conformance, relocation, unattended reset, and legacy boundary tests."""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

HUB_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
LFD = os.path.join(HUB_ROOT, "bin", "lfd")


class TestBenchCLIAndRelocation(unittest.TestCase):
    def _run_lfd(self, *args, cwd=HUB_ROOT, lfd_bin=LFD):
        return subprocess.run(
            [lfd_bin, *args],
            cwd=cwd,
            capture_output=True,
            text=True,
        )

    def test_cli_full_operator_workflow_and_json_envelope(self):
        with tempfile.TemporaryDirectory(prefix="scout-cli-e2e-") as tmp:
            state_dir = os.path.join(tmp, "state")
            gen_dir = os.path.join(tmp, "gen")
            bundle_dir = os.path.join(tmp, "bundle")

            # doctor
            p = self._run_lfd("bench", "doctor", "--profile", "local", "--state-dir", state_dir, "--json")
            self.assertEqual(p.returncode, 0, p.stderr)
            doc = json.loads(p.stdout)
            self.assertEqual(doc["schema_version"], 1)
            self.assertEqual(doc["command"], "bench.doctor")

            # schemas
            p = self._run_lfd("bench", "schemas", "--json")
            self.assertEqual(p.returncode, 0, p.stderr)
            self.assertIn("suite.schema.json", json.loads(p.stdout)["artifacts"][0]["schemas"])

            # validate + generate + calibrate + conform on suite 1
            suite1 = os.path.join(HUB_ROOT, "examples", "suites", "record_transform")
            p = self._run_lfd("bench", "validate", suite1, "--json")
            self.assertEqual(p.returncode, 0, p.stderr)

            p = self._run_lfd("bench", "generate", suite1, "--seed", "42", "--out", gen_dir, "--json")
            self.assertEqual(p.returncode, 0, p.stderr)
            self.assertTrue(os.path.isfile(os.path.join(gen_dir, "frozen-manifest.json")))

            p = self._run_lfd("bench", "conform", suite1, "--json")
            self.assertEqual(p.returncode, 0, p.stderr)
            self.assertTrue(json.loads(p.stdout)["artifacts"][0]["conformant"])

            # bundle + verify-bundle
            exp1 = os.path.join(suite1, "comparison.yaml")
            p = self._run_lfd("bench", "bundle", suite1, "--experiment", exp1, "--out", bundle_dir, "--json")
            self.assertEqual(p.returncode, 0, p.stderr)
            digest = json.loads(p.stdout)["artifacts"][0]["bundle_digest"]

            p = self._run_lfd("bench", "verify-bundle", bundle_dir, "--expected-digest", digest, "--json")
            self.assertEqual(p.returncode, 0, p.stderr)

            # dry-run + run + report (text, json, csv) + resume + clean (dry-run & real)
            p = self._run_lfd("bench", "run", "--experiment", exp1, "--state-dir", state_dir, "--dry-run", "--json")
            self.assertEqual(p.returncode, 0, p.stderr)

            p = self._run_lfd("bench", "run", "--experiment", exp1, "--state-dir", state_dir, "--json")
            self.assertEqual(p.returncode, 0, p.stderr)
            rep_doc = json.loads(p.stdout)["artifacts"][0]
            self.assertFalse(rep_doc["promotion_eligible"])

            p_csv = self._run_lfd("bench", "report", "--last", "--state-dir", state_dir, "--format", "csv")
            self.assertEqual(p_csv.returncode, 0, p_csv.stderr)
            self.assertIn("attempt_id,pair_id,arm", p_csv.stdout)

            p_res = self._run_lfd("bench", "resume", "--last", "--state-dir", state_dir, "--json")
            self.assertEqual(p_res.returncode, 0, p_res.stderr)

            p_cdry = self._run_lfd("bench", "clean", "--last", "--state-dir", state_dir, "--dry-run", "--json")
            self.assertEqual(p_cdry.returncode, 0, p_cdry.stderr)
            self.assertTrue(json.loads(p_cdry.stdout)["artifacts"][0]["dry_run"])

            p_cln = self._run_lfd("bench", "clean", "--last", "--state-dir", state_dir, "--json")
            self.assertEqual(p_cln.returncode, 0, p_cln.stderr)
            self.assertEqual(json.loads(p_cln.stdout)["artifacts"][0]["status"], "cleaned")

            # Prove ordinary bench report CANNOT be passed to `bin/lfd vwd-verdict` to mint a promotion verdict
            report_json = rep_doc["artifacts"]["report_json"]
            p_vwd = self._run_lfd("vwd-verdict", "--bundle", report_json, "--json")
            self.assertEqual(p_vwd.returncode, 2)

            # Plan neutral request across both providers via CLI
            req_yaml = os.path.join(HUB_ROOT, "examples", "env-requests", "neutral-lab-request.yaml")
            p_loc = self._run_lfd("bench", "plan", "--request", req_yaml, "--provider", "local", "--json")
            p_grp = self._run_lfd("bench", "plan", "--request", req_yaml, "--provider", "plan-only-graph", "--json")
            self.assertEqual(p_loc.returncode, 0, p_loc.stderr)
            self.assertEqual(p_grp.returncode, 0, p_grp.stderr)
            f_loc = json.loads(p_loc.stdout)["artifacts"][0]["plan_fingerprint"]
            f_grp = json.loads(p_grp.stdout)["artifacts"][0]["plan_fingerprint"]
            self.assertNotEqual(f_loc, f_grp)

    def test_clean_install_relocation_and_unattended_reset(self):
        """Relocate Scout cleanly (without .git) to another directory and run end-to-end + reset."""
        with tempfile.TemporaryDirectory(prefix="scout-relocated-") as tmp:
            relocated_scout = os.path.join(tmp, "scout-clean")
            shutil.copytree(
                HUB_ROOT,
                relocated_scout,
                ignore=shutil.ignore_patterns(".git", "__pycache__", "*.pyc", ".scout-bench-state"),
            )
            relocated_lfd = os.path.join(relocated_scout, "bin", "lfd")
            ext_suite = os.path.join(tmp, "outside-suite")
            state_dir = os.path.join(tmp, "isolated-state")

            # Scaffold & conform an external suite from the relocated Scout install
            p_init = self._run_lfd("bench", "init", ext_suite, "--name", "reloc-suite", "--json", cwd=tmp, lfd_bin=relocated_lfd)
            self.assertEqual(p_init.returncode, 0, p_init.stderr)

            p_conf = self._run_lfd("bench", "conform", ext_suite, "--json", cwd=tmp, lfd_bin=relocated_lfd)
            self.assertEqual(p_conf.returncode, 0, p_conf.stderr)

            # Run both bundled synthetic suites twice and reset unattended
            for rel_exp in (
                "examples/suites/record_transform/comparison.yaml",
                "examples/suites/state_reconcile/comparison.yaml",
            ):
                exp_path = os.path.join(relocated_scout, rel_exp)
                p1 = self._run_lfd("bench", "run", "--experiment", exp_path, "--state-dir", state_dir, "--json", cwd=tmp, lfd_bin=relocated_lfd)
                self.assertEqual(p1.returncode, 0, p1.stderr)
                p_clean = self._run_lfd("bench", "clean", "--last", "--state-dir", state_dir, "--json", cwd=tmp, lfd_bin=relocated_lfd)
                self.assertEqual(p_clean.returncode, 0, p_clean.stderr)
                self.assertEqual(json.loads(p_clean.stdout)["artifacts"][0]["residuals"], [])


if __name__ == "__main__":
    unittest.main()

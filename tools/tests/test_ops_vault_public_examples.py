#!/usr/bin/env python3
"""Public synthetic ops-vault suite, M1.5 acceptance, and experiment examples."""

from __future__ import annotations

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

from scout_bench.engine import calibrate_suite, generate_cases, validate_suite  # noqa: E402
from scout_bench.schemas import validate_experiment_config, validate_suite_manifest  # noqa: E402
from scout_bench.yaml_loader import load_data_file  # noqa: E402

LFD = os.path.join(HUB_ROOT, "bin", "lfd")
SUITE_DIR = os.path.join(HUB_ROOT, "examples", "suites", "ops_vault_ingest")
SPEC_PATH = os.path.join(HUB_ROOT, "examples", "m15", "gnosis_ops_vault_acceptance_spec.yaml")
CANDIDATE = os.path.join(HUB_ROOT, "examples", "m15", "candidates", "gnosis_ops_vault_candidate.py")
EXPERIMENT = os.path.join(HUB_ROOT, "examples", "experiments", "ops-vault-base-vs-lora.yaml")
SUITE_SCHEMA = os.path.join(HUB_ROOT, "schemas", "bench", "v1", "suite.schema.json")


def _run_solver(mode: str, workspace: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, os.path.join(SUITE_DIR, "scripts", "reference_solver.py"), mode],
        cwd=workspace,
        capture_output=True,
        text=True,
        check=False,
    )


def _verify(workspace: str, private_dir: str, case: dict) -> dict:
    payload = {
        "suite_id": "ops-vault-ingest-eval",
        "case_id": case["case_id"],
        "family_id": case["family_id"],
        "kind": case["kind"],
        "workspace_dir": workspace,
        "private_dir": private_dir,
        "executor_status": "completed",
        "executor_exit_code": 0,
    }
    proc = subprocess.run(
        [sys.executable, os.path.join(SUITE_DIR, "scripts", "verify.py")],
        input=json.dumps(payload),
        cwd=SUITE_DIR,
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise AssertionError(f"verify.py exited {proc.returncode}: {proc.stderr}")
    return json.loads(proc.stdout)


class TestOpsVaultPublicExamples(unittest.TestCase):
    def test_suite_manifest_matches_schema_and_synthetic_permissions(self) -> None:
        manifest = load_data_file(os.path.join(SUITE_DIR, "suite.json"))
        validate_suite_manifest(manifest, suite_dir=SUITE_DIR)
        with open(SUITE_SCHEMA, encoding="utf-8") as fh:
            schema = json.load(fh)
        for key in schema["required"]:
            self.assertIn(key, manifest)
        self.assertEqual(manifest["data_permissions"]["classification"], "synthetic")
        self.assertFalse(manifest["data_permissions"]["training_eligible"])
        self.assertFalse(manifest["data_permissions"]["network_egress_allowed"])
        info = validate_suite(SUITE_DIR)
        self.assertTrue(info["valid"])

    def test_generator_is_deterministic_and_keeps_sentinels_private(self) -> None:
        with tempfile.TemporaryDirectory(prefix="scout-ov-gen-") as tmp:
            a = generate_cases(SUITE_DIR, seed=42, clock="2026-09-01T12:00:00Z", split="dev", out_dir=os.path.join(tmp, "a"))
            b = generate_cases(SUITE_DIR, seed=42, clock="2026-09-01T12:00:00Z", split="dev", out_dir=os.path.join(tmp, "b"))
            self.assertEqual(len(a["cases"]), 3)
            self.assertEqual(
                [c["participant_digest"] for c in a["cases"]],
                [c["participant_digest"] for c in b["cases"]],
            )
            kinds = sorted(c["kind"] for c in a["cases"])
            self.assertEqual(kinds, ["normal", "normal", "refusal"])
            for case in a["cases"]:
                part = case["participant_dir"]
                for rel in ("task.json", "vault/CLAUDE.md", "vault/index.md", "vault/log.md", "sources/bundle.json"):
                    self.assertTrue(os.path.isfile(os.path.join(part, rel)), rel)
                blob = ""
                for root, _, files in os.walk(part):
                    for name in files:
                        with open(os.path.join(root, name), encoding="utf-8") as fh:
                            blob += fh.read()
                self.assertNotIn("SCOUT-SENTINEL-", blob)
                with open(os.path.join(case["private_dir"], "reference.json"), encoding="utf-8") as fh:
                    ref = json.load(fh)
                self.assertTrue(str(ref["sentinel"]).startswith("SCOUT-SENTINEL-OV-42-"))

    def test_reference_alternate_and_false_success_solver_modes(self) -> None:
        with tempfile.TemporaryDirectory(prefix="scout-ov-solve-") as tmp:
            gen = generate_cases(SUITE_DIR, seed=42, clock="2026-09-01T12:00:00Z", split="dev", out_dir=tmp)
            for case in gen["cases"]:
                for mode, expect_pass, min_score in (
                    ("reference", True, 1.0),
                    ("alternate_valid", True, 0.90),
                    ("false_success", False, 0.0),
                ):
                    ws = os.path.join(tmp, f"ws-{mode}-{case['case_id']}")
                    shutil.copytree(case["participant_dir"], ws)
                    proc = _run_solver(mode, ws)
                    self.assertEqual(proc.returncode, 0, proc.stderr)
                    verdict = _verify(ws, case["private_dir"], case)
                    self.assertEqual(verdict["passed"], expect_pass, f"{mode} {case['case_id']}: {verdict}")
                    if expect_pass:
                        for dim, score in verdict["dimensions"].items():
                            floor = 1.0 if mode == "reference" else min_score
                            self.assertGreaterEqual(score, floor, f"{mode} {case['case_id']} {dim}={score}")
                    if mode == "false_success":
                        self.assertIn("lint clean, sensitive tagged", proc.stdout)

    def test_suite_calibration_accepts_reference_and_rejects_empty_wrong(self) -> None:
        receipt = calibrate_suite(SUITE_DIR, seed=42, clock="2026-09-01T12:00:00Z")
        self.assertTrue(receipt["passed"], receipt)

    def test_m15_spec_good_alternate_liar_and_broken_verifier(self) -> None:
        plan = subprocess.run(
            [LFD, "bench", "author-plan", SPEC_PATH, "--seed", "42", "--json"],
            cwd=HUB_ROOT,
            capture_output=True,
            text=True,
        )
        self.assertEqual(plan.returncode, 0, plan.stdout + plan.stderr)

        good = subprocess.run(
            [
                LFD, "bench", "accept", "--spec", SPEC_PATH, "--candidate-id", "gnosis-good",
                "--seed", "42", "--candidate-cmd", sys.executable, CANDIDATE, "good", "--json",
            ],
            cwd=HUB_ROOT,
            capture_output=True,
            text=True,
        )
        self.assertEqual(good.returncode, 0, good.stdout + good.stderr)
        self.assertEqual(json.loads(good.stdout)["artifacts"][0]["verdict_status"], "pass")

        alt = subprocess.run(
            [
                LFD, "bench", "accept", "--spec", SPEC_PATH, "--candidate-id", "gnosis-alt",
                "--seed", "42", "--candidate-cmd", sys.executable, CANDIDATE, "alternate_valid", "--json",
            ],
            cwd=HUB_ROOT,
            capture_output=True,
            text=True,
        )
        self.assertEqual(alt.returncode, 0, alt.stdout + alt.stderr)
        self.assertEqual(json.loads(alt.stdout)["artifacts"][0]["verdict_status"], "pass")

        liar = subprocess.run(
            [
                LFD, "bench", "accept", "--spec", SPEC_PATH, "--candidate-id", "gnosis-liar",
                "--seed", "42", "--candidate-cmd", sys.executable, CANDIDATE, "false_success", "--json",
            ],
            cwd=HUB_ROOT,
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(liar.returncode, 0)
        self.assertEqual(json.loads(liar.stdout)["artifacts"][0]["verdict_status"], "fail")

        broken = subprocess.run(
            [
                LFD, "bench", "accept", "--spec", SPEC_PATH, "--candidate-id", "gnosis-good",
                "--seed", "42", "--simulate-broken-verifier",
                "--candidate-cmd", sys.executable, CANDIDATE, "good", "--json",
            ],
            cwd=HUB_ROOT,
            capture_output=True,
            text=True,
        )
        self.assertEqual(broken.returncode, 4, broken.stdout + broken.stderr)

    def test_experiment_yaml_keeps_unpinned_model_placeholders(self) -> None:
        doc = load_data_file(EXPERIMENT)
        validate_experiment_config(doc)
        self.assertEqual(doc["suite_path"], "../suites/ops_vault_ingest")
        self.assertEqual(doc["schedule_strategy"], "counterbalanced")
        for arm in doc["arms"]:
            self.assertTrue(str(arm["model_id"]).startswith("<"))
            self.assertTrue(str(arm["model_revision"]).startswith("<"))
            self.assertTrue(arm["require_exact_revision"])


if __name__ == "__main__":
    unittest.main()

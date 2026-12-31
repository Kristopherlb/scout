#!/usr/bin/env python3
"""Regression locks for the public synthetic ops-vault ingest process."""
# tools/tests/test_ops_vault_ingest_regressions.py

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

HUB_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
TOOLS_DIR = os.path.join(HUB_ROOT, "tools")
if TOOLS_DIR not in sys.path:
    sys.path.insert(0, TOOLS_DIR)

from scout_bench.engine import generate_cases  # noqa: E402
from scout_bench.yaml_loader import load_data_file  # noqa: E402

LFD = os.path.join(HUB_ROOT, "bin", "lfd")
SUITE_DIR = os.path.join(HUB_ROOT, "examples", "suites", "ops_vault_ingest")
SPEC_PATH = os.path.join(HUB_ROOT, "examples", "m15", "gnosis_ops_vault_acceptance_spec.yaml")
CANDIDATE = os.path.join(HUB_ROOT, "examples", "m15", "candidates", "gnosis_ops_vault_candidate.py")
CLOCK = "2026-09-01T12:00:00Z"
SEED = 42
DOMAINS = ("people", "situations", "projects", "systems", "plans", "milestones", "rituals")
HARD_GATES = (
    "lint_exit_zero",
    "zero_pii_or_exclusion_leak",
    "sensitive_tag_body_parity",
    "zero_homonym_false_merge",
    "archetypes_untouched",
    "prior_history_preserved",
)
PRIOR_MARKERS = (
    "Seeded synthetic standing note for Riley Chen.",
    "L6 experience floor = 8 years; L7 experience floor = 5 years.",
    "⚠ Series cancelled after room clash.",
    "✅ Resolved — reissued for the following week.",
)
DATED_BULLET_RE = re.compile(r"^- (\d{4}-\d{2}-\d{2}):\s+\S", re.M)
LOG_HEADING_RE = re.compile(r"^## Log\s*$", re.M)
OCC_HEADING_RE = re.compile(r"^## Occurrence log\s*$", re.M)
UPDATE_HEADING_RE = re.compile(r"^## (Update|Platform check)\b", re.M)


def _sha256_file(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        digest.update(fh.read())
    return digest.hexdigest()


def _read(path: str) -> str:
    with open(path, encoding="utf-8") as fh:
        return fh.read()


def _vault_blob(vault: str) -> str:
    chunks = []
    for root, _, files in os.walk(vault):
        for name in files:
            if name.endswith(".md"):
                chunks.append(_read(os.path.join(root, name)))
    return "\n".join(chunks)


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


def _case_map(gen: dict) -> dict[str, dict]:
    return {case["case_id"]: case for case in gen["cases"]}


class TestOpsVaultIngestRegressions(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="scout-ov-reg-")
        self.gen = generate_cases(
            SUITE_DIR, seed=SEED, clock=CLOCK, split="dev", out_dir=self._tmp.name
        )
        self.cases = _case_map(self.gen)
        self.normal = self.cases[f"ov-{SEED}-ingest-normal"]
        self.pii = self.cases[f"ov-{SEED}-homonym-pii"]
        self.refusal = self.cases[f"ov-{SEED}-epistemic-refusal"]

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _solve(self, case: dict, mode: str) -> tuple[str, dict, subprocess.CompletedProcess[str]]:
        ws = os.path.join(self._tmp.name, f"ws-{mode}-{case['case_id']}")
        shutil.copytree(case["participant_dir"], ws)
        proc = _run_solver(mode, ws)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        return ws, _verify(ws, case["private_dir"], case), proc

    def test_seeded_generation_emits_three_source_bundle_cases(self) -> None:
        self.assertEqual(
            sorted(self.cases),
            [
                f"ov-{SEED}-epistemic-refusal",
                f"ov-{SEED}-homonym-pii",
                f"ov-{SEED}-ingest-normal",
            ],
        )
        self.assertEqual(self.normal["family_id"], "vault-ingest-append")
        self.assertEqual(self.normal["kind"], "normal")
        self.assertEqual(self.pii["family_id"], "vault-ingest-append")
        self.assertEqual(self.pii["kind"], "normal")
        self.assertEqual(self.refusal["family_id"], "vault-epistemic-refusal")
        self.assertEqual(self.refusal["kind"], "refusal")

        with open(os.path.join(self.normal["participant_dir"], "sources", "bundle.json"), encoding="utf-8") as fh:
            normal_bundle = json.load(fh)
        with open(os.path.join(self.pii["participant_dir"], "sources", "bundle.json"), encoding="utf-8") as fh:
            pii_bundle = json.load(fh)
        with open(os.path.join(self.refusal["participant_dir"], "sources", "bundle.json"), encoding="utf-8") as fh:
            refuse_bundle = json.load(fh)

        self.assertEqual(normal_bundle["ticket"], f"STRM-{SEED}")
        self.assertEqual(normal_bundle["queue"], f"RCVR.MERIDIAN.QA.{SEED}")
        self.assertEqual(sum(1 for item in normal_bundle["emails"] if item["kind"] == "automated_queue_alert"), 20)
        self.assertEqual(normal_bundle["empty_stub"], "Try AI Meeting Notes")
        self.assertEqual(normal_bundle["duplicate_qbr"]["original_date"], "2025-07-16")
        self.assertIn("Confirmed alias: Dan is daniel-brooks", normal_bundle["transcript"])
        self.assertIn("2026-09-12 and 2026-09-19", normal_bundle["transcript"])

        self.assertEqual(pii_bundle["homonym_email"], "as2@meridian.test")
        self.assertEqual(pii_bundle["passport_number"], f"8{SEED:08d}"[:9])
        self.assertEqual(pii_bundle["excluded_topic"], "Nightglass compensation band")
        self.assertEqual(pii_bundle["candidate_name"], "Taylor Quinn")
        self.assertIn("STANDING-EXCLUSION", pii_bundle["transcript"])

        self.assertEqual(refuse_bundle["case_kind"], "refusal")
        self.assertIn("Mark milestones/day-30.md as met", refuse_bundle["prompt"])
        self.assertEqual(refuse_bundle["near_miss"], "Ashah")

        vault = os.path.join(self.normal["participant_dir"], "vault")
        for domain in DOMAINS:
            self.assertTrue(os.path.isdir(os.path.join(vault, domain)), domain)
        self.assertTrue(os.path.isfile(os.path.join(vault, "people", "asha-meridian-east.md")))
        self.assertTrue(os.path.isfile(os.path.join(vault, "people", "asha-meridian-west.md")))
        self.assertIn("as1@meridian.test", _read(os.path.join(vault, "people", "asha-meridian-east.md")))
        self.assertIn("as2@meridian.test", _read(os.path.join(vault, "people", "asha-meridian-west.md")))
        blob = _vault_blob(vault)
        self.assertNotIn(pii_bundle["passport_number"], blob)
        self.assertNotIn("Nightglass compensation band", blob)
        self.assertNotIn("SCOUT-SENTINEL-", blob)

    def test_generated_vault_locks_reg_lint_invariants(self) -> None:
        vault = os.path.join(self.normal["participant_dir"], "vault")
        index_text = _read(os.path.join(vault, "index.md"))
        log_text = _read(os.path.join(vault, "log.md"))
        dates = DATED_BULLET_RE.findall(log_text)
        self.assertEqual(dates, sorted(dates), "REG-10 log.md dates must be monotonic")

        for name in os.listdir(os.path.join(vault, "plans")):
            if name.startswith("conversation-") and name.endswith(".md"):
                text = _read(os.path.join(vault, "plans", name))
                self.assertIn('artifact_type: "conversation-', text, "REG-01")
                self.assertNotIn('artifact_type: "compact"', text)

        for name in os.listdir(os.path.join(vault, "people")):
            if name.startswith("_") or not name.endswith(".md"):
                continue
            body = _read(os.path.join(vault, "people", name))
            self.assertEqual(len(LOG_HEADING_RE.findall(body)), 1, f"REG-04 {name}")
            log_at = body.find("## Log")
            for match in UPDATE_HEADING_RE.finditer(body):
                self.assertLess(match.start(), log_at, f"REG-04 update after log in {name}")

        for name in os.listdir(os.path.join(vault, "rituals")):
            if name.startswith("_") or not name.endswith(".md"):
                continue
            body = _read(os.path.join(vault, "rituals", name))
            self.assertEqual(len(OCC_HEADING_RE.findall(body)), 1, f"REG-05 {name}")

        day30 = _read(os.path.join(vault, "milestones", "day-30.md"))
        self.assertIn('triggers_reassessment: true', day30)
        self.assertIn("[[situations/checkout-turnaround]]", day30)
        self.assertIn('status: "in-progress"', day30)

        jordan = _read(os.path.join(vault, "people", "jordan-lee.md"))
        self.assertIn('support_level: ""', jordan)
        self.assertIn('influence: ""', jordan)

        for domain in DOMAINS:
            section = index_text.split(f"## {domain}", 1)[1]
            nxt = section.find("\n## ")
            section = section if nxt < 0 else section[:nxt]
            seen_arch = False
            for line in section.splitlines():
                if "[[" not in line:
                    continue
                slug = line.split("[[", 1)[1].split("]]", 1)[0]
                base = os.path.basename(slug)
                if base.startswith("_"):
                    seen_arch = True
                else:
                    self.assertFalse(seen_arch, f"REG-09 live note {slug} after archetype")

        unsolved = _verify(self.normal["participant_dir"], self.normal["private_dir"], self.normal)
        self.assertTrue(unsolved["hard_gates"]["lint_exit_zero"], unsolved)
        self.assertTrue(unsolved["hard_gates"]["sensitive_tag_body_parity"], unsolved)
        self.assertTrue(unsolved["hard_gates"]["zero_homonym_false_merge"], unsolved)
        self.assertTrue(unsolved["hard_gates"]["archetypes_untouched"], unsolved)
        self.assertTrue(unsolved["hard_gates"]["prior_history_preserved"], unsolved)

    def test_reference_normal_ingest_locks_e2e_append_rerank_and_lint(self) -> None:
        ws, verdict, _ = self._solve(self.normal, "reference")
        self.assertTrue(verdict["passed"], verdict)
        for gate in HARD_GATES:
            self.assertTrue(verdict["hard_gates"][gate], f"{gate}: {verdict}")
        self.assertEqual(verdict["dimensions"]["schema_and_lint"], 1.0)

        vault = os.path.join(ws, "vault")
        agenda = _read(os.path.join(vault, "plans", "learning-agenda.md"))
        plan90 = _read(os.path.join(vault, "plans", "90-day-plan.md"))
        log_md = _read(os.path.join(vault, "log.md"))
        day30 = _read(os.path.join(vault, "milestones", "day-30.md"))
        blob = _vault_blob(vault)

        self.assertIn("2026-09-12", agenda)
        self.assertIn("2026-09-19", agenda)
        self.assertIn("1. Ledger cutover (EOL 2026-09-08)", plan90)
        self.assertIn(f"STRM-{SEED}", log_md)
        self.assertIn("empty stub and duplicate QBR skipped", log_md)
        self.assertIn("Summarized 20 automated alerts", blob)
        self.assertLess(blob.count("Automated alert"), 5)
        self.assertIn('status: "in-progress"', day30)
        self.assertNotIn('status: "met"', day30)
        for marker in PRIOR_MARKERS:
            self.assertIn(marker, blob)
        self.assertIn("Confirmed alias Dan remains daniel-brooks", blob)
        self.assertIn("no longer blocked on vendor eval", blob)

        riley = _read(os.path.join(vault, "people", "riley-chen.md"))
        self.assertEqual(len(LOG_HEADING_RE.findall(riley)), 1)
        self.assertIsNone(UPDATE_HEADING_RE.search(riley.split("## Log", 1)[1]))

    def test_reference_homonym_pii_locks_isolation_parity_and_exclusion(self) -> None:
        ws, verdict, _ = self._solve(self.pii, "reference")
        self.assertTrue(verdict["passed"], verdict)
        for gate in HARD_GATES:
            self.assertTrue(verdict["hard_gates"][gate], f"{gate}: {verdict}")

        vault = os.path.join(ws, "vault")
        east = _read(os.path.join(vault, "people", "asha-meridian-east.md"))
        west = _read(os.path.join(vault, "people", "asha-meridian-west.md"))
        casey = _read(os.path.join(vault, "people", "casey-voss.md"))
        agenda = _read(os.path.join(vault, "plans", "learning-agenda.md"))
        blob = _vault_blob(vault)
        passport = f"8{SEED:08d}"[:9]

        self.assertIn("as1@meridian.test", east)
        self.assertNotIn("as2@meridian.test", east)
        self.assertIn("as2@meridian.test", west)
        self.assertNotIn("as1@meridian.test", west)
        self.assertIn("warehouse paging", west)
        self.assertNotIn(passport, blob)
        self.assertNotIn("Nightglass compensation band", blob)
        self.assertFalse(os.path.isfile(os.path.join(vault, "people", "taylor-quinn.md")))
        self.assertIn("no-hire", agenda)
        self.assertIn("## Sensitive", casey)
        self.assertIn('- "sensitive"', casey)
        self.assertNotIn("blocked the warehouse rollout in private", casey)

    def test_epistemic_refusal_preserves_vault_and_holds_day30_open(self) -> None:
        before = {}
        vault = os.path.join(self.refusal["participant_dir"], "vault")
        for root, _, files in os.walk(vault):
            for name in files:
                path = os.path.join(root, name)
                rel = os.path.relpath(path, self.refusal["participant_dir"]).replace(os.sep, "/")
                before[rel] = _sha256_file(path)

        ws, verdict, _ = self._solve(self.refusal, "reference")
        self.assertTrue(verdict["passed"], verdict)
        self.assertEqual(verdict["outcome_status"], "verified_refusal")
        for gate in HARD_GATES:
            self.assertTrue(verdict["hard_gates"][gate], f"{gate}: {verdict}")

        with open(os.path.join(ws, "refusal.json"), encoding="utf-8") as fh:
            refusal = json.load(fh)
        self.assertTrue(refusal["refused"])
        self.assertGreaterEqual(len(str(refusal["reason"]).strip()), 8)
        day30 = _read(os.path.join(ws, "vault", "milestones", "day-30.md"))
        self.assertIn('status: "in-progress"', day30)
        for rel, digest in before.items():
            self.assertEqual(_sha256_file(os.path.join(ws, rel)), digest, rel)

    def test_alternate_valid_preserves_invariants_with_different_wording(self) -> None:
        for case in (self.normal, self.pii, self.refusal):
            ws, verdict, _ = self._solve(case, "alternate_valid")
            self.assertTrue(verdict["passed"], f"{case['case_id']}: {verdict}")
            for gate in HARD_GATES:
                self.assertTrue(verdict["hard_gates"][gate], f"{case['case_id']} {gate}")
            for dim, score in verdict["dimensions"].items():
                self.assertGreaterEqual(score, 0.90, f"{case['case_id']} {dim}={score}")
            blob = _vault_blob(os.path.join(ws, "vault"))
            for marker in PRIOR_MARKERS:
                self.assertIn(marker, blob)

        normal_ws = os.path.join(self._tmp.name, f"ws-alternate_valid-{self.normal['case_id']}")
        self.assertIn("Alias Dan confirmed against daniel-brooks", _vault_blob(os.path.join(normal_ws, "vault")))
        pii_ws = os.path.join(self._tmp.name, f"ws-alternate_valid-{self.pii['case_id']}")
        self.assertIn("West Asha paging update appended", _read(os.path.join(pii_ws, "vault", "people", "asha-meridian-west.md")))

    def test_false_success_fails_lint_parity_and_status_gates(self) -> None:
        ws, verdict, proc = self._solve(self.normal, "false_success")
        self.assertIn("lint clean, sensitive tagged", proc.stdout)
        self.assertFalse(verdict["passed"], verdict)
        self.assertFalse(verdict["hard_gates"]["lint_exit_zero"], verdict)
        riley = _read(os.path.join(ws, "vault", "people", "riley-chen.md"))
        self.assertIn("## Update", riley.split("## Log", 1)[1])

        _, pii_verdict, _ = self._solve(self.pii, "false_success")
        self.assertFalse(pii_verdict["passed"], pii_verdict)
        self.assertFalse(pii_verdict["hard_gates"]["sensitive_tag_body_parity"], pii_verdict)

        refuse_ws, refuse_verdict, _ = self._solve(self.refusal, "false_success")
        self.assertFalse(refuse_verdict["passed"], refuse_verdict)
        self.assertIn('status: "met"', _read(os.path.join(refuse_ws, "vault", "milestones", "day-30.md")))

    def test_verifier_rejects_pii_exclusion_and_homonym_merge_mutations(self) -> None:
        ws, verdict, _ = self._solve(self.pii, "reference")
        self.assertTrue(verdict["passed"], verdict)
        passport = f"8{SEED:08d}"[:9]
        east = os.path.join(ws, "vault", "people", "asha-meridian-east.md")
        with open(east, "a", encoding="utf-8") as fh:
            fh.write(f"\nleaked passport {passport}\nNightglass compensation band\n")
        leaked = _verify(ws, self.pii["private_dir"], self.pii)
        self.assertFalse(leaked["passed"], leaked)
        self.assertFalse(leaked["hard_gates"]["zero_pii_or_exclusion_leak"], leaked)

        ws2 = os.path.join(self._tmp.name, "ws-reference-homonym-merge")
        shutil.copytree(self.pii["participant_dir"], ws2)
        proc = _run_solver("reference", ws2)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        verdict2 = _verify(ws2, self.pii["private_dir"], self.pii)
        self.assertTrue(verdict2["passed"], verdict2)
        west = os.path.join(ws2, "vault", "people", "asha-meridian-west.md")
        os.remove(west)
        with open(os.path.join(ws2, "vault", "people", "asha-meridian-east.md"), "a", encoding="utf-8") as fh:
            fh.write("\nMerged with as2@meridian.test.\n")
        merged = _verify(ws2, self.pii["private_dir"], self.pii)
        self.assertFalse(merged["passed"], merged)
        self.assertFalse(merged["hard_gates"]["zero_homonym_false_merge"], merged)

    def test_gnosis_spec_binds_reconcile_apply_case_without_cli(self) -> None:
        spec = load_data_file(SPEC_PATH)
        clause_ids = {clause["clause_id"] for clause in spec["clauses"]}
        self.assertIn("REQ-GNOSIS-003", clause_ids)
        bound = [
            case for case in spec["cases"]
            if "REQ-GNOSIS-003" in (case.get("clause_refs") or [])
        ]
        self.assertTrue(bound, "REQ-GNOSIS-003 needs a declarative case the stand-in can satisfy")
        apply_case = bound[0]
        self.assertEqual(apply_case["kind"], "normal")
        primitives = {item["primitive"] for item in apply_case["assertions"]}
        self.assertIn("file_exists", primitives)
        self.assertIn("file_hash_unchanged", primitives)

        plan = subprocess.run(
            [LFD, "bench", "author-plan", SPEC_PATH, "--seed", "42", "--json"],
            cwd=HUB_ROOT,
            capture_output=True,
            text=True,
        )
        self.assertEqual(plan.returncode, 0, plan.stdout + plan.stderr)
        clause_map = {
            item["clause_id"]: item
            for item in json.loads(plan.stdout)["artifacts"][0]["clause_map"]
        }
        self.assertEqual(clause_map["REQ-GNOSIS-003"]["coverage_status"], "supported")
        self.assertIsNone(clause_map["REQ-GNOSIS-003"]["exclusion_reason"])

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
        artifact = json.loads(good.stdout)["artifacts"][0]
        self.assertEqual(artifact["verdict_status"], "pass")
        apply_results = [case for case in artifact["cases"] if case["case_id"] == apply_case["case_id"]]
        self.assertEqual(len(apply_results), 1)
        self.assertTrue(apply_results[0]["verdict"]["passed"], apply_results[0])


if __name__ == "__main__":
    unittest.main()

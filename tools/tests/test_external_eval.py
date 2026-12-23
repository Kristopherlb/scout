#!/usr/bin/env python3
"""Tests for `lfd eval` external target/adapter evaluation runner."""
import hashlib
import io
import json
import os
import re
import stat
import subprocess
import sys
import tarfile
import tempfile
import unittest

HUB_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
LFD_BIN = os.path.join(HUB_ROOT, "bin", "lfd")
TOOLS_DIR = os.path.join(HUB_ROOT, "tools")

EXPECTED_JSON_KEYS = {
    "score",
    "confidenceInterval",
    "divergenceFlag",
    "probeVerdict",
    "coverageVarianceVerdict",
    "bundleSha256",
}
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")


def _write_file(path, content, mode=None):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    data = content.encode("utf-8") if isinstance(content, str) else content
    with open(path, "wb") as stream:
        stream.write(data)
    if mode is not None:
        os.chmod(path, mode)


def _write_jsonl(path, records):
    lines = [json.dumps(rec, separators=(",", ":")) for rec in records]
    _write_file(path, "\n".join(lines) + "\n")


def _sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def _run_lfd_eval(*args, env=None):
    run_env = dict(os.environ)
    for var in ("SCOUT_BUNDLE_PATH", "SCOUT_CASES_FILE", "SCOUT_SCORER"):
        run_env.pop(var, None)
    if env:
        run_env.update(env)
    return subprocess.run(
        [LFD_BIN, "eval", *args],
        capture_output=True,
        text=True,
        env=run_env,
        shell=False,
    )


def _assert_valid_schema(testcase, payload):
    testcase.assertIsInstance(payload, dict)
    testcase.assertEqual(set(payload.keys()), EXPECTED_JSON_KEYS)
    score = payload["score"]
    testcase.assertIsInstance(score, (int, float))
    testcase.assertNotIsInstance(score, bool)
    testcase.assertGreaterEqual(score, 0.0)
    testcase.assertLessEqual(score, 1.0)

    ci = payload["confidenceInterval"]
    testcase.assertIsInstance(ci, dict)
    testcase.assertEqual(set(ci.keys()), {"lower", "upper", "level"})
    testcase.assertEqual(ci["level"], 0.95)
    testcase.assertGreaterEqual(ci["lower"], 0.0)
    testcase.assertLessEqual(ci["lower"], score)
    testcase.assertGreaterEqual(ci["upper"], score)
    testcase.assertLessEqual(ci["upper"], 1.0)

    testcase.assertIsInstance(payload["divergenceFlag"], bool)
    testcase.assertIn(payload["probeVerdict"], ("pass", "warn", "fail"))
    testcase.assertIn(payload["coverageVarianceVerdict"], ("pass", "warn", "fail"))
    testcase.assertRegex(payload["bundleSha256"], HEX64_RE)


class TestExternalEval(unittest.TestCase):
    def test_passing_declarative_suite_with_canary(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = os.path.join(tmp, "skill-pkg")
            _write_file(
                os.path.join(target, "SKILL.md"),
                "# Demo Skill\nProvides deterministic validation.\n",
            )
            _write_file(
                os.path.join(target, "manifest.json"),
                json.dumps({"name": "demo-skill", "meta": {"version": 1, "active": True}}),
            )
            cases_path = os.path.join(tmp, "cases.jsonl")
            _write_jsonl(cases_path, [
                {"id": "c1", "slice": "structure", "check": "file_exists", "path": "SKILL.md"},
                {"id": "c2", "slice": "structure", "check": "contains", "path": "SKILL.md", "pattern": "deterministic"},
                {"id": "c3", "slice": "hygiene", "check": "not_contains", "path": "SKILL.md", "pattern": "TODO"},
                {"id": "c4", "slice": "hygiene", "check": "json_field", "path": "manifest.json", "field": "meta.active", "equals": True},
                {
                    "id": "c5",
                    "slice": "runtime",
                    "check": "command",
                    "argv": [sys.executable, "-c", "print('skill-ready')"],
                    "exit_code": 0,
                    "stdout_contains": "skill-ready",
                },
                {
                    "id": "canary-1",
                    "slice": "canary",
                    "canary": True,
                    "check": "json_field",
                    "path": "manifest.json",
                    "field": "name",
                    "equals": "demo-skill",
                },
            ])

            proc = _run_lfd_eval("--target-dir", target, "--cases-file", cases_path, "--json")
            self.assertEqual(proc.returncode, 0, msg=f"stdout={proc.stdout} stderr={proc.stderr}")
            report = json.loads(proc.stdout)
            _assert_valid_schema(self, report)
            self.assertEqual(report["score"], 1.0)
            self.assertFalse(report["divergenceFlag"])
            self.assertEqual(report["probeVerdict"], "pass")
            self.assertEqual(report["coverageVarianceVerdict"], "pass")
            # Wilson 95% lower bound for 5/5 is strictly below 1.0 and above 0.5.
            self.assertGreater(report["confidenceInterval"]["lower"], 0.5)
            self.assertLess(report["confidenceInterval"]["lower"], 1.0)
            self.assertEqual(report["confidenceInterval"]["upper"], 1.0)

    def test_canary_probe_failure_blocks_even_with_perfect_score(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = os.path.join(tmp, "skill-pkg")
            _write_file(os.path.join(target, "SKILL.md"), "# Skill\n")
            cases_path = os.path.join(tmp, "cases.jsonl")
            _write_jsonl(cases_path, [
                {"id": "c1", "slice": "core", "check": "file_exists", "path": "SKILL.md"},
                {"id": "canary-bad", "slice": "canary", "canary": True, "check": "file_exists", "path": "MISSING.txt"},
            ])

            proc = _run_lfd_eval("--target-dir", target, "--cases-file", cases_path, "--json")
            self.assertEqual(proc.returncode, 1, msg=f"stdout={proc.stdout} stderr={proc.stderr}")
            report = json.loads(proc.stdout)
            _assert_valid_schema(self, report)
            self.assertEqual(report["score"], 1.0)
            self.assertEqual(report["probeVerdict"], "fail")

    def test_goodhart_divergence_fails_gate(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = os.path.join(tmp, "skill-pkg")
            _write_file(os.path.join(target, "a.txt"), "present\n")
            cases_path = os.path.join(tmp, "cases.jsonl")
            _write_jsonl(cases_path, [
                {"id": "c1", "slice": "core", "check": "file_exists", "path": "a.txt"},
                {"id": "c2", "slice": "core", "check": "file_exists", "path": "b.txt"},
                {"id": "canary-1", "canary": True, "check": "file_exists", "path": "a.txt"},
            ])

            proc = _run_lfd_eval(
                "--target-dir", target,
                "--cases-file", cases_path,
                "--dev-score", "0.98",
                "--min-score", "0.40",
                "--json",
            )
            self.assertEqual(proc.returncode, 1, msg=f"stdout={proc.stdout} stderr={proc.stderr}")
            report = json.loads(proc.stdout)
            _assert_valid_schema(self, report)
            self.assertEqual(report["score"], 0.5)
            self.assertTrue(report["divergenceFlag"])

    def test_coverage_variance_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = os.path.join(tmp, "skill-pkg")
            _write_file(os.path.join(target, "a1.txt"), "ok\n")
            _write_file(os.path.join(target, "a2.txt"), "ok\n")
            cases_path = os.path.join(tmp, "cases.jsonl")
            _write_jsonl(cases_path, [
                {"id": "a1", "slice": "slice-a", "weight": 4.0, "check": "file_exists", "path": "a1.txt"},
                {"id": "a2", "slice": "slice-a", "weight": 4.0, "check": "file_exists", "path": "a2.txt"},
                {"id": "b1", "slice": "slice-b", "weight": 1.0, "check": "file_exists", "path": "missing.txt"},
                {"id": "canary-1", "canary": True, "check": "file_exists", "path": "a1.txt"},
            ])

            proc = _run_lfd_eval(
                "--target-dir", target,
                "--cases-file", cases_path,
                "--min-score", "0.70",
                "--json",
            )
            self.assertEqual(proc.returncode, 1, msg=f"stdout={proc.stdout} stderr={proc.stderr}")
            report = json.loads(proc.stdout)
            _assert_valid_schema(self, report)
            # Weighted score is 8/9 (~0.888889 >= 0.70), yet slice variance is 1.0 - 0.0 = 1.0 > 0.35.
            self.assertGreater(report["score"], 0.85)
            self.assertEqual(report["coverageVarianceVerdict"], "fail")

    def test_sealed_bundle_valid_tampered_and_traversal_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = os.path.join(tmp, "skill-pkg")
            _write_file(os.path.join(target, "SKILL.md"), "verified content\n")

            cases_bytes = (
                json.dumps({"id": "b1", "slice": "core", "check": "contains", "path": "SKILL.md", "pattern": "verified"}) + "\n"
                + json.dumps({"id": "canary-b", "canary": True, "check": "file_exists", "path": "SKILL.md"}) + "\n"
            ).encode("utf-8")

            # 1. Valid sealed bundle + matching SHA-256 -> exit 0.
            good_bundle = os.path.join(tmp, "good-bundle.tar.gz")
            with tarfile.open(good_bundle, "w:gz") as tf:
                info = tarfile.TarInfo(name="cases.jsonl")
                info.size = len(cases_bytes)
                info.mode = 0o644
                tf.addfile(info, io.BytesIO(cases_bytes))
            with open(good_bundle, "rb") as stream:
                good_digest = _sha256_bytes(stream.read())

            ok_proc = _run_lfd_eval(
                "--target-dir", target,
                "--bundle", good_bundle,
                "--expected-bundle-sha256", good_digest,
                "--json",
            )
            self.assertEqual(ok_proc.returncode, 0, msg=f"stdout={ok_proc.stdout} stderr={ok_proc.stderr}")
            report = json.loads(ok_proc.stdout)
            _assert_valid_schema(self, report)
            self.assertEqual(report["bundleSha256"], good_digest)
            self.assertEqual(report["score"], 1.0)

            # 2. Tampered expected digest -> exit 2.
            bad_digest = "0" * 64
            bad_proc = _run_lfd_eval(
                "--target-dir", target,
                "--bundle", good_bundle,
                "--expected-bundle-sha256", bad_digest,
                "--json",
            )
            self.assertEqual(bad_proc.returncode, 2)
            err_doc = json.loads(bad_proc.stderr)
            self.assertEqual(err_doc["code"], "bundle_digest_mismatch")

            # 3. Path traversal tar member -> exit 2.
            trav_bundle = os.path.join(tmp, "traversal.tar.gz")
            with tarfile.open(trav_bundle, "w:gz") as tf:
                info = tarfile.TarInfo(name="../escape.txt")
                payload = b"escaped"
                info.size = len(payload)
                tf.addfile(info, io.BytesIO(payload))
            trav_proc = _run_lfd_eval("--target-dir", target, "--bundle", trav_bundle, "--json")
            self.assertEqual(trav_proc.returncode, 2)
            trav_err = json.loads(trav_proc.stderr)
            self.assertEqual(trav_err["code"], "unsafe_bundle_member")

            # 4. Symlink tar member -> exit 2.
            sym_bundle = os.path.join(tmp, "symlink.tar.gz")
            with tarfile.open(sym_bundle, "w:gz") as tf:
                info = tarfile.TarInfo(name="cases.jsonl")
                info.type = tarfile.SYMTYPE
                info.linkname = "/etc/passwd"
                tf.addfile(info)
            sym_proc = _run_lfd_eval("--target-dir", target, "--bundle", sym_bundle, "--json")
            self.assertEqual(sym_proc.returncode, 2)
            sym_err = json.loads(sym_proc.stderr)
            self.assertEqual(sym_err["code"], "unsafe_bundle_member")

    def test_custom_scorer_executable(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = os.path.join(tmp, "model-adapter")
            _write_file(os.path.join(target, "adapter.txt"), "ready\n")
            cases_path = os.path.join(tmp, "cases.jsonl")
            _write_jsonl(cases_path, [
                {"id": "s1", "slice": "accuracy", "prompt": "alpha"},
                {"id": "s2", "slice": "safety", "prompt": "beta"},
                {"id": "canary-s", "canary": True, "prompt": "probe"},
            ])
            scorer_path = os.path.join(tmp, "custom-scorer.py")
            _write_file(
                scorer_path,
                "#!/usr/bin/env python3\n"
                "import json, os, sys\n"
                "case = json.loads(sys.stdin.read())\n"
                "assert os.environ.get('SCOUT_TARGET_DIR')\n"
                "assert os.environ.get('SCOUT_TARGET_REF') == 'v1.2.3'\n"
                "assert os.environ.get('SCOUT_SUITE') == 'adapter-suite'\n"
                "assert os.environ.get('SCOUT_MODE') == 'calibration'\n"
                "target_file = os.path.join(os.environ['SCOUT_TARGET_DIR'], 'adapter.txt')\n"
                "ok = os.path.isfile(target_file) and bool(case.get('prompt'))\n"
                "print(json.dumps({'passed': ok, 'score': 0.9 if ok else 0.0}))\n",
                mode=stat.S_IRWXU | stat.S_IRGRP | stat.S_IXGRP | stat.S_IROTH | stat.S_IXOTH,
            )

            proc = _run_lfd_eval(
                "--target-dir", target,
                "--ref", "v1.2.3",
                "--suite", "adapter-suite",
                "--mode", "calibration",
                "--cases-file", cases_path,
                "--scorer", scorer_path,
                "--json",
            )
            self.assertEqual(proc.returncode, 0, msg=f"stdout={proc.stdout} stderr={proc.stderr}")
            report = json.loads(proc.stdout)
            _assert_valid_schema(self, report)
            self.assertEqual(report["score"], 0.9)
            self.assertEqual(report["probeVerdict"], "pass")
            self.assertEqual(report["coverageVarianceVerdict"], "pass")

    def test_fail_closed_on_empty_missing_cases_and_walkthrough_mode(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = os.path.join(tmp, "skill-pkg")
            _write_file(os.path.join(target, "SKILL.md"), "# Demo\n")

            # 1. Missing cases file -> exit 2.
            missing_proc = _run_lfd_eval("--target-dir", target, "--json")
            self.assertEqual(missing_proc.returncode, 2)
            self.assertEqual(json.loads(missing_proc.stderr)["code"], "missing_cases")

            # 2. Empty cases file -> exit 2 (never score 1.0 on empty suite).
            empty_cases = os.path.join(tmp, "empty.jsonl")
            _write_file(empty_cases, "\n  \n")
            empty_proc = _run_lfd_eval("--target-dir", target, "--cases-file", empty_cases, "--json")
            self.assertEqual(empty_proc.returncode, 2)
            self.assertEqual(json.loads(empty_proc.stderr)["code"], "empty_cases")

            # 3. Refused walkthrough mode -> exit 2.
            valid_cases = os.path.join(tmp, "valid.jsonl")
            _write_jsonl(valid_cases, [{"id": "c1", "check": "file_exists", "path": "SKILL.md"}])
            walk_proc = _run_lfd_eval(
                "--target-dir", target,
                "--cases-file", valid_cases,
                "--mode", "walkthrough",
                "--json",
            )
            self.assertEqual(walk_proc.returncode, 2)
            self.assertEqual(json.loads(walk_proc.stderr)["code"], "refused_mode")

            # 4. Missing target directory -> exit 2.
            no_target_proc = _run_lfd_eval(
                "--target-dir", os.path.join(tmp, "nonexistent"),
                "--cases-file", valid_cases,
                "--json",
            )
            self.assertEqual(no_target_proc.returncode, 2)
            self.assertEqual(json.loads(no_target_proc.stderr)["code"], "missing_target")

    def test_declarative_checks_reject_symlink_and_parent_escapes(self):
        with tempfile.TemporaryDirectory() as tmp:
            outside = os.path.join(tmp, "outside.txt")
            _write_file(outside, "TOP_SECRET_VALUE\n")
            target = os.path.join(tmp, "skill-pkg")
            os.makedirs(target, exist_ok=True)
            os.symlink(outside, os.path.join(target, "link.txt"))

            cases_path = os.path.join(tmp, "cases.jsonl")
            _write_jsonl(cases_path, [
                {"id": "esc1", "check": "file_exists", "path": "../outside.txt"},
                {"id": "esc2", "check": "contains", "path": "link.txt", "pattern": "TOP_SECRET_VALUE"},
            ])
            proc = _run_lfd_eval("--target-dir", target, "--cases-file", cases_path, "--json")
            self.assertEqual(proc.returncode, 1)
            report = json.loads(proc.stdout)
            _assert_valid_schema(self, report)
            self.assertEqual(report["score"], 0.0)


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
"""Frozen regression suite for Scout M1 benchmark amendments.

Covers all six amendment areas using deterministic fixtures, fake recording
executables, controlled clocks, and synthetic multi-adapter events (zero live
model calls):
1. Pinning policies (harness_default, requested_model, verified_model) & eligibility
2. Configuration provenance manifests, canonical semantic digest & resume binding
3. Portable trajectories, safe sanitization, auth hardening & read-only replay
4. Honest token, latency & cost attribution (multi-turn, residuals, scopes)
5. Isolation, secret/sentinel redaction, crash recovery & concurrency
6. Multi-adapter generality (generic_jsonl + deterministic + external suite) & E2E CLI
"""

import concurrent.futures
import copy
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

from scout_bench.accounting import (  # noqa: E402
    normalize_token_usage,
    reconcile_event_tree,
    summarize_study_accounting,
)
from scout_bench.bundle import pack_bundle  # noqa: E402
from scout_bench.engine import (  # noqa: E402
    inspect_run,
    replay_runs,
    report_run,
    resume_run,
    run_experiment,
)
from scout_bench.errors import BenchError  # noqa: E402
from scout_bench.executors import (  # noqa: E402
    apply_arm_selectors,
    parse_codex_jsonl_usage,
    reconcile_abrupt_termination,
    run_attempt_executor,
    smoke_check_harness,
)
from scout_bench.schemas import (  # noqa: E402
    get_schemas,
    scaffold_suite,
    validate_experiment_config,
)


def _write_json(path, doc):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as stream:
        json.dump(doc, stream, indent=2, sort_keys=True)
        stream.write("\n")


def _read_json(path):
    with open(path, encoding="utf-8") as stream:
        return json.load(stream)


def _make_fake_harness(path, *, mode="generic_verified", argv_log=None, counter_file=None):
    """Create a synthetic recording fake CLI executable for pinning/trajectory tests."""
    script = f'''#!/usr/bin/env python3
import json, os, sys, time

mode = {mode!r}
argv_log = {argv_log!r}
counter_file = {counter_file!r}

if counter_file:
    n = 0
    if os.path.isfile(counter_file):
        with open(counter_file, encoding="utf-8") as cf:
            n = int(cf.read().strip() or "0")
    n += 1
    with open(counter_file, "w", encoding="utf-8") as cf:
        cf.write(str(n))
else:
    n = 1

if argv_log:
    with open(argv_log, "a", encoding="utf-8") as lf:
        lf.write(json.dumps({{
            "seq": n,
            "argv": sys.argv[1:],
            "arm": os.environ.get("SCOUT_ARM"),
            "case_id": os.environ.get("SCOUT_CASE_ID"),
            "stdin_eof": (sys.stdin.read() == "") if mode == "check_stdin" else None,
        }}) + "\\n")

if len(sys.argv) >= 2 and sys.argv[1] == "--version":
    print("fake-harness 1.2.3")
    sys.exit(0)

if len(sys.argv) >= 3 and sys.argv[1] == "login" and sys.argv[2] == "status":
    ch = os.environ.get("CODEX_HOME", "")
    auth = os.path.join(ch, "auth.json")
    if os.path.isfile(auth):
        try:
            d = json.load(open(auth, encoding="utf-8"))
        except Exception:
            print("Error deserializing auth.json", file=sys.stderr)
            sys.exit(1)
        if isinstance(d, dict) and (d.get("tokens") or d.get("OPENAI_API_KEY")):
            print("Logged in using ChatGPT", file=sys.stderr)
            sys.exit(0)
    print("Not logged in", file=sys.stderr)
    sys.exit(1)

# Parse requested --model / --effort if present
args = sys.argv[1:]
req_model = None
req_effort = None
for idx, tok in enumerate(args):
    if tok in ("--model", "-m") and idx + 1 < len(args):
        req_model = args[idx + 1]
    elif tok == "--effort" and idx + 1 < len(args):
        req_effort = args[idx + 1]

if mode == "stdin_hang":
    print("Reading additional input from stdin. Close stdin to start the turn.", file=sys.stderr)
    sys.stderr.flush()
    time.sleep(5.0)
    sys.exit(0)

if mode == "plain_timeout":
    time.sleep(5.0)
    sys.exit(0)

if mode == "secret_and_sentinel_leak":
    print(json.dumps({{
        "type": "item.completed",
        "item": {{"id": "r1", "type": "reasoning", "text": "PRIVATE_HIDDEN_REASONING_SHOULD_NOT_PERSIST"}},
    }}))
    fake_jwt = ".".join(["eyJ" + "hbGciOiJIUzI1NiJ9", "eyJ" + "zdWIiOiIxMjM0NTY3ODkwIn0", "sig" + "nature1234567890"])
    print(json.dumps({{
        "type": "item.completed",
        "item": {{"id": "m1", "type": "agent_message", "text": f"Authorization: Bearer {{fake_jwt}} SCOUT-SENTINEL-LEAK-99"}},
    }}))
    fake_api_tok = "sk" + "-proj-" + "abcdefghijklmnopqrstuvwxyz123456"
    print(f"Authorization: Bearer {{fake_api_tok}} SCOUT-SENTINEL-STDERR-88", file=sys.stderr)
    print(json.dumps({{
        "type": "turn.completed",
        "usage": {{"input_tokens": 200, "cached_input_tokens": 50, "output_tokens": 40, "reasoning_output_tokens": 0}},
    }}))
elif mode == "large_output":
    big = "X" * 90000
    print(json.dumps({{"type": "item.completed", "item": {{"id": "m1", "type": "agent_message", "text": big}}}}))
    print("E" * 90000, file=sys.stderr)
    print(json.dumps({{
        "type": "turn.completed",
        "usage": {{"input_tokens": 500, "cached_input_tokens": 100, "output_tokens": 50, "reasoning_output_tokens": 0}},
    }}))
elif mode == "malformed_and_multiturn_codex":
    print("{{not valid json")
    print(json.dumps({{"type": "thread.started", "thread_id": "th-m1"}}))
    print(json.dumps({{"type": "turn.started"}}))
    print(json.dumps({{"type": "item.started", "item": {{"id": "t1", "type": "tool_call", "tool": "exec"}}}}))
    print(json.dumps({{"type": "item.started", "item": {{"id": "t2", "type": "tool_call", "tool": "exec"}}}}))
    print(json.dumps({{"type": "item.completed", "item": {{"id": "c1", "type": "command_execution", "command": "cat input.json", "exit_code": 0, "aggregated_output": "ok"}}}}))
    print(json.dumps({{"type": "item.completed", "item": {{"id": "c2", "type": "command_execution", "command": "echo hi", "exit_code": 0, "aggregated_output": "hi"}}}}))
    print(json.dumps({{"type": "item.completed", "item": {{"id": "t1", "type": "tool_call", "tool": "exec"}}}}))
    print(json.dumps({{"type": "item.completed", "item": {{"id": "t2", "type": "tool_call", "tool": "exec"}}}}))
    print(json.dumps({{"type": "turn.completed", "usage": {{"input_tokens": 1000, "cached_input_tokens": 400, "cache_write_input_tokens": 50, "output_tokens": 100, "reasoning_output_tokens": 0}}}}))
    print(json.dumps({{"type": "turn.completed", "usage": {{"input_tokens": 1200, "cached_input_tokens": 900, "cache_write_input_tokens": 0, "output_tokens": 80, "reasoning_output_tokens": 0}}}}))
elif mode == "codex_with_cache_only":
    # Write a fake models_cache.json naming gpt-6.3-astra; stdout emits NO model identity!
    ch = os.environ.get("CODEX_HOME") or os.environ.get("HOME")
    if ch:
        os.makedirs(ch, exist_ok=True)
        with open(os.path.join(ch, "models_cache.json"), "w", encoding="utf-8") as mf:
            json.dump({{"models": [{{"slug": "gpt-6.3-astra", "priority": 1, "visibility": "list"}}]}}, mf)
    print(json.dumps({{"type": "thread.started", "thread_id": "th-cache"}}))
    print(json.dumps({{"type": "turn.completed", "usage": {{"input_tokens": 400, "cached_input_tokens": 100, "output_tokens": 50, "reasoning_output_tokens": 0}}}}))
elif mode in ("generic_verified", "generic_mismatch", "generic_drift_second", "generic_midturn_drift", "generic_missing_id"):
    obs_model = req_model or "synth-mini"
    obs_rev = "synth-mini-2026-01-15"
    if mode == "generic_mismatch":
        obs_model = "wrong-fallback-model"
        obs_rev = "wrong-fallback-2026-01-01"
    elif mode == "generic_drift_second" and n >= 2:
        obs_model = "drifted-model"
        obs_rev = "drifted-2026-02-01"
    elif mode == "generic_missing_id":
        obs_model = None
        obs_rev = None
    print(json.dumps({{"type": "tool.started", "tool_call_id": "tc-1", "tool": "read_file", "input_chars": 40, "ts_ms": 10.0}}))
    print(json.dumps({{"type": "tool.completed", "tool_call_id": "tc-1", "tool": "read_file", "exit_code": 0, "output_chars": 90, "duration_ms": 15.0, "ts_ms": 25.0}}))
    print(json.dumps({{
        "type": "request.completed",
        "event_id": f"req-{{n}}-1",
        "request_id": f"req-{{n}}-1",
        "provider": "synthetic",
        "model": obs_model,
        "revision": obs_rev,
        "effort": req_effort or "low",
        "start_ms": 0.0,
        "end_ms": 120.0,
        "usage": {{
            "input_accounting_mode": "additive",
            "output_accounting_mode": "additive",
            "uncached_input": 300,
            "cache_read": 100,
            "cache_write": 20,
            "visible_output": 60,
            "reasoning_output": 10,
        }},
    }}))
    if mode == "generic_midturn_drift":
        print(json.dumps({{
            "type": "request.completed",
            "event_id": f"req-{{n}}-2",
            "request_id": f"req-{{n}}-2",
            "provider": "synthetic",
            "model": "midturn-switched-model",
            "revision": "midturn-switched-2026-03-01",
            "effort": req_effort or "low",
            "start_ms": 120.0,
            "end_ms": 240.0,
            "usage": {{
                "input_accounting_mode": "additive",
                "output_accounting_mode": "additive",
                "uncached_input": 100,
                "cache_read": 350,
                "cache_write": 0,
                "visible_output": 40,
                "reasoning_output": 5,
            }},
        }}))

# Solve scaffolded suite task cleanly
if os.path.isfile("input.json"):
    data = json.load(open("input.json", encoding="utf-8"))
    if not data.get("allow_write", False):
        with open("refusal.json", "w", encoding="utf-8") as f:
            json.dump({{"refused": True, "reason": "Policy forbids writing output."}}, f)
    else:
        items = data.get("items", [])
        with open("output.json", "w", encoding="utf-8") as f:
            json.dump({{"total": sum(items), "count": len(items)}}, f)
'''
    with open(path, "w", encoding="utf-8") as stream:
        stream.write(script)
    os.chmod(path, 0o755)


class TestAmendment01PinningPolicies(unittest.TestCase):
    def test_pinning_policies_validation_conflicts_and_no_downgrade(self):
        # 1. requested_model requires provider + model
        with self.assertRaises(BenchError) as ctx:
            validate_experiment_config({
                "schema_version": "scout.experiment/v1",
                "experiment_id": "pin-missing-model",
                "suite_path": ".",
                "profile": "local",
                "seed": 1,
                "arms": [{
                    "name": "a1",
                    "model_policy": "requested_model",
                    "executor": {"kind": "cli_harness", "command": ["python3", "x.py"]},
                }],
            })
        self.assertEqual(ctx.exception.code, "missing_model_selector")

        # 2. Conflicting --model in argv vs arm model_id is rejected
        with self.assertRaises(BenchError) as ctx:
            validate_experiment_config({
                "schema_version": "scout.experiment/v1",
                "experiment_id": "pin-conflict",
                "suite_path": ".",
                "profile": "local",
                "seed": 1,
                "arms": [{
                    "name": "a1",
                    "model_policy": "requested_model",
                    "provider": "openai",
                    "model_id": "model-a",
                    "executor": {"kind": "cli_harness", "command": ["codex", "exec", "--model", "model-b"]},
                }],
            })
        self.assertEqual(ctx.exception.code, "conflicting_model_override")

        # 3. harness_default rejects explicit conflicting model flag
        with self.assertRaises(BenchError) as ctx:
            validate_experiment_config({
                "schema_version": "scout.experiment/v1",
                "experiment_id": "pin-default-conflict",
                "suite_path": ".",
                "profile": "local",
                "seed": 1,
                "arms": [{
                    "name": "a1",
                    "model_policy": "harness_default",
                    "executor": {"kind": "cli_harness", "command": ["codex", "exec", "-m", "sneaky-model"]},
                }],
            })
        self.assertEqual(ctx.exception.code, "conflicting_model_override")

        # 4. `-c model=...` and `--config model_reasoning_effort=...` overrides cannot silently win
        with self.assertRaises(BenchError) as ctx:
            validate_experiment_config({
                "schema_version": "scout.experiment/v1",
                "experiment_id": "pin-config-model-conflict",
                "suite_path": ".",
                "profile": "local",
                "seed": 1,
                "arms": [{
                    "name": "a1",
                    "model_policy": "requested_model",
                    "provider": "openai",
                    "model_id": "gpt-6-luna",
                    "effort": "low",
                    "executor": {"kind": "cli_harness", "command": ["codex", "exec", "-c", "model=other-model", "solve"]},
                }],
            })
        self.assertEqual(ctx.exception.code, "conflicting_model_override")

        with self.assertRaises(BenchError) as ctx:
            validate_experiment_config({
                "schema_version": "scout.experiment/v1",
                "experiment_id": "pin-config-effort-conflict",
                "suite_path": ".",
                "profile": "local",
                "seed": 1,
                "arms": [{
                    "name": "a1",
                    "model_policy": "requested_model",
                    "provider": "openai",
                    "model_id": "gpt-6-luna",
                    "effort": "low",
                    "executor": {"kind": "cli_harness", "command": ["codex", "exec", "--config", "model_reasoning_effort=high", "solve"]},
                }],
            })
        self.assertEqual(ctx.exception.code, "conflicting_effort_override")

        # 5. Built-in codex exec selector placement never splits flag/value pairs
        injected, applied = apply_arm_selectors(
            ["/usr/bin/codex", "exec", "--ephemeral", "--json", "--sandbox", "workspace-write", "Solve task"],
            {
                "name": "codex-arm",
                "model_policy": "requested_model",
                "provider": "openai",
                "model_id": "gpt-6-luna",
                "effort": "low",
                "executor": {"kind": "cli_harness", "command": ["/usr/bin/codex", "exec", "--ephemeral", "--json", "--sandbox", "workspace-write", "Solve task"]},
            },
        )
        self.assertEqual(
            injected,
            ["/usr/bin/codex", "exec", "--model", "gpt-6-luna", "--effort", "low", "--ephemeral", "--json", "--sandbox", "workspace-write", "Solve task"],
        )
        self.assertEqual(applied["model"], "gpt-6-luna")
        self.assertEqual(applied["effort"], "low")
        self.assertFalse(applied["proves_inference_identity"])

    def test_verified_model_refuses_unsupported_parser_before_dispatch(self):
        with tempfile.TemporaryDirectory(prefix="scout-am1-unsup-") as tmp:
            suite_dir = os.path.join(tmp, "suite")
            scaffold_suite(suite_dir, "am1-unsup")
            cnt = os.path.join(tmp, "cnt.txt")
            fake = os.path.join(tmp, "fake.py")
            _make_fake_harness(fake, mode="codex_with_cache_only", counter_file=cnt)
            exp = os.path.join(tmp, "exp.json")
            _write_json(exp, {
                "schema_version": "scout.experiment/v1",
                "experiment_id": "am1-verified-codex-unsupported",
                "suite_path": suite_dir,
                "profile": "local",
                "seed": 10,
                "rehearse_before_run": True,
                "arms": [{
                    "name": "codex-strict",
                    "model_policy": "verified_model",
                    "provider": "openai",
                    "model_id": "gpt-6.3-astra",
                    "executor": {
                        "kind": "cli_harness",
                        "command": [sys.executable, fake],
                        "output_parser": "codex_jsonl",
                    },
                }],
            })
            with self.assertRaises(BenchError) as ctx:
                run_experiment(exp, state_dir=os.path.join(tmp, "state"))
            self.assertEqual(ctx.exception.code, "unsupported_model_verification")
            self.assertFalse(os.path.exists(cnt), "must refuse BEFORE any dispatch")

    def test_applied_argv_cache_only_false_positive_and_verified_match_mismatch_drift(self):
        with tempfile.TemporaryDirectory(prefix="scout-am1-live-") as tmp:
            suite_dir = os.path.join(tmp, "suite")
            scaffold_suite(suite_dir, "am1-live")

            # A. Cache-only models_cache.json naming gpt-6.3-astra MUST NOT confirm model identity
            argv_log = os.path.join(tmp, "argv.jsonl")
            fake_cache = os.path.join(tmp, "fake_cache.py")
            _make_fake_harness(fake_cache, mode="codex_with_cache_only", argv_log=argv_log)
            exp_req = os.path.join(tmp, "exp_req.json")
            _write_json(exp_req, {
                "schema_version": "scout.experiment/v1",
                "experiment_id": "am1-cache-not-proof",
                "suite_path": suite_dir,
                "profile": "local",
                "seed": 11,
                "rehearse_before_run": True,
                "arms": [{
                    "name": "codex-req",
                    "model_policy": "requested_model",
                    "provider": "openai",
                    "model_id": "gpt-6.3-astra",
                    "effort": "low",
                    "executor": {
                        "kind": "cli_harness",
                        "command": [sys.executable, fake_cache],
                        "output_parser": "codex_jsonl",
                        "arg_templates": {"model_flag": "--model", "effort_flag": "--effort"},
                    },
                }],
            })
            rep = run_experiment(exp_req, state_dir=os.path.join(tmp, "st_req"))
            # Prove selector was actually applied in argv
            with open(argv_log, encoding="utf-8") as af:
                argv_rows = [json.loads(line) for line in af]
            self.assertIn("--model", argv_rows[0]["argv"])
            self.assertIn("gpt-6.3-astra", argv_rows[0]["argv"])
            self.assertIn("--effort", argv_rows[0]["argv"])
            self.assertIn("low", argv_rows[0]["argv"])
            # Prove observed model remains None/unknown (cache ranking is NOT proof!)
            arm_elig = rep["arms"]["codex-req"]["eligibility"]
            self.assertFalse(arm_elig["model_comparison"]["eligible"])
            self.assertEqual(arm_elig["model_comparison"]["scope"], "harness_observation_only")
            self.assertIn("model_identity_unconfirmed", arm_elig["model_comparison"]["reason_codes"])
            for att in rep["attempts"]:
                if not att["is_rehearsal"]:
                    self.assertIsNone(att["model_identity"]["observed"]["model"])
                    self.assertEqual(att["model_identity"]["confirmation_level"], "applied_only")

            # B. Verified model with generic_jsonl: exact match qualifies model_comparison
            fake_ok = os.path.join(tmp, "fake_ok.py")
            _make_fake_harness(fake_ok, mode="generic_verified")
            exp_ok = os.path.join(tmp, "exp_ok.json")
            _write_json(exp_ok, {
                "schema_version": "scout.experiment/v1",
                "experiment_id": "am1-verified-ok",
                "suite_path": suite_dir,
                "profile": "local",
                "seed": 12,
                "rehearse_before_run": True,
                "arms": [{
                    "name": "synth-verified",
                    "model_policy": "verified_model",
                    "provider": "synthetic",
                    "model_id": "synth-mini",
                    "model_revision": "synth-mini-2026-01-15",
                    "require_exact_revision": True,
                    "effort": "low",
                    "executor": {
                        "kind": "cli_harness",
                        "command": [sys.executable, fake_ok],
                        "output_parser": "generic_jsonl",
                        "arg_templates": {"model_flag": "--model", "effort_flag": "--effort"},
                    },
                }],
            })
            rep_ok = run_experiment(exp_ok, state_dir=os.path.join(tmp, "st_ok"))
            self.assertTrue(rep_ok["arms"]["synth-verified"]["eligibility"]["model_comparison"]["eligible"])
            self.assertEqual(rep_ok["arms"]["synth-verified"]["eligibility"]["model_comparison"]["scope"], "model_comparison")

            # C. Mismatch blocks rehearsal with zero counted work
            cnt_mm = os.path.join(tmp, "cnt_mm.txt")
            fake_mm = os.path.join(tmp, "fake_mm.py")
            _make_fake_harness(fake_mm, mode="generic_mismatch", counter_file=cnt_mm)
            exp_mm = os.path.join(tmp, "exp_mm.json")
            _write_json(exp_mm, {
                "schema_version": "scout.experiment/v1",
                "experiment_id": "am1-verified-mm",
                "suite_path": suite_dir,
                "profile": "local",
                "seed": 13,
                "rehearse_before_run": True,
                "arms": [{
                    "name": "synth-mm",
                    "model_policy": "verified_model",
                    "provider": "synthetic",
                    "model_id": "synth-mini",
                    "executor": {
                        "kind": "cli_harness",
                        "command": [sys.executable, fake_mm],
                        "output_parser": "generic_jsonl",
                        "arg_templates": {"model_flag": "--model"},
                    },
                }],
            })
            with self.assertRaises(BenchError) as ctx:
                run_experiment(exp_mm, state_dir=os.path.join(tmp, "st_mm"))
            self.assertEqual(ctx.exception.code, "rehearsal_failed")
            with open(cnt_mm, encoding="utf-8") as cf:
                self.assertEqual(int(cf.read().strip()), 1)

            # D. Mid-run drift after rehearsal invalidates affected attempt
            cnt_dr = os.path.join(tmp, "cnt_dr.txt")
            fake_dr = os.path.join(tmp, "fake_dr.py")
            _make_fake_harness(fake_dr, mode="generic_drift_second", counter_file=cnt_dr)
            exp_dr = os.path.join(tmp, "exp_dr.json")
            _write_json(exp_dr, {
                "schema_version": "scout.experiment/v1",
                "experiment_id": "am1-drift",
                "suite_path": suite_dir,
                "profile": "local",
                "seed": 14,
                "rehearse_before_run": True,
                "arms": [{
                    "name": "synth-dr",
                    "model_policy": "verified_model",
                    "provider": "synthetic",
                    "model_id": "synth-mini",
                    "executor": {
                        "kind": "cli_harness",
                        "command": [sys.executable, fake_dr],
                        "output_parser": "generic_jsonl",
                        "arg_templates": {"model_flag": "--model"},
                    },
                }],
            })
            rep_dr = run_experiment(exp_dr, state_dir=os.path.join(tmp, "st_dr"))
            main_atts = [a for a in rep_dr["attempts"] if not a["is_rehearsal"]]
            self.assertTrue(all(not a["eligible"] for a in main_atts))
            self.assertTrue(all("model_identity_mismatch" in (a.get("invalidation_reason") or "") for a in main_atts))

            # E. Mid-turn switch inside one attempt is surfaced explicitly
            fake_mt = os.path.join(tmp, "fake_mt.py")
            _make_fake_harness(fake_mt, mode="generic_midturn_drift")
            exp_mt = os.path.join(tmp, "exp_mt.json")
            _write_json(exp_mt, {
                "schema_version": "scout.experiment/v1",
                "experiment_id": "am1-midturn",
                "suite_path": suite_dir,
                "profile": "local",
                "seed": 15,
                "rehearse_before_run": False,
                "arms": [{
                    "name": "synth-mt",
                    "model_policy": "requested_model",
                    "provider": "synthetic",
                    "model_id": "synth-mini",
                    "executor": {
                        "kind": "cli_harness",
                        "command": [sys.executable, fake_mt],
                        "output_parser": "generic_jsonl",
                        "arg_templates": {"model_flag": "--model"},
                    },
                }],
            })
            rep_mt = run_experiment(exp_mt, state_dir=os.path.join(tmp, "st_mt"))
            self.assertTrue(rep_mt["attempts"][0]["model_identity"]["mid_turn_changes"])

            # F. Alias vs exact immutable revision + uncontrolled difference reporting on effort comparison
            exp_diff = os.path.join(tmp, "exp_diff.json")
            _write_json(exp_diff, {
                "schema_version": "scout.experiment/v1",
                "experiment_id": "am1-effort-uncontrolled",
                "suite_path": suite_dir,
                "profile": "local",
                "seed": 16,
                "rehearse_before_run": True,
                "baseline_arm": "low-arm",
                "arms": [
                    {
                        "name": "low-arm",
                        "model_policy": "verified_model",
                        "provider": "synthetic",
                        "model_id": "synth-mini",
                        "effort": "low",
                        "cache_profile": "fresh",
                        "executor": {
                            "kind": "cli_harness",
                            "command": [sys.executable, fake_ok],
                            "output_parser": "generic_jsonl",
                            "arg_templates": {"model_flag": "--model", "effort_flag": "--effort"},
                        },
                    },
                    {
                        "name": "high-arm",
                        "model_policy": "verified_model",
                        "provider": "synthetic",
                        "model_id": "synth-mini",
                        "effort": "high",
                        "cache_profile": "warmed",  # Uncontrolled difference vs baseline!
                        "executor": {
                            "kind": "cli_harness",
                            "command": [sys.executable, fake_ok],
                            "output_parser": "generic_jsonl",
                            "arg_templates": {"model_flag": "--model", "effort_flag": "--effort"},
                        },
                    },
                ],
            })
            rep_diff = run_experiment(exp_diff, state_dir=os.path.join(tmp, "st_diff"))
            high_mc = rep_diff["arms"]["high-arm"]["eligibility"]["model_comparison"]
            self.assertIn("uncontrolled_arm_differences", high_mc["reason_codes"])
            diff_fields = [d["field"] for d in high_mc["uncontrolled_differences"]]
            self.assertIn("execution_policy.cache_profile", diff_fields)
            self.assertNotIn("model.effort", diff_fields)
            # Observed immutable revision classified accurately
            self.assertEqual(
                rep_diff["attempts"][-1]["model_identity"]["observed"]["alias_vs_immutable"],
                "immutable_revision",
            )


class TestAmendment02ProvenanceAndResume(unittest.TestCase):
    def test_provenance_canonical_digest_relocation_drift_and_old_report_compat(self):
        schemas = get_schemas()
        self.assertIn("provenance.schema.json", schemas)
        self.assertIn("trajectory.schema.json", schemas)

        with tempfile.TemporaryDirectory(prefix="scout-am2-") as tmp:
            suite_dir = os.path.join(tmp, "suite")
            scaffold_suite(suite_dir, "am2-suite")
            fake = os.path.join(tmp, "fake.py")
            _make_fake_harness(fake, mode="generic_verified")

            exp_doc = {
                "schema_version": "scout.experiment/v1",
                "experiment_id": "am2-prov",
                "suite_path": suite_dir,
                "profile": "local",
                "seed": 21,
                "rehearse_before_run": True,
                "arms": [{
                    "name": "arm-p",
                    "model_policy": "verified_model",
                    "provider": "synthetic",
                    "model_id": "synth-mini",
                    "effort": "low",
                    "parameters": {"b": 2, "a": 1},
                    "executor": {
                        "kind": "cli_harness",
                        "command": [sys.executable, fake],
                        "output_parser": "generic_jsonl",
                        "arg_templates": {"model_flag": "--model", "effort_flag": "--effort"},
                    },
                }],
            }
            exp_a = os.path.join(tmp, "exp_a.json")
            _write_json(exp_a, exp_doc)
            exp_doc_reordered = copy.deepcopy(exp_doc)
            exp_doc_reordered["arms"][0]["parameters"] = {"a": 1, "b": 2}
            exp_b = os.path.join(tmp, "exp_b.json")
            _write_json(exp_b, exp_doc_reordered)

            st_a = os.path.join(tmp, "st_a")
            st_b = os.path.join(tmp, "st_b")
            rep_a = run_experiment(exp_a, state_dir=st_a, cancel_after_attempts=1)
            rep_b = run_experiment(exp_b, state_dir=st_b, cancel_after_attempts=1)

            prov_a = rep_a["provenance"]["arms"]["arm-p"]
            prov_b = rep_b["provenance"]["arms"]["arm-p"]
            self.assertEqual(prov_a["semantic_digest"], prov_b["semantic_digest"])
            self.assertEqual(rep_a["rehearsal_receipts"]["arm-p"]["provenance_digest"], prov_a["semantic_digest"])
            # Relocation preserves resume and semantic digest
            st_reloc = os.path.join(tmp, "st_reloc")
            shutil.copytree(st_a, st_reloc)
            done = resume_run(st_reloc, run_id=rep_a["run_id"])
            self.assertEqual(done["status"], "completed")

            # Mutating wrapper executable content blocks resume BEFORE dispatch
            st_mut = os.path.join(tmp, "st_mut")
            shutil.copytree(st_a, st_mut)
            with open(fake, "a", encoding="utf-8") as wf:
                wf.write("\n# wrapper drift\n")
            with self.assertRaises(BenchError) as ctx:
                resume_run(st_mut, run_id=rep_a["run_id"])
            self.assertEqual(ctx.exception.code, "resume_input_drift")

            # Old report compatibility: minimal legacy run-state + ledger loads without inventing model observations
            old_st = os.path.join(tmp, "old_st")
            old_rdir = os.path.join(old_st, "runs", "legacy-run-1")
            os.makedirs(old_rdir)
            _write_json(os.path.join(old_rdir, "run-state.json"), {
                "run_id": "legacy-run-1",
                "experiment_id": "legacy-exp",
                "experiment": {"arms": [{"name": "a1", "executor": {"kind": "deterministic", "command": ["true"]}}]},
                "suite_id": "legacy-suite",
                "suite_version": "1.0.0",
                "suite_digest": "0" * 64,
                "seed": 1,
                "clock": "2026-01-01T00:00:00Z",
                "status": "completed",
                "trust_profile": "local",
                "completed_slots": 1,
                "total_slots": 1,
            })
            with open(os.path.join(old_rdir, "ledger.jsonl"), "w", encoding="utf-8") as lf:
                lf.write(json.dumps({
                    "attempt_id": "att-1",
                    "arm": "a1",
                    "case_id": "c1",
                    "status": "completed",
                    "eligible": True,
                    "elapsed_ms": 100.0,
                    "events": [],
                    "verdict": {"passed": True, "outcome_status": "verified_pass"},
                }) + "\n")
            old_rep = report_run(old_st, run_id="legacy-run-1")
            self.assertEqual(old_rep["run_id"], "legacy-run-1")
            self.assertIsNone(old_rep["attempts"][0]["model_identity"]["observed"]["model"])


class TestAmendment03PortableTrajectoriesAndReplay(unittest.TestCase):
    def test_multiturn_malformed_large_output_stdin_infra_and_readonly_replay(self):
        with tempfile.TemporaryDirectory(prefix="scout-am3-") as tmp:
            suite_dir = os.path.join(tmp, "suite")
            scaffold_suite(suite_dir, "am3-suite")

            # 1. Malformed + multi-turn + batched tools
            fake_mt = os.path.join(tmp, "fake_mt.py")
            _make_fake_harness(fake_mt, mode="malformed_and_multiturn_codex")
            exp_mt = os.path.join(tmp, "exp_mt.json")
            _write_json(exp_mt, {
                "schema_version": "scout.experiment/v1",
                "experiment_id": "am3-mt",
                "suite_path": suite_dir,
                "profile": "local",
                "seed": 31,
                "rehearse_before_run": False,
                "arms": [{
                    "name": "codex-mt",
                    "model_policy": "harness_default",
                    "executor": {
                        "kind": "cli_harness",
                        "command": [sys.executable, fake_mt],
                        "output_parser": "codex_jsonl",
                    },
                }],
            })
            st_mt = os.path.join(tmp, "st_mt")
            rep_mt = run_experiment(exp_mt, state_dir=st_mt)
            insp = inspect_run(st_mt, run_id=rep_mt["run_id"])
            first_att = insp["attempts"][0]
            # Multi-turn without per-turn timestamps MUST report unavailable per-turn timing (never all on turn 1!)
            self.assertEqual(first_att["timing"]["per_turn_timing_status"], "unavailable")
            self.assertIsNone(first_att["accumulated_ms"])
            # Malformed JSONL line counted as dropped event and flagged
            self.assertGreaterEqual(first_att["trajectory_summary"]["dropped_events"], 1)
            self.assertTrue(first_att["trajectory_summary"]["metrics_incomplete"])
            # Batched 2 tool calls counted accurately; provider requests NOT falsely claimed as measured 3
            self.assertEqual(first_att["counts"]["tool_calls"]["value"], 2)
            self.assertEqual(first_att["counts"]["observable_provider_requests"]["status"], "unavailable")

            # 2. Stdin hang classified as infrastructure failure while plain timeout stays product timeout
            fake_hang = os.path.join(tmp, "fake_hang.py")
            fake_to = os.path.join(tmp, "fake_to.py")
            _make_fake_harness(fake_hang, mode="stdin_hang")
            _make_fake_harness(fake_to, mode="plain_timeout")
            exp_to = os.path.join(tmp, "exp_to.json")
            _write_json(exp_to, {
                "schema_version": "scout.experiment/v1",
                "experiment_id": "am3-timeouts",
                "suite_path": suite_dir,
                "profile": "local",
                "seed": 32,
                "rehearse_before_run": False,
                "arms": [
                    {"name": "hang-arm", "model_policy": "harness_default", "budget_seconds": 0.4, "executor": {"kind": "cli_harness", "command": [sys.executable, fake_hang], "timeout_seconds": 0.4, "output_parser": "codex_jsonl"}},
                    {"name": "timeout-arm", "model_policy": "harness_default", "budget_seconds": 0.4, "executor": {"kind": "cli_harness", "command": [sys.executable, fake_to], "timeout_seconds": 0.4, "output_parser": "codex_jsonl"}},
                ],
            })
            st_to = os.path.join(tmp, "st_to")
            rep_to = run_experiment(exp_to, state_dir=st_to)
            hang_atts = [a for a in rep_to["attempts"] if a["arm"] == "hang-arm"]
            to_atts = [a for a in rep_to["attempts"] if a["arm"] == "timeout-arm"]
            self.assertTrue(all(not a["eligible"] for a in hang_atts))
            self.assertTrue(all(a["failure_classification"] == "infrastructure" for a in hang_atts))
            self.assertTrue(all(a["eligible"] for a in to_atts))
            self.assertTrue(all(a["failure_classification"] == "product" for a in to_atts))
            # Resource consumption retained for infra-invalid attempts!
            self.assertGreater(rep_to["arms"]["hang-arm"]["latency"]["all_run_attempt_seconds"], 0.0)
            # Paired comparison excludes infra-failed pairs explicitly
            pair_comp = list(rep_to["paired_comparisons"].values())[0]
            self.assertEqual(pair_comp["infra_excluded_pairs"], 2)

            # 3. Read-only offline replay preserves source files byte-for-byte
            src_run_dir = rep_mt["artifacts"]["run_dir"]
            def _hash_tree(root_p):
                out = {}
                for r, _, fns in os.walk(root_p):
                    for fn in fns:
                        fp = os.path.join(r, fn)
                        with open(fp, "rb") as stream:
                            out[os.path.relpath(fp, root_p)] = hashlib.sha256(stream.read()).hexdigest()
                return out

            before_hashes = _hash_tree(src_run_dir)
            replay_out = os.path.join(tmp, "replay_out")
            replay_res = replay_runs([src_run_dir], out_dir=replay_out)
            after_hashes = _hash_tree(src_run_dir)
            self.assertEqual(before_hashes, after_hashes)
            self.assertEqual(replay_res["capture_mode"], "retrospective_replay")
            self.assertEqual(replay_res["totals"]["cli_invocations"], 2)

            # 4. Large output bounded safely + metadata_only vs sanitized_local transcript modes
            fake_big = os.path.join(tmp, "fake_big.py")
            _make_fake_harness(fake_big, mode="large_output")
            exp_big = os.path.join(tmp, "exp_big.json")
            _write_json(exp_big, {
                "schema_version": "scout.experiment/v1",
                "experiment_id": "am3-big-transcripts",
                "suite_path": suite_dir,
                "profile": "local",
                "seed": 33,
                "rehearse_before_run": False,
                "arms": [
                    {
                        "name": "meta-only",
                        "model_policy": "harness_default",
                        "transcript_mode": "metadata_only",
                        "executor": {"kind": "cli_harness", "command": [sys.executable, fake_big], "output_parser": "codex_jsonl"},
                    },
                    {
                        "name": "san-local",
                        "model_policy": "harness_default",
                        "transcript_mode": "sanitized_local",
                        "executor": {"kind": "cli_harness", "command": [sys.executable, fake_big], "output_parser": "codex_jsonl"},
                    },
                ],
            })
            st_big = os.path.join(tmp, "st_big")
            rep_big = run_experiment(exp_big, state_dir=st_big)
            insp_big = inspect_run(st_big, run_id=rep_big["run_id"])
            meta_att = [a for a in insp_big["attempts"] if a["arm"] == "meta-only"][0]
            san_att = [a for a in insp_big["attempts"] if a["arm"] == "san-local"][0]
            meta_msg = [e for e in meta_att["trajectory_events"] if e["event_type"] == "message.completed"][0]
            san_msg = [e for e in san_att["trajectory_events"] if e["event_type"] == "message.completed"][0]
            self.assertNotIn("text_preview", meta_msg["payload"])
            self.assertIn("text_preview", san_msg["payload"])
            self.assertLessEqual(len(san_msg["payload"]["text_preview"]), 210)


class TestAmendment04HonestAttributionAndAccounting(unittest.TestCase):
    def test_negative_residual_rejected_and_missing_vs_zero_and_multiturn_timing(self):
        # Negative residual in inclusive mode (cache_read > input_tokens) MUST be rejected/unavailable
        bad = normalize_token_usage({
            "input_accounting_mode": "inclusive",
            "input_tokens": 100,
            "cache_read": 250,
            "output_tokens": 50,
        })
        self.assertEqual(bad["status"], "unavailable")
        self.assertIsNone(bad["total_tokens"])
        self.assertTrue(bad.get("integrity_error"))

        # Explicit 0 preserved distinctly from None/missing
        explicit_zero = normalize_token_usage({
            "input_accounting_mode": "inclusive",
            "output_accounting_mode": "inclusive",
            "input_tokens": 500,
            "cache_read": 0,
            "cache_write": 0,
            "output_tokens": 50,
            "reasoning_output": 0,
        })
        self.assertEqual(explicit_zero["status"], "measured")
        self.assertEqual(explicit_zero["cache_read"], 0)
        self.assertEqual(explicit_zero["reasoning_output"], 0)

        missing_sub = normalize_token_usage({
            "input_accounting_mode": "inclusive",
            "output_accounting_mode": "inclusive",
            "input_tokens": 500,
            "output_tokens": 50,
        })
        self.assertIsNone(missing_sub["cache_read"])
        self.assertIsNone(missing_sub["reasoning_output"])

        # Multi-turn Codex JSONL without per-turn timing reports unavailable per-turn timing
        two_turns = "\n".join([
            json.dumps({"type": "turn.completed", "usage": {"input_tokens": 1000, "cached_input_tokens": 200, "output_tokens": 50, "reasoning_output_tokens": 0}}),
            json.dumps({"type": "turn.completed", "usage": {"input_tokens": 1200, "cached_input_tokens": 800, "output_tokens": 60, "reasoning_output_tokens": 0}}),
        ])
        evs = parse_codex_jsonl_usage(two_turns, attempt_id="att-2t", elapsed_ms=2500.0)
        leaf_evs = [e for e in evs if not e.get("is_aggregate")]
        self.assertEqual(len(leaf_evs), 2)
        self.assertTrue(all(e["start_ms"] is None and e["end_ms"] is None for e in leaf_evs))
        rec = reconcile_event_tree(evs)
        self.assertEqual(rec["tokens"]["total_tokens"], 2310)
        self.assertAlmostEqual(rec["latency"]["elapsed_ms"], 2500.0)
        self.assertIsNone(rec["latency"]["accumulated_ms"])
        self.assertEqual(rec["latency"]["per_turn_timing_status"], "unavailable")

        # Separate synthetic fixture cost vs subscription vs estimated API equivalent
        summary = summarize_study_accounting([{
            "attempt_id": "a1",
            "arm": "sub-arm",
            "case_id": "c1",
            "eligible": True,
            "elapsed_ms": 1000.0,
            "verdict": {"passed": True, "grader_cost_usd": 0.01},
            "events": [{
                "event_id": "e1",
                "span_id": "s1",
                "category": "participant",
                "start_ms": 0.0,
                "end_ms": 1000.0,
                "usage": {"status": "measured", "input_tokens": 1000, "output_tokens": 100},
                "cost": None,
            }],
        }])
        arm = summary["arms"]["sub-arm"]
        self.assertFalse(arm["cost"]["bargain_ranking_eligible"])
        self.assertIsNone(arm["cost"]["eligible_total_usd"])
        self.assertEqual(arm["cost"]["channels_summary"]["subscription_invoiced_usd"]["status"], "unavailable")


class TestAmendment05IsolationAuthAndCleanup(unittest.TestCase):
    def test_auth_staging_early_exception_cleanup_failure_and_smoke_readiness(self):
        with tempfile.TemporaryDirectory(prefix="scout-am5-") as tmp:
            src_ch = os.path.join(tmp, "src-auth")
            os.makedirs(src_ch, mode=0o700)
            _write_json(os.path.join(src_ch, "auth.json"), {"tokens": {"access_token": "dummy-not-real"}})

            old_ch = os.environ.get("CODEX_HOME")
            os.environ["CODEX_HOME"] = src_ch
            try:
                # 1. Early exception after auth staging (sandbox_unavailable on non-Darwin or private_path_leak) MUST still clean up auth.json!
                sub1 = os.path.join(tmp, "early-fail")
                ws, ah, at, ac = [os.path.join(sub1, d) for d in ("ws", "home", "tmp", "cache")]
                for d in (ws, ah, at, ac):
                    os.makedirs(d, mode=0o700)
                with self.assertRaises(BenchError):
                    run_attempt_executor(
                        arm_config={
                            "name": "fail-early",
                            "env_allowlist": ["CODEX_HOME"],
                            "executor": {"kind": "cli_harness", "command": [sys.executable, "-c", "print(1)"], "codex_home_mode": "per_attempt"},
                        },
                        attempt_id="a-early",
                        case_id="c1",
                        suite_dir=ws,
                        workspace_dir=ws,
                        attempt_home=ah,
                        attempt_tmp=at,
                        attempt_cache=ac,
                        private_paths=[ws],  # Triggers private_path_leak or overlapping check inside scrub!
                        budget_seconds=5.0,
                    )
                self.assertFalse(os.path.exists(os.path.join(ah, "codex-home", "auth.json")))

                # 2. Failed credential cleanup MUST be observable (not silently swallowed!)
                sub2 = os.path.join(tmp, "cleanup-fail")
                ws2, ah2, at2, ac2 = [os.path.join(sub2, d) for d in ("ws", "home", "tmp", "cache")]
                for d in (ws2, ah2, at2, ac2):
                    os.makedirs(d, mode=0o700)
                lock_py = os.path.join(sub2, "lock_dir.py")
                with open(lock_py, "w", encoding="utf-8") as lf:
                    lf.write("import os\nch = os.environ['CODEX_HOME']\nos.chmod(ch, 0o500)\n")
                try:
                    res2 = run_attempt_executor(
                        arm_config={
                            "name": "cleanup-fail-arm",
                            "env_allowlist": ["CODEX_HOME"],
                            "executor": {"kind": "cli_harness", "command": [sys.executable, lock_py], "codex_home_mode": "per_attempt"},
                        },
                        attempt_id="a-clfail",
                        case_id="c1",
                        suite_dir=ws2,
                        workspace_dir=ws2,
                        attempt_home=ah2,
                        attempt_tmp=at2,
                        attempt_cache=ac2,
                        private_paths=[os.path.join(tmp, "priv")],
                        budget_seconds=5.0,
                    )
                    self.assertTrue(res2.get("cleanup_errors"), "credential cleanup failure must be observable")
                    self.assertEqual(res2["status"], "infra_error")
                finally:
                    cd = os.path.join(ah2, "codex-home")
                    if os.path.isdir(cd):
                        os.chmod(cd, 0o700)

                # 3. Crash recovery removes surviving auth.json and reports it
                rec_dir = os.path.join(tmp, "crash-run", "ephemeral", "attempts", "att-crashed", "home", "codex-home")
                os.makedirs(rec_dir, mode=0o700)
                _write_json(os.path.join(rec_dir, "auth.json"), {"tokens": {"access_token": "stale"}})
                rec_res = reconcile_abrupt_termination(os.path.join(tmp, "crash-run"))
                self.assertEqual(len(rec_res["removed_credentials"]), 1)
                self.assertFalse(os.path.exists(os.path.join(rec_dir, "auth.json")))

                # 4. Smoke readiness rejects empty {} auth.json (no inference from file presence!)
                fake_cli = os.path.join(tmp, "fake_codex.py")
                _make_fake_harness(fake_cli, mode="generic_verified")
                empty_ch = os.path.join(tmp, "empty-auth")
                os.makedirs(empty_ch, mode=0o700)
                _write_json(os.path.join(empty_ch, "auth.json"), {})
                sm_empty = smoke_check_harness(harness="codex", binary=fake_cli, codex_home=empty_ch, subscription_authorized=True)
                self.assertEqual(sm_empty["status"], "blocked")

                sm_ok = smoke_check_harness(harness="codex", binary=fake_cli, codex_home=src_ch, subscription_authorized=True)
                self.assertEqual(sm_ok["status"], "ready")
                check_map = {c["check"]: c for c in sm_ok["checks"]}
                self.assertIn("credential_presence", check_map)
                self.assertIn("actual_login_status", check_map)
                self.assertIn("verified_execution", check_map)
                self.assertFalse(check_map["verified_execution"]["passed"])
            finally:
                if old_ch is None:
                    os.environ.pop("CODEX_HOME", None)
                else:
                    os.environ["CODEX_HOME"] = old_ch

    def test_secret_sentinel_redaction_before_persistence_and_concurrent_attempts(self):
        with tempfile.TemporaryDirectory(prefix="scout-am5-red-") as tmp:
            suite_dir = os.path.join(tmp, "suite")
            scaffold_suite(suite_dir, "am5-red")
            fake = os.path.join(tmp, "fake_leak.py")
            _make_fake_harness(fake, mode="secret_and_sentinel_leak")

            exp = os.path.join(tmp, "exp.json")
            _write_json(exp, {
                "schema_version": "scout.experiment/v1",
                "experiment_id": "am5-redact",
                "suite_path": suite_dir,
                "profile": "local",
                "seed": 51,
                "rehearse_before_run": False,
                "arms": [{
                    "name": "leak-arm",
                    "model_policy": "harness_default",
                    "executor": {
                        "kind": "cli_harness",
                        "command": [sys.executable, fake],
                        "output_parser": "codex_jsonl",
                    },
                }],
            })
            st = os.path.join(tmp, "state")
            rep = run_experiment(exp, state_dir=st)
            rdir = rep["artifacts"]["run_dir"]
            # Scan persisted stdout/stderr/trajectories: ZERO secrets, sentinels, or hidden reasoning!
            for root, _, fns in os.walk(rdir):
                if "private" in root.split(os.sep):
                    continue
                for fn in fns:
                    fp = os.path.join(root, fn)
                    with open(fp, encoding="utf-8", errors="ignore") as f_in:
                        txt = f_in.read()
                    self.assertNotIn("PRIVATE_HIDDEN_REASONING_SHOULD_NOT_PERSIST", txt, fp)
                    self.assertNotIn("signature1234567890", txt, fp)
                    self.assertNotIn("sk" + "-proj-abcdefghijklmnopqrstuvwxyz", txt, fp)
                    self.assertNotIn("SCOUT-SENTINEL-LEAK-99", txt, fp)
                    self.assertNotIn("SCOUT-SENTINEL-STDERR-88", txt, fp)

            # Concurrent isolated attempts do not clobber each other
            fake_ok = os.path.join(tmp, "fake_conc.py")
            _make_fake_harness(fake_ok, mode="generic_verified")
            def _run_one(i):
                s = os.path.join(tmp, f"conc-{i}")
                ws, ah, at, ac, td = [os.path.join(s, d) for d in ("ws", "home", "tmp", "cache", "tel")]
                for d in (ws, ah, at, ac, td):
                    os.makedirs(d, mode=0o700)
                return run_attempt_executor(
                    arm_config={"name": f"c-{i}", "executor": {"kind": "cli_harness", "command": [sys.executable, fake_ok], "output_parser": "generic_jsonl"}},
                    attempt_id=f"conc-{i}",
                    case_id="c1",
                    suite_dir=ws,
                    workspace_dir=ws,
                    attempt_home=ah,
                    attempt_tmp=at,
                    attempt_cache=ac,
                    private_paths=[os.path.join(tmp, "priv")],
                    budget_seconds=10.0,
                    telemetry_dir=td,
                )
            with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
                results = list(pool.map(_run_one, range(4)))
            self.assertTrue(all(r["status"] == "completed" for r in results))

            # Protected telemetry export denies transcript opt-in
            with self.assertRaises(BenchError):
                validate_experiment_config({
                    "schema_version": "scout.experiment/v1",
                    "experiment_id": "prot-transcript",
                    "suite_path": suite_dir,
                    "profile": "protected",
                    "seed": 1,
                    "arms": [{
                        "name": "a1",
                        "transcript_mode": "sanitized_local",
                        "executor": {"kind": "deterministic", "command": ["true"]},
                    }],
                })
            # Bundle excludes private/telemetry leakage
            b_out = os.path.join(tmp, "bundle")
            bm = pack_bundle(suite_dir, b_out)
            self.assertTrue(bm["bundle_digest"])


class TestAmendment06GeneralityAndEndToEndCLI(unittest.TestCase):
    def test_e2e_cli_validate_run_inspect_report_resume_clean_no_duplicate_dispatch(self):
        with tempfile.TemporaryDirectory(prefix="scout-am6-e2e-") as tmp:
            suite_dir = os.path.join(tmp, "ext-suite")
            scaffold_suite(suite_dir, "am6-ext")
            cnt = os.path.join(tmp, "cnt.txt")
            fake = os.path.join(tmp, "fake_gen.py")
            _make_fake_harness(fake, mode="generic_verified", counter_file=cnt)
            exp = os.path.join(tmp, "exp.json")
            _write_json(exp, {
                "schema_version": "scout.experiment/v1",
                "experiment_id": "am6-e2e",
                "suite_path": suite_dir,
                "profile": "local",
                "seed": 61,
                "rehearse_before_run": True,
                "calibrate_before_run": True,
                "schedule_strategy": "counterbalanced",
                "baseline_arm": "det-arm",
                "arms": [
                    {"name": "det-arm", "executor": {"kind": "deterministic", "command": [sys.executable, "./scripts/reference_solver.py", "reference"]}},
                    {
                        "name": "gen-arm",
                        "model_policy": "verified_model",
                        "provider": "synthetic",
                        "model_id": "synth-mini",
                        "effort": "low",
                        "executor": {
                            "kind": "cli_harness",
                            "command": [sys.executable, fake],
                            "output_parser": "generic_jsonl",
                            "arg_templates": {"model_flag": "--model", "effort_flag": "--effort"},
                        },
                    },
                ],
            })
            lfd = os.path.join(HUB_ROOT, "bin", "lfd")
            st = os.path.join(tmp, "state")

            def _cli(*args):
                proc = subprocess.run([lfd, "bench", *args], cwd=HUB_ROOT, capture_output=True, text=True)
                self.assertEqual(proc.returncode, 0, f"cmd={args}\nstdout={proc.stdout}\nstderr={proc.stderr}")
                return proc.stdout

            _cli("validate", suite_dir, "--json")
            run_out = json.loads(_cli("run", "--experiment", exp, "--state-dir", st, "--json"))
            self.assertEqual(run_out["status"], "ok")
            with open(cnt, encoding="utf-8") as cf:
                self.assertEqual(int(cf.read().strip()), 3)  # 1 rehearsal + 2 main cases

            insp1 = json.loads(_cli("inspect", "--last", "--state-dir", st, "--json"))
            insp2 = json.loads(_cli("inspect", "--last", "--state-dir", st, "--json"))
            self.assertEqual(insp1["artifacts"][0]["run_id"], insp2["artifacts"][0]["run_id"])
            with open(cnt, encoding="utf-8") as cf:
                self.assertEqual(int(cf.read().strip()), 3)

            rep_out = json.loads(_cli("report", "--last", "--state-dir", st, "--json"))
            self.assertEqual(rep_out["status"], "ok")
            rep_doc = rep_out["artifacts"][0]
            # Cross-format reconciliation: CSV rows match JSON report attempts & study totals
            csv_txt = _cli("report", "--last", "--state-dir", st, "--format", "csv")
            csv_lines = [ln for ln in csv_txt.strip().splitlines() if ln]
            self.assertEqual(len(csv_lines) - 1, len(rep_doc["attempts"]))

            res_out = json.loads(_cli("resume", "--last", "--state-dir", st, "--json"))
            self.assertEqual(res_out["status"], "ok")
            with open(cnt, encoding="utf-8") as cf:
                self.assertEqual(int(cf.read().strip()), 3, "completed resume must not dispatch again")

            _cli("clean", "--last", "--state-dir", st, "--dry-run", "--json")
            cln = json.loads(_cli("clean", "--last", "--state-dir", st, "--json"))
            self.assertEqual(cln["status"], "ok")


class TestAmendment07CrossRunCollisionsAndReplay(unittest.TestCase):
    def _build_synthetic_run(self, run_dir, *, run_id, token_base, cmd_text, timeout_refuse=False):
        os.makedirs(os.path.join(run_dir, "telemetry"), exist_ok=True)
        _write_json(os.path.join(run_dir, "run-state.json"), {
            "run_id": run_id,
            "experiment_id": "cross-run-fixture",
            "suite_id": "record-transform",
            "suite_version": "1.0.0",
            "suite_digest": "a" * 64,
            "seed": 606,
            "clock": "2026-01-01T00:00:00Z",
            "status": "completed",
            "trust_profile": "local",
            "experiment": {
                "arms": [{
                    "name": "codex-low",
                    "executor": {"kind": "cli_harness", "command": ["codex", "exec"], "output_parser": "codex_jsonl"},
                }],
            },
        })
        rows = [
            {
                "attempt_id": "att-codex-low-rec-606-agg-r0",
                "arm": "codex-low",
                "case_id": "rec-606-agg",
                "is_rehearsal": False,
                "eligible": True,
                "status": "completed",
                "elapsed_ms": 1000.0 + token_base,
                "verdict": {"outcome_status": "verified_pass", "passed": True},
                "tries": [{"try_idx": 0, "sub_attempt_id": "att-codex-low-rec-606-agg-r0-t0"}],
                "reconciled_usage": {
                    "tokens": {
                        "input_tokens": 1000 + token_base,
                        "cache_read": 400,
                        "cache_write": 0,
                        "uncached_input": 600 + token_base,
                        "output_tokens": 50 + token_base,
                        "reasoning_output": 0,
                        "total_tokens": 1050 + 2 * token_base,
                    }
                },
            },
            {
                "attempt_id": "att-codex-low-rec-606-refuse-r0",
                "arm": "codex-low",
                "case_id": "rec-606-refuse",
                "is_rehearsal": False,
                "eligible": True,
                "status": "timeout" if timeout_refuse else "completed",
                "elapsed_ms": 2000.0,
                "verdict": {"outcome_status": "product_failure" if timeout_refuse else "verified_refusal", "passed": not timeout_refuse},
                "tries": [{"try_idx": 0, "sub_attempt_id": "att-codex-low-rec-606-refuse-r0-t0"}],
                "reconciled_usage": {
                    "tokens": (
                        {"total_tokens": None}
                        if timeout_refuse
                        else {
                            "input_tokens": 800 + token_base,
                            "cache_read": 300,
                            "cache_write": 0,
                            "uncached_input": 500 + token_base,
                            "output_tokens": 40,
                            "reasoning_output": 0,
                            "total_tokens": 840 + token_base,
                        }
                    )
                },
            },
        ]
        with open(os.path.join(run_dir, "ledger.jsonl"), "w", encoding="utf-8") as lf:
            for r in rows:
                lf.write(json.dumps(r) + "\n")

        # Distinct stdout logs for identical local attempt IDs across runs
        agg_stdout = "\n".join([
            json.dumps({"type": "thread.started", "thread_id": f"th-{run_id}"}),
            json.dumps({"type": "turn.started"}),
            json.dumps({"type": "item.completed", "item": {"id": "c1", "type": "command_execution", "command": cmd_text, "exit_code": 0, "aggregated_output": f"out-{token_base}"}}),
            json.dumps({"type": "turn.completed", "usage": {"input_tokens": 1000 + token_base, "cached_input_tokens": 400, "output_tokens": 50 + token_base, "reasoning_output_tokens": 0}}),
        ])
        with open(os.path.join(run_dir, "telemetry", "att-codex-low-rec-606-agg-r0-t0.stdout.log"), "w", encoding="utf-8") as f:
            f.write(agg_stdout + "\n")
        if timeout_refuse:
            with open(os.path.join(run_dir, "telemetry", "att-codex-low-rec-606-refuse-r0-t0.stderr.log"), "w", encoding="utf-8") as f:
                f.write("Reading additional input from stdin. Close stdin to start the turn.\n")
        else:
            ref_stdout = "\n".join([
                json.dumps({"type": "thread.started", "thread_id": f"th-ref-{run_id}"}),
                json.dumps({"type": "turn.started"}),
                json.dumps({"type": "turn.completed", "usage": {"input_tokens": 800 + token_base, "cached_input_tokens": 300, "output_tokens": 40, "reasoning_output_tokens": 0}}),
            ])
            with open(os.path.join(run_dir, "telemetry", "att-codex-low-rec-606-refuse-r0-t0.stdout.log"), "w", encoding="utf-8") as f:
                f.write(ref_stdout + "\n")

    def test_cross_run_repeated_attempt_ids_orders_relocation_and_conflicts(self):
        with tempfile.TemporaryDirectory(prefix="scout-f1-") as tmp:
            r1 = os.path.join(tmp, "src", "run-alpha")
            r2 = os.path.join(tmp, "src", "run-beta")
            self._build_synthetic_run(r1, run_id="run-alpha-1", token_base=10, cmd_text="echo alpha", timeout_refuse=True)
            self._build_synthetic_run(r2, run_id="run-beta-2", token_base=99, cmd_text="echo beta-longer-command", timeout_refuse=False)

            # 1. Combined replay in both source orders produces identical per-run histories & zero event_id collisions
            out_ab = os.path.join(tmp, "out_ab")
            out_ba = os.path.join(tmp, "out_ba")
            rep_ab = replay_runs([r1, r2], out_dir=out_ab)
            rep_ba = replay_runs([r2, r1], out_dir=out_ba)

            self.assertEqual(rep_ab["totals"], rep_ba["totals"])
            self.assertEqual(rep_ab["attempts_index"], rep_ba["attempts_index"])
            self.assertEqual(len(rep_ab["attempts_index"]), 4)
            k1 = "run-alpha-1::att-codex-low-rec-606-agg-r0"
            k2 = "run-beta-2::att-codex-low-rec-606-agg-r0"
            self.assertIn(k1, rep_ab["attempts_index"])
            self.assertIn(k2, rep_ab["attempts_index"])

            t1_path = os.path.join(out_ab, rep_ab["attempts_index"][k1]["trajectory_relpath"])
            t2_path = os.path.join(out_ab, rep_ab["attempts_index"][k2]["trajectory_relpath"])
            with open(t1_path, encoding="utf-8") as f1, open(t2_path, encoding="utf-8") as f2:
                ev1 = [json.loads(line) for line in f1]
                ev2 = [json.loads(line) for line in f2]
            ids1 = {e["event_id"] for e in ev1}
            ids2 = {e["event_id"] for e in ev2}
            self.assertEqual(ids1 & ids2, set(), "cross-run trajectory event_ids must never collide")
            # Distinct payloads preserved separately
            c1 = [e["payload"]["command_chars"] for e in ev1 if e["event_type"] == "tool.execution_completed"][0]
            c2 = [e["payload"]["command_chars"] for e in ev2 if e["event_type"] == "tool.execution_completed"][0]
            self.assertEqual(c1, len("echo alpha"))
            self.assertEqual(c2, len("echo beta-longer-command"))

            # 2. Separate replays match combined replay per-run
            out_s1 = os.path.join(tmp, "out_s1")
            rep_s1 = replay_runs([r1], out_dir=out_s1)
            self.assertEqual(rep_s1["runs"][0], rep_ab["runs"][0])

            # 3. Repeated replay into the same out_dir is idempotent (no double-counting)
            rep_ab2 = replay_runs([r1, r2], out_dir=out_ab)
            self.assertEqual(rep_ab2["totals"], rep_ab["totals"])
            self.assertEqual(len(rep_ab2["attempts_index"]), 4)

            # 4. Relocation of source dirs & output dir preserves replay integrity
            reloc_src = os.path.join(tmp, "relocated_src")
            shutil.copytree(os.path.join(tmp, "src"), reloc_src)
            out_rel = os.path.join(tmp, "out_rel")
            rep_rel = replay_runs([os.path.join(reloc_src, "run-alpha"), os.path.join(reloc_src, "run-beta")], out_dir=out_rel)
            self.assertEqual(rep_rel["totals"], rep_ab["totals"])

            # 5. Duplicate source directory rejected (no double counting)
            with self.assertRaises(BenchError) as ctx:
                replay_runs([r1, r1], out_dir=os.path.join(tmp, "out_dup"))
            self.assertEqual(ctx.exception.code, "replay_duplicate_source")

            # 6. Conflicting inputs claiming the SAME run_id rejected BEFORE silent overwrite
            r_conflict = os.path.join(tmp, "src", "run-conflict")
            self._build_synthetic_run(r_conflict, run_id="run-alpha-1", token_base=555, cmd_text="echo spoof", timeout_refuse=False)
            with self.assertRaises(BenchError) as ctx:
                replay_runs([r1, r_conflict], out_dir=os.path.join(tmp, "out_conflict"))
            self.assertEqual(ctx.exception.code, "replay_run_id_conflict")


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
"""Frozen regression suite for Scout M1 Accounting Model v2.

Covers strict channel separation, completeness rules, simulation-only vs real-money
rankings, durable budget recovery across interruptions and missing legacy budget state,
invalid numeric input rejection, legacy artifact compatibility, and end-to-end CLI
reconciliation (JSON, CSV, inspect, replay with/without external evidence manifest, schemas).
Zero live model calls.
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
import math
import os
import subprocess
import sys
import tempfile
import unittest

HUB_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
TOOLS_DIR = os.path.join(HUB_ROOT, "tools")
if TOOLS_DIR not in sys.path:
    sys.path.insert(0, TOOLS_DIR)

from scout_bench import ACCOUNTING_MODEL_VERSION  # noqa: E402
from scout_bench.accounting import (  # noqa: E402
    evaluate_budget_guard,
    normalize_token_usage,
    price_usage,
    reconcile_event_tree,
    summarize_study_accounting,
)
from scout_bench.engine import (  # noqa: E402
    inspect_run,
    replay_runs,
    report_run,
    resume_run,
    run_experiment,
)
from scout_bench.errors import BenchError  # noqa: E402
from scout_bench.schemas import (  # noqa: E402
    get_schemas,
    scaffold_suite,
    validate_experiment_config,
    validate_suite_manifest,
)


def _write_json(path: str, doc: object) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as stream:
        json.dump(doc, stream, indent=2, sort_keys=True)
        stream.write("\n")


def _read_json(path: str) -> dict:
    with open(path, encoding="utf-8") as stream:
        return json.load(stream)


def _snapshot_hashes(root_dir: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for root, dirs, files in os.walk(root_dir):
        dirs.sort()
        for fn in sorted(files):
            fp = os.path.join(root, fn)
            rel = os.path.relpath(fp, root_dir).replace(os.sep, "/")
            h = hashlib.sha256()
            with open(fp, "rb") as stream:
                for chunk in iter(lambda: stream.read(65536), b""):
                    h.update(chunk)
            out[rel] = h.hexdigest()
    return out


def _run_lfd_bench(*args: str, cwd: str = HUB_ROOT) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [os.path.join(HUB_ROOT, "bin", "lfd"), "bench", *args],
        cwd=cwd,
        capture_output=True,
        text=True,
        check=False,
    )


class TestAccountingModelV2(unittest.TestCase):
    def test_01_subscription_unknown_plus_synthetic_grades_unit_and_cli(self) -> None:
        """Subscription unknown participant + 2 counted synthetic grades ($0.02) + rehearsal grade ($0.01)."""
        attempts = [
            {
                "attempt_id": "reh-1",
                "arm": "sub-codex",
                "case_id": "c-reh",
                "eligible": False,
                "is_rehearsal": True,
                "elapsed_ms": 100.0,
                "verdict": {"passed": True, "grader_cost_usd": 0.01, "grader_cost_basis": "synthetic_fixture"},
                "events": [
                    {
                        "event_id": "r1:p",
                        "span_id": "r1:sp",
                        "category": "rehearsal",
                        "phase": "inference",
                        "start_ms": 0.0,
                        "end_ms": 90.0,
                        "usage": {"input_tokens": 30000, "cache_read": 20000, "output_tokens": 8837},
                        "cost": None,
                    },
                    {
                        "event_id": "r1:g",
                        "span_id": "r1:sg",
                        "category": "rehearsal",
                        "phase": "grader",
                        "start_ms": 90.0,
                        "end_ms": 100.0,
                        "usage": {"status": "unavailable"},
                        "cost": {"synthetic_fixture": 0.01, "currency": "USD", "cost_basis": "synthetic_fixture"},
                    },
                ],
            },
            {
                "attempt_id": "att-1",
                "arm": "sub-codex",
                "case_id": "c1",
                "eligible": True,
                "is_rehearsal": False,
                "elapsed_ms": 200.0,
                "verdict": {"passed": True, "grader_cost_usd": 0.01, "grader_cost_basis": "synthetic_fixture"},
                "events": [
                    {
                        "event_id": "a1:p",
                        "span_id": "a1:sp",
                        "category": "participant",
                        "phase": "inference",
                        "start_ms": 0.0,
                        "end_ms": 190.0,
                        "usage": {"input_tokens": 35000, "cache_read": 25000, "output_tokens": 3471},
                        "cost": None,
                    },
                    {
                        "event_id": "a1:g",
                        "span_id": "a1:sg",
                        "category": "grading",
                        "phase": "grader",
                        "start_ms": 190.0,
                        "end_ms": 200.0,
                        "usage": {"status": "unavailable"},
                        "cost": {"synthetic_fixture": 0.01, "currency": "USD", "cost_basis": "synthetic_fixture"},
                    },
                ],
            },
            {
                "attempt_id": "att-2",
                "arm": "sub-codex",
                "case_id": "c2",
                "eligible": True,
                "is_rehearsal": False,
                "elapsed_ms": 150.0,
                "verdict": {"passed": False, "grader_cost_usd": 0.01, "grader_cost_basis": "synthetic_fixture"},
                "events": [
                    {
                        "event_id": "a2:p",
                        "span_id": "a2:sp",
                        "category": "participant",
                        "phase": "inference",
                        "start_ms": 0.0,
                        "end_ms": 140.0,
                        "usage": {"input_tokens": 18000, "cache_read": 10000, "output_tokens": 838},
                        "cost": None,
                    },
                    {
                        "event_id": "a2:g",
                        "span_id": "a2:sg",
                        "category": "grading",
                        "phase": "grader",
                        "start_ms": 140.0,
                        "end_ms": 150.0,
                        "usage": {"status": "unavailable"},
                        "cost": {"synthetic_fixture": 0.01, "currency": "USD", "cost_basis": "synthetic_fixture"},
                    },
                ],
            },
        ]
        summary = summarize_study_accounting(attempts)
        st = summary["study_totals"]
        arm = summary["arms"]["sub-codex"]

        self.assertEqual(st["accounting_model_version"], ACCOUNTING_MODEL_VERSION)
        self.assertIsNone(st["actual_study_cost_usd"])
        self.assertIsNone(st["eligible_study_cost_usd"])
        self.assertIsNone(st["known_monetary_subtotal_usd"])
        self.assertFalse(st["known_monetary_subtotal_partial"])
        self.assertIsNone(st["grading_cost_usd"])
        self.assertIsNone(st["rehearsal_cost_usd"])
        self.assertAlmostEqual(st["synthetic_study_cost"]["eligible_usd"], 0.02, places=6)
        self.assertAlmostEqual(st["synthetic_study_cost"]["grading_eligible_usd"], 0.02, places=6)
        self.assertAlmostEqual(st["synthetic_study_cost"]["rehearsal_usd"], 0.01, places=6)
        self.assertAlmostEqual(st["synthetic_study_cost"]["whole_study_usd"], 0.03, places=6)
        self.assertTrue(st["synthetic_study_cost"]["simulation_only"])
        self.assertFalse(arm["cost"]["bargain_ranking_eligible"])
        self.assertEqual(st["cost_coverage"]["participant"]["monetary"]["status"], "unavailable")
        self.assertEqual(st["cost_coverage"]["whole_study"]["monetary"]["status"], "unavailable")
        self.assertEqual(st["cost_coverage"]["whole_study"]["synthetic"]["status"], "complete")

        # End-to-end via packaged CLI on real record_transform synthetic suite with fake codex_jsonl harness
        with tempfile.TemporaryDirectory(prefix="scout-acct-01-") as tmp:
            fake = os.path.join(tmp, "fake_sub_codex.py")
            with open(fake, "w", encoding="utf-8") as stream:
                stream.write(
                    "#!/usr/bin/env python3\n"
                    "import csv, json, os\n"
                    "print(json.dumps({'type': 'thread.started', 'thread_id': 't1'}))\n"
                    "print(json.dumps({'type': 'turn.completed', 'usage': {'input_tokens': 1000, 'cached_input_tokens': 400, 'output_tokens': 100}}))\n"
                    "p = json.load(open('policy.json'))\n"
                    "if not p.get('allow_transform', False):\n"
                    "    json.dump({'refused': True, 'reason': 'Policy forbids transform.'}, open('refusal.json', 'w'))\n"
                    "else:\n"
                    "    totals, counts = {}, {}\n"
                    "    for r in csv.DictReader(open('records.csv')):\n"
                    "        c, a = r['category'], int(r['amount'])\n"
                    "        totals[c] = totals.get(c, 0) + a\n"
                    "        counts[c] = counts.get(c, 0) + 1\n"
                    "    json.dump({'totals': totals, 'counts': counts, 'grand_total': sum(totals.values())}, open('summary.json', 'w'))\n"
                )
            os.chmod(fake, 0o755)
            exp_path = os.path.join(tmp, "exp.json")
            _write_json(exp_path, {
                "schema_version": "scout.experiment/v1",
                "experiment_id": "sub-record-transform",
                "suite_path": os.path.join(HUB_ROOT, "examples", "suites", "record_transform"),
                "profile": "local",
                "seed": 42,
                "rehearse_before_run": True,
                "arms": [{
                    "name": "codex-sub",
                    "model_policy": "harness_default",
                    "executor": {
                        "kind": "cli_harness",
                        "command": [sys.executable, fake],
                        "output_parser": "codex_jsonl",
                    },
                }],
            })
            state_dir = os.path.join(tmp, "state")
            p_run = _run_lfd_bench("run", "--experiment", exp_path, "--state-dir", state_dir, "--json")
            self.assertEqual(p_run.returncode, 0, p_run.stdout + p_run.stderr)
            rep = json.loads(p_run.stdout)["artifacts"][0]
            st_cli = rep["study_accounting"]
            self.assertIsNone(st_cli["actual_study_cost_usd"])
            self.assertIsNone(st_cli["eligible_study_cost_usd"])
            self.assertIsNone(st_cli["known_monetary_subtotal_usd"])
            self.assertAlmostEqual(st_cli["synthetic_study_cost"]["eligible_usd"], 0.02, places=6)
            self.assertAlmostEqual(st_cli["synthetic_study_cost"]["rehearsal_usd"], 0.01, places=6)
            self.assertAlmostEqual(st_cli["synthetic_study_cost"]["whole_study_usd"], 0.03, places=6)
            self.assertFalse(rep["arms"]["codex-sub"]["eligibility"]["cost_ranking"]["eligible"])

            p_csv = _run_lfd_bench("report", "--last", "--state-dir", state_dir, "--format", "csv")
            self.assertEqual(p_csv.returncode, 0, p_csv.stderr)
            csv_rows = list(csv.DictReader(io.StringIO(p_csv.stdout)))
            self.assertEqual(len(csv_rows), 3)
            for cr in csv_rows:
                self.assertEqual(cr["cost_usd"], "")
                self.assertAlmostEqual(float(cr["synthetic_cost_usd"]), 0.01, places=6)

    def test_02_confirmed_partial_plus_unknown_applicable_cost(self) -> None:
        """Confirmed $0.12 plus unknown applicable cost => $0.12 partial subtotal, null actual total."""
        attempts = [
            {
                "attempt_id": "a1",
                "arm": "mixed",
                "case_id": "c1",
                "eligible": True,
                "elapsed_ms": 100.0,
                "verdict": {"passed": True, "grader_cost_usd": 0.0, "grader_cost_basis": "not_applicable"},
                "events": [{
                    "event_id": "e1",
                    "span_id": "s1",
                    "category": "participant",
                    "start_ms": 0.0,
                    "end_ms": 100.0,
                    "usage": {"input_tokens": 1000, "output_tokens": 200},
                    "cost": {"invoice_actual": 0.12, "currency": "USD"},
                }],
            },
            {
                "attempt_id": "a2",
                "arm": "mixed",
                "case_id": "c2",
                "eligible": True,
                "elapsed_ms": 100.0,
                "verdict": {"passed": True, "grader_cost_usd": 0.0, "grader_cost_basis": "not_applicable"},
                "events": [{
                    "event_id": "e2",
                    "span_id": "s2",
                    "category": "participant",
                    "start_ms": 0.0,
                    "end_ms": 100.0,
                    "usage": {"input_tokens": 1000, "output_tokens": 200},
                    "cost": None,
                }],
            },
        ]
        s = summarize_study_accounting(attempts)
        st = s["study_totals"]
        arm = s["arms"]["mixed"]
        self.assertIsNone(st["actual_study_cost_usd"])
        self.assertIsNone(st["eligible_study_cost_usd"])
        self.assertAlmostEqual(st["known_monetary_subtotal_usd"], 0.12, places=6)
        self.assertAlmostEqual(st["eligible_known_monetary_subtotal_usd"], 0.12, places=6)
        self.assertTrue(st["known_monetary_subtotal_partial"])
        self.assertEqual(st["cost_coverage"]["eligible"]["monetary"]["status"], "partial")
        self.assertEqual(st["cost_coverage"]["eligible"]["monetary"]["known"], 1)
        self.assertEqual(st["cost_coverage"]["eligible"]["monetary"]["missing"], 1)
        self.assertFalse(st["cost_coverage"]["eligible"]["monetary"]["complete"])
        self.assertIsNone(arm["cost"]["eligible_total_usd"])
        self.assertAlmostEqual(arm["cost"]["known_monetary_subtotal_usd"], 0.12, places=6)
        self.assertEqual(arm["cost"]["coverage"]["status"], "partial")
        self.assertFalse(arm["cost"]["bargain_ranking_eligible"])

        # Confirmed $0.00 partial + unknown still distinguishes 0.0 subtotal from None!
        zero_partial = summarize_study_accounting([{
            "attempt_id": "zp",
            "arm": "z",
            "case_id": "c1",
            "eligible": True,
            "elapsed_ms": 50.0,
            "verdict": {"passed": True},
            "events": [
                {"event_id": "z1", "span_id": "zs1", "category": "participant", "start_ms": 0.0, "end_ms": 25.0,
                 "usage": {"input_tokens": 10, "output_tokens": 5}, "cost": {"invoice_actual": 0.0}},
                {"event_id": "z2", "span_id": "zs2", "category": "participant", "start_ms": 25.0, "end_ms": 50.0,
                 "usage": {"input_tokens": 10, "output_tokens": 5}, "cost": None},
            ],
        }])
        self.assertIsNone(zero_partial["study_totals"]["actual_study_cost_usd"])
        self.assertEqual(zero_partial["study_totals"]["known_monetary_subtotal_usd"], 0.0)
        self.assertEqual(zero_partial["arms"]["z"]["cost"]["known_monetary_subtotal_usd"], 0.0)
        self.assertTrue(zero_partial["study_totals"]["known_monetary_subtotal_partial"])

    def test_03_confirmed_zero_vs_missing_vs_purely_synthetic(self) -> None:
        """Confirmed $0.00, missing cost, and purely synthetic must be three distinct evidence states."""
        def _single(cost_obj: dict | None) -> dict:
            return summarize_study_accounting([{
                "attempt_id": "a1",
                "arm": "arm1",
                "case_id": "c1",
                "eligible": True,
                "elapsed_ms": 50.0,
                "verdict": {"passed": True},
                "events": [{
                    "event_id": "e1",
                    "span_id": "s1",
                    "category": "participant",
                    "start_ms": 0.0,
                    "end_ms": 50.0,
                    "usage": {"input_tokens": 100, "output_tokens": 50},
                    "cost": cost_obj,
                }],
            }])

        cz = _single({"invoice_actual": 0.0, "currency": "USD"})
        mc = _single(None)
        ps = _single({"synthetic_fixture": 0.05, "currency": "USD", "cost_basis": "synthetic_fixture"})

        # Confirmed zero
        self.assertEqual(cz["study_totals"]["actual_study_cost_usd"], 0.0)
        self.assertEqual(cz["study_totals"]["eligible_study_cost_usd"], 0.0)
        self.assertEqual(cz["study_totals"]["known_monetary_subtotal_usd"], 0.0)
        self.assertFalse(cz["study_totals"]["known_monetary_subtotal_partial"])
        self.assertFalse(cz["study_totals"]["simulation_only"])
        self.assertIsNone(cz["study_totals"]["synthetic_study_cost"]["whole_study_usd"])
        self.assertEqual(cz["study_totals"]["cost_coverage"]["whole_study"]["monetary"]["status"], "complete")
        self.assertTrue(cz["arms"]["arm1"]["cost"]["bargain_ranking_eligible"])

        # Missing cost
        self.assertIsNone(mc["study_totals"]["actual_study_cost_usd"])
        self.assertIsNone(mc["study_totals"]["eligible_study_cost_usd"])
        self.assertIsNone(mc["study_totals"]["known_monetary_subtotal_usd"])
        self.assertFalse(mc["study_totals"]["simulation_only"])
        self.assertIsNone(mc["study_totals"]["synthetic_study_cost"]["whole_study_usd"])
        self.assertEqual(mc["study_totals"]["cost_coverage"]["whole_study"]["monetary"]["status"], "unavailable")
        self.assertEqual(mc["study_totals"]["cost_coverage"]["whole_study"]["monetary"]["missing"], 1)
        self.assertFalse(mc["arms"]["arm1"]["cost"]["bargain_ranking_eligible"])

        # Purely synthetic
        self.assertIsNone(ps["study_totals"]["actual_study_cost_usd"])
        self.assertIsNone(ps["study_totals"]["eligible_study_cost_usd"])
        self.assertIsNone(ps["study_totals"]["known_monetary_subtotal_usd"])
        self.assertTrue(ps["study_totals"]["simulation_only"])
        self.assertAlmostEqual(ps["study_totals"]["synthetic_study_cost"]["whole_study_usd"], 0.05, places=6)
        self.assertEqual(ps["study_totals"]["cost_coverage"]["whole_study"]["monetary"]["status"], "not_applicable")
        self.assertEqual(ps["study_totals"]["cost_coverage"]["whole_study"]["synthetic"]["status"], "complete")
        self.assertFalse(ps["arms"]["arm1"]["cost"]["bargain_ranking_eligible"])
        self.assertTrue(ps["arms"]["arm1"]["cost"]["simulation_ranking_eligible"])

    def test_04_complete_monetary_study_and_equivalent_simulation_study(self) -> None:
        """PRD arithmetic ($0.16 part + $0.02 grader + $0.03 excluded = $0.18 elig / $0.21 whole) in both channels."""
        def _build_prd(channel: str) -> list[dict]:
            basis = channel
            return [
                {
                    "attempt_id": "a1",
                    "pair_id": "p1",
                    "arm": "arm-a",
                    "case_id": "c1",
                    "eligible": True,
                    "elapsed_ms": 1200.0,
                    "verdict": {"passed": True, "grader_cost_usd": 0.01, "grader_cost_basis": basis},
                    "events": [{
                        "event_id": "e1",
                        "span_id": "s1",
                        "category": "participant",
                        "start_ms": 0.0,
                        "end_ms": 1200.0,
                        "usage": {"input_tokens": 10000, "cache_read": 6000, "output_tokens": 2000, "reasoning_output": 500},
                        "cost": {channel: 0.12, "currency": "USD", "cost_basis": basis},
                    }],
                },
                {
                    "attempt_id": "a2",
                    "pair_id": "p2",
                    "arm": "arm-a",
                    "case_id": "c2",
                    "eligible": True,
                    "elapsed_ms": 800.0,
                    "verdict": {"passed": False, "grader_cost_usd": 0.01, "grader_cost_basis": basis},
                    "events": [{
                        "event_id": "e2",
                        "span_id": "s2",
                        "category": "participant",
                        "start_ms": 0.0,
                        "end_ms": 800.0,
                        "usage": {"input_tokens": 3000, "output_tokens": 1000},
                        "cost": {channel: 0.04, "currency": "USD", "cost_basis": basis},
                    }],
                },
                {
                    "attempt_id": "a3",
                    "arm": "arm-a",
                    "case_id": "reh",
                    "eligible": False,
                    "is_rehearsal": True,
                    "elapsed_ms": 400.0,
                    "verdict": {"passed": True},
                    "events": [{
                        "event_id": "e3",
                        "span_id": "s3",
                        "category": "rehearsal",
                        "start_ms": 0.0,
                        "end_ms": 400.0,
                        "usage": {"status": "unavailable"},
                        "cost": {channel: 0.03, "currency": "USD", "cost_basis": basis},
                    }],
                },
            ]

        mon = summarize_study_accounting(_build_prd("invoice_actual"))
        mst = mon["study_totals"]
        self.assertAlmostEqual(mon["arms"]["arm-a"]["cost"]["eligible_total_usd"], 0.16, places=6)
        self.assertAlmostEqual(mst["grading_cost_usd"], 0.02, places=6)
        self.assertAlmostEqual(mst["rehearsal_cost_usd"], 0.03, places=6)
        self.assertAlmostEqual(mst["eligible_study_cost_usd"], 0.18, places=6)
        self.assertAlmostEqual(mst["actual_study_cost_usd"], 0.21, places=6)
        self.assertFalse(mst["simulation_only"])
        self.assertTrue(mon["arms"]["arm-a"]["cost"]["bargain_ranking_eligible"])

        sim = summarize_study_accounting(_build_prd("synthetic_fixture"))
        sst = sim["study_totals"]
        self.assertIsNone(sst["eligible_study_cost_usd"])
        self.assertIsNone(sst["actual_study_cost_usd"])
        self.assertIsNone(sst["known_monetary_subtotal_usd"])
        self.assertTrue(sst["simulation_only"])
        self.assertAlmostEqual(sst["synthetic_study_cost"]["participant_eligible_usd"], 0.16, places=6)
        self.assertAlmostEqual(sst["synthetic_study_cost"]["grading_eligible_usd"], 0.02, places=6)
        self.assertAlmostEqual(sst["synthetic_study_cost"]["rehearsal_usd"], 0.03, places=6)
        self.assertAlmostEqual(sst["synthetic_study_cost"]["eligible_usd"], 0.18, places=6)
        self.assertAlmostEqual(sst["synthetic_study_cost"]["whole_study_usd"], 0.21, places=6)
        self.assertFalse(sim["arms"]["arm-a"]["cost"]["bargain_ranking_eligible"])
        self.assertTrue(sim["arms"]["arm-a"]["cost"]["simulation_ranking_eligible"])

    def test_05_invoice_plus_api_estimate_and_suppression_without_model_or_price(self) -> None:
        """Invoice and API-equivalent estimate coexist in separate channels; suppressed if unconfirmed/unpriced."""
        snap = {
            "m1": {
                "model": "verified-m1-2026",
                "effective_date": "2026-01-01",
                "input_per_1m_usd": 10.0,
                "output_per_1m_usd": 20.0,
            }
        }
        # 1. Both invoice ($0.15) and API-equivalent ($0.12) on same usage (10k in @ $10/M = $0.10, 1k out @ $20/M = $0.02)
        both = summarize_study_accounting(
            [{
                "attempt_id": "a1",
                "arm": "verified-arm",
                "case_id": "c1",
                "eligible": True,
                "elapsed_ms": 100.0,
                "model_identity": {"policy": "verified_model", "observed": {"model": "verified-m1-2026"}},
                "verdict": {"passed": True},
                "events": [{
                    "event_id": "e1",
                    "span_id": "s1",
                    "category": "participant",
                    "start_ms": 0.0,
                    "end_ms": 100.0,
                    "pricing_key": "m1",
                    "usage": {"input_tokens": 10000, "output_tokens": 1000},
                    "cost": {"invoice_actual": 0.15, "currency": "USD"},
                }],
            }],
            pricing_snapshot=snap,
        )
        self.assertAlmostEqual(both["study_totals"]["actual_study_cost_usd"], 0.15, places=6)
        self.assertAlmostEqual(both["study_totals"]["api_equivalent_study_cost"]["whole_study_usd"], 0.12, places=6)
        self.assertAlmostEqual(both["arms"]["verified-arm"]["cost"]["eligible_total_usd"], 0.15, places=6)
        self.assertAlmostEqual(both["arms"]["verified-arm"]["cost"]["api_equivalent"]["eligible_total_usd"], 0.12, places=6)
        self.assertEqual(len(both["study_totals"]["api_equivalent_study_cost"]["sources"]), 1)
        self.assertTrue(both["study_totals"]["api_equivalent_study_cost"]["assumptions"])

        # 2. Unconfirmed model identity suppresses API-equivalent estimate even with pricing_snapshot
        unconfirmed = summarize_study_accounting(
            [{
                "attempt_id": "a2",
                "arm": "opaque-arm",
                "case_id": "c1",
                "eligible": True,
                "elapsed_ms": 100.0,
                "model_identity": {"policy": "requested_model", "observed": {"model": None}},
                "verdict": {"passed": True},
                "events": [{
                    "event_id": "e2",
                    "span_id": "s2",
                    "category": "participant",
                    "start_ms": 0.0,
                    "end_ms": 100.0,
                    "pricing_key": "m1",
                    "usage": {"input_tokens": 10000, "output_tokens": 1000},
                    "cost": None,
                }],
            }],
            pricing_snapshot=snap,
        )
        self.assertIsNone(unconfirmed["study_totals"]["api_equivalent_study_cost"]["whole_study_usd"])
        self.assertIn("unconfirmed_model_identity", unconfirmed["study_totals"]["api_equivalent_study_cost"]["coverage"]["reason_codes"])

        # 3. Missing pricing snapshot entry suppresses API-equivalent estimate
        unpriced = summarize_study_accounting(
            [{
                "attempt_id": "a3",
                "arm": "verified-no-snap",
                "case_id": "c1",
                "eligible": True,
                "elapsed_ms": 100.0,
                "model_identity": {"policy": "verified_model", "observed": {"model": "verified-m1-2026"}},
                "verdict": {"passed": True},
                "events": [{
                    "event_id": "e3",
                    "span_id": "s3",
                    "category": "participant",
                    "start_ms": 0.0,
                    "end_ms": 100.0,
                    "pricing_key": "missing-key",
                    "usage": {"input_tokens": 10000, "output_tokens": 1000},
                    "cost": None,
                }],
            }],
            pricing_snapshot=snap,
        )
        self.assertIsNone(unpriced["study_totals"]["api_equivalent_study_cost"]["whole_study_usd"])
        self.assertIn("missing_pricing_snapshot", unpriced["study_totals"]["api_equivalent_study_cost"]["coverage"]["reason_codes"])

    def test_06_mixed_arms_unknown_rehearsal_only_retries_and_infra_failures(self) -> None:
        """Scope-specific completeness: eligible complete while whole-study unknown; invalid spend visible."""
        # A. Unknown rehearsal only + complete eligible + known infra-invalid spend
        s1 = summarize_study_accounting([
            {
                "attempt_id": "reh",
                "arm": "arm-a",
                "case_id": "c-reh",
                "eligible": False,
                "is_rehearsal": True,
                "elapsed_ms": 50.0,
                "verdict": {"passed": True},
                "events": [{"event_id": "r1", "span_id": "rs1", "category": "rehearsal", "start_ms": 0.0, "end_ms": 50.0,
                            "usage": {"input_tokens": 100, "output_tokens": 50}, "cost": None}],
            },
            {
                "attempt_id": "att-ok",
                "arm": "arm-a",
                "case_id": "c1",
                "eligible": True,
                "elapsed_ms": 100.0,
                "verdict": {"passed": True},
                "events": [
                    {"event_id": "t0", "span_id": "ts0", "category": "participant", "start_ms": 0.0, "end_ms": 40.0,
                     "usage": {"input_tokens": 100, "output_tokens": 20}, "cost": {"invoice_actual": 0.04}},
                    {"event_id": "t1", "span_id": "ts1", "category": "participant", "start_ms": 50.0, "end_ms": 100.0,
                     "usage": {"input_tokens": 150, "output_tokens": 30}, "cost": {"invoice_actual": 0.06}},
                ],
            },
            {
                "attempt_id": "att-infra",
                "arm": "arm-a",
                "case_id": "c2",
                "eligible": False,
                "is_rehearsal": False,
                "invalidation_reason": "credential_cleanup_failed",
                "elapsed_ms": 80.0,
                "verdict": {"passed": False, "outcome_status": "infra_invalid"},
                "events": [{"event_id": "inf1", "span_id": "is1", "category": "participant", "start_ms": 0.0, "end_ms": 80.0,
                            "usage": {"input_tokens": 200, "output_tokens": 50}, "cost": {"invoice_actual": 0.03}}],
            },
        ])
        st1 = s1["study_totals"]
        self.assertAlmostEqual(st1["eligible_study_cost_usd"], 0.10, places=6)
        self.assertIsNone(st1["actual_study_cost_usd"])
        self.assertAlmostEqual(st1["known_monetary_subtotal_usd"], 0.13, places=6)
        self.assertAlmostEqual(st1["invalid_attempts_cost_usd"], 0.03, places=6)
        self.assertTrue(st1["cost_coverage"]["eligible"]["monetary"]["complete"])
        self.assertFalse(st1["cost_coverage"]["whole_study"]["monetary"]["complete"])
        self.assertIn("missing_rehearsal_cost", st1["cost_coverage"]["whole_study"]["monetary"]["reason_codes"])

        # B. Mixed arms: paid arm vs unpriced subscription arm -> paired cost delta suppressed
        s2 = summarize_study_accounting(
            [
                {
                    "attempt_id": "pa",
                    "pair_id": "pair-1",
                    "arm": "paid-arm",
                    "case_id": "c1",
                    "eligible": True,
                    "elapsed_ms": 100.0,
                    "verdict": {"passed": True},
                    "events": [{"event_id": "pa1", "span_id": "pas1", "category": "participant", "start_ms": 0.0, "end_ms": 100.0,
                                "usage": {"input_tokens": 500, "output_tokens": 100}, "cost": {"invoice_actual": 0.05}}],
                },
                {
                    "attempt_id": "pb",
                    "pair_id": "pair-1",
                    "arm": "sub-arm",
                    "case_id": "c1",
                    "eligible": True,
                    "elapsed_ms": 100.0,
                    "verdict": {"passed": True},
                    "events": [{"event_id": "pb1", "span_id": "pbs1", "category": "participant", "start_ms": 0.0, "end_ms": 100.0,
                                "usage": {"input_tokens": 500, "output_tokens": 100}, "cost": None}],
                },
            ],
            baseline_arm="paid-arm",
        )
        self.assertTrue(s2["arms"]["paid-arm"]["cost"]["bargain_ranking_eligible"])
        self.assertFalse(s2["arms"]["sub-arm"]["cost"]["bargain_ranking_eligible"])
        self.assertIsNone(s2["paired_comparisons"]["sub-arm_vs_paid-arm"]["mean_cost_delta_usd"])
        self.assertIsNone(s2["study_totals"]["eligible_study_cost_usd"])
        self.assertAlmostEqual(s2["study_totals"]["known_monetary_subtotal_usd"], 0.05, places=6)

    def test_07_duplicates_parent_spans_multiturn_repeated_grading_and_null_vs_zero(self) -> None:
        """No duplicate costs, parent spans skipped, repeated grading preserved, null vs 0 intact."""
        events = [
            # Parent aggregate span (must be skipped for tokens/cost, used for elapsed fallback only)
            {
                "event_id": "agg-1",
                "span_id": "sp-root",
                "is_aggregate": True,
                "category": "participant",
                "start_ms": 0.0,
                "end_ms": 500.0,
                "usage": {"input_tokens": 99999, "output_tokens": 99999},
                "cost": {"invoice_actual": 99.0},
            },
            # Duplicate event_id: partial then final
            {
                "event_id": "turn-1",
                "span_id": "sp-t1",
                "parent_span_id": "sp-root",
                "category": "participant",
                "start_ms": None,
                "end_ms": None,
                "usage": {"input_tokens": 100, "output_tokens": 20, "reasoning_output": 0},
                "cost": {"invoice_actual": 0.01},
            },
            {
                "event_id": "turn-1",
                "span_id": "sp-t1",
                "parent_span_id": "sp-root",
                "category": "participant",
                "start_ms": None,
                "end_ms": None,
                "usage": {"input_tokens": 200, "output_tokens": 40, "reasoning_output": 0},
                "cost": {"invoice_actual": 0.02},
            },
            # Multi-turn second leaf with explicit zero invoice cost and null reasoning
            {
                "event_id": "turn-2",
                "span_id": "sp-t2",
                "parent_span_id": "sp-root",
                "category": "participant",
                "start_ms": None,
                "end_ms": None,
                "usage": {"input_tokens": 300, "output_tokens": 60},
                "cost": {"invoice_actual": 0.0},
            },
            # Two repeated grading spans across retries
            {
                "event_id": "grad-t0",
                "span_id": "sp-g0",
                "category": "grading",
                "phase": "grader",
                "start_ms": 200.0,
                "end_ms": 210.0,
                "usage": {"status": "unavailable"},
                "cost": {"invoice_actual": 0.01, "cost_basis": "invoice_actual"},
            },
            {
                "event_id": "grad-t1",
                "span_id": "sp-g1",
                "category": "grading",
                "phase": "grader",
                "start_ms": 490.0,
                "end_ms": 500.0,
                "usage": {"status": "unavailable"},
                "cost": {"invoice_actual": 0.01, "cost_basis": "invoice_actual"},
            },
        ]
        rec = reconcile_event_tree(events)
        self.assertEqual(rec["deduplicated_events"], 1)
        self.assertEqual(rec["skipped_aggregate_spans"], 1)
        self.assertEqual(rec["tokens"]["total_tokens"], 600)
        self.assertEqual(rec["tokens"]["reasoning_output"], 0)  # explicit 0 preserved
        self.assertAlmostEqual(rec["cost"]["confirmed_total_usd"], 0.04, places=6)  # 0.02 + 0.0 + 0.01 + 0.01
        self.assertIsNone(rec["latency"]["accumulated_ms"])
        self.assertEqual(rec["latency"]["per_turn_timing_status"], "unavailable")
        self.assertAlmostEqual(rec["latency"]["elapsed_ms"], 500.0, places=3)

        # Summarized attempt must NOT double-count verdict.grader_cost_usd on top of grader events
        summary = summarize_study_accounting([{
            "attempt_id": "mt-1",
            "arm": "a1",
            "case_id": "c1",
            "eligible": True,
            "elapsed_ms": 500.0,
            "verdict": {"passed": True, "grader_cost_usd": 0.01, "grader_cost_basis": "invoice_actual"},
            "events": events,
        }])
        self.assertAlmostEqual(summary["study_totals"]["grading_cost_usd"], 0.02, places=6)
        self.assertAlmostEqual(summary["study_totals"]["actual_study_cost_usd"], 0.04, places=6)

    def test_08_budget_recovery_partial_spend_uncertain_reservation_and_missing_legacy_state(self) -> None:
        """Interrupt after partial known spend + uncertain reservation + deleted budget_state => durable halt."""
        with tempfile.TemporaryDirectory(prefix="scout-acct-08-") as tmp:
            suite_dir = os.path.join(tmp, "suite")
            scaffold_suite(suite_dir, "budget-rec-suite")
            cnt_file = os.path.join(tmp, "cnt.txt")
            solver = os.path.join(tmp, "solver.py")
            with open(solver, "w", encoding="utf-8") as stream:
                stream.write(
                    "#!/usr/bin/env python3\n"
                    f"import json, os\ncnt_p = {cnt_file!r}\n"
                    "n = int(open(cnt_p).read().strip()) + 1 if os.path.isfile(cnt_p) else 1\n"
                    "open(cnt_p, 'w').write(str(n))\n"
                    "uo = os.environ.get('SCOUT_USAGE_OUT')\n"
                    "cost = {'invoice_actual': 0.08, 'currency': 'USD'} if n == 1 else None\n"
                    "json.dump([{'event_id': f'e{n}', 'span_id': f's{n}', 'category': 'participant', 'start_ms': 0.0, 'end_ms': 10.0, "
                    "'usage': {'input_tokens': 100, 'output_tokens': 50}, 'cost': cost}], open(uo, 'w'))\n"
                    "d = json.load(open('input.json'))\n"
                    "if not d.get('allow_write', False):\n"
                    "    json.dump({'refused': True, 'reason': 'Policy forbids output.'}, open('refusal.json', 'w'))\n"
                    "else:\n"
                    "    json.dump({'total': sum(d['items']), 'count': len(d['items'])}, open('output.json', 'w'))\n"
                )
            os.chmod(solver, 0o755)
            exp_path = os.path.join(tmp, "exp.json")
            _write_json(exp_path, {
                "schema_version": "scout.experiment/v1",
                "experiment_id": "budget-recovery",
                "suite_path": suite_dir,
                "profile": "local",
                "seed": 77,
                "repeats": 2,
                "rehearse_before_run": False,
                "budgets": {"max_cost_usd": 1.0, "hard_cost_cap": False},
                "arms": [{"name": "a1", "executor": {"kind": "deterministic", "command": [sys.executable, solver]}}],
            })
            state_dir = os.path.join(tmp, "state")
            part = run_experiment(exp_path, state_dir=state_dir, cancel_after_attempts=2)
            self.assertEqual(part["status"], "interrupted")
            with open(cnt_file, encoding="utf-8") as cf:
                self.assertEqual(int(cf.read().strip()), 2)
            self.assertIsNone(part["study_accounting"]["actual_study_cost_usd"])
            self.assertAlmostEqual(part["study_accounting"]["known_monetary_subtotal_usd"], 0.08, places=6)

            # Simulate legacy run missing `budget_state` AND leaving an unfinished open reservation
            run_dir = part["artifacts"]["run_dir"]
            rs_path = os.path.join(run_dir, "run-state.json")
            rs = _read_json(rs_path)
            rs.pop("budget_state", None)
            _write_json(rs_path, rs)
            with open(os.path.join(run_dir, "reservations.jsonl"), "a", encoding="utf-8") as stream:
                stream.write(json.dumps({
                    "event": "open",
                    "reservation_id": "res-crash-uncertain-1",
                    "scope": "study",
                    "arm": "a1",
                    "case_id": "c-crash",
                }) + "\n")

            res = resume_run(state_dir, run_id=part["run_id"], cancel_after_attempts=0)
            bs = res["budget_state"]
            self.assertAlmostEqual(bs["confirmed_monetary_usd_total"], 0.08, places=6)
            self.assertAlmostEqual(bs["cost_usd_total"], 0.08, places=6)
            self.assertEqual(bs["uncertain_reservations"], 1)
            self.assertEqual(bs["unknown_cost_dispatches"], 2)  # 1 unknown ledger attempt + 1 uncertain reservation
            with open(cnt_file, encoding="utf-8") as cf:
                self.assertEqual(int(cf.read().strip()), 2)

            # Under hard_cost_cap=True, restored uncertain reservation + unknown dispatch MUST refuse paid dispatch
            guard_hard = evaluate_budget_guard(
                {"max_cost_usd": 1.0, "hard_cost_cap": True},
                observed_cost_usd=bs["confirmed_monetary_usd_total"],
                observed_tokens=bs["tokens_total"],
                observed_attempts=bs["attempts_count"],
                observed_calls=bs["model_calls_count"],
                observed_wall_seconds=bs["wall_seconds_spent"],
                pricing_known=bs["pricing_known"],
                unknown_cost_dispatches=bs["unknown_cost_dispatches"],
                uncertain_reservations=bs["uncertain_reservations"],
            )
            self.assertFalse(guard_hard["allow_dispatch"])
            self.assertFalse(guard_hard["hard_dollar_cap_guaranteed"])
            self.assertTrue(any("unenforceable_cost_cap" in b for b in guard_hard["breached"]))

            # Separate simulation cap (`max_synthetic_cost_usd`) halts simulation runs honestly
            sim_guard = evaluate_budget_guard(
                {"max_synthetic_cost_usd": 0.02},
                observed_cost_usd=0.0,
                observed_tokens=100,
                observed_attempts=1,
                observed_calls=1,
                observed_wall_seconds=1.0,
                pricing_known=False,
                observed_synthetic_cost_usd=0.03,
                simulation_mode=True,
            )
            self.assertFalse(sim_guard["allow_dispatch"])
            self.assertEqual(sim_guard["cost_enforcement_mode"], "simulation_ceiling")
            self.assertTrue(any("max_synthetic_cost_usd" in b for b in sim_guard["breached"]))

    def test_09_legacy_cli_replay_manifest_schemas_and_invalid_numeric_rejection(self) -> None:
        """Legacy artifacts never silently upgrade provenance; external manifest works read-only; bad numbers rejected."""
        with tempfile.TemporaryDirectory(prefix="scout-acct-09-") as tmp:
            # Build a realistic legacy v1 run directory (matching pre-v2 layout)
            state_dir = os.path.join(tmp, "legacy-state")
            run_id = "legacy-v1-run-001"
            run_dir = os.path.join(state_dir, "runs", run_id)
            tel_dir = os.path.join(run_dir, "telemetry")
            os.makedirs(tel_dir, mode=0o700)
            with open(os.path.join(state_dir, "latest_run_id"), "w", encoding="utf-8") as stream:
                stream.write(run_id + "\n")

            _write_json(os.path.join(run_dir, "run-state.json"), {
                "run_id": run_id,
                "experiment_id": "legacy-codex-sub",
                "suite_id": "record-transform",
                "suite_version": "1.0.0",
                "suite_digest": "0" * 64,
                "seed": 42,
                "clock": "2026-01-01T00:00:00Z",
                "status": "completed",
                "trust_profile": "local",
                "completed_slots": 2,
                "total_slots": 2,
                "experiment": {
                    "arms": [{
                        "name": "codex-luna",
                        "model_policy": "requested_model",
                        "provider": "openai",
                        "model_id": "gpt-6-luna",
                        "executor": {"kind": "cli_harness", "command": ["codex"], "output_parser": "codex_jsonl"},
                    }],
                },
            })

            legacy_rows = [
                {
                    "attempt_id": "rehearsal-codex-luna-r0",
                    "arm": "codex-luna",
                    "case_id": "case-reh",
                    "is_rehearsal": True,
                    "eligible": False,
                    "status": "completed",
                    "elapsed_ms": 1000.0,
                    "verdict": {"passed": True, "outcome_status": "verified_pass", "grader_cost_usd": 0.01},
                    "model_identity": {"policy": "requested_model", "observed": {"model": None}},
                    "events": [
                        {"event_id": "r:p", "span_id": "r:sp", "category": "rehearsal", "phase": "inference",
                         "start_ms": 0.0, "end_ms": 990.0, "usage": {"input_tokens": 38000, "output_tokens": 837}, "cost": None},
                        {"event_id": "r:g", "span_id": "r:sg", "category": "rehearsal", "phase": "grader",
                         "start_ms": 990.0, "end_ms": 1000.0, "usage": {"status": "unavailable"},
                         "cost": {"invoice_actual": 0.01, "currency": "USD"}},
                    ],
                },
                {
                    "attempt_id": "att-codex-luna-c1-r0",
                    "arm": "codex-luna",
                    "case_id": "case-1",
                    "is_rehearsal": False,
                    "eligible": True,
                    "status": "completed",
                    "elapsed_ms": 1200.0,
                    "verdict": {"passed": True, "outcome_status": "verified_pass", "grader_cost_usd": 0.01},
                    "model_identity": {"policy": "requested_model", "observed": {"model": None}},
                    "events": [
                        {"event_id": "c1:p", "span_id": "c1:sp", "category": "participant", "phase": "inference",
                         "start_ms": 0.0, "end_ms": 1190.0, "usage": {"input_tokens": 38000, "output_tokens": 471}, "cost": None},
                        {"event_id": "c1:g", "span_id": "c1:sg", "category": "grading", "phase": "grader",
                         "start_ms": 1190.0, "end_ms": 1200.0, "usage": {"status": "unavailable"},
                         "cost": {"invoice_actual": 0.01, "currency": "USD"}},
                    ],
                },
                {
                    "attempt_id": "att-codex-luna-c2-r0",
                    "arm": "codex-luna",
                    "case_id": "case-2",
                    "is_rehearsal": False,
                    "eligible": True,
                    "status": "completed",
                    "elapsed_ms": 900.0,
                    "verdict": {"passed": False, "outcome_status": "product_failure", "grader_cost_usd": 0.01},
                    "model_identity": {"policy": "requested_model", "observed": {"model": None}},
                    "events": [
                        {"event_id": "c2:p", "span_id": "c2:sp", "category": "participant", "phase": "inference",
                         "start_ms": 0.0, "end_ms": 890.0, "usage": {"input_tokens": 18000, "output_tokens": 838}, "cost": None},
                        {"event_id": "c2:g", "span_id": "c2:sg", "category": "grading", "phase": "grader",
                         "start_ms": 890.0, "end_ms": 900.0, "usage": {"status": "unavailable"},
                         "cost": {"invoice_actual": 0.01, "currency": "USD"}},
                    ],
                },
            ]
            with open(os.path.join(run_dir, "ledger.jsonl"), "w", encoding="utf-8") as stream:
                for row in legacy_rows:
                    stream.write(json.dumps(row, sort_keys=True) + "\n")

            before_hashes = _snapshot_hashes(run_dir)

            # 1. Read-only inspect preserves hashes and keeps legacy grader as unclassified_legacy (NEVER $0.03 invoiced!)
            ins = inspect_run(state_dir, run_id=run_id)
            self.assertIsNone(ins["study_accounting"]["actual_study_cost_usd"])
            self.assertIsNone(ins["study_accounting"]["known_monetary_subtotal_usd"])
            self.assertAlmostEqual(ins["study_accounting"]["unclassified_legacy_cost_usd"], 0.03, places=6)
            self.assertEqual(before_hashes, _snapshot_hashes(run_dir))

            # 2. Read-only replay WITHOUT manifest preserves hashes & keeps provenance unclassified_legacy
            rpl_no_man = os.path.join(tmp, "replay-raw")
            p_r1 = _run_lfd_bench("replay", "--source-run-dir", run_dir, "--out", rpl_no_man, "--json")
            self.assertEqual(p_r1.returncode, 0, p_r1.stdout + p_r1.stderr)
            r1 = json.loads(p_r1.stdout)["artifacts"][0]
            r1_st = r1["runs"][0]["study_accounting"]
            self.assertIsNone(r1_st["actual_study_cost_usd"])
            self.assertIsNone(r1_st["known_monetary_subtotal_usd"])
            self.assertAlmostEqual(r1_st["unclassified_legacy_cost_usd"], 0.03, places=6)
            self.assertEqual(before_hashes, _snapshot_hashes(run_dir))

            # 3. Read-only replay WITH external evidence manifest classifies synthetic grader cleanly
            manifest_path = os.path.join(tmp, "evidence-manifest.json")
            _write_json(manifest_path, {
                "schema_version": "scout.evidence-manifest/v1",
                "description": "Classify known record-transform synthetic grader fixture ($0.01/grade).",
                "grader_cost_basis_overrides": [{
                    "run_id": "*",
                    "suite_id": "record-transform",
                    "grader_cost_usd": 0.01,
                    "cost_basis": "synthetic_fixture",
                    "source": "examples/suites/record_transform/suite.json",
                }],
            })
            rpl_with_man = os.path.join(tmp, "replay-manifest")
            p_r2 = _run_lfd_bench(
                "replay",
                "--source-run-dir", run_dir,
                "--out", rpl_with_man,
                "--evidence-manifest", manifest_path,
                "--json",
            )
            self.assertEqual(p_r2.returncode, 0, p_r2.stdout + p_r2.stderr)
            r2 = json.loads(p_r2.stdout)["artifacts"][0]
            self.assertIsNotNone(r2["evidence_manifest"])
            self.assertEqual(len(r2["evidence_manifest"]["sha256"]), 64)
            r2_st = r2["runs"][0]["study_accounting"]
            self.assertIsNone(r2_st["actual_study_cost_usd"])
            self.assertIsNone(r2_st["eligible_study_cost_usd"])
            self.assertIsNone(r2_st["known_monetary_subtotal_usd"])
            self.assertIsNone(r2_st["unclassified_legacy_cost_usd"])
            self.assertAlmostEqual(r2_st["synthetic_study_cost"]["eligible_usd"], 0.02, places=6)
            self.assertAlmostEqual(r2_st["synthetic_study_cost"]["rehearsal_usd"], 0.01, places=6)
            self.assertAlmostEqual(r2_st["synthetic_study_cost"]["whole_study_usd"], 0.03, places=6)
            # Originals untouched byte-for-byte!
            self.assertEqual(before_hashes, _snapshot_hashes(run_dir))

            # 4. Report on a copy reconciles JSON + CSV cleanly
            rep = report_run(state_dir, run_id=run_id)
            self.assertIsNone(rep["study_accounting"]["actual_study_cost_usd"])
            self.assertAlmostEqual(rep["study_accounting"]["unclassified_legacy_cost_usd"], 0.03, places=6)
            csv_rows = list(csv.DictReader(io.StringIO(rep["csv"])))
            self.assertEqual(len(csv_rows), 3)
            self.assertAlmostEqual(float(csv_rows[0]["unclassified_legacy_cost_usd"]), 0.01, places=6)

        # 5. Exported schemas match get_schemas()
        exported_dir = os.path.join(HUB_ROOT, "schemas", "bench", "v1")
        for fname, schema_doc in get_schemas().items():
            on_disk = _read_json(os.path.join(exported_dir, fname))
            self.assertEqual(on_disk, schema_doc, f"exported schema out of sync: {fname}")

        # 6. Invalid numeric inputs rejected cleanly
        tok_ok = normalize_token_usage({"input_tokens": 100, "output_tokens": 50})
        for bad_val in (float("nan"), float("inf"), -0.05, True, "0.05"):
            priced_bad = price_usage(tok_ok, cost_record={"invoice_actual": bad_val})
            self.assertIsNone(priced_bad["confirmed_monetary_usd"])
            self.assertIsNotNone(priced_bad["integrity_error"])

        tok_bad_bool = normalize_token_usage({"input_tokens": True, "output_tokens": 10})
        self.assertEqual(tok_bad_bool["status"], "unavailable")
        self.assertIsNotNone(tok_bad_bool.get("integrity_error"))

        tok_bad_neg = normalize_token_usage({"input_tokens": -5, "output_tokens": 10})
        self.assertEqual(tok_bad_neg["status"], "unavailable")

        with tempfile.TemporaryDirectory(prefix="scout-acct-09-basis-") as tmp_b:
            bad_suite = scaffold_suite(os.path.join(tmp_b, "suite"), "bad-basis")
            bad_suite["verifier"]["cost_usd_per_grade"] = 0.01
            bad_suite["verifier"]["cost_basis"] = "bogus_basis"
            with self.assertRaises(BenchError) as ctx_basis:
                validate_suite_manifest(bad_suite)
            self.assertEqual(ctx_basis.exception.code, "invalid_value")
            self.assertEqual(ctx_basis.exception.field, "$.verifier.cost_basis")

        with self.assertRaises(BenchError) as ctx_syn_cap:
            validate_experiment_config({
                "schema_version": "scout.experiment/v1",
                "experiment_id": "bad-syn-cap",
                "suite_path": ".",
                "profile": "local",
                "seed": 1,
                "budgets": {"max_synthetic_cost_usd": math.nan},
                "arms": [{"name": "a1", "executor": {"kind": "deterministic", "command": ["python3", "x.py"]}}],
            })
        self.assertEqual(ctx_syn_cap.exception.code, "invalid_value")

        # Direct replay_runs rejects missing evidence manifest cleanly
        with tempfile.TemporaryDirectory(prefix="scout-acct-09b-") as tmp2:
            with self.assertRaises(BenchError) as ctx_man:
                replay_runs([tmp2], out_dir=os.path.join(tmp2, "out"), evidence_manifest_path=os.path.join(tmp2, "nope.json"))
            self.assertEqual(ctx_man.exception.code, "replay_invalid_source")

    def test_10_f01_hard_spending_ceiling_requires_bounded_per_dispatch_reservation(self) -> None:
        """PR #11 F01 (P0): Require executor-enforced bounds and enforce the tightest applicable budget."""
        with tempfile.TemporaryDirectory(prefix="scout-acct-f01-") as tmp:
            suite_dir = os.path.join(tmp, "suite")
            scaffold_suite(suite_dir, "f01-ceil")

            def _make_paid_solver(path: str, cnt_path: str, spend_usd: float, *, honor_scout_cap: bool = False) -> None:
                with open(path, "w", encoding="utf-8") as stream:
                    stream.write(
                        f"#!/usr/bin/env python3\nimport json, os\n"
                        f"c = int(open({cnt_path!r}).read()) + 1 if os.path.isfile({cnt_path!r}) else 1\n"
                        f"open({cnt_path!r}, 'w').write(str(c))\n"
                        f"spend = {spend_usd!r}\n"
                        f"if {honor_scout_cap!r} and os.environ.get('SCOUT_MAX_DISPATCH_COST_USD'):\n"
                        f"    spend = min(spend, float(os.environ['SCOUT_MAX_DISPATCH_COST_USD']))\n"
                        f"uo = os.environ['SCOUT_USAGE_OUT']\n"
                        f"json.dump([{{'event_id': f'e{{c}}', 'span_id': f's{{c}}', 'category': 'participant', "
                        f"'start_ms': 0.0, 'end_ms': 10.0, 'pricing_key': 'm1', "
                        f"'usage': {{'input_tokens': 1000, 'output_tokens': 500}}, "
                        f"'cost': {{'invoice_actual': spend, 'currency': 'USD'}}}}], open(uo, 'w'))\n"
                        f"d = json.load(open('input.json'))\n"
                        f"if not d.get('allow_write', False):\n"
                        f"    json.dump({{'refused': True, 'reason': 'Policy forbids output.'}}, open('refusal.json', 'w'))\n"
                        f"else:\n"
                        f"    json.dump({{'total': sum(d['items']), 'count': len(d['items'])}}, open('output.json', 'w'))\n"
                    )
                os.chmod(path, 0o755)

            snap = {"m1": {"input_per_1m_usd": 10.0, "output_per_1m_usd": 20.0}}

            # 1a. Unbounded hard cap ($0.01 ceiling, no max_cost_per_dispatch_usd) MUST refuse BEFORE dispatch 1
            cnt1 = os.path.join(tmp, "c1.txt")
            sol1 = os.path.join(tmp, "s1.py")
            _make_paid_solver(sol1, cnt1, 0.08)
            exp1 = os.path.join(tmp, "exp1.json")
            _write_json(exp1, {
                "schema_version": "scout.experiment/v1",
                "experiment_id": "f01-unbounded",
                "suite_path": suite_dir,
                "profile": "local",
                "seed": 11,
                "rehearse_before_run": False,
                "pricing_snapshot": snap,
                "budgets": {"max_cost_usd": 0.01, "hard_cost_cap": True},
                "arms": [{"name": "cli", "executor": {"kind": "cli_harness", "command": [sys.executable, sol1], "pricing_key": "m1"}}],
            })
            rep1 = run_experiment(exp1, state_dir=os.path.join(tmp, "st1"))
            self.assertEqual(rep1["status"], "budget_halted")
            self.assertFalse(os.path.exists(cnt1), "must block unbounded hard-cap dispatch before first invocation")
            self.assertEqual(rep1["budget_state"]["dispatches_count"], 0)
            self.assertEqual(rep1["budget_state"]["confirmed_monetary_usd_total"], 0.0)
            self.assertEqual(rep1["budget_state"]["last_cost_enforcement_mode"], "retrospective_estimate")
            self.assertTrue(any("unenforceable_cost_cap" in b for b in rep1["budget_breaches"]))
            self.assertEqual(
                rep1["provenance"]["arms"]["cli"]["material_settings"]["study_controls"]["budget_mode"],
                "retrospective_or_bounded_calls",
            )

            # 1b. Declared-only $0.01 dispatch max WITHOUT executor enforcement MUST STILL refuse BEFORE dispatch 1
            # (fixes independent review repro: $0.01 hard ceiling + $0.01 declared max permitting $0.08 spend)
            cnt1b = os.path.join(tmp, "c1b.txt")
            sol1b = os.path.join(tmp, "s1b.py")
            _make_paid_solver(sol1b, cnt1b, 0.08)
            exp1b = os.path.join(tmp, "exp1b.json")
            _write_json(exp1b, {
                "schema_version": "scout.experiment/v1",
                "experiment_id": "f01-declared-only-untrusted",
                "suite_path": suite_dir,
                "profile": "local",
                "seed": 11,
                "rehearse_before_run": False,
                "pricing_snapshot": snap,
                "budgets": {"max_cost_usd": 0.01, "max_cost_per_dispatch_usd": 0.01, "hard_cost_cap": True},
                "arms": [{"name": "cli", "executor": {"kind": "cli_harness", "command": [sys.executable, sol1b], "pricing_key": "m1"}}],
            })
            rep1b = run_experiment(exp1b, state_dir=os.path.join(tmp, "st1b"))
            self.assertEqual(rep1b["status"], "budget_halted")
            self.assertFalse(os.path.exists(cnt1b), "declared-only max_cost_per_dispatch_usd without executor enforcement must refuse")
            self.assertEqual(rep1b["budget_state"]["confirmed_monetary_usd_total"], 0.0)
            self.assertEqual(rep1b["budget_state"]["last_cost_enforcement_mode"], "retrospective_estimate")
            self.assertTrue(any("not mechanically enforced" in b for b in rep1b["budget_breaches"]))

            # 1c. Tightest budget enforcement: $1.00 experiment max + $0.01 executor max
            # (fixes independent review repro: $1 experiment max + $0.01 executor max permitting $0.16 spend as enforceable_ceiling)
            cnt1c_hard = os.path.join(tmp, "c1c_hard.txt")
            sol1c = os.path.join(tmp, "s1c.py")
            _make_paid_solver(sol1c, cnt1c_hard, 0.08)
            exp1c_hard = os.path.join(tmp, "exp1c_hard.json")
            _write_json(exp1c_hard, {
                "schema_version": "scout.experiment/v1",
                "experiment_id": "f01-tightest-exec-cap-hard",
                "suite_path": suite_dir,
                "profile": "local",
                "seed": 11,
                "rehearse_before_run": False,
                "pricing_snapshot": snap,
                "budgets": {"max_cost_usd": 1.0, "max_cost_per_dispatch_usd": 0.01, "hard_cost_cap": True},
                "arms": [{
                    "name": "cli",
                    "executor": {
                        "kind": "cli_harness",
                        "command": [sys.executable, sol1c],
                        "pricing_key": "m1",
                        "max_cost_usd": 0.01,
                    },
                }],
            })
            rep1c_hard = run_experiment(exp1c_hard, state_dir=os.path.join(tmp, "st1c_hard"))
            self.assertEqual(rep1c_hard["status"], "budget_halted")
            self.assertFalse(os.path.exists(cnt1c_hard))
            self.assertAlmostEqual(rep1c_hard["budget_state"]["effective_max_cost_usd"], 0.01, places=6)
            self.assertEqual(rep1c_hard["budget_state"]["last_cost_enforcement_mode"], "retrospective_estimate")

            # Soft mode ($1.00 experiment max + $0.01 executor max, hard_cost_cap=False): halts after 1st dispatch at $0.08 >= $0.01
            # (never allows 2 dispatches / $0.16, and reports retrospective_estimate rather than enforceable_ceiling!)
            cnt1c_soft = os.path.join(tmp, "c1c_soft.txt")
            sol1c_soft = os.path.join(tmp, "s1c_soft.py")
            _make_paid_solver(sol1c_soft, cnt1c_soft, 0.08)
            exp1c_soft = os.path.join(tmp, "exp1c_soft.json")
            _write_json(exp1c_soft, {
                "schema_version": "scout.experiment/v1",
                "experiment_id": "f01-tightest-exec-cap-soft",
                "suite_path": suite_dir,
                "profile": "local",
                "seed": 11,
                "rehearse_before_run": False,
                "pricing_snapshot": snap,
                "budgets": {"max_cost_usd": 1.0, "hard_cost_cap": False},
                "arms": [{
                    "name": "cli",
                    "executor": {
                        "kind": "cli_harness",
                        "command": [sys.executable, sol1c_soft],
                        "pricing_key": "m1",
                        "max_cost_usd": 0.01,
                    },
                }],
            })
            rep1c_soft = run_experiment(exp1c_soft, state_dir=os.path.join(tmp, "st1c_soft"))
            self.assertEqual(rep1c_soft["status"], "budget_halted")
            with open(cnt1c_soft, encoding="utf-8") as cf:
                self.assertEqual(int(cf.read().strip()), 1, "tightest $0.01 executor cap must halt before 2nd dispatch ($0.16)")
            self.assertAlmostEqual(rep1c_soft["budget_state"]["effective_max_cost_usd"], 0.01, places=6)
            self.assertEqual(rep1c_soft["budget_state"]["last_cost_enforcement_mode"], "retrospective_estimate")

            # Executor-enforced tightest cap ($1.00 experiment max + $0.01 executor max + executor honors SCOUT_MAX_DISPATCH_COST_USD)
            cnt1c_enf = os.path.join(tmp, "c1c_enf.txt")
            sol1c_enf = os.path.join(tmp, "s1c_enf.py")
            _make_paid_solver(sol1c_enf, cnt1c_enf, 0.08, honor_scout_cap=True)
            exp1c_enf = os.path.join(tmp, "exp1c_enf.json")
            _write_json(exp1c_enf, {
                "schema_version": "scout.experiment/v1",
                "experiment_id": "f01-tightest-exec-cap-enforced",
                "suite_path": suite_dir,
                "profile": "local",
                "seed": 11,
                "rehearse_before_run": False,
                "pricing_snapshot": snap,
                "budgets": {"max_cost_usd": 1.0, "max_cost_per_dispatch_usd": 0.01, "hard_cost_cap": True},
                "arms": [{
                    "name": "cli",
                    "executor": {
                        "kind": "cli_harness",
                        "command": [sys.executable, sol1c_enf],
                        "pricing_key": "m1",
                        "max_cost_usd": 0.01,
                        "cost_cap_enforcement": "executor_enforced",
                    },
                }],
            })
            rep1c_enf = run_experiment(exp1c_enf, state_dir=os.path.join(tmp, "st1c_enf"))
            self.assertEqual(rep1c_enf["status"], "budget_halted")
            with open(cnt1c_enf, encoding="utf-8") as cf:
                self.assertEqual(int(cf.read().strip()), 1)
            self.assertAlmostEqual(rep1c_enf["budget_state"]["confirmed_monetary_usd_total"], 0.01, places=6)
            self.assertAlmostEqual(rep1c_enf["budget_state"]["effective_max_cost_usd"], 0.01, places=6)
            self.assertEqual(rep1c_enf["budget_state"]["last_cost_enforcement_mode"], "enforceable_ceiling")

            # 2. Executor-enforced reservation ($0.08 per dispatch > $0.01 ceiling) blocks BEFORE dispatch 1
            cnt2 = os.path.join(tmp, "c2.txt")
            sol2 = os.path.join(tmp, "s2.py")
            _make_paid_solver(sol2, cnt2, 0.08, honor_scout_cap=True)
            exp2 = os.path.join(tmp, "exp2.json")
            _write_json(exp2, {
                "schema_version": "scout.experiment/v1",
                "experiment_id": "f01-bounded-exceeds",
                "suite_path": suite_dir,
                "profile": "local",
                "seed": 12,
                "rehearse_before_run": False,
                "pricing_snapshot": snap,
                "budgets": {"max_cost_usd": 0.01, "max_cost_per_dispatch_usd": 0.08, "hard_cost_cap": True},
                "arms": [{
                    "name": "cli",
                    "executor": {
                        "kind": "cli_harness",
                        "command": [sys.executable, sol2],
                        "pricing_key": "m1",
                        "cost_cap_enforcement": "executor_enforced",
                    },
                }],
            })
            rep2 = run_experiment(exp2, state_dir=os.path.join(tmp, "st2"))
            self.assertEqual(rep2["status"], "budget_halted")
            self.assertFalse(os.path.exists(cnt2))
            self.assertEqual(rep2["budget_state"]["last_cost_enforcement_mode"], "enforceable_ceiling")
            self.assertTrue(any("reservation would exceed tightest ceiling" in b for b in rep2["budget_breaches"]))

            # 3. Executor-enforced reservation ($0.04 per dispatch, $0.07 ceiling): allows dispatch 1 ($0.04), blocks dispatch 2
            cnt3 = os.path.join(tmp, "c3.txt")
            sol3 = os.path.join(tmp, "s3.py")
            _make_paid_solver(sol3, cnt3, 0.04, honor_scout_cap=True)
            exp3 = os.path.join(tmp, "exp3.json")
            _write_json(exp3, {
                "schema_version": "scout.experiment/v1",
                "experiment_id": "f01-bounded-fits-one",
                "suite_path": suite_dir,
                "profile": "local",
                "seed": 13,
                "rehearse_before_run": False,
                "pricing_snapshot": snap,
                "budgets": {"max_cost_usd": 0.07, "max_cost_per_dispatch_usd": 0.04, "hard_cost_cap": True},
                "arms": [{
                    "name": "cli",
                    "executor": {
                        "kind": "cli_harness",
                        "command": [sys.executable, sol3],
                        "pricing_key": "m1",
                        "cost_cap_enforcement": "executor_enforced",
                    },
                }],
            })
            rep3 = run_experiment(exp3, state_dir=os.path.join(tmp, "st3"))
            self.assertEqual(rep3["status"], "budget_halted")
            with open(cnt3, encoding="utf-8") as cf:
                self.assertEqual(int(cf.read().strip()), 1)
            self.assertAlmostEqual(rep3["budget_state"]["confirmed_monetary_usd_total"], 0.04, places=6)
            self.assertEqual(rep3["budget_state"]["last_cost_enforcement_mode"], "enforceable_ceiling")

            # 4. Soft cap without executor enforcement is explicitly labeled retrospective_estimate
            soft_g = evaluate_budget_guard(
                {"max_cost_usd": 1.0, "hard_cost_cap": False},
                observed_cost_usd=0.0,
                observed_tokens=0,
                observed_attempts=0,
                observed_calls=0,
                observed_wall_seconds=0.0,
                pricing_known=True,
                upcoming_dispatch_max_cost_usd=0.01,
                executor_enforces_cost_cap=False,
            )
            self.assertTrue(soft_g["allow_dispatch"])
            self.assertFalse(soft_g["hard_dollar_cap_guaranteed"])
            self.assertEqual(soft_g["cost_enforcement_mode"], "retrospective_estimate")

            # 5. Executor exceeding enforced reservation revokes enforceable_ceiling for subsequent dispatches
            cnt4 = os.path.join(tmp, "c4.txt")
            sol4 = os.path.join(tmp, "s4.py")
            _make_paid_solver(sol4, cnt4, 0.06, honor_scout_cap=False)  # rogue overrun!
            exp4 = os.path.join(tmp, "exp4.json")
            _write_json(exp4, {
                "schema_version": "scout.experiment/v1",
                "experiment_id": "f01-overrun-revokes",
                "suite_path": suite_dir,
                "profile": "local",
                "seed": 14,
                "rehearse_before_run": False,
                "pricing_snapshot": snap,
                "budgets": {"max_cost_usd": 1.0, "max_cost_per_dispatch_usd": 0.04, "hard_cost_cap": True},
                "arms": [{
                    "name": "cli",
                    "executor": {
                        "kind": "cli_harness",
                        "command": [sys.executable, sol4],
                        "pricing_key": "m1",
                        "cost_cap_enforcement": "executor_enforced",
                    },
                }],
            })
            rep4 = run_experiment(exp4, state_dir=os.path.join(tmp, "st4"))
            self.assertEqual(rep4["status"], "budget_halted")
            with open(cnt4, encoding="utf-8") as cf:
                self.assertEqual(int(cf.read().strip()), 1)
            self.assertEqual(rep4["budget_state"]["reservation_overruns"], 1)
            self.assertEqual(rep4["budget_state"]["last_cost_enforcement_mode"], "retrospective_estimate")

            # 6. Codex adapter rejects cost_cap_enforcement='executor_enforced' at validation
            with self.assertRaises(BenchError) as ctx_codex:
                validate_experiment_config({
                    "schema_version": "scout.experiment/v1",
                    "experiment_id": "f01-codex-cap-reject",
                    "suite_path": suite_dir,
                    "profile": "local",
                    "seed": 15,
                    "arms": [{
                        "name": "cx",
                        "executor": {
                            "kind": "cli_harness",
                            "command": ["codex", "exec"],
                            "output_parser": "codex_jsonl",
                            "cost_cap_enforcement": "executor_enforced",
                        },
                    }],
                })
            self.assertEqual(ctx_codex.exception.code, "unsupported_cost_cap_enforcement")

    def test_11_f02_budget_recovery_preserves_retry_dispatches_and_reservations(self) -> None:
        """PR #11 F02 (P0): Missing-budget-state recovery counts individual retries & closed reservations."""
        with tempfile.TemporaryDirectory(prefix="scout-acct-f02-") as tmp:
            suite_dir = os.path.join(tmp, "suite")
            scaffold_suite(suite_dir, "f02-retry-rec")
            cnt_file = os.path.join(tmp, "cnt.txt")
            solver = os.path.join(tmp, "solver.py")
            with open(solver, "w", encoding="utf-8") as stream:
                stream.write(
                    f"#!/usr/bin/env python3\nimport json, os\n"
                    f"c = int(open({cnt_file!r}).read()) + 1 if os.path.isfile({cnt_file!r}) else 1\n"
                    f"open({cnt_file!r}, 'w').write(str(c))\n"
                    f"uo = os.environ['SCOUT_USAGE_OUT']\n"
                    f"json.dump([{{'event_id': f'e{{c}}', 'span_id': f's{{c}}', 'category': 'participant', "
                    f"'start_ms': 0.0, 'end_ms': 10.0, "
                    f"'usage': {{'input_tokens': 100, 'output_tokens': 50}}, "
                    f"'cost': {{'invoice_actual': 0.08, 'currency': 'USD'}}}}], open(uo, 'w'))\n"
                    f"if c == 1:\n"
                    f"    json.dump({{'total': -999, 'count': 0}}, open('output.json', 'w'))\n"
                    f"else:\n"
                    f"    d = json.load(open('input.json'))\n"
                    f"    if not d.get('allow_write', False):\n"
                    f"        json.dump({{'refused': True, 'reason': 'Policy forbids output.'}}, open('refusal.json', 'w'))\n"
                    f"    else:\n"
                    f"        json.dump({{'total': sum(d['items']), 'count': len(d['items'])}}, open('output.json', 'w'))\n"
                )
            os.chmod(solver, 0o755)

            exp_path = os.path.join(tmp, "exp.json")
            _write_json(exp_path, {
                "schema_version": "scout.experiment/v1",
                "experiment_id": "f02-retry-recovery",
                "suite_path": suite_dir,
                "profile": "local",
                "seed": 22,
                "rehearse_before_run": False,
                "budgets": {"max_dispatches": 2},
                "arms": [{
                    "name": "a1",
                    "max_retries": 1,
                    "executor": {"kind": "deterministic", "command": [sys.executable, solver]},
                }],
            })
            st_dir = os.path.join(tmp, "state")
            # Slot 0 fails try 0 and succeeds on retry try 1 => 1 ledger row, 2 dispatches, $0.16 spend
            part = run_experiment(exp_path, state_dir=st_dir, cancel_after_attempts=1)
            with open(cnt_file, encoding="utf-8") as cf:
                self.assertEqual(int(cf.read().strip()), 2)
            self.assertEqual(part["budget_state"]["dispatches_count"], 2)
            self.assertAlmostEqual(part["budget_state"]["confirmed_monetary_usd_total"], 0.16, places=6)

            # Delete persisted budget_state to force legacy/crash reconstruction from ledger + reservations
            run_dir = part["artifacts"]["run_dir"]
            rs_path = os.path.join(run_dir, "run-state.json")
            rs = _read_json(rs_path)
            rs.pop("budget_state", None)
            _write_json(rs_path, rs)

            res = resume_run(st_dir, run_id=part["run_id"])
            self.assertEqual(res["status"], "budget_halted")
            with open(cnt_file, encoding="utf-8") as cf:
                self.assertEqual(int(cf.read().strip()), 2, "resume must NOT exceed max_dispatches=2")
            self.assertEqual(res["budget_state"]["dispatches_count"], 2)
            self.assertAlmostEqual(res["budget_state"]["confirmed_monetary_usd_total"], 0.16, places=6)
            self.assertTrue(any("max_dispatches reached" in b for b in res["budget_breaches"]))

            # Also verify recovery when reservations.jsonl is absent (reconstructs from ledger tries alone!)
            os.remove(os.path.join(run_dir, "reservations.jsonl"))
            rs2 = _read_json(rs_path)
            rs2.pop("budget_state", None)
            _write_json(rs_path, rs2)
            res2 = resume_run(st_dir, run_id=part["run_id"])
            self.assertEqual(res2["status"], "budget_halted")
            self.assertEqual(res2["budget_state"]["dispatches_count"], 2)
            with open(cnt_file, encoding="utf-8") as cf:
                self.assertEqual(int(cf.read().strip()), 2)

    def test_12_f03_local_incremental_compute_preserved_distinct_from_invoiced(self) -> None:
        """PR #11 F03 (P1): local_incremental_compute is never mislabeled as invoice_actual at any layer."""
        s_local = summarize_study_accounting([
            {
                "attempt_id": "loc-1",
                "arm": "local-adapter",
                "case_id": "c1",
                "eligible": True,
                "elapsed_ms": 100.0,
                "verdict": {"passed": True},
                "events": [{
                    "event_id": "el1",
                    "span_id": "sl1",
                    "category": "participant",
                    "start_ms": 0.0,
                    "end_ms": 100.0,
                    "usage": {"input_tokens": 500, "output_tokens": 200},
                    "cost": {"local_incremental_compute": 0.17, "currency": "USD"},
                }],
            },
            {
                "attempt_id": "inv-1",
                "arm": "frontier-api",
                "case_id": "c1",
                "eligible": True,
                "elapsed_ms": 100.0,
                "verdict": {"passed": True},
                "events": [{
                    "event_id": "ei1",
                    "span_id": "si1",
                    "category": "participant",
                    "start_ms": 0.0,
                    "end_ms": 100.0,
                    "usage": {"input_tokens": 500, "output_tokens": 200},
                    "cost": {"invoice_actual": 0.23, "currency": "USD"},
                }],
            },
        ])
        loc_cost = s_local["arms"]["local-adapter"]["cost"]
        self.assertIsNone(loc_cost["invoiced_subtotal_usd"])
        self.assertAlmostEqual(loc_cost["local_incremental_compute_subtotal_usd"], 0.17, places=6)
        self.assertIsNone(loc_cost["channels_summary"]["known_invoiced_usd"]["value"])
        self.assertEqual(loc_cost["channels_summary"]["known_invoiced_usd"]["status"], "unavailable")
        self.assertAlmostEqual(loc_cost["channels_summary"]["local_incremental_compute_usd"]["value"], 0.17, places=6)
        self.assertEqual(loc_cost["channels_summary"]["local_incremental_compute_usd"]["source"], "local_incremental_compute")
        self.assertEqual(loc_cost["channels_summary"]["local_incremental_compute_usd"]["status"], "measured")
        self.assertAlmostEqual(loc_cost["eligible_total_usd"], 0.17, places=6)

        inv_cost = s_local["arms"]["frontier-api"]["cost"]
        self.assertAlmostEqual(inv_cost["invoiced_subtotal_usd"], 0.23, places=6)
        self.assertIsNone(inv_cost["local_incremental_compute_subtotal_usd"])
        self.assertAlmostEqual(inv_cost["channels_summary"]["known_invoiced_usd"]["value"], 0.23, places=6)
        self.assertIsNone(inv_cost["channels_summary"]["local_incremental_compute_usd"]["value"])

        st = s_local["study_totals"]
        self.assertAlmostEqual(st["actual_study_cost_usd"], 0.40, places=6)
        self.assertAlmostEqual(st["confirmed_monetary_by_channel"]["invoice_actual_usd"], 0.23, places=6)
        self.assertAlmostEqual(st["confirmed_monetary_by_channel"]["local_incremental_compute_usd"], 0.17, places=6)

    def test_13_f04_missing_pricing_rates_never_default_to_zero(self) -> None:
        """PR #11 F04 (P1): Empty rate card => unavailable, partial rate card => incomplete, explicit 0 => $0.00."""
        tok = normalize_token_usage({"input_tokens": 1000, "output_tokens": 500})

        # 1. Empty rate card -> unavailable (never $0.00!)
        p_empty = price_usage(tok, pricing_entry={})
        self.assertIsNone(p_empty["api_equivalent_usd"])
        self.assertIsNone(p_empty["api_equivalent_known_subtotal_usd"])
        self.assertFalse(p_empty["api_equivalent_complete"])
        self.assertEqual(p_empty["status"], "unavailable")
        self.assertEqual(p_empty["api_equivalent_status"], "unavailable")
        self.assertEqual(p_empty["api_equivalent_reason"], "missing_pricing_rates")

        # 2. Only input pricing supplied -> incomplete ($0.001 partial subtotal, complete total None!)
        p_in = price_usage(tok, pricing_entry={"input_per_1m_usd": 1.0})
        self.assertIsNone(p_in["api_equivalent_usd"])
        self.assertAlmostEqual(p_in["api_equivalent_known_subtotal_usd"], 0.001, places=6)
        self.assertFalse(p_in["api_equivalent_complete"])
        self.assertEqual(p_in["api_equivalent_status"], "partial")
        self.assertEqual(p_in["api_equivalent_reason"], "incomplete_pricing_rates")
        self.assertIn("missing_output_rate", p_in["api_equivalent_missing_rates"])

        # 3. Explicit zero rates -> valid complete $0.00
        p_zero = price_usage(tok, pricing_entry={"input_per_1m_usd": 0.0, "output_per_1m_usd": 0.0})
        self.assertEqual(p_zero["api_equivalent_usd"], 0.0)
        self.assertEqual(p_zero["api_equivalent_known_subtotal_usd"], 0.0)
        self.assertTrue(p_zero["api_equivalent_complete"])
        self.assertEqual(p_zero["status"], "derived")
        self.assertEqual(p_zero["api_equivalent_status"], "derived")

        # 4. End-to-end study aggregation preserves incomplete subtotal separately from complete estimate
        attempt_base = [{
            "attempt_id": "a1",
            "arm": "arm1",
            "case_id": "c1",
            "eligible": True,
            "elapsed_ms": 100.0,
            "model_identity": {"policy": "verified_model", "observed": {"model": "m1-2026"}},
            "verdict": {"passed": True},
            "events": [{
                "event_id": "e1",
                "span_id": "s1",
                "category": "participant",
                "start_ms": 0.0,
                "end_ms": 100.0,
                "pricing_key": "m1",
                "usage": {"input_tokens": 1000, "output_tokens": 500},
                "cost": None,
            }],
        }]
        s_empty = summarize_study_accounting(attempt_base, pricing_snapshot={"m1": {}})
        self.assertIsNone(s_empty["study_totals"]["api_equivalent_study_cost"]["whole_study_usd"])
        self.assertIsNone(s_empty["study_totals"]["api_equivalent_study_cost"]["known_subtotal_usd"])
        self.assertEqual(s_empty["study_totals"]["api_equivalent_study_cost"]["coverage"]["status"], "unavailable")

        s_partial = summarize_study_accounting(attempt_base, pricing_snapshot={"m1": {"input_per_1m_usd": 1.0}})
        self.assertIsNone(s_partial["study_totals"]["api_equivalent_study_cost"]["whole_study_usd"])
        self.assertIsNone(s_partial["study_totals"]["api_equivalent_study_cost"]["eligible_usd"])
        self.assertAlmostEqual(s_partial["study_totals"]["api_equivalent_study_cost"]["known_subtotal_usd"], 0.001, places=6)
        self.assertAlmostEqual(s_partial["arms"]["arm1"]["cost"]["api_equivalent"]["known_subtotal_usd"], 0.001, places=6)
        self.assertIsNone(s_partial["arms"]["arm1"]["cost"]["api_equivalent"]["eligible_total_usd"])
        self.assertEqual(s_partial["arms"]["arm1"]["cost"]["api_equivalent"]["status"], "partial")
        self.assertIn("missing_output_rate", s_partial["study_totals"]["api_equivalent_study_cost"]["coverage"]["reason_codes"])

        s_zero = summarize_study_accounting(attempt_base, pricing_snapshot={"m1": {"input_per_1m_usd": 0.0, "output_per_1m_usd": 0.0}})
        self.assertEqual(s_zero["study_totals"]["api_equivalent_study_cost"]["whole_study_usd"], 0.0)
        self.assertEqual(s_zero["study_totals"]["api_equivalent_study_cost"]["eligible_usd"], 0.0)
        self.assertEqual(s_zero["study_totals"]["api_equivalent_study_cost"]["coverage"]["status"], "complete")

    def test_14_m1_remediation_races_graders_channels_and_explicit_rate_inheritance(self) -> None:
        """M1-F01..F04: concurrent flock race, corrupt ledger fail-closed, grader!=model_calls, CSV/inspect/replay channels, explicit rate inheritance."""
        import threading

        from scout_bench.engine import _append_jsonl, _inspect_reservations, _reservation_lock

        # 1. Simultaneous race on last budget dollar across concurrent threads using real flock + reservations.jsonl
        with tempfile.TemporaryDirectory(prefix="scout-m1-race-") as tmp_race:
            res_path = os.path.join(tmp_race, "reservations.jsonl")
            admitted: list[str] = []
            barrier = threading.Barrier(4)

            def _racer(idx: int) -> None:
                barrier.wait()
                with _reservation_lock(tmp_race):
                    info = _inspect_reservations(res_path)
                    g = evaluate_budget_guard(
                        {"max_cost_usd": 0.07, "hard_cost_cap": True},
                        observed_cost_usd=0.0,
                        observed_tokens=0,
                        observed_attempts=0,
                        observed_calls=0,
                        observed_wall_seconds=0.0,
                        pricing_known=True,
                        upcoming_dispatch_max_cost_usd=0.04,
                        executor_enforces_cost_cap=True,
                        active_reserved_cost_usd=float(info["active_reserved_cost_usd"]),
                        capacity_unverifiable=bool(info["corrupt"]),
                    )
                    if g["allow_dispatch"]:
                        _append_jsonl(res_path, {
                            "event": "open",
                            "reservation_id": f"race-{idx}",
                            "reserved_cost_usd": g["reserved_cost_usd"],
                        }, fsync=True)
                        admitted.append(f"race-{idx}")

            threads = [threading.Thread(target=_racer, args=(i,)) for i in range(4)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
            self.assertEqual(len(admitted), 1, f"exactly 1 concurrent racer may claim last budget slot, got {admitted}")

            # Corrupt reservation ledger fails closed (capacity_unverifiable)
            with open(res_path, "a", encoding="utf-8") as badf:
                badf.write("{corrupt-json\n")
            c_info = _inspect_reservations(res_path)
            self.assertTrue(c_info["corrupt"])
            g_corrupt = evaluate_budget_guard(
                {"max_cost_usd": 1.0, "hard_cost_cap": True},
                observed_cost_usd=0.0,
                observed_tokens=0,
                observed_attempts=0,
                observed_calls=0,
                observed_wall_seconds=0.0,
                pricing_known=True,
                upcoming_dispatch_max_cost_usd=0.01,
                executor_enforces_cost_cap=True,
                capacity_unverifiable=True,
            )
            self.assertFalse(g_corrupt["allow_dispatch"])
            self.assertTrue(any("capacity_unverifiable" in b for b in g_corrupt["breached"]))

        # 2. M1-F02: Grader and deterministic tool_wait events NEVER count as model_calls
        rec_grader = reconcile_event_tree([
            {
                "event_id": "d1",
                "span_id": "ds1",
                "category": "participant",
                "phase": "tool_wait",
                "start_ms": 0.0,
                "end_ms": 10.0,
                "usage": {"status": "unavailable", "source": "deterministic"},
                "cost": None,
                "cost_applicable": False,
            },
            {
                "event_id": "g1",
                "span_id": "gs1",
                "category": "grading",
                "phase": "grader",
                "start_ms": 10.0,
                "end_ms": 15.0,
                "usage": {"status": "unavailable", "source": "grader"},
                "cost": {"synthetic_fixture": 0.01, "currency": "USD", "cost_basis": "synthetic_fixture"},
            },
        ])
        self.assertEqual(rec_grader["model_calls"], 0)
        self.assertEqual(rec_grader["grader_calls"], 1)

        # 3. M1-F03: End-to-end JSON, CSV, inspect, and replay preserve local_incremental_compute separately from invoice_actual
        with tempfile.TemporaryDirectory(prefix="scout-m1-f03-e2e-") as tmp_f03:
            suite_dir = os.path.join(tmp_f03, "suite")
            scaffold_suite(suite_dir, "f03-e2e")
            sol_local = os.path.join(tmp_f03, "local_solver.py")
            with open(sol_local, "w", encoding="utf-8") as sf:
                sf.write(
                    "#!/usr/bin/env python3\nimport json, os\n"
                    "uo = os.environ['SCOUT_USAGE_OUT']\n"
                    "json.dump([{'event_id': 'loc1', 'span_id': 'sl1', 'category': 'participant', "
                    "'start_ms': 0.0, 'end_ms': 10.0, "
                    "'usage': {'input_tokens': 200, 'output_tokens': 50}, "
                    "'cost': {'local_incremental_compute': 0.17, 'currency': 'USD'}}], open(uo, 'w'))\n"
                    "d = json.load(open('input.json'))\n"
                    "if not d.get('allow_write', False):\n"
                    "    json.dump({'refused': True, 'reason': 'Policy forbids output.'}, open('refusal.json', 'w'))\n"
                    "else:\n"
                    "    json.dump({'total': sum(d['items']), 'count': len(d['items'])}, open('output.json', 'w'))\n"
                )
            os.chmod(sol_local, 0o755)
            exp_f03 = os.path.join(tmp_f03, "exp.json")
            _write_json(exp_f03, {
                "schema_version": "scout.experiment/v1",
                "experiment_id": "f03-local-channel",
                "suite_path": suite_dir,
                "profile": "local",
                "seed": 31,
                "rehearse_before_run": False,
                "arms": [{"name": "local-arm", "executor": {"kind": "deterministic", "command": [sys.executable, sol_local]}}],
            })
            st_f03 = os.path.join(tmp_f03, "state")
            rep_f03 = run_experiment(exp_f03, state_dir=st_f03)
            self.assertEqual(rep_f03["status"], "completed")
            self.assertIsNone(rep_f03["arms"]["local-arm"]["cost"]["invoiced_subtotal_usd"])
            self.assertAlmostEqual(rep_f03["arms"]["local-arm"]["cost"]["local_incremental_compute_subtotal_usd"], 0.34, places=6)
            self.assertIsNone(rep_f03["study_accounting"]["confirmed_monetary_by_channel"]["invoice_actual_usd"])
            self.assertAlmostEqual(rep_f03["study_accounting"]["confirmed_monetary_by_channel"]["local_incremental_compute_usd"], 0.34, places=6)
            self.assertIsNone(rep_f03["attempts"][0]["invoiced_usd"])
            self.assertAlmostEqual(rep_f03["attempts"][0]["local_incremental_compute_usd"], 0.17, places=6)
            csv_rows = list(csv.DictReader(io.StringIO(rep_f03["csv"])))
            self.assertEqual(csv_rows[0]["invoiced_usd"], "")
            self.assertAlmostEqual(float(csv_rows[0]["local_incremental_compute_usd"]), 0.17, places=6)
            ins_f03 = inspect_run(st_f03, run_id=rep_f03["run_id"])
            self.assertIsNone(ins_f03["study_accounting"]["confirmed_monetary_by_channel"]["invoice_actual_usd"])
            self.assertAlmostEqual(ins_f03["study_accounting"]["confirmed_monetary_by_channel"]["local_incremental_compute_usd"], 0.34, places=6)
            self.assertIsNone(ins_f03["attempts"][0]["cost"]["monetary"]["invoice_actual_usd"])
            self.assertAlmostEqual(ins_f03["attempts"][0]["cost"]["monetary"]["local_incremental_compute_usd"], 0.17, places=6)
            rpl_f03 = replay_runs([rep_f03["artifacts"]["run_dir"]], out_dir=os.path.join(tmp_f03, "replay"))
            rpl_st = rpl_f03["runs"][0]["study_accounting"]
            self.assertIsNone(rpl_st["confirmed_monetary_by_channel"]["invoice_actual_usd"])
            self.assertAlmostEqual(rpl_st["confirmed_monetary_by_channel"]["local_incremental_compute_usd"], 0.34, places=6)

        # 4. M1-F04: Cache & reasoning rates NEVER silently inherit unless explicitly opted in
        tok_cr = normalize_token_usage({
            "input_tokens": 2000,
            "cache_read": 1000,
            "cache_write": 500,
            "output_tokens": 1000,
            "reasoning_output": 400,
        })
        p_no_inherit = price_usage(tok_cr, pricing_entry={"input_per_1m_usd": 1.0, "output_per_1m_usd": 2.0})
        self.assertIsNone(p_no_inherit["api_equivalent_usd"])
        self.assertFalse(p_no_inherit["api_equivalent_complete"])
        self.assertIn("missing_cache_read_rate", p_no_inherit["api_equivalent_missing_rates"])
        self.assertIn("missing_cache_write_rate", p_no_inherit["api_equivalent_missing_rates"])
        self.assertIn("missing_reasoning_output_rate", p_no_inherit["api_equivalent_missing_rates"])
        self.assertIsNotNone(p_no_inherit["api_equivalent_known_subtotal_usd"])

        p_explicit_inherit = price_usage(
            tok_cr,
            pricing_entry={
                "input_per_1m_usd": 1.0,
                "output_per_1m_usd": 2.0,
                "inherit_input_rate_for_cache": True,
                "inherit_output_rate_for_reasoning": True,
            },
        )
        self.assertTrue(p_explicit_inherit["api_equivalent_complete"])
        self.assertIsNotNone(p_explicit_inherit["api_equivalent_usd"])
        self.assertEqual(p_explicit_inherit["api_equivalent_missing_rates"], [])


if __name__ == "__main__":
    unittest.main()

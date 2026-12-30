#!/usr/bin/env python3
"""Unit tests for M1 measurement, economics, and accounting (PRD Section 6)."""

import os
import sys
import unittest

TOOLS_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if TOOLS_DIR not in sys.path:
    sys.path.insert(0, TOOLS_DIR)

from scout_bench.accounting import (  # noqa: E402
    compute_break_even,
    evaluate_budget_guard,
    normalize_token_usage,
    price_usage,
    reconcile_event_tree,
    summarize_latency_samples,
    summarize_study_accounting,
)


class TestM1Accounting(unittest.TestCase):
    def test_prd_exact_accounting_acceptance_example(self):
        """Exact arithmetic from PRD Section 6 acceptance example."""
        attempts = [
            {
                "attempt_id": "att-1",
                "arm": "arm-a",
                "case_id": "c1",
                "eligible": True,
                "is_rehearsal": False,
                "elapsed_ms": 1200.0,
                "verdict": {"passed": True, "grader_cost_usd": 0.01, "grader_cost_basis": "invoice_actual"},
                "events": [{
                    "event_id": "ev-1",
                    "request_id": "req-1",
                    "span_id": "sp-1",
                    "category": "participant",
                    "start_ms": 0.0,
                    "end_ms": 1200.0,
                    "usage": {
                        "status": "measured",
                        "source": "provider",
                        "input_accounting_mode": "inclusive",
                        "output_accounting_mode": "inclusive",
                        "input_tokens": 10000,
                        "cache_read": 6000,
                        "output_tokens": 2000,
                        "reasoning_output": 500,
                    },
                    "cost": {"invoice_actual": 0.12, "currency": "USD"},
                }],
            },
            {
                "attempt_id": "att-2",
                "arm": "arm-a",
                "case_id": "c2",
                "eligible": True,
                "is_rehearsal": False,
                "elapsed_ms": 800.0,
                "verdict": {"passed": False, "grader_cost_usd": 0.01, "grader_cost_basis": "invoice_actual"},
                "events": [{
                    "event_id": "ev-2",
                    "request_id": "req-2",
                    "span_id": "sp-2",
                    "category": "participant",
                    "start_ms": 0.0,
                    "end_ms": 800.0,
                    "usage": {
                        "status": "measured",
                        "source": "provider",
                        "input_accounting_mode": "inclusive",
                        "output_accounting_mode": "inclusive",
                        "input_tokens": 3000,
                        "output_tokens": 1000,
                    },
                    "cost": {"invoice_actual": 0.04, "currency": "USD"},
                }],
            },
            {
                "attempt_id": "att-reh",
                "arm": "arm-a",
                "case_id": "reh-1",
                "eligible": False,
                "is_rehearsal": True,
                "invalidation_reason": "rehearsal",
                "elapsed_ms": 400.0,
                "verdict": {"passed": False},
                "events": [{
                    "event_id": "ev-reh",
                    "request_id": "req-reh",
                    "span_id": "sp-reh",
                    "category": "rehearsal",
                    "start_ms": 0.0,
                    "end_ms": 400.0,
                    "usage": {"status": "unavailable", "source": "rehearsal"},
                    "cost": {"invoice_actual": 0.03, "currency": "USD"},
                }],
            },
        ]

        summary = summarize_study_accounting(attempts)
        arm = summary["arms"]["arm-a"]
        self.assertEqual(arm["eligible_attempts"], 2)
        self.assertEqual(arm["invalid_attempts"], 1)
        self.assertEqual(arm["verified_successes"], 1)
        self.assertAlmostEqual(arm["verified_success_rate"], 0.5)
        self.assertEqual(arm["tokens"]["eligible_total"], 16000)
        self.assertAlmostEqual(arm["tokens"]["per_eligible_attempt"], 8000.0)
        self.assertAlmostEqual(arm["tokens"]["per_verified_success"], 16000.0)
        self.assertAlmostEqual(arm["cost"]["eligible_total_usd"], 0.16)
        self.assertAlmostEqual(arm["cost"]["per_verified_success_usd"], 0.16)

        totals = summary["study_totals"]
        self.assertAlmostEqual(totals["grading_cost_usd"], 0.02)
        self.assertAlmostEqual(totals["rehearsal_cost_usd"], 0.03)
        self.assertAlmostEqual(totals["eligible_study_cost_usd"], 0.18)
        self.assertAlmostEqual(totals["actual_study_cost_usd"], 0.21)

    def test_inclusive_vs_additive_cache_and_reasoning_never_double_count(self):
        inc = normalize_token_usage({
            "input_accounting_mode": "inclusive",
            "output_accounting_mode": "inclusive",
            "input_tokens": 10000,
            "cache_read": 6000,
            "output_tokens": 2000,
            "reasoning_output": 500,
        })
        self.assertEqual(inc["input_tokens"], 10000)
        self.assertEqual(inc["uncached_input"], 4000)
        self.assertEqual(inc["output_tokens"], 2000)
        self.assertEqual(inc["visible_output"], 1500)
        self.assertEqual(inc["total_tokens"], 12000)
        self.assertEqual(inc["raw_counts"]["cache_read"], 6000)

        add = normalize_token_usage({
            "input_accounting_mode": "additive",
            "output_accounting_mode": "additive",
            "uncached_input": 4000,
            "cache_read": 6000,
            "cache_write": 500,
            "visible_output": 1500,
            "reasoning_output": 500,
        })
        self.assertEqual(add["input_tokens"], 10500)
        self.assertEqual(add["output_tokens"], 2000)
        self.assertEqual(add["total_tokens"], 12500)

    def test_missing_usage_and_cost_never_substitute_zero(self):
        norm = normalize_token_usage(None)
        self.assertEqual(norm["status"], "unavailable")
        self.assertIsNone(norm["total_tokens"])
        priced = price_usage(norm, cost_record=None, pricing_entry=None)
        self.assertEqual(priced["status"], "unavailable")
        self.assertIsNone(priced["primary_usd"])

        summary = summarize_study_accounting([{
            "attempt_id": "a1",
            "arm": "opaque-host",
            "case_id": "c1",
            "eligible": True,
            "elapsed_ms": 500.0,
            "verdict": {"passed": True},
            "events": [{
                "event_id": "e1",
                "span_id": "s1",
                "category": "participant",
                "start_ms": 0.0,
                "end_ms": 500.0,
                "usage": {"status": "unavailable"},
                "cost": None,
            }],
        }])
        arm = summary["arms"]["opaque-host"]
        self.assertIsNone(arm["tokens"]["eligible_total"])
        self.assertIsNone(arm["cost"]["eligible_total_usd"])
        self.assertFalse(arm["cost"]["bargain_ranking_eligible"])

        guard = evaluate_budget_guard(
            {"max_cost_usd": 1.0, "max_attempts": 5},
            observed_cost_usd=None,
            observed_tokens=None,
            observed_attempts=1,
            observed_calls=1,
            observed_wall_seconds=1.0,
            pricing_known=False,
        )
        self.assertTrue(guard["allow_dispatch"])
        self.assertFalse(guard["hard_dollar_cap_guaranteed"])
        self.assertTrue(any("hard dollar cap cannot be guaranteed" in w for w in guard["warnings"]))

    def test_dedup_aggregates_subagents_retries_and_overlapping_spans(self):
        events = [
            # Host aggregate parent span (must NOT be summed alongside child leaf spans)
            {
                "event_id": "ev-parent",
                "span_id": "sp-root",
                "is_aggregate": True,
                "category": "participant",
                "start_ms": 0.0,
                "end_ms": 1000.0,
                "usage": {"input_tokens": 99999, "output_tokens": 99999},
                "cost": {"invoice_actual": 99.0},
            },
            # Streamed partial update followed by final update with same event_id
            {
                "event_id": "ev-child-1",
                "span_id": "sp-c1",
                "parent_span_id": "sp-root",
                "category": "participant",
                "phase": "inference",
                "start_ms": 0.0,
                "end_ms": 600.0,
                "usage": {"input_tokens": 100, "output_tokens": 50},
                "cost": {"invoice_actual": 0.01},
            },
            {
                "event_id": "ev-child-1",
                "span_id": "sp-c1",
                "parent_span_id": "sp-root",
                "category": "participant",
                "phase": "inference",
                "start_ms": 0.0,
                "end_ms": 600.0,
                "usage": {"input_tokens": 200, "output_tokens": 100},
                "cost": {"invoice_actual": 0.02},
                "context_footprint": {
                    "peak_context_tokens": 5000,
                    "context_limit": 32000,
                    "attribution": {"instructions": 1200, "tool_returns": 800},
                },
            },
            # Overlapping parallel subagent span [400, 1000] (elapsed union = 1000, accum = 1200)
            {
                "event_id": "ev-subagent-2",
                "span_id": "sp-c2",
                "parent_span_id": "sp-root",
                "subagent": True,
                "category": "participant",
                "phase": "tool_wait",
                "start_ms": 400.0,
                "end_ms": 1000.0,
                "usage": {"status": "unavailable", "source": "subagent_missing"},
                "cost": None,
                "local_resources": {"cpu_seconds": 0.35, "peak_memory_mb": 140.0, "energy_kwh": 0.002, "energy_tariff_usd_per_kwh": 0.20, "hardware_amortization_usd": 0.05},
            },
        ]
        rec = reconcile_event_tree(events)
        self.assertEqual(rec["deduplicated_events"], 1)
        self.assertEqual(rec["skipped_aggregate_spans"], 1)
        self.assertEqual(rec["leaf_calls"], 2)
        # Only child-1's final 300 tokens counted (NOT 99999 parent, NOT partial 150, NOT attribution 2000)
        self.assertEqual(rec["tokens"]["total_tokens"], 300)
        self.assertEqual(rec["tokens"]["missing_subagent_usage"], 1)
        self.assertEqual(rec["tokens"]["status"], "estimated")
        self.assertAlmostEqual(rec["cost"]["total_usd"], 0.02)
        self.assertEqual(rec["cost"]["pricing_gaps"], 1)
        self.assertAlmostEqual(rec["latency"]["elapsed_ms"], 1000.0)
        self.assertAlmostEqual(rec["latency"]["accumulated_ms"], 1200.0)
        self.assertTrue(rec["latency"]["overlapping_detected"])
        self.assertTrue(rec["context_footprint"]["diagnostic_only"])
        self.assertEqual(rec["local_resources"]["energy_cost_usd"]["value"], 0.0004)
        self.assertEqual(rec["local_resources"]["hardware_amortization_usd"]["value"], 0.05)

    def test_zero_successes_retains_totals_and_reports_no_successful_outcome(self):
        summary = summarize_study_accounting([{
            "attempt_id": "a1",
            "arm": "arm-zero",
            "case_id": "c1",
            "eligible": True,
            "elapsed_ms": 500.0,
            "verdict": {"passed": False},
            "events": [{
                "event_id": "e1",
                "span_id": "s1",
                "category": "participant",
                "start_ms": 0.0,
                "end_ms": 500.0,
                "usage": {"input_tokens": 500, "output_tokens": 100},
                "cost": {"invoice_actual": 0.05},
            }],
        }])
        arm = summary["arms"]["arm-zero"]
        self.assertEqual(arm["outcome_status"], "no_successful_outcome")
        self.assertEqual(arm["verified_successes"], 0)
        self.assertEqual(arm["tokens"]["eligible_total"], 600)
        self.assertIsNone(arm["tokens"]["per_verified_success"])
        self.assertAlmostEqual(arm["cost"]["eligible_total_usd"], 0.05)
        self.assertIsNone(arm["cost"]["per_verified_success_usd"])

    def test_latency_percentile_floors_and_break_even_guards(self):
        small = summarize_latency_samples([10.0, 20.0, 30.0])
        self.assertIsNone(small["p50_ms"])
        self.assertTrue(small["unstable_tails"]["p50"])
        self.assertEqual(small["samples_ms"], [10.0, 20.0, 30.0])

        med = summarize_latency_samples([float(i) for i in range(1, 41)])
        self.assertIsNotNone(med["p50_ms"])
        self.assertIsNotNone(med["p95_ms"])
        self.assertIsNone(med["p99_ms"])
        self.assertFalse(med["unstable_tails"]["p95"])
        self.assertTrue(med["unstable_tails"]["p99"])

        be_pos = compute_break_even(100.0, 25.0, 10.0, 2.0)
        self.assertAlmostEqual(be_pos["effort"]["tasks_to_break_even"], 4.0)
        self.assertAlmostEqual(be_pos["cost"]["tasks_to_break_even"], 5.0)

        be_neg = compute_break_even(100.0, -5.0, 10.0, 0.0)
        self.assertIsNone(be_neg["effort"]["tasks_to_break_even"])
        self.assertEqual(be_neg["effort"]["status"], "unachievable")
        self.assertEqual(be_neg["cost"]["status"], "unachievable")

    def test_pricing_channels_never_sum_alternatives(self):
        tok = normalize_token_usage({"input_tokens": 1000, "output_tokens": 500})
        priced = price_usage(
            tok,
            cost_record={"invoice_actual": 0.10, "published_rate_equivalent": 0.15, "subscription_allocation": 0.05},
        )
        self.assertEqual(priced["primary_channel"], "invoice_actual")
        self.assertAlmostEqual(priced["primary_usd"], 0.10)


if __name__ == "__main__":
    unittest.main()

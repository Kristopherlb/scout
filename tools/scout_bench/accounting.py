"""M1 Measurement, Economics, and Accounting Engine (PRD Section 6).

Core invariants:
- The unit of accounting is the complete user request (parent/child span tree).
- Leaf billable events are deduplicated by `event_id` and counted once; host
  aggregates are never summed alongside child calls.
- Cache and reasoning counts preserve raw values and explicitly distinguish
  `inclusive` subsets from `additive` categories (never double-counting).
- Unavailable usage or pricing stays `unavailable` (None) — never substituted
  with zero.
- Elapsed wall time merges overlapping spans; accumulated span time is reported
  separately.
- Participant (eligible vs all-run), setup, rehearsal, grading, and training
  spend are tracked separately and reconciled into the study total.
"""

from __future__ import annotations

import math
import random
from collections.abc import Sequence
from typing import Any

METRIC_STATUSES = frozenset({"measured", "derived", "estimated", "unavailable"})
SPEND_CATEGORIES = frozenset({"participant", "setup", "rehearsal", "grading", "training"})
COST_CHANNELS = frozenset({
    "invoice_actual",
    "published_rate_equivalent",
    "subscription_allocation",
    "local_incremental_compute",
})

PERCENTILE_FLOORS = {
    "p50": 5,
    "p95": 40,
    "p99": 200,
}


def metric(
    value: Any,
    *,
    units: str,
    source: str,
    status: str,
    note: str | None = None,
) -> dict[str, Any]:
    """Attach required provenance (`source`, `units`, `status`) to any metric."""
    if status not in METRIC_STATUSES:
        raise ValueError(f"invalid metric status: {status!r}")
    out: dict[str, Any] = {
        "value": None if status == "unavailable" else value,
        "units": units,
        "source": source,
        "status": status,
    }
    if note:
        out["note"] = note
    return out


def merge_intervals(intervals: Sequence[tuple[float, float]]) -> float:
    """Compute wall-clock union duration of possibly overlapping [start, end] spans."""
    cleaned = sorted((float(s), float(e)) for s, e in intervals if e >= s)
    if not cleaned:
        return 0.0
    total = 0.0
    cur_s, cur_e = cleaned[0]
    for s, e in cleaned[1:]:
        if s <= cur_e:
            cur_e = max(cur_e, e)
        else:
            total += cur_e - cur_s
            cur_s, cur_e = s, e
    total += cur_e - cur_s
    return round(total, 6)


def normalize_token_usage(raw: dict[str, Any] | None) -> dict[str, Any]:
    """Normalize provider token counts without double-counting cache or reasoning.

    Preserves `raw_counts`. Missing usage returns `status: "unavailable"` with
    `total_tokens: None` (never substitutes 0).
    """
    if not isinstance(raw, dict) or raw.get("status") == "unavailable":
        return {
            "status": "unavailable",
            "source": (raw or {}).get("source", "none") if isinstance(raw, dict) else "none",
            "input_accounting_mode": None,
            "output_accounting_mode": None,
            "uncached_input": None,
            "cache_write": None,
            "cache_read": None,
            "input_tokens": None,
            "visible_output": None,
            "reasoning_output": None,
            "output_tokens": None,
            "total_tokens": None,
            "raw_counts": dict(raw) if isinstance(raw, dict) else None,
        }

    status = raw.get("status", "measured")
    if status not in METRIC_STATUSES:
        status = "measured"
    source = str(raw.get("source") or "executor")
    in_mode = str(raw.get("input_accounting_mode") or "inclusive")
    out_mode = str(raw.get("output_accounting_mode") or "inclusive")

    def _opt_int(key: str) -> int | None:
        v = raw.get(key)
        if v is None or isinstance(v, bool):
            return None
        return int(v)

    raw_in = _opt_int("input_tokens")
    raw_uncached = _opt_int("uncached_input")
    raw_cache_read = _opt_int("cache_read")
    raw_cache_write = _opt_int("cache_write")

    raw_out = _opt_int("output_tokens")
    raw_visible = _opt_int("visible_output")
    raw_reasoning = _opt_int("reasoning_output")

    # Normalize input tokens (reject inconsistent negative residuals!)
    integrity_error: str | None = None
    if in_mode == "inclusive":
        # `input_tokens` already includes cache_read / cache_write subsets.
        input_total = raw_in
        if input_total is None and raw_uncached is not None:
            input_total = raw_uncached + (raw_cache_read or 0) + (raw_cache_write or 0)
        uncached_in = raw_uncached
        if uncached_in is None and input_total is not None:
            residual_in = input_total - (raw_cache_read or 0) - (raw_cache_write or 0)
            if residual_in < 0:
                integrity_error = f"inclusive input residual is negative ({input_total} - {(raw_cache_read or 0) + (raw_cache_write or 0)} = {residual_in})"
            else:
                uncached_in = residual_in
        elif uncached_in is not None and uncached_in < 0:
            integrity_error = f"negative uncached_input ({uncached_in})"
    else:
        # `additive`: uncached_input, cache_read, and cache_write are disjoint.
        if raw_uncached is None and raw_in is not None:
            raw_uncached = raw_in
        parts = [p for p in (raw_uncached, raw_cache_read, raw_cache_write) if p is not None]
        if any(p < 0 for p in parts):
            integrity_error = "negative additive input token component"
        input_total = sum(parts) if parts else None
        uncached_in = raw_uncached

    # Normalize output tokens (reject inconsistent negative residuals!)
    if out_mode == "inclusive":
        # `output_tokens` already includes reasoning_output subset.
        output_total = raw_out
        if output_total is None and raw_visible is not None:
            output_total = raw_visible + (raw_reasoning or 0)
        visible_out = raw_visible
        if visible_out is None and output_total is not None:
            residual_out = output_total - (raw_reasoning or 0)
            if residual_out < 0:
                integrity_error = integrity_error or f"inclusive output residual is negative ({output_total} - {raw_reasoning or 0} = {residual_out})"
            else:
                visible_out = residual_out
        elif visible_out is not None and visible_out < 0:
            integrity_error = integrity_error or f"negative visible_output ({visible_out})"
    else:
        # `additive`: visible_output and reasoning_output are disjoint.
        if raw_visible is None and raw_out is not None:
            raw_visible = raw_out
        parts = [p for p in (raw_visible, raw_reasoning) if p is not None]
        if any(p < 0 for p in parts):
            integrity_error = integrity_error or "negative additive output token component"
        output_total = sum(parts) if parts else None
        visible_out = raw_visible

    if integrity_error or (input_total is None and output_total is None):
        return {
            "status": "unavailable",
            "source": source,
            "input_accounting_mode": in_mode,
            "output_accounting_mode": out_mode,
            "uncached_input": None,
            "cache_write": raw_cache_write if not integrity_error else None,
            "cache_read": raw_cache_read if not integrity_error else None,
            "input_tokens": None,
            "visible_output": None,
            "reasoning_output": raw_reasoning if not integrity_error else None,
            "output_tokens": None,
            "total_tokens": None,
            "integrity_error": integrity_error,
            "raw_counts": dict(raw),
        }

    total_tokens = (input_total or 0) + (output_total or 0) if (input_total is not None and output_total is not None) else None
    return {
        "status": status,
        "source": source,
        "input_accounting_mode": in_mode,
        "output_accounting_mode": out_mode,
        "uncached_input": uncached_in,
        "cache_write": raw_cache_write,
        "cache_read": raw_cache_read,
        "input_tokens": input_total,
        "visible_output": visible_out,
        "reasoning_output": raw_reasoning,
        "output_tokens": output_total,
        "total_tokens": total_tokens,
        "raw_counts": dict(raw),
    }


def price_usage(
    normalized_tokens: dict[str, Any],
    *,
    cost_record: dict[str, Any] | None = None,
    pricing_entry: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Compute monetary spend by channel without summing alternative pricing bases."""
    channels: dict[str, float | None] = {ch: None for ch in COST_CHANNELS}
    fixed_tool_usd = 0.0
    if isinstance(cost_record, dict):
        if cost_record.get("fixed_tool_usd") is not None:
            fixed_tool_usd = float(cost_record["fixed_tool_usd"])
        for ch in COST_CHANNELS:
            val = cost_record.get(ch)
            if val is not None and not isinstance(val, bool):
                channels[ch] = round(float(val), 8)

    currency = (
        (cost_record or {}).get("currency")
        or (pricing_entry or {}).get("currency")
        or "USD"
    )
    provenance = {
        "provider": (cost_record or {}).get("provider") or (pricing_entry or {}).get("provider"),
        "region": (cost_record or {}).get("region") or (pricing_entry or {}).get("region"),
        "model": (cost_record or {}).get("model") or (pricing_entry or {}).get("model"),
        "effective_date": (pricing_entry or {}).get("effective_date"),
        "currency": currency,
    }

    # Derive published_rate_equivalent if pricing snapshot is present and tokens are known.
    if (
        channels["published_rate_equivalent"] is None
        and isinstance(pricing_entry, dict)
        and normalized_tokens.get("status") != "unavailable"
        and normalized_tokens.get("input_tokens") is not None
        and normalized_tokens.get("output_tokens") is not None
    ):
        uncached_rate = float(pricing_entry.get("input_per_1m_usd", 0.0))
        cache_read_rate = float(pricing_entry.get("cache_read_per_1m_usd", uncached_rate))
        cache_write_rate = float(pricing_entry.get("cache_write_per_1m_usd", uncached_rate))
        out_rate = float(pricing_entry.get("output_per_1m_usd", 0.0))
        uncached_in = normalized_tokens.get("uncached_input") or 0
        c_read = normalized_tokens.get("cache_read") or 0
        c_write = normalized_tokens.get("cache_write") or 0
        out_tok = normalized_tokens.get("output_tokens") or 0
        derived = (
            (uncached_in / 1_000_000.0) * uncached_rate
            + (c_read / 1_000_000.0) * cache_read_rate
            + (c_write / 1_000_000.0) * cache_write_rate
            + (out_tok / 1_000_000.0) * out_rate
            + fixed_tool_usd
        )
        channels["published_rate_equivalent"] = round(derived, 8)

    # Select canonical primary monetary value WITHOUT summing alternative channels.
    primary_channel: str | None = None
    primary_usd: float | None = None
    status = "unavailable"
    for ch, st in (
        ("invoice_actual", "measured"),
        ("published_rate_equivalent", "derived"),
        ("local_incremental_compute", "estimated"),
        ("subscription_allocation", "estimated"),
    ):
        if channels[ch] is not None:
            primary_channel = ch
            primary_usd = channels[ch]
            status = st
            break

    return {
        "primary_usd": primary_usd,
        "primary_channel": primary_channel,
        "status": status,
        "fixed_tool_usd": round(fixed_tool_usd, 8) if fixed_tool_usd else 0.0,
        "channels": channels,
        "provenance": provenance,
    }


def reconcile_event_tree(
    events: Sequence[dict[str, Any]],
    *,
    pricing_snapshot: dict[str, dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Deduplicate streamed events and aggregate ONLY leaf billable spans.

    Rules enforced:
    1. Duplicate `event_id` records are deduplicated (last final update wins).
    2. Parent spans marked `is_aggregate: True` OR having child billable events
       are excluded from leaf token/cost summation so host aggregates and child
       calls are never double-counted.
    3. Overlapping `[start_ms, end_ms]` spans produce merged wall-clock
       `elapsed_ms` alongside raw `accumulated_ms`.
    4. Missing usage/cost on any leaf is tracked explicitly in coverage — never
       substituted with 0.
    """
    pricing_snapshot = pricing_snapshot or {}

    # Step 1: Deduplicate by event_id while preserving order of last update
    deduped_by_id: dict[str, dict[str, Any]] = {}
    anonymous: list[dict[str, Any]] = []
    duplicate_count = 0
    for ev in events:
        if not isinstance(ev, dict):
            continue
        eid = ev.get("event_id")
        if isinstance(eid, str) and eid:
            if eid in deduped_by_id:
                duplicate_count += 1
            deduped_by_id[eid] = ev
        else:
            anonymous.append(ev)
    unique_events = list(deduped_by_id.values()) + anonymous

    # Step 2: Identify parent spans that have child events
    parent_ids_with_children = {
        ev.get("parent_span_id")
        for ev in unique_events
        if isinstance(ev.get("parent_span_id"), str) and ev.get("parent_span_id")
    }

    leaf_events: list[dict[str, Any]] = []
    aggregate_spans: list[dict[str, Any]] = []
    skipped_aggregates = 0
    for ev in unique_events:
        sid = ev.get("span_id")
        is_agg = bool(ev.get("is_aggregate", False))
        if is_agg or (isinstance(sid, str) and sid in parent_ids_with_children):
            skipped_aggregates += 1
            aggregate_spans.append(ev)
            continue
        leaf_events.append(ev)

    # Step 3: Aggregate tokens, cost, context footprint, local resources, and latency
    input_sum = 0
    output_sum = 0
    total_sum = 0
    uncached_sum = 0
    cache_read_sum = 0
    cache_read_any = False
    cache_write_sum = 0
    cache_write_any = False
    visible_out_sum = 0
    reasoning_out_sum = 0
    reasoning_out_any = False
    token_known_calls = 0
    token_unknown_calls = 0
    missing_subagent_usage = 0

    cost_sum = 0.0
    cost_known_calls = 0
    cost_unknown_calls = 0
    cost_channels_sum: dict[str, float] = {}

    intervals: list[tuple[float, float]] = []
    accumulated_ms = 0.0
    timing_known_calls = 0
    timing_unknown_calls = 0
    turn_timing_known_calls = 0
    turn_timing_unknown_calls = 0
    phase_ms: dict[str, float] = {}

    peak_context = None
    context_limit = None
    repeated_prefix_total = 0
    compactions_total = 0
    attribution_totals: dict[str, int] = {}

    cpu_seconds_sum = 0.0
    cpu_known = False
    peak_memory_mb: float | None = None
    disk_mb_sum = 0.0
    disk_known = False
    energy_kwh_sum = 0.0
    energy_known = False
    energy_cost_usd_sum = 0.0
    amortization_usd_sum = 0.0
    amortization_known = False

    by_category_cost: dict[str, float | None] = {}
    by_category_tokens: dict[str, int | None] = {}
    by_category_unknown_cost: dict[str, int] = {}
    by_category_unknown_tokens: dict[str, int] = {}

    for ev in leaf_events:
        cat = str(ev.get("category") or "participant")
        if cat not in SPEND_CATEGORIES:
            cat = "participant"
        is_subagent = bool(ev.get("subagent") or ev.get("parent_span_id"))

        # Timing
        start_ms = ev.get("start_ms")
        end_ms = ev.get("end_ms")
        if (
            isinstance(start_ms, (int, float))
            and not isinstance(start_ms, bool)
            and isinstance(end_ms, (int, float))
            and not isinstance(end_ms, bool)
            and end_ms >= start_ms
        ):
            timing_known_calls += 1
            if cat != "grading":
                turn_timing_known_calls += 1
            intervals.append((float(start_ms), float(end_ms)))
            dur = float(end_ms) - float(start_ms)
            accumulated_ms += dur
            phase = str(ev.get("phase") or "inference")
            phase_ms[phase] = round(phase_ms.get(phase, 0.0) + dur, 6)
        else:
            timing_unknown_calls += 1
            if cat != "grading":
                turn_timing_unknown_calls += 1

        # Tokens
        norm_tok = normalize_token_usage(ev.get("usage"))
        if norm_tok["status"] == "unavailable" or norm_tok["total_tokens"] is None:
            token_unknown_calls += 1
            by_category_unknown_tokens[cat] = by_category_unknown_tokens.get(cat, 0) + 1
            if is_subagent:
                missing_subagent_usage += 1
        else:
            token_known_calls += 1
            input_sum += norm_tok["input_tokens"] or 0
            output_sum += norm_tok["output_tokens"] or 0
            total_sum += norm_tok["total_tokens"] or 0
            uncached_sum += norm_tok["uncached_input"] or 0
            if norm_tok["cache_read"] is not None:
                cache_read_sum += norm_tok["cache_read"]
                cache_read_any = True
            if norm_tok["cache_write"] is not None:
                cache_write_sum += norm_tok["cache_write"]
                cache_write_any = True
            visible_out_sum += norm_tok["visible_output"] or 0
            if norm_tok["reasoning_output"] is not None:
                reasoning_out_sum += norm_tok["reasoning_output"]
                reasoning_out_any = True
            prev_t = by_category_tokens.get(cat) or 0
            by_category_tokens[cat] = prev_t + (norm_tok["total_tokens"] or 0)

        # Cost
        pkey = ev.get("pricing_key") or (ev.get("cost") or {}).get("model")
        pricing_entry = pricing_snapshot.get(pkey) if isinstance(pkey, str) else None
        priced = price_usage(norm_tok, cost_record=ev.get("cost"), pricing_entry=pricing_entry)
        if priced["status"] == "unavailable" or priced["primary_usd"] is None:
            cost_unknown_calls += 1
            by_category_unknown_cost[cat] = by_category_unknown_cost.get(cat, 0) + 1
        else:
            cost_known_calls += 1
            cost_sum = round(cost_sum + priced["primary_usd"], 8)
            ch = priced["primary_channel"]
            if ch:
                cost_channels_sum[ch] = round(cost_channels_sum.get(ch, 0.0) + priced["primary_usd"], 8)
            prev_c = by_category_cost.get(cat) or 0.0
            by_category_cost[cat] = round(prev_c + priced["primary_usd"], 8)

        # Context footprint (diagnostic only, never added to billable tokens)
        cf = ev.get("context_footprint")
        if isinstance(cf, dict):
            pk = cf.get("peak_context_tokens")
            if isinstance(pk, int) and not isinstance(pk, bool):
                peak_context = pk if peak_context is None else max(peak_context, pk)
            cl = cf.get("context_limit")
            if isinstance(cl, int) and not isinstance(cl, bool):
                context_limit = cl
            rp = cf.get("repeated_prefix_tokens")
            if isinstance(rp, int) and not isinstance(rp, bool):
                repeated_prefix_total += rp
            cp = cf.get("compactions")
            if isinstance(cp, int) and not isinstance(cp, bool):
                compactions_total += cp
            attr = cf.get("attribution")
            if isinstance(attr, dict):
                for k, v in attr.items():
                    if isinstance(v, int) and not isinstance(v, bool):
                        attribution_totals[k] = attribution_totals.get(k, 0) + v

        # Local resource use
        lr = ev.get("local_resources")
        if isinstance(lr, dict):
            if isinstance(lr.get("cpu_seconds"), (int, float)) and not isinstance(lr.get("cpu_seconds"), bool):
                cpu_seconds_sum += float(lr["cpu_seconds"])
                cpu_known = True
            if isinstance(lr.get("peak_memory_mb"), (int, float)) and not isinstance(lr.get("peak_memory_mb"), bool):
                pm = float(lr["peak_memory_mb"])
                peak_memory_mb = pm if peak_memory_mb is None else max(peak_memory_mb, pm)
            if isinstance(lr.get("disk_mb"), (int, float)) and not isinstance(lr.get("disk_mb"), bool):
                disk_mb_sum += float(lr["disk_mb"])
                disk_known = True
            if isinstance(lr.get("energy_kwh"), (int, float)) and not isinstance(lr.get("energy_kwh"), bool):
                ek = float(lr["energy_kwh"])
                tariff = float(lr.get("energy_tariff_usd_per_kwh", 0.0))
                energy_kwh_sum += ek
                energy_cost_usd_sum += ek * tariff
                energy_known = True
            if isinstance(lr.get("hardware_amortization_usd"), (int, float)) and not isinstance(lr.get("hardware_amortization_usd"), bool):
                amortization_usd_sum += float(lr["hardware_amortization_usd"])
                amortization_known = True

    # If leaf events lack per-turn timing (e.g. multi-turn adapter aggregates),
    # retain process-level wall clock and local resources from parent aggregate spans
    # WITHOUT fabricating per-turn accumulated_ms or double-counting tokens/costs.
    agg_intervals: list[tuple[float, float]] = []
    if timing_unknown_calls > 0:
        for agg in aggregate_spans:
            s_ms = agg.get("start_ms")
            e_ms = agg.get("end_ms")
            if (
                isinstance(s_ms, (int, float))
                and not isinstance(s_ms, bool)
                and isinstance(e_ms, (int, float))
                and not isinstance(e_ms, bool)
                and e_ms >= s_ms
            ):
                agg_intervals.append((float(s_ms), float(e_ms)))
            if not cpu_known:
                lr = agg.get("local_resources")
                if isinstance(lr, dict) and isinstance(lr.get("cpu_seconds"), (int, float)) and not isinstance(lr.get("cpu_seconds"), bool):
                    cpu_seconds_sum += float(lr["cpu_seconds"])
                    cpu_known = True

    total_leaf_calls = len(leaf_events)
    if total_leaf_calls == 0 or token_known_calls == 0:
        tok_status = "unavailable"
    elif token_unknown_calls > 0:
        tok_status = "estimated"
    else:
        tok_status = "measured"

    if total_leaf_calls == 0 or cost_known_calls == 0:
        cost_status = "unavailable"
    elif cost_unknown_calls > 0:
        cost_status = "estimated"
    else:
        cost_status = "measured" if "invoice_actual" in cost_channels_sum else "derived"

    elapsed_ms = merge_intervals(intervals + agg_intervals)
    if turn_timing_unknown_calls > 0:
        accumulated_ms_out: float | None = None
        overlapping_out: bool | None = None
        per_turn_timing_status = "unavailable" if turn_timing_known_calls == 0 else "partial"
    elif timing_unknown_calls > 0:
        accumulated_ms_out = None
        overlapping_out = None
        per_turn_timing_status = "unavailable" if timing_known_calls == 0 else "partial"
    else:
        accumulated_ms_out = round(accumulated_ms, 6)
        overlapping_out = accumulated_ms > elapsed_ms + 1e-6
        per_turn_timing_status = "measured" if timing_known_calls > 0 else "unavailable"

    return {
        "leaf_calls": total_leaf_calls,
        "deduplicated_events": duplicate_count,
        "skipped_aggregate_spans": skipped_aggregates,
        "tokens": {
            "status": tok_status,
            "input_tokens": input_sum if token_known_calls > 0 else None,
            "output_tokens": output_sum if token_known_calls > 0 else None,
            "total_tokens": total_sum if token_known_calls > 0 else None,
            "uncached_input": uncached_sum if token_known_calls > 0 else None,
            "cache_read": cache_read_sum if cache_read_any else None,
            "cache_write": cache_write_sum if cache_write_any else None,
            "visible_output": visible_out_sum if token_known_calls > 0 else None,
            "reasoning_output": reasoning_out_sum if reasoning_out_any else None,
            "known_calls": token_known_calls,
            "unknown_calls": token_unknown_calls,
            "missing_subagent_usage": missing_subagent_usage,
        },
        "cost": {
            "status": cost_status,
            "total_usd": round(cost_sum, 6) if cost_known_calls > 0 else None,
            "channels": cost_channels_sum,
            "known_calls": cost_known_calls,
            "unknown_calls": cost_unknown_calls,
            "pricing_gaps": cost_unknown_calls,
        },
        "latency": {
            "elapsed_ms": elapsed_ms,
            "accumulated_ms": accumulated_ms_out,
            "overlapping_detected": overlapping_out,
            "per_turn_timing_status": per_turn_timing_status,
            "timing_known_calls": timing_known_calls,
            "timing_unknown_calls": timing_unknown_calls,
            "phases_ms": phase_ms,
        },
        "context_footprint": {
            "peak_context_tokens": peak_context,
            "context_limit": context_limit,
            "repeated_prefix_tokens": repeated_prefix_total if peak_context is not None else None,
            "compactions": compactions_total if peak_context is not None else None,
            "attribution": attribution_totals,
            "diagnostic_only": True,
        },
        "local_resources": {
            "cpu_seconds": metric(round(cpu_seconds_sum, 6), units="s", source="local_meter", status="measured" if cpu_known else "unavailable"),
            "peak_memory_mb": metric(round(peak_memory_mb, 3) if peak_memory_mb is not None else None, units="MB", source="local_meter", status="measured" if peak_memory_mb is not None else "unavailable"),
            "disk_mb": metric(round(disk_mb_sum, 3), units="MB", source="local_meter", status="measured" if disk_known else "unavailable"),
            "energy_kwh": metric(round(energy_kwh_sum, 6), units="kWh", source="local_meter", status="measured" if energy_known else "unavailable"),
            "energy_cost_usd": metric(round(energy_cost_usd_sum, 6), units="USD", source="local_meter", status="derived" if energy_known else "unavailable"),
            "hardware_amortization_usd": metric(round(amortization_usd_sum, 6), units="USD", source="config", status="estimated" if amortization_known else "unavailable"),
        },
        "by_category": {
            "tokens": by_category_tokens,
            "cost_usd": by_category_cost,
            "unknown_tokens_calls": by_category_unknown_tokens,
            "unknown_cost_calls": by_category_unknown_cost,
        },
    }


def _percentile(sorted_vals: Sequence[float], q: float) -> float:
    if len(sorted_vals) == 1:
        return round(float(sorted_vals[0]), 6)
    pos = (len(sorted_vals) - 1) * q
    lo = int(math.floor(pos))
    hi = int(math.ceil(pos))
    if lo == hi:
        return round(float(sorted_vals[lo]), 6)
    frac = pos - lo
    return round(float(sorted_vals[lo] + (sorted_vals[hi] - sorted_vals[lo]) * frac), 6)


def summarize_latency_samples(samples_ms: Sequence[float]) -> dict[str, Any]:
    """Summarize latency respecting PRD descriptive percentile floors (5 / 40 / 200)."""
    clean = sorted(float(x) for x in samples_ms if isinstance(x, (int, float)) and not isinstance(x, bool))
    n = len(clean)
    out: dict[str, Any] = {
        "n": n,
        "samples_ms": [round(x, 3) for x in clean] if n <= 20 else None,
        "mean_ms": round(sum(clean) / n, 3) if n > 0 else None,
        "min_ms": round(clean[0], 3) if n > 0 else None,
        "max_ms": round(clean[-1], 3) if n > 0 else None,
        "p50_ms": _percentile(clean, 0.50) if n >= PERCENTILE_FLOORS["p50"] else None,
        "p95_ms": _percentile(clean, 0.95) if n >= PERCENTILE_FLOORS["p95"] else None,
        "p99_ms": _percentile(clean, 0.99) if n >= PERCENTILE_FLOORS["p99"] else None,
        "unstable_tails": {
            "p50": n < PERCENTILE_FLOORS["p50"],
            "p95": n < PERCENTILE_FLOORS["p95"],
            "p99": n < PERCENTILE_FLOORS["p99"],
        },
        "floors": dict(PERCENTILE_FLOORS),
    }
    return out


def compute_break_even(
    setup_effort_seconds: float | None,
    recurring_saved_seconds: float | None,
    setup_cost_usd: float | None = None,
    recurring_saved_usd: float | None = None,
) -> dict[str, Any]:
    """Compute effort and monetary break-even separately; refuse nonpositive denominators."""
    def _ratio(num: float | None, den: float | None) -> dict[str, Any]:
        if num is None or den is None:
            return {"tasks_to_break_even": None, "status": "unavailable", "reason": "unmeasured numerator or denominator"}
        if den <= 0.0:
            return {"tasks_to_break_even": None, "status": "unachievable", "reason": "recurring saving is nonpositive"}
        return {"tasks_to_break_even": round(float(num) / float(den), 4), "status": "derived", "reason": None}

    return {
        "effort": _ratio(setup_effort_seconds, recurring_saved_seconds),
        "cost": _ratio(setup_cost_usd, recurring_saved_usd),
    }


def _clustered_bootstrap_diff_ci(
    pairs_by_cluster: dict[str, list[float]],
    *,
    seed: int = 42,
    resamples: int = 500,
) -> dict[str, Any] | None:
    clusters = sorted(pairs_by_cluster.keys())
    if len(clusters) < 2:
        return None
    rng = random.Random(seed)
    means: list[float] = []
    k = len(clusters)
    for _ in range(resamples):
        picked = [clusters[rng.randrange(k)] for _ in range(k)]
        vals: list[float] = []
        for cid in picked:
            vals.extend(pairs_by_cluster[cid])
        if vals:
            means.append(sum(vals) / len(vals))
    if not means:
        return None
    means.sort()
    return {
        "level": 0.95,
        "clusters": k,
        "lower": _percentile(means, 0.025),
        "upper": _percentile(means, 0.975),
    }


def summarize_study_accounting(
    attempts: Sequence[dict[str, Any]],
    *,
    non_participant_events: Sequence[dict[str, Any]] = (),
    baseline_arm: str | None = None,
    pricing_snapshot: dict[str, dict[str, Any]] | None = None,
    setup_effort_seconds: float | None = None,
    setup_cost_usd: float | None = None,
) -> dict[str, Any]:
    """Compute full M1 arm + study accounting from persisted attempt records.

    Exact adherence to PRD Section 6:
    - Verified success rate = verified successes / eligible attempts.
    - Infrastructure-invalid attempts excluded from eligible denominator,
      retained in actual spend.
    - Zero successes -> `None` per-success ratios + `no_successful_outcome`
      while retaining actual totals.
    - Separate participant, setup, rehearsal, grading, training spend -> study total.
    """
    arms_map: dict[str, list[dict[str, Any]]] = {}
    all_reconciled_attempts: list[dict[str, Any]] = []

    study_participant_tokens_known = 0
    study_participant_tokens_any = False
    study_participant_tokens_incomplete = False

    study_participant_cost_known = 0.0
    study_participant_cost_any = False
    study_participant_cost_incomplete = False

    study_grading_cost = 0.0
    study_grading_any = False
    eligible_grading_cost = 0.0
    eligible_grading_any = False
    study_rehearsal_cost = 0.0
    study_rehearsal_any = False
    study_setup_cost = 0.0
    study_setup_any = False
    study_training_cost = 0.0
    study_training_any = False

    for attempt in attempts:
        arm_name = str(attempt.get("arm") or "default")
        reconciled = attempt.get("reconciled_usage")
        if not isinstance(reconciled, dict):
            reconciled = reconcile_event_tree(
                attempt.get("events") or (),
                pricing_snapshot=pricing_snapshot,
            )
        enriched = dict(attempt)
        enriched["reconciled_usage"] = reconciled
        all_reconciled_attempts.append(enriched)
        arms_map.setdefault(arm_name, []).append(enriched)

        cat_cost = reconciled["by_category"]["cost_usd"]
        cat_tok = reconciled["by_category"]["tokens"]
        cat_unk_c = reconciled["by_category"]["unknown_cost_calls"]
        cat_unk_t = reconciled["by_category"]["unknown_tokens_calls"]

        # Participant & non-participant category totals across ALL attempts (incl. invalid)
        if cat_tok.get("participant") is not None:
            study_participant_tokens_known += int(cat_tok["participant"])
            study_participant_tokens_any = True
        if cat_unk_t.get("participant", 0) > 0:
            study_participant_tokens_incomplete = True

        if cat_cost.get("participant") is not None:
            study_participant_cost_known = round(study_participant_cost_known + float(cat_cost["participant"]), 8)
            study_participant_cost_any = True
        if cat_unk_c.get("participant", 0) > 0:
            study_participant_cost_incomplete = True

        is_eligible_attempt = bool(attempt.get("eligible", True) and not attempt.get("is_rehearsal", False))
        if cat_cost.get("grading") is not None:
            study_grading_cost = round(study_grading_cost + float(cat_cost["grading"]), 8)
            study_grading_any = True
            if is_eligible_attempt:
                eligible_grading_cost = round(eligible_grading_cost + float(cat_cost["grading"]), 8)
                eligible_grading_any = True
        if cat_cost.get("rehearsal") is not None:
            study_rehearsal_cost = round(study_rehearsal_cost + float(cat_cost["rehearsal"]), 8)
            study_rehearsal_any = True
        if cat_cost.get("setup") is not None:
            study_setup_cost = round(study_setup_cost + float(cat_cost["setup"]), 8)
            study_setup_any = True
        if cat_cost.get("training") is not None:
            study_training_cost = round(study_training_cost + float(cat_cost["training"]), 8)
            study_training_any = True

        # Also incorporate explicit grader_cost_usd on verdict ONLY if no grader span event was already recorded
        verdict = attempt.get("verdict") or {}
        has_grader_event = any(
            isinstance(ev, dict) and (ev.get("phase") == "grader" or ev.get("category") == "grading")
            for ev in (attempt.get("events") or ())
        )
        if isinstance(verdict, dict) and verdict.get("grader_cost_usd") is not None:
            if cat_cost.get("grading") is None and not has_grader_event:
                gc = float(verdict["grader_cost_usd"])
                if is_eligible_attempt:
                    study_grading_cost = round(study_grading_cost + gc, 8)
                    study_grading_any = True
                    eligible_grading_cost = round(eligible_grading_cost + gc, 8)
                    eligible_grading_any = True
                elif attempt.get("is_rehearsal", False):
                    study_rehearsal_cost = round(study_rehearsal_cost + gc, 8)
                    study_rehearsal_any = True
                else:
                    study_grading_cost = round(study_grading_cost + gc, 8)
                    study_grading_any = True

    # Reconcile standalone study-level events (e.g. rehearsal, setup, grading, training)
    if non_participant_events:
        np_rec = reconcile_event_tree(non_participant_events, pricing_snapshot=pricing_snapshot)
        np_cost = np_rec["by_category"]["cost_usd"]
        if np_cost.get("grading") is not None:
            study_grading_cost = round(study_grading_cost + float(np_cost["grading"]), 8)
            study_grading_any = True
            eligible_grading_cost = round(eligible_grading_cost + float(np_cost["grading"]), 8)
            eligible_grading_any = True
        if np_cost.get("rehearsal") is not None:
            study_rehearsal_cost = round(study_rehearsal_cost + float(np_cost["rehearsal"]), 8)
            study_rehearsal_any = True
        if np_cost.get("setup") is not None:
            study_setup_cost = round(study_setup_cost + float(np_cost["setup"]), 8)
            study_setup_any = True
        if np_cost.get("training") is not None:
            study_training_cost = round(study_training_cost + float(np_cost["training"]), 8)
            study_training_any = True

    arm_summaries: dict[str, dict[str, Any]] = {}
    study_infra_invalid_attempts = 0
    study_all_wall_seconds = 0.0
    for arm_name, items in sorted(arms_map.items()):
        eligible = [a for a in items if a.get("eligible", True) and not a.get("is_rehearsal", False)]
        rehearsals = [a for a in items if a.get("is_rehearsal", False)]
        infra_invalid_items = [a for a in items if not a.get("eligible", True) and not a.get("is_rehearsal", False)]
        invalid = [a for a in items if not a.get("eligible", True) or a.get("is_rehearsal", False)]
        successes = [a for a in eligible if bool((a.get("verdict") or {}).get("passed"))]
        product_failures = [a for a in eligible if not bool((a.get("verdict") or {}).get("passed"))]
        first_pass = [a for a in successes if int(a.get("retry_count", 0)) == 0]
        timeouts = [a for a in eligible if a.get("status") == "timeout"]
        cancelled = [a for a in items if a.get("status") == "cancelled"]
        false_successes = [a for a in eligible if a.get("participant_claimed_success") and not bool((a.get("verdict") or {}).get("passed"))]
        study_infra_invalid_attempts += len(infra_invalid_items)

        # Eligible participant tokens & spend
        elig_tok_sum = 0
        elig_tok_known = 0
        elig_tok_missing = 0
        elig_cost_sum = 0.0
        elig_cost_known = 0
        elig_cost_missing = 0

        all_tok_sum = 0
        all_tok_known = 0
        all_cost_sum = 0.0
        all_cost_known = 0

        elig_wall_sec_sum = 0.0
        all_non_rehearsal_wall_sec_sum = 0.0
        elig_accum_sec_sum = 0.0
        elig_accum_missing = 0
        success_latencies_ms: list[float] = []
        failure_latencies_ms: list[float] = []
        interventions_total = 0
        avoidable_rescues = 0
        known_invoiced_usd = 0.0
        known_invoiced_any = False
        est_api_equiv_usd = 0.0
        est_api_equiv_any = False

        for a in items:
            rec = a["reconciled_usage"]
            p_tok = rec["by_category"]["tokens"].get("participant")
            p_unk_t = rec["by_category"]["unknown_tokens_calls"].get("participant", 0)
            p_cost = rec["by_category"]["cost_usd"].get("participant")
            p_unk_c = rec["by_category"]["unknown_cost_calls"].get("participant", 0)
            wall_ms_any = float(a.get("elapsed_ms", rec["latency"]["elapsed_ms"]) or 0.0)
            study_all_wall_seconds += wall_ms_any / 1000.0
            if not a.get("is_rehearsal", False):
                all_non_rehearsal_wall_sec_sum += wall_ms_any / 1000.0

            ch_map = rec["cost"].get("channels") or {}
            if "invoice_actual" in ch_map and p_cost is not None:
                known_invoiced_usd = round(known_invoiced_usd + float(p_cost), 8)
                known_invoiced_any = True
            if "published_rate_equivalent" in ch_map and p_cost is not None:
                est_api_equiv_usd = round(est_api_equiv_usd + float(p_cost), 8)
                est_api_equiv_any = True

            if p_tok is not None:
                all_tok_sum += int(p_tok)
                all_tok_known += 1
            if p_cost is not None:
                all_cost_sum = round(all_cost_sum + float(p_cost), 8)
                all_cost_known += 1

            if a in eligible:
                if p_tok is not None and p_unk_t == 0:
                    elig_tok_sum += int(p_tok)
                    elig_tok_known += 1
                else:
                    if p_tok is not None:
                        elig_tok_sum += int(p_tok)
                    elig_tok_missing += 1

                if p_cost is not None and p_unk_c == 0:
                    elig_cost_sum = round(elig_cost_sum + float(p_cost), 8)
                    elig_cost_known += 1
                else:
                    if p_cost is not None:
                        elig_cost_sum = round(elig_cost_sum + float(p_cost), 8)
                    elig_cost_missing += 1

                wall_ms = float(a.get("elapsed_ms", rec["latency"]["elapsed_ms"]))
                raw_accum = rec["latency"]["accumulated_ms"]
                elig_wall_sec_sum += wall_ms / 1000.0
                if raw_accum is None:
                    elig_accum_missing += 1
                else:
                    elig_accum_sec_sum += float(raw_accum) / 1000.0
                if bool((a.get("verdict") or {}).get("passed")):
                    success_latencies_ms.append(wall_ms)
                else:
                    failure_latencies_ms.append(wall_ms)

                for iv in a.get("interventions") or ():
                    interventions_total += 1
                    if isinstance(iv, dict) and iv.get("kind") == "avoidable_rescue":
                        avoidable_rescues += 1

        n_elig = len(eligible)
        n_succ = len(successes)
        verified_rate = round(n_succ / n_elig, 6) if n_elig > 0 else None
        first_pass_rate = round(len(first_pass) / n_elig, 6) if n_elig > 0 else None

        tok_complete = n_elig > 0 and elig_tok_missing == 0 and elig_tok_known == n_elig
        cost_complete = n_elig > 0 and elig_cost_missing == 0 and elig_cost_known == n_elig

        tokens_per_attempt = round(elig_tok_sum / n_elig, 4) if (n_elig > 0 and elig_tok_known > 0 and elig_tok_missing == 0) else None
        tokens_per_success = round(elig_tok_sum / n_succ, 4) if (n_succ > 0 and tok_complete) else None
        cost_per_success = round(elig_cost_sum / n_succ, 6) if (n_succ > 0 and cost_complete) else None
        attempt_sec_per_success = round(elig_wall_sec_sum / n_succ, 6) if n_succ > 0 else None

        cost_reason_codes: list[str] = []
        if not cost_complete:
            cost_reason_codes.append("participant_cost_unavailable")

        arm_summaries[arm_name] = {
            "total_attempts": len(items),
            "eligible_attempts": n_elig,
            "rehearsal_attempts": len(rehearsals),
            "infra_invalid_attempts": len(infra_invalid_items),
            "product_failures": len(product_failures),
            "invalid_attempts": len(invalid),
            "invalidation_reasons": sorted({str(a.get("invalidation_reason")) for a in invalid if a.get("invalidation_reason")}),
            "verified_successes": n_succ,
            "outcome_status": "ok" if n_succ > 0 else "no_successful_outcome",
            "verified_success_rate": verified_rate,
            "first_pass_rate": first_pass_rate,
            "timeout_count": len(timeouts),
            "timeout_frequency": round(len(timeouts) / n_elig, 6) if n_elig > 0 else None,
            "cancelled_count": len(cancelled),
            "false_success_count": len(false_successes),
            "interventions_total": interventions_total,
            "avoidable_rescues": avoidable_rescues,
            "tokens": {
                "eligible_total": elig_tok_sum if (elig_tok_known > 0 or elig_tok_sum > 0) else None,
                "all_run_total": all_tok_sum if all_tok_known > 0 else None,
                "per_eligible_attempt": tokens_per_attempt,
                "per_verified_success": tokens_per_success,
                "coverage": {
                    "known_attempts": elig_tok_known,
                    "missing_attempts": elig_tok_missing,
                    "complete": tok_complete,
                },
            },
            "cost": {
                "eligible_total_usd": round(elig_cost_sum, 6) if (elig_cost_known > 0 or elig_cost_sum > 0.0) else None,
                "all_run_total_usd": round(all_cost_sum, 6) if all_cost_known > 0 else None,
                "per_verified_success_usd": cost_per_success,
                "coverage": {
                    "known_attempts": elig_cost_known,
                    "missing_attempts": elig_cost_missing,
                    "complete": cost_complete,
                },
                "bargain_ranking_eligible": cost_complete,
                "reason_codes": cost_reason_codes,
                "channels_summary": {
                    "subscription_invoiced_usd": metric(None, units="USD", source="subscription_unpriced", status="unavailable"),
                    "known_invoiced_usd": metric(round(known_invoiced_usd, 6) if known_invoiced_any else None, units="USD", source="invoice_actual", status="measured" if known_invoiced_any else "unavailable"),
                    "estimated_api_equivalent_usd": metric(round(est_api_equiv_usd, 6) if est_api_equiv_any else None, units="USD", source="published_rate_equivalent", status="derived" if est_api_equiv_any else "unavailable"),
                },
            },
            "latency": {
                "total_attempt_seconds": round(elig_wall_sec_sum, 6),
                "all_run_attempt_seconds": round(all_non_rehearsal_wall_sec_sum, 6),
                "total_accumulated_span_seconds": round(elig_accum_sec_sum, 6) if elig_accum_missing == 0 else None,
                "attempt_seconds_per_verified_success": attempt_sec_per_success,
                "success": summarize_latency_samples(success_latencies_ms),
                "failure": summarize_latency_samples(failure_latencies_ms),
            },
        }

    # Compute paired incremental value against baseline arm when >= 2 arms exist
    arm_names = sorted(arm_summaries.keys())
    base_name = baseline_arm if baseline_arm in arm_summaries else (arm_names[0] if arm_names else None)
    paired_comparisons: dict[str, Any] = {}
    if base_name is not None and len(arm_names) >= 2:
        base_by_pair: dict[str, dict[str, Any]] = {
            str(a.get("pair_id") or a.get("case_id") or ""): a
            for a in arms_map[base_name]
            if a.get("eligible", True) and not a.get("is_rehearsal", False)
        }
        for other_name in arm_names:
            if other_name == base_name:
                continue
            other_by_pair: dict[str, dict[str, Any]] = {
                str(a.get("pair_id") or a.get("case_id") or ""): a
                for a in arms_map[other_name]
                if a.get("eligible", True) and not a.get("is_rehearsal", False)
            }
            shared_keys = sorted(set(base_by_pair.keys()) & set(other_by_pair.keys()))
            all_base_keys = {
                str(a.get("pair_id") or a.get("case_id") or "")
                for a in arms_map[base_name]
                if not a.get("is_rehearsal", False)
            }
            all_other_keys = {
                str(a.get("pair_id") or a.get("case_id") or "")
                for a in arms_map[other_name]
                if not a.get("is_rehearsal", False)
            }
            infra_excluded_pairs = len((all_base_keys & all_other_keys) - set(shared_keys))
            both_pass_time_diffs_s: list[float] = []
            unmatched_count = 0
            quality_diffs: list[float] = []
            cluster_quality: dict[str, list[float]] = {}
            money_diffs: list[float] = []
            token_diffs: list[int] = []
            intervention_diffs: list[int] = []

            for k in shared_keys:
                ba = base_by_pair[k]
                oa = other_by_pair[k]
                b_pass = 1.0 if bool((ba.get("verdict") or {}).get("passed")) else 0.0
                o_pass = 1.0 if bool((oa.get("verdict") or {}).get("passed")) else 0.0
                q_diff = o_pass - b_pass
                quality_diffs.append(q_diff)
                cluster_key = str(oa.get("family_id") or oa.get("seed") or k)
                cluster_quality.setdefault(cluster_key, []).append(q_diff)

                if b_pass == 1.0 and o_pass == 1.0:
                    b_s = float(ba.get("elapsed_ms", ba["reconciled_usage"]["latency"]["elapsed_ms"])) / 1000.0
                    o_s = float(oa.get("elapsed_ms", oa["reconciled_usage"]["latency"]["elapsed_ms"])) / 1000.0
                    both_pass_time_diffs_s.append(o_s - b_s)
                else:
                    unmatched_count += 1

                bc = ba["reconciled_usage"]["by_category"]["cost_usd"].get("participant")
                oc = oa["reconciled_usage"]["by_category"]["cost_usd"].get("participant")
                if bc is not None and oc is not None:
                    money_diffs.append(float(oc) - float(bc))

                bt = ba["reconciled_usage"]["by_category"]["tokens"].get("participant")
                ot = oa["reconciled_usage"]["by_category"]["tokens"].get("participant")
                if bt is not None and ot is not None:
                    token_diffs.append(int(ot) - int(bt))

                bi = len(ba.get("interventions") or ())
                oi = len(oa.get("interventions") or ())
                intervention_diffs.append(oi - bi)

            mean_q_pp = round((sum(quality_diffs) / len(quality_diffs)) * 100.0, 4) if quality_diffs else None
            mean_time_saved_s = round(-sum(both_pass_time_diffs_s) / len(both_pass_time_diffs_s), 6) if both_pass_time_diffs_s else None
            mean_cost_saved_usd = round(-sum(money_diffs) / len(money_diffs), 6) if money_diffs else None

            paired_comparisons[f"{other_name}_vs_{base_name}"] = {
                "baseline_arm": base_name,
                "treatment_arm": other_name,
                "paired_samples": len(shared_keys),
                "infra_excluded_pairs": infra_excluded_pairs,
                "both_pass_samples": len(both_pass_time_diffs_s),
                "unmatched_samples": unmatched_count,
                "success_delta_pp": mean_q_pp,
                "clustered_ci_95_quality_diff": _clustered_bootstrap_diff_ci(cluster_quality),
                "both_pass_mean_time_delta_seconds": round(sum(both_pass_time_diffs_s) / len(both_pass_time_diffs_s), 6) if both_pass_time_diffs_s else None,
                "mean_cost_delta_usd": round(sum(money_diffs) / len(money_diffs), 6) if money_diffs else None,
                "mean_token_delta": round(sum(token_diffs) / len(token_diffs), 4) if token_diffs else None,
                "mean_intervention_delta": round(sum(intervention_diffs) / len(intervention_diffs), 4) if intervention_diffs else None,
                "break_even": compute_break_even(
                    setup_effort_seconds=setup_effort_seconds,
                    recurring_saved_seconds=mean_time_saved_s,
                    setup_cost_usd=setup_cost_usd,
                    recurring_saved_usd=mean_cost_saved_usd,
                ),
            }

    # Eligible study cost = eligible participant + grading (excluding invalid/rehearsal)
    eligible_participant_cost = sum(
        float(summary["cost"]["eligible_total_usd"] or 0.0)
        for summary in arm_summaries.values()
        if summary["cost"]["eligible_total_usd"] is not None
    )
    eligible_participant_cost_any = any(
        summary["cost"]["eligible_total_usd"] is not None
        for summary in arm_summaries.values()
    )

    eligible_study_usd = (
        round(eligible_participant_cost + (eligible_grading_cost if eligible_grading_any else 0.0), 6)
        if (eligible_participant_cost_any or eligible_grading_any)
        else None
    )
    actual_study_parts = [
        v for v, present in (
            (study_participant_cost_known, study_participant_cost_any),
            (study_grading_cost, study_grading_any),
            (study_rehearsal_cost, study_rehearsal_any),
            (study_setup_cost, study_setup_any),
            (study_training_cost, study_training_any),
        )
        if present
    ]
    actual_study_usd = round(sum(actual_study_parts), 6) if actual_study_parts else None

    return {
        "arms": arm_summaries,
        "paired_comparisons": paired_comparisons,
        "study_totals": {
            "participant_tokens_all_runs": study_participant_tokens_known if study_participant_tokens_any else None,
            "participant_tokens_complete": study_participant_tokens_any and not study_participant_tokens_incomplete,
            "participant_cost_all_runs_usd": round(study_participant_cost_known, 6) if study_participant_cost_any else None,
            "participant_cost_complete": study_participant_cost_any and not study_participant_cost_incomplete,
            "grading_cost_usd": round(study_grading_cost, 6) if study_grading_any else None,
            "rehearsal_cost_usd": round(study_rehearsal_cost, 6) if study_rehearsal_any else None,
            "setup_cost_usd": round(study_setup_cost, 6) if study_setup_any else None,
            "training_cost_usd": round(study_training_cost, 6) if study_training_any else None,
            "eligible_study_cost_usd": eligible_study_usd,
            "actual_study_cost_usd": actual_study_usd,
            "infra_invalid_attempts": study_infra_invalid_attempts,
            "actual_wall_seconds_all_runs": round(study_all_wall_seconds, 6),
        },
    }


def evaluate_budget_guard(
    budgets: dict[str, Any] | None,
    *,
    observed_cost_usd: float | None,
    observed_tokens: int | None,
    observed_attempts: int,
    observed_calls: int,
    observed_wall_seconds: float,
    pricing_known: bool,
    observed_dispatches: int = 0,
    unknown_cost_dispatches: int = 0,
    scope: str = "study",
    require_enforceable_cost: bool = False,
) -> dict[str, Any]:
    """Check pre-dispatch budgets; halt cleanly and distinguish enforceable vs retrospective caps."""
    budgets = budgets or {}
    breached: list[str] = []
    warnings: list[str] = []

    max_cost = budgets.get("max_cost_usd")
    if scope == "rehearsal" and budgets.get("rehearsal_max_cost_usd") is not None:
        reh_cap = float(budgets["rehearsal_max_cost_usd"])
        max_cost = reh_cap if max_cost is None else min(float(max_cost), reh_cap)

    hard_cost_cap = bool(budgets.get("hard_cost_cap", False) or require_enforceable_cost)
    if max_cost is not None:
        cap_val = float(max_cost)
        if cap_val <= 0.0:
            breached.append(f"max_cost_usd exhausted ({observed_cost_usd or 0.0:.6f} >= {cap_val:.6f})")
        elif not pricing_known or unknown_cost_dispatches > 0:
            if hard_cost_cap:
                breached.append(
                    "unenforceable_cost_cap: unknown pricing/usage cannot guarantee max_cost_usd"
                )
            else:
                warnings.append(
                    "Pricing is unavailable for one or more arms; a hard dollar cap "
                    "cannot be guaranteed. Enforcing attempt, call, and time budgets."
                )
        if observed_cost_usd is not None and observed_cost_usd >= cap_val and cap_val > 0.0:
            breached.append(f"max_cost_usd reached ({observed_cost_usd:.6f} >= {cap_val:.6f})")
    elif require_enforceable_cost:
        breached.append("unenforceable_cost_cap: max_cost_usd is required for billable dispatch")

    max_tokens = budgets.get("max_tokens")
    if max_tokens is not None and observed_tokens is not None and observed_tokens >= int(max_tokens):
        breached.append(f"max_tokens reached ({observed_tokens} >= {int(max_tokens)})")

    max_attempts = budgets.get("max_attempts")
    if scope != "rehearsal" and max_attempts is not None and observed_attempts >= int(max_attempts):
        breached.append(f"max_attempts reached ({observed_attempts} >= {int(max_attempts)})")

    max_dispatches = budgets.get("max_dispatches")
    if max_dispatches is not None and observed_dispatches >= int(max_dispatches):
        breached.append(f"max_dispatches reached ({observed_dispatches} >= {int(max_dispatches)})")

    max_calls = budgets.get("max_calls")
    if max_calls is not None and observed_calls >= int(max_calls):
        breached.append(f"max_calls reached ({observed_calls} >= {int(max_calls)})")

    max_wall = budgets.get("max_wall_seconds")
    remaining_wall_seconds: float | None = None
    if max_wall is not None:
        remaining_wall_seconds = max(0.0, round(float(max_wall) - float(observed_wall_seconds), 6))
        if observed_wall_seconds >= float(max_wall):
            breached.append(f"max_wall_seconds reached ({observed_wall_seconds:.3f} >= {float(max_wall):.3f})")

    enforceable_ceiling = bool(
        max_cost is not None and pricing_known and unknown_cost_dispatches == 0
    )
    return {
        "allow_dispatch": len(breached) == 0,
        "breached": breached,
        "warnings": warnings,
        "hard_dollar_cap_guaranteed": enforceable_ceiling,
        "cost_enforcement_mode": "enforceable_ceiling" if enforceable_ceiling else "retrospective_estimate",
        "remaining_wall_seconds": remaining_wall_seconds,
    }

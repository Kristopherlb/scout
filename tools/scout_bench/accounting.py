"""M1 Measurement, Economics, and Accounting Engine (PRD Section 6 + Accounting Model v2).

Core invariants:
- The unit of accounting is the complete user request (parent/child span tree).
- Leaf billable events are deduplicated by `event_id` and counted once; host
  aggregates are never summed alongside child calls.
- Cache and reasoning counts preserve raw values and explicitly distinguish
  `inclusive` subsets from `additive` categories (never double-counting).
- Unavailable usage or pricing stays `unavailable` (None) — never substituted
  with zero.
- Confirmed monetary charges (`invoice_actual`, `local_incremental_compute`),
  independent API-equivalent estimates (`published_rate_equivalent`),
  subscription allocations (`subscription_allocation`), synthetic/simulation
  fixtures (`synthetic_fixture`), and unclassified legacy amounts are strictly
  separated and never summed across incompatible channels.
- Complete actual/eligible monetary totals return `None` whenever ANY applicable
  monetary component in that scope is unknown; confirmed partial amounts appear
  only in `known_monetary_subtotal_usd` with explicit incomplete coverage.
- Elapsed wall time merges overlapping spans; accumulated span time is reported
  separately.
- Participant (eligible vs all-run), setup, rehearsal, grading, invalid, and
  training spend are tracked separately and reconciled into study totals.
"""

from __future__ import annotations

import math
import random
from collections.abc import Mapping, Sequence
from typing import Any

from . import ACCOUNTING_MODEL_VERSION

METRIC_STATUSES = frozenset({"measured", "derived", "estimated", "synthetic", "unavailable"})
SPEND_CATEGORIES = frozenset({"participant", "setup", "rehearsal", "grading", "training"})
CONFIRMED_MONETARY_CHANNELS = frozenset({
    "invoice_actual",
    "local_incremental_compute",
})
SYNTHETIC_CHANNELS = frozenset({"synthetic_fixture"})
COST_CHANNELS = frozenset({
    "invoice_actual",
    "local_incremental_compute",
    "published_rate_equivalent",
    "subscription_allocation",
    "synthetic_fixture",
})

PERCENTILE_FLOORS = {
    "p50": 5,
    "p95": 40,
    "p99": 200,
}


def _parse_nonneg_float(val: Any, label: str) -> tuple[float | None, str | None]:
    """Validate an optional finite non-negative float; reject bools, NaN, inf, and negatives."""
    if val is None:
        return None, None
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        return None, f"{label} must be a finite non-negative number (got {type(val).__name__})"
    fval = float(val)
    if math.isnan(fval) or math.isinf(fval):
        return None, f"{label} must be finite (got {val!r})"
    if fval < 0.0:
        return None, f"{label} must be >= 0.0 (got {fval})"
    return round(fval, 8), None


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

    Preserves `raw_counts`. Missing or invalid usage returns `status: "unavailable"`
    with `total_tokens: None` (never substitutes 0).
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

    integrity_error: str | None = None

    def _opt_int(key: str) -> int | None:
        nonlocal integrity_error
        v = raw.get(key)
        if v is None:
            return None
        if isinstance(v, bool) or not isinstance(v, int):
            integrity_error = integrity_error or f"{key} must be an integer"
            return None
        if v < 0:
            integrity_error = integrity_error or f"negative {key} ({v})"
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
    if in_mode == "inclusive":
        input_total = raw_in
        if input_total is None and raw_uncached is not None:
            input_total = raw_uncached + (raw_cache_read or 0) + (raw_cache_write or 0)
        uncached_in = raw_uncached
        if uncached_in is None and input_total is not None:
            residual_in = input_total - (raw_cache_read or 0) - (raw_cache_write or 0)
            if residual_in < 0:
                integrity_error = integrity_error or (
                    f"inclusive input residual is negative ({input_total} - "
                    f"{(raw_cache_read or 0) + (raw_cache_write or 0)} = {residual_in})"
                )
            else:
                uncached_in = residual_in
        elif uncached_in is not None and uncached_in < 0:
            integrity_error = integrity_error or f"negative uncached_input ({uncached_in})"
    else:
        if raw_uncached is None and raw_in is not None:
            raw_uncached = raw_in
        parts = [p for p in (raw_uncached, raw_cache_read, raw_cache_write) if p is not None]
        if any(p < 0 for p in parts):
            integrity_error = integrity_error or "negative additive input token component"
        input_total = sum(parts) if parts else None
        uncached_in = raw_uncached

    # Normalize output tokens (reject inconsistent negative residuals!)
    if out_mode == "inclusive":
        output_total = raw_out
        if output_total is None and raw_visible is not None:
            output_total = raw_visible + (raw_reasoning or 0)
        visible_out = raw_visible
        if visible_out is None and output_total is not None:
            residual_out = output_total - (raw_reasoning or 0)
            if residual_out < 0:
                integrity_error = integrity_error or (
                    f"inclusive output residual is negative ({output_total} - "
                    f"{raw_reasoning or 0} = {residual_out})"
                )
            else:
                visible_out = residual_out
        elif visible_out is not None and visible_out < 0:
            integrity_error = integrity_error or f"negative visible_output ({visible_out})"
    else:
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

    total_tokens = (
        (input_total or 0) + (output_total or 0)
        if (input_total is not None and output_total is not None)
        else None
    )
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
    model_identity_defensible: bool = True,
) -> dict[str, Any]:
    """Compute monetary, API-equivalent, and synthetic spend by channel without summing alternatives."""
    channels: dict[str, float | None] = {ch: None for ch in COST_CHANNELS}
    integrity_errors: list[str] = []
    fixed_tool_usd = 0.0
    unclassified_legacy_usd: float | None = None

    if isinstance(cost_record, dict):
        if cost_record.get("fixed_tool_usd") is not None:
            ft, err = _parse_nonneg_float(cost_record["fixed_tool_usd"], "fixed_tool_usd")
            if err:
                integrity_errors.append(err)
            elif ft is not None:
                fixed_tool_usd = ft

        for ch in COST_CHANNELS:
            if ch in cost_record and cost_record[ch] is not None:
                parsed_v, err = _parse_nonneg_float(cost_record[ch], ch)
                if err:
                    integrity_errors.append(err)
                else:
                    channels[ch] = parsed_v

        if "unclassified_legacy" in cost_record and cost_record["unclassified_legacy"] is not None:
            ul_v, err = _parse_nonneg_float(cost_record["unclassified_legacy"], "unclassified_legacy")
            if err:
                integrity_errors.append(err)
            else:
                unclassified_legacy_usd = ul_v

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
        "cost_basis": (cost_record or {}).get("cost_basis"),
    }

    # Independently derive `published_rate_equivalent` when pricing snapshot + tokens + defensible model identity exist.
    # Missing applicable rates NEVER default to 0.0; explicit 0.0 rates remain valid $0.00.
    # This coexists alongside `invoice_actual` in its own channel and is NEVER added to confirmed charges.
    api_equiv_reason: str | None = None
    api_equiv_missing_rates: list[str] = []
    api_equiv_known_subtotal_usd: float | None = None
    api_equiv_complete = False

    if channels["published_rate_equivalent"] is not None:
        api_equiv_known_subtotal_usd = channels["published_rate_equivalent"]
        api_equiv_complete = True
    elif isinstance(pricing_entry, dict):
        if not model_identity_defensible:
            api_equiv_reason = "unconfirmed_model_identity"
        elif (
            normalized_tokens.get("status") != "unavailable"
            and normalized_tokens.get("input_tokens") is not None
            and normalized_tokens.get("output_tokens") is not None
        ):
            r_in_raw = pricing_entry.get("input_per_1m_usd")
            r_in, e1 = _parse_nonneg_float(r_in_raw, "input_per_1m_usd")
            raw_inh = pricing_entry.get("rate_inheritance")
            inh_map: Mapping[str, Any] = raw_inh if isinstance(raw_inh, Mapping) else {}
            inherit_cache_read = bool(
                pricing_entry.get("inherit_input_rate_for_cache", False)
                or inh_map.get("cache_read") == "input"
            )
            inherit_cache_write = bool(
                pricing_entry.get("inherit_input_rate_for_cache", False)
                or inh_map.get("cache_write") == "input"
            )
            inherit_reasoning = bool(
                pricing_entry.get("inherit_output_rate_for_reasoning", False)
                or inh_map.get("reasoning_output") == "output"
            )
            r_cr_raw = pricing_entry.get("cache_read_per_1m_usd")
            r_cr, e2 = (
                _parse_nonneg_float(r_cr_raw, "cache_read_per_1m_usd")
                if r_cr_raw is not None
                else ((r_in, None) if inherit_cache_read else (None, None))
            )
            r_cw_raw = pricing_entry.get("cache_write_per_1m_usd")
            r_cw, e3 = (
                _parse_nonneg_float(r_cw_raw, "cache_write_per_1m_usd")
                if r_cw_raw is not None
                else ((r_in, None) if inherit_cache_write else (None, None))
            )
            r_out_raw = pricing_entry.get("output_per_1m_usd")
            r_out, e4 = _parse_nonneg_float(r_out_raw, "output_per_1m_usd")
            r_reas_raw = pricing_entry.get("reasoning_output_per_1m_usd")
            r_reas, e5 = (
                _parse_nonneg_float(r_reas_raw, "reasoning_output_per_1m_usd")
                if r_reas_raw is not None
                else ((r_out, None) if inherit_reasoning else (None, None))
            )
            rate_errs = [e for e in (e1, e2, e3, e4, e5) if e]
            if rate_errs:
                integrity_errors.extend(rate_errs)
                api_equiv_reason = "invalid_pricing_rates"
            else:
                uncached_in = int(normalized_tokens.get("uncached_input") or 0)
                c_read = int(normalized_tokens.get("cache_read") or 0)
                c_write = int(normalized_tokens.get("cache_write") or 0)
                in_tok = int(normalized_tokens.get("input_tokens") or 0)
                vis_out = normalized_tokens.get("visible_output")
                reas_out = int(normalized_tokens.get("reasoning_output") or 0)
                out_tok = int(normalized_tokens.get("output_tokens") or 0)

                known_parts_sum = 0.0
                known_components = 0

                # Empty rate card (no base input/output rates at all) is unavailable, never $0.00!
                if r_in is None and r_out is None and r_cr is None and r_cw is None and r_reas is None:
                    if in_tok > 0 or uncached_in > 0:
                        api_equiv_missing_rates.append("missing_input_rate")
                    if out_tok > 0:
                        api_equiv_missing_rates.append("missing_output_rate")
                    if not api_equiv_missing_rates:
                        api_equiv_missing_rates.extend(["missing_input_rate", "missing_output_rate"])
                    api_equiv_reason = "missing_pricing_rates"
                else:
                    # Input components
                    if uncached_in > 0 or (in_tok > 0 and c_read == 0 and c_write == 0):
                        if r_in is not None:
                            known_parts_sum += (uncached_in / 1_000_000.0) * r_in
                            known_components += 1
                        else:
                            api_equiv_missing_rates.append("missing_input_rate")
                    elif in_tok == 0 and r_in is not None:
                        known_components += 1

                    if c_read > 0:
                        if r_cr is not None:
                            known_parts_sum += (c_read / 1_000_000.0) * r_cr
                            known_components += 1
                        else:
                            api_equiv_missing_rates.append("missing_cache_read_rate")

                    if c_write > 0:
                        if r_cw is not None:
                            known_parts_sum += (c_write / 1_000_000.0) * r_cw
                            known_components += 1
                        else:
                            api_equiv_missing_rates.append("missing_cache_write_rate")

                    # Output components: never silently inherit output rate for reasoning tokens
                    if out_tok > 0:
                        if reas_out > 0 and vis_out is not None:
                            if vis_out > 0:
                                if r_out is not None:
                                    known_parts_sum += (vis_out / 1_000_000.0) * r_out
                                    known_components += 1
                                else:
                                    api_equiv_missing_rates.append("missing_output_rate")
                            if r_reas is not None:
                                known_parts_sum += (reas_out / 1_000_000.0) * r_reas
                                known_components += 1
                            else:
                                api_equiv_missing_rates.append("missing_reasoning_output_rate")
                        elif reas_out > 0:
                            if r_reas is not None:
                                known_parts_sum += (reas_out / 1_000_000.0) * r_reas
                                known_components += 1
                            else:
                                api_equiv_missing_rates.append("missing_reasoning_output_rate")
                        else:
                            if r_out is not None:
                                known_parts_sum += (out_tok / 1_000_000.0) * r_out
                                known_components += 1
                            else:
                                api_equiv_missing_rates.append("missing_output_rate")
                    elif out_tok == 0 and r_out is not None:
                        known_components += 1

                    if fixed_tool_usd > 0.0:
                        known_parts_sum += fixed_tool_usd
                        known_components += 1

                    if known_components > 0:
                        api_equiv_known_subtotal_usd = round(known_parts_sum, 8)
                    if not api_equiv_missing_rates and known_components > 0:
                        channels["published_rate_equivalent"] = api_equiv_known_subtotal_usd
                        api_equiv_complete = True
                    elif known_components > 0:
                        api_equiv_reason = "incomplete_pricing_rates"
                    else:
                        api_equiv_reason = "missing_pricing_rates"
        else:
            api_equiv_reason = "missing_token_usage"
    elif channels["synthetic_fixture"] is None:
        api_equiv_reason = "missing_pricing_snapshot"

    # Separate confirmed monetary vs API-equivalent vs synthetic vs subscription allocation
    confirmed_monetary_usd: float | None = None
    confirmed_monetary_channel: str | None = None
    if channels["invoice_actual"] is not None:
        confirmed_monetary_usd = channels["invoice_actual"]
        confirmed_monetary_channel = "invoice_actual"
    elif channels["local_incremental_compute"] is not None:
        confirmed_monetary_usd = channels["local_incremental_compute"]
        confirmed_monetary_channel = "local_incremental_compute"

    api_equivalent_usd = channels["published_rate_equivalent"]
    synthetic_usd = channels["synthetic_fixture"]
    subscription_allocation_usd = channels["subscription_allocation"]

    # Canonical primary channel (never sums alternatives; never promotes synthetic or incomplete estimate to measured!)
    primary_channel: str | None = None
    primary_usd: float | None = None
    status = "unavailable"
    for ch, st in (
        ("invoice_actual", "measured"),
        ("local_incremental_compute", "measured"),
        ("published_rate_equivalent", "derived"),
        ("synthetic_fixture", "synthetic"),
        ("subscription_allocation", "estimated"),
    ):
        if channels[ch] is not None:
            primary_channel = ch
            primary_usd = channels[ch]
            status = st
            break

    api_equiv_status = (
        "derived"
        if api_equiv_complete
        else ("partial" if api_equiv_known_subtotal_usd is not None else "unavailable")
    )

    return {
        "primary_usd": primary_usd,
        "primary_channel": primary_channel,
        "status": status,
        "confirmed_monetary_usd": confirmed_monetary_usd,
        "confirmed_monetary_channel": confirmed_monetary_channel,
        "invoice_actual_usd": channels["invoice_actual"],
        "local_incremental_compute_usd": channels["local_incremental_compute"],
        "api_equivalent_usd": api_equivalent_usd,
        "api_equivalent_known_subtotal_usd": api_equiv_known_subtotal_usd,
        "api_equivalent_complete": api_equiv_complete,
        "api_equivalent_status": api_equiv_status,
        "api_equivalent_reason": api_equiv_reason,
        "api_equivalent_missing_rates": sorted(set(api_equiv_missing_rates)),
        "synthetic_usd": synthetic_usd,
        "subscription_allocation_usd": subscription_allocation_usd,
        "unclassified_legacy_usd": unclassified_legacy_usd,
        "integrity_error": "; ".join(integrity_errors) if integrity_errors else None,
        "fixed_tool_usd": round(fixed_tool_usd, 8) if fixed_tool_usd else 0.0,
        "channels": channels,
        "provenance": provenance,
    }


def _build_channel_coverage(
    *,
    known: int,
    missing: int,
    inapplicable: int,
    reason_codes: Sequence[str] = (),
) -> dict[str, Any]:
    applicable = known + missing
    complete = applicable > 0 and missing == 0
    if applicable == 0:
        status = "not_applicable"
    elif missing == 0:
        status = "complete"
    elif known > 0:
        status = "partial"
    else:
        status = "unavailable"
    return {
        "applicable": applicable,
        "known": known,
        "missing": missing,
        "inapplicable": inapplicable,
        "complete": complete,
        "status": status,
        "reason_codes": sorted(set(reason_codes)),
    }


def reconcile_event_tree(
    events: Sequence[dict[str, Any]],
    *,
    pricing_snapshot: dict[str, dict[str, Any]] | None = None,
    model_identity_defensible: bool = True,
) -> dict[str, Any]:
    """Deduplicate streamed events and aggregate ONLY leaf billable spans across separated cost channels."""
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

    # Step 3: Aggregate tokens, separated cost channels, context footprint, local resources, and latency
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

    monetary_known_sum = 0.0
    monetary_known_calls = 0
    monetary_missing_calls = 0
    monetary_inapplicable_calls = 0
    invoice_actual_sum = 0.0
    invoice_actual_calls = 0
    local_compute_sum = 0.0
    local_compute_calls = 0

    synthetic_sum = 0.0
    synthetic_known_calls = 0

    api_equiv_sum = 0.0
    api_equiv_known_calls = 0
    api_equiv_partial_calls = 0
    api_equiv_missing_calls = 0
    api_equiv_reasons: list[str] = []
    api_equiv_sources: list[dict[str, Any]] = []

    unclassified_legacy_sum = 0.0
    unclassified_legacy_calls = 0
    cost_integrity_errors: list[str] = []
    model_calls_count = 0
    grader_calls_count = 0

    cost_channels_sum: dict[str, float] = {}

    intervals: list[tuple[float, float]] = []
    accumulated_ms = 0.0
    timing_known_calls = 0
    timing_unknown_calls = 0
    turn_timing_known_calls = 0
    turn_timing_unknown_calls = 0
    phase_ms: dict[str, float] = {}

    peak_context: int | None = None
    context_limit: int | None = None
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

    by_category_tokens: dict[str, int | None] = {}
    by_category_unknown_tokens: dict[str, int] = {}
    by_category_monetary_known: dict[str, float] = {}
    by_category_monetary_known_calls: dict[str, int] = {}
    by_category_monetary_missing_calls: dict[str, int] = {}
    by_category_invoice_actual: dict[str, float] = {}
    by_category_invoice_actual_calls: dict[str, int] = {}
    by_category_local_compute: dict[str, float] = {}
    by_category_local_compute_calls: dict[str, int] = {}
    by_category_synthetic_known: dict[str, float] = {}
    by_category_synthetic_calls: dict[str, int] = {}
    by_category_api_equiv_known: dict[str, float] = {}
    by_category_api_equiv_calls: dict[str, int] = {}
    by_category_api_equiv_partial_calls: dict[str, int] = {}
    by_category_api_equiv_missing: dict[str, int] = {}
    by_category_unclassified_legacy: dict[str, float] = {}

    for ev in leaf_events:
        cat = str(ev.get("category") or "participant")
        if cat not in SPEND_CATEGORIES:
            cat = "participant"
        is_subagent = bool(ev.get("subagent") or ev.get("parent_span_id"))
        cost_applicable = bool(ev.get("cost_applicable", True))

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
        ev_phase = str(ev.get("phase") or "inference")
        ev_usage_raw = ev.get("usage")
        ev_usage_src = str(ev_usage_raw.get("source") or "") if isinstance(ev_usage_raw, dict) else ""
        if cat == "grading" or ev_phase == "grader" or ev_usage_src == "grader":
            grader_calls_count += 1
        elif (
            ev_phase == "tool_wait"
            and norm_tok["status"] == "unavailable"
        ) or (
            ev_usage_src.startswith("deterministic")
            and norm_tok["status"] == "unavailable"
        ):
            pass  # Deterministic / non-model leaf event never counts as a model call
        else:
            model_calls_count += 1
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

        # Separated Cost Channels
        raw_cost = ev.get("cost") if isinstance(ev.get("cost"), dict) else None
        pkey = ev.get("pricing_key") or (raw_cost.get("model") if isinstance(raw_cost, dict) else None)
        pricing_entry = pricing_snapshot.get(pkey) if isinstance(pkey, str) else None
        ev_defensible = bool(ev.get("model_identity_defensible", model_identity_defensible))
        priced = price_usage(
            norm_tok,
            cost_record=raw_cost,
            pricing_entry=pricing_entry,
            model_identity_defensible=ev_defensible,
        )
        if priced["integrity_error"]:
            cost_integrity_errors.append(priced["integrity_error"])

        # Track each populated channel independently (never sum alternatives!)
        for ch_name, ch_val in priced["channels"].items():
            if ch_val is not None:
                cost_channels_sum[ch_name] = round(cost_channels_sum.get(ch_name, 0.0) + ch_val, 8)

        mon_v = priced["confirmed_monetary_usd"]
        mon_ch = priced["confirmed_monetary_channel"]
        syn_v = priced["synthetic_usd"]
        api_v = priced["api_equivalent_usd"]
        api_sub_v = priced["api_equivalent_known_subtotal_usd"]
        leg_v = priced["unclassified_legacy_usd"]

        if mon_v is not None:
            monetary_known_sum = round(monetary_known_sum + mon_v, 8)
            monetary_known_calls += 1
            by_category_monetary_known[cat] = round(by_category_monetary_known.get(cat, 0.0) + mon_v, 8)
            by_category_monetary_known_calls[cat] = by_category_monetary_known_calls.get(cat, 0) + 1
            if mon_ch == "invoice_actual":
                invoice_actual_sum = round(invoice_actual_sum + mon_v, 8)
                invoice_actual_calls += 1
                by_category_invoice_actual[cat] = round(by_category_invoice_actual.get(cat, 0.0) + mon_v, 8)
                by_category_invoice_actual_calls[cat] = by_category_invoice_actual_calls.get(cat, 0) + 1
            elif mon_ch == "local_incremental_compute":
                local_compute_sum = round(local_compute_sum + mon_v, 8)
                local_compute_calls += 1
                by_category_local_compute[cat] = round(by_category_local_compute.get(cat, 0.0) + mon_v, 8)
                by_category_local_compute_calls[cat] = by_category_local_compute_calls.get(cat, 0) + 1
        elif not cost_applicable:
            monetary_inapplicable_calls += 1
        elif syn_v is not None:
            monetary_inapplicable_calls += 1
        else:
            monetary_missing_calls += 1
            by_category_monetary_missing_calls[cat] = by_category_monetary_missing_calls.get(cat, 0) + 1

        if syn_v is not None:
            synthetic_sum = round(synthetic_sum + syn_v, 8)
            synthetic_known_calls += 1
            by_category_synthetic_known[cat] = round(by_category_synthetic_known.get(cat, 0.0) + syn_v, 8)
            by_category_synthetic_calls[cat] = by_category_synthetic_calls.get(cat, 0) + 1

        if api_v is not None:
            api_equiv_sum = round(api_equiv_sum + api_v, 8)
            api_equiv_known_calls += 1
            by_category_api_equiv_known[cat] = round(by_category_api_equiv_known.get(cat, 0.0) + api_v, 8)
            by_category_api_equiv_calls[cat] = by_category_api_equiv_calls.get(cat, 0) + 1
            if isinstance(pkey, str):
                src_entry = {
                    "pricing_key": pkey,
                    "model": priced["provenance"].get("model"),
                    "effective_date": priced["provenance"].get("effective_date"),
                }
                if src_entry not in api_equiv_sources:
                    api_equiv_sources.append(src_entry)
        elif api_sub_v is not None and cost_applicable and syn_v is None and cat != "grading" and ev.get("phase") != "grader":
            # Partial API-equivalent rate card: keep partial subtotal separately, never mark complete!
            api_equiv_sum = round(api_equiv_sum + api_sub_v, 8)
            api_equiv_partial_calls += 1
            api_equiv_missing_calls += 1
            by_category_api_equiv_known[cat] = round(by_category_api_equiv_known.get(cat, 0.0) + api_sub_v, 8)
            by_category_api_equiv_partial_calls[cat] = by_category_api_equiv_partial_calls.get(cat, 0) + 1
            by_category_api_equiv_missing[cat] = by_category_api_equiv_missing.get(cat, 0) + 1
            if priced["api_equivalent_reason"]:
                api_equiv_reasons.append(priced["api_equivalent_reason"])
            for mr in priced.get("api_equivalent_missing_rates") or ():
                api_equiv_reasons.append(mr)
        elif cost_applicable and syn_v is None and cat != "grading" and ev.get("phase") != "grader":
            api_equiv_missing_calls += 1
            by_category_api_equiv_missing[cat] = by_category_api_equiv_missing.get(cat, 0) + 1
            if priced["api_equivalent_reason"]:
                api_equiv_reasons.append(priced["api_equivalent_reason"])
            for mr in priced.get("api_equivalent_missing_rates") or ():
                api_equiv_reasons.append(mr)

        if leg_v is not None:
            unclassified_legacy_sum = round(unclassified_legacy_sum + leg_v, 8)
            unclassified_legacy_calls += 1
            by_category_unclassified_legacy[cat] = round(by_category_unclassified_legacy.get(cat, 0.0) + leg_v, 8)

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

    mon_complete = monetary_known_calls > 0 and monetary_missing_calls == 0 and unclassified_legacy_calls == 0 and not cost_integrity_errors
    mon_subtotal = round(monetary_known_sum, 6) if monetary_known_calls > 0 else None
    mon_confirmed_total = mon_subtotal if mon_complete else None

    api_complete = api_equiv_known_calls > 0 and api_equiv_missing_calls == 0 and api_equiv_partial_calls == 0
    api_any_subtotal = api_equiv_known_calls > 0 or api_equiv_partial_calls > 0
    api_subtotal = round(api_equiv_sum, 6) if api_any_subtotal else None
    api_total = api_subtotal if api_complete else None

    syn_total = round(synthetic_sum, 6) if synthetic_known_calls > 0 else None
    legacy_total = round(unclassified_legacy_sum, 6) if unclassified_legacy_calls > 0 else None

    if mon_complete:
        cost_status = "measured"
    elif monetary_known_calls > 0:
        cost_status = "estimated"
    elif api_equiv_known_calls > 0 and synthetic_known_calls == 0:
        cost_status = "derived"
    elif synthetic_known_calls > 0 and monetary_missing_calls == 0:
        cost_status = "synthetic"
    else:
        cost_status = "unavailable"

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

    mon_reasons: list[str] = []
    if cost_integrity_errors:
        mon_reasons.append("invalid_cost_input")
    if unclassified_legacy_calls > 0:
        mon_reasons.append("unclassified_legacy_cost")
    if monetary_missing_calls > 0:
        mon_reasons.append("missing_monetary_cost")
    if monetary_known_calls == 0 and synthetic_known_calls > 0 and monetary_missing_calls == 0:
        mon_reasons.append("synthetic_only")

    return {
        "leaf_calls": total_leaf_calls,
        "model_calls": model_calls_count,
        "grader_calls": grader_calls_count,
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
            "total_usd": mon_subtotal,
            "confirmed_total_usd": mon_confirmed_total,
            "known_monetary_subtotal_usd": mon_subtotal,
            "channels": cost_channels_sum,
            "known_calls": monetary_known_calls,
            "unknown_calls": monetary_missing_calls,
            "pricing_gaps": monetary_missing_calls,
            "integrity_errors": cost_integrity_errors,
            "monetary": {
                "confirmed_total_usd": mon_confirmed_total,
                "known_subtotal_usd": mon_subtotal,
                "invoice_actual_usd": round(invoice_actual_sum, 6) if invoice_actual_calls > 0 else None,
                "local_incremental_compute_usd": round(local_compute_sum, 6) if local_compute_calls > 0 else None,
                "by_channel": {
                    "invoice_actual": round(invoice_actual_sum, 6) if invoice_actual_calls > 0 else None,
                    "local_incremental_compute": round(local_compute_sum, 6) if local_compute_calls > 0 else None,
                },
                "coverage": _build_channel_coverage(
                    known=monetary_known_calls,
                    missing=monetary_missing_calls,
                    inapplicable=monetary_inapplicable_calls,
                    reason_codes=mon_reasons,
                ),
            },
            "synthetic": {
                "total_usd": syn_total,
                "known_calls": synthetic_known_calls,
                "status": "synthetic" if synthetic_known_calls > 0 else "not_applicable",
            },
            "api_equivalent": {
                "total_usd": api_total,
                "known_subtotal_usd": api_subtotal,
                "known_calls": api_equiv_known_calls,
                "partial_calls": api_equiv_partial_calls,
                "missing_calls": api_equiv_missing_calls,
                "complete": api_complete,
                "status": "derived" if api_complete else ("partial" if api_any_subtotal else "unavailable"),
                "sources": api_equiv_sources,
                "reason_codes": sorted(set(api_equiv_reasons)),
            },
            "unclassified_legacy_usd": legacy_total,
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
            "cost_usd": {k: round(v, 8) for k, v in by_category_monetary_known.items()},
            "monetary_known_calls": by_category_monetary_known_calls,
            "invoice_actual_cost_usd": {k: round(v, 8) for k, v in by_category_invoice_actual.items()},
            "invoice_actual_calls": by_category_invoice_actual_calls,
            "local_incremental_compute_cost_usd": {k: round(v, 8) for k, v in by_category_local_compute.items()},
            "local_incremental_compute_calls": by_category_local_compute_calls,
            "synthetic_cost_usd": {k: round(v, 8) for k, v in by_category_synthetic_known.items()},
            "synthetic_calls": by_category_synthetic_calls,
            "api_equivalent_cost_usd": {k: round(v, 8) for k, v in by_category_api_equiv_known.items()},
            "api_equivalent_calls": by_category_api_equiv_calls,
            "api_equivalent_partial_calls": by_category_api_equiv_partial_calls,
            "api_equivalent_missing_calls": by_category_api_equiv_missing,
            "unclassified_legacy_usd": {k: round(v, 8) for k, v in by_category_unclassified_legacy.items()},
            "unknown_tokens_calls": by_category_unknown_tokens,
            "unknown_cost_calls": by_category_monetary_missing_calls,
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
    return {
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


def _attempt_model_identity_defensible(attempt: Mapping[str, Any]) -> bool:
    """Return True if an attempt has defensible model identity for API-equivalent pricing."""
    mi = attempt.get("model_identity")
    if not isinstance(mi, Mapping):
        return True  # Legacy synthetic/unit-test attempt without explicit model_identity block
    policy = mi.get("policy")
    if policy == "not_applicable":
        return True
    obs = mi.get("observed")
    if isinstance(obs, Mapping) and obs.get("model") is not None:
        return True
    return False


def summarize_study_accounting(
    attempts: Sequence[dict[str, Any]],
    *,
    non_participant_events: Sequence[dict[str, Any]] = (),
    baseline_arm: str | None = None,
    pricing_snapshot: dict[str, dict[str, Any]] | None = None,
    setup_effort_seconds: float | None = None,
    setup_cost_usd: float | None = None,
) -> dict[str, Any]:
    """Compute full M1 arm + study accounting with strict channel separation and completeness rules."""
    arms_map: dict[str, list[dict[str, Any]]] = {}

    # Study-wide token tracking
    study_participant_tokens_known = 0
    study_participant_tokens_any = False
    study_participant_tokens_incomplete = False

    # Confirmed monetary accumulators (explicitly separated by scope & role)
    mon_elig_part_sum = 0.0
    mon_elig_part_known = 0
    mon_elig_part_missing = 0
    mon_elig_part_inapp = 0

    mon_invalid_part_sum = 0.0
    mon_invalid_part_known = 0
    mon_invalid_part_missing = 0
    mon_invalid_part_inapp = 0

    mon_elig_grad_sum = 0.0
    mon_elig_grad_known = 0
    mon_elig_grad_missing = 0
    mon_elig_grad_inapp = 0

    mon_invalid_grad_sum = 0.0
    mon_invalid_grad_known = 0
    mon_invalid_grad_missing = 0

    mon_reh_sum = 0.0
    mon_reh_known = 0
    mon_reh_missing = 0
    mon_reh_inapp = 0

    mon_setup_sum = 0.0
    mon_setup_known = 0
    mon_setup_missing = 0

    mon_train_sum = 0.0
    mon_train_known = 0
    mon_train_missing = 0

    # Synthetic / simulation accumulators (strictly separated from confirmed monetary!)
    syn_elig_part_sum = 0.0
    syn_elig_part_known = 0
    syn_invalid_part_sum = 0.0
    syn_invalid_part_known = 0
    syn_elig_grad_sum = 0.0
    syn_elig_grad_known = 0
    syn_invalid_grad_sum = 0.0
    syn_invalid_grad_known = 0
    syn_reh_sum = 0.0
    syn_reh_known = 0
    syn_setup_sum = 0.0
    syn_setup_known = 0
    syn_train_sum = 0.0
    syn_train_known = 0

    # Channel-specific confirmed monetary accumulators (invoice_actual vs local_incremental_compute)
    study_inv_sum = 0.0
    study_inv_any = False
    study_loc_sum = 0.0
    study_loc_any = False

    # Independent API-equivalent estimate accumulators
    api_elig_sum = 0.0
    api_elig_known = 0
    api_elig_any_sub = False
    api_elig_missing = 0
    api_whole_sum = 0.0
    api_whole_known = 0
    api_whole_any_sub = False
    api_whole_missing = 0
    api_sources_all: list[dict[str, Any]] = []
    api_reasons_all: list[str] = []

    # Unclassified legacy accumulators (never silently upgraded to invoiced!)
    unclassified_legacy_sum = 0.0
    unclassified_legacy_any = False
    unclassified_legacy_elig_any = False
    cost_integrity_errors_all: list[str] = []

    for attempt in attempts:
        arm_name = str(attempt.get("arm") or "default")
        # Always re-reconcile from raw events when present so v1 ledgers get v2 separated channels!
        raw_events = attempt.get("events")
        if isinstance(raw_events, list) and (raw_events or not isinstance(attempt.get("reconciled_usage"), dict)):
            reconciled = reconcile_event_tree(
                raw_events,
                pricing_snapshot=pricing_snapshot,
                model_identity_defensible=_attempt_model_identity_defensible(attempt),
            )
        else:
            existing_rec = attempt.get("reconciled_usage")
            if isinstance(existing_rec, dict) and isinstance(existing_rec.get("cost"), dict) and "monetary" in existing_rec["cost"]:
                reconciled = existing_rec
            else:
                reconciled = reconcile_event_tree(
                    raw_events or (),
                    pricing_snapshot=pricing_snapshot,
                    model_identity_defensible=_attempt_model_identity_defensible(attempt),
                )

        enriched = dict(attempt)
        enriched["reconciled_usage"] = reconciled
        arms_map.setdefault(arm_name, []).append(enriched)

        by_cat = reconciled["by_category"]
        cat_tok = by_cat["tokens"]
        cat_unk_t = by_cat["unknown_tokens_calls"]
        cat_mon_sum = by_cat["cost_usd"]
        cat_mon_known = by_cat.get("monetary_known_calls") or {}
        cat_mon_miss = by_cat["unknown_cost_calls"]
        cat_syn_sum = by_cat.get("synthetic_cost_usd") or {}
        cat_syn_calls = by_cat.get("synthetic_calls") or {}
        cat_api_sum = by_cat.get("api_equivalent_cost_usd") or {}
        cat_api_calls = by_cat.get("api_equivalent_calls") or {}
        cat_api_partial = by_cat.get("api_equivalent_partial_calls") or {}
        cat_api_miss = by_cat.get("api_equivalent_missing_calls") or {}
        cat_leg_sum = by_cat.get("unclassified_legacy_usd") or {}

        rec_mon = reconciled["cost"]["monetary"]
        if rec_mon.get("invoice_actual_usd") is not None:
            study_inv_sum = round(study_inv_sum + float(rec_mon["invoice_actual_usd"]), 8)
            study_inv_any = True
        if rec_mon.get("local_incremental_compute_usd") is not None:
            study_loc_sum = round(study_loc_sum + float(rec_mon["local_incremental_compute_usd"]), 8)
            study_loc_any = True

        for err in reconciled["cost"].get("integrity_errors") or ():
            cost_integrity_errors_all.append(str(err))
        for src in reconciled["cost"]["api_equivalent"].get("sources") or ():
            if src not in api_sources_all:
                api_sources_all.append(src)
        for rcode in reconciled["cost"]["api_equivalent"].get("reason_codes") or ():
            api_reasons_all.append(rcode)

        is_reh = bool(attempt.get("is_rehearsal", False))
        is_elig = bool(attempt.get("eligible", True) and not is_reh)
        is_infra_invalid = bool(not attempt.get("eligible", True) and not is_reh)

        # Tokens
        if cat_tok.get("participant") is not None:
            study_participant_tokens_known += int(cat_tok["participant"])
            study_participant_tokens_any = True
        if cat_unk_t.get("participant", 0) > 0:
            study_participant_tokens_incomplete = True

        # Participant cost by scope (eligible vs infra-invalid)
        if is_elig:
            if cat_mon_known.get("participant", 0) > 0:
                mon_elig_part_sum = round(mon_elig_part_sum + float(cat_mon_sum.get("participant", 0.0)), 8)
                mon_elig_part_known += int(cat_mon_known["participant"])
            mon_elig_part_missing += int(cat_mon_miss.get("participant", 0))
            if cat_syn_calls.get("participant", 0) > 0:
                syn_elig_part_sum = round(syn_elig_part_sum + float(cat_syn_sum.get("participant", 0.0)), 8)
                syn_elig_part_known += int(cat_syn_calls["participant"])
                mon_elig_part_inapp += int(cat_syn_calls["participant"])
            if cat_api_calls.get("participant", 0) > 0 or cat_api_partial.get("participant", 0) > 0:
                api_elig_sum = round(api_elig_sum + float(cat_api_sum.get("participant", 0.0)), 8)
                api_elig_known += int(cat_api_calls.get("participant", 0))
                api_elig_any_sub = True
                api_whole_sum = round(api_whole_sum + float(cat_api_sum.get("participant", 0.0)), 8)
                api_whole_known += int(cat_api_calls.get("participant", 0))
                api_whole_any_sub = True
            api_elig_missing += int(cat_api_miss.get("participant", 0))
            api_whole_missing += int(cat_api_miss.get("participant", 0))
            if cat_leg_sum.get("participant") is not None:
                unclassified_legacy_sum = round(unclassified_legacy_sum + float(cat_leg_sum["participant"]), 8)
                unclassified_legacy_any = True
                unclassified_legacy_elig_any = True
        elif is_infra_invalid:
            if cat_mon_known.get("participant", 0) > 0:
                mon_invalid_part_sum = round(mon_invalid_part_sum + float(cat_mon_sum.get("participant", 0.0)), 8)
                mon_invalid_part_known += int(cat_mon_known["participant"])
            mon_invalid_part_missing += int(cat_mon_miss.get("participant", 0))
            if cat_syn_calls.get("participant", 0) > 0:
                syn_invalid_part_sum = round(syn_invalid_part_sum + float(cat_syn_sum.get("participant", 0.0)), 8)
                syn_invalid_part_known += int(cat_syn_calls["participant"])
                mon_invalid_part_inapp += int(cat_syn_calls["participant"])
            if cat_api_calls.get("participant", 0) > 0 or cat_api_partial.get("participant", 0) > 0:
                api_whole_sum = round(api_whole_sum + float(cat_api_sum.get("participant", 0.0)), 8)
                api_whole_known += int(cat_api_calls.get("participant", 0))
                api_whole_any_sub = True
            api_whole_missing += int(cat_api_miss.get("participant", 0))
            if cat_leg_sum.get("participant") is not None:
                unclassified_legacy_sum = round(unclassified_legacy_sum + float(cat_leg_sum["participant"]), 8)
                unclassified_legacy_any = True

        # Rehearsal category events
        if cat_mon_known.get("rehearsal", 0) > 0:
            mon_reh_sum = round(mon_reh_sum + float(cat_mon_sum.get("rehearsal", 0.0)), 8)
            mon_reh_known += int(cat_mon_known["rehearsal"])
        mon_reh_missing += int(cat_mon_miss.get("rehearsal", 0))
        if cat_syn_calls.get("rehearsal", 0) > 0:
            syn_reh_sum = round(syn_reh_sum + float(cat_syn_sum.get("rehearsal", 0.0)), 8)
            syn_reh_known += int(cat_syn_calls["rehearsal"])
            mon_reh_inapp += int(cat_syn_calls["rehearsal"])
        if cat_api_calls.get("rehearsal", 0) > 0 or cat_api_partial.get("rehearsal", 0) > 0:
            api_whole_sum = round(api_whole_sum + float(cat_api_sum.get("rehearsal", 0.0)), 8)
            api_whole_known += int(cat_api_calls.get("rehearsal", 0))
            api_whole_any_sub = True
        api_whole_missing += int(cat_api_miss.get("rehearsal", 0))
        if cat_leg_sum.get("rehearsal") is not None:
            unclassified_legacy_sum = round(unclassified_legacy_sum + float(cat_leg_sum["rehearsal"]), 8)
            unclassified_legacy_any = True

        # Grading category events
        if cat_mon_known.get("grading", 0) > 0:
            g_val = float(cat_mon_sum.get("grading", 0.0))
            g_cnt = int(cat_mon_known["grading"])
            if is_elig:
                mon_elig_grad_sum = round(mon_elig_grad_sum + g_val, 8)
                mon_elig_grad_known += g_cnt
            else:
                mon_invalid_grad_sum = round(mon_invalid_grad_sum + g_val, 8)
                mon_invalid_grad_known += g_cnt
        if cat_mon_miss.get("grading", 0) > 0:
            if is_elig:
                mon_elig_grad_missing += int(cat_mon_miss["grading"])
            else:
                mon_invalid_grad_missing += int(cat_mon_miss["grading"])
        if cat_syn_calls.get("grading", 0) > 0:
            sg_val = float(cat_syn_sum.get("grading", 0.0))
            sg_cnt = int(cat_syn_calls["grading"])
            if is_elig:
                syn_elig_grad_sum = round(syn_elig_grad_sum + sg_val, 8)
                syn_elig_grad_known += sg_cnt
                mon_elig_grad_inapp += sg_cnt
            elif is_reh:
                syn_reh_sum = round(syn_reh_sum + sg_val, 8)
                syn_reh_known += sg_cnt
                mon_reh_inapp += sg_cnt
            else:
                syn_invalid_grad_sum = round(syn_invalid_grad_sum + sg_val, 8)
                syn_invalid_grad_known += sg_cnt
        if cat_leg_sum.get("grading") is not None:
            unclassified_legacy_sum = round(unclassified_legacy_sum + float(cat_leg_sum["grading"]), 8)
            unclassified_legacy_any = True
            if is_elig:
                unclassified_legacy_elig_any = True

        # Setup & training category events
        if cat_mon_known.get("setup", 0) > 0:
            mon_setup_sum = round(mon_setup_sum + float(cat_mon_sum.get("setup", 0.0)), 8)
            mon_setup_known += int(cat_mon_known["setup"])
        mon_setup_missing += int(cat_mon_miss.get("setup", 0))
        if cat_syn_calls.get("setup", 0) > 0:
            syn_setup_sum = round(syn_setup_sum + float(cat_syn_sum.get("setup", 0.0)), 8)
            syn_setup_known += int(cat_syn_calls["setup"])

        if cat_mon_known.get("training", 0) > 0:
            mon_train_sum = round(mon_train_sum + float(cat_mon_sum.get("training", 0.0)), 8)
            mon_train_known += int(cat_mon_known["training"])
        mon_train_missing += int(cat_mon_miss.get("training", 0))
        if cat_syn_calls.get("training", 0) > 0:
            syn_train_sum = round(syn_train_sum + float(cat_syn_sum.get("training", 0.0)), 8)
            syn_train_known += int(cat_syn_calls["training"])

        # Fallback to verdict.grader_cost_usd ONLY if no grader span event exists,
        # strictly respecting explicit provenance (`grader_cost_basis`) without silently upgrading legacy rows!
        verdict = attempt.get("verdict") if isinstance(attempt.get("verdict"), dict) else {}
        has_grader_event = any(
            isinstance(ev, dict) and (ev.get("phase") == "grader" or ev.get("category") == "grading")
            for ev in (raw_events or ())
        )
        if not has_grader_event and isinstance(verdict, dict) and verdict.get("grader_cost_usd") is not None:
            gc_val, gc_err = _parse_nonneg_float(verdict["grader_cost_usd"], "verdict.grader_cost_usd")
            if gc_err:
                cost_integrity_errors_all.append(gc_err)
            elif gc_val is not None:
                gbasis = verdict.get("grader_cost_basis")
                if gbasis == "invoice_actual":
                    study_inv_sum = round(study_inv_sum + gc_val, 8)
                    study_inv_any = True
                    if is_elig:
                        mon_elig_grad_sum = round(mon_elig_grad_sum + gc_val, 8)
                        mon_elig_grad_known += 1
                    elif is_reh:
                        mon_reh_sum = round(mon_reh_sum + gc_val, 8)
                        mon_reh_known += 1
                    else:
                        mon_invalid_grad_sum = round(mon_invalid_grad_sum + gc_val, 8)
                        mon_invalid_grad_known += 1
                elif gbasis == "synthetic_fixture":
                    if is_elig:
                        syn_elig_grad_sum = round(syn_elig_grad_sum + gc_val, 8)
                        syn_elig_grad_known += 1
                        mon_elig_grad_inapp += 1
                    elif is_reh:
                        syn_reh_sum = round(syn_reh_sum + gc_val, 8)
                        syn_reh_known += 1
                        mon_reh_inapp += 1
                    else:
                        syn_invalid_grad_sum = round(syn_invalid_grad_sum + gc_val, 8)
                        syn_invalid_grad_known += 1
                elif gbasis == "not_applicable" or (gbasis is None and gc_val == 0.0):
                    pass
                else:
                    # Unknown legacy provenance: preserve amount visibly WITHOUT promoting to invoice_actual!
                    unclassified_legacy_sum = round(unclassified_legacy_sum + gc_val, 8)
                    unclassified_legacy_any = True
                    if is_elig:
                        unclassified_legacy_elig_any = True

    # Reconcile standalone study-level events (e.g. rehearsal, setup, grading, training)
    if non_participant_events:
        np_rec = reconcile_event_tree(non_participant_events, pricing_snapshot=pricing_snapshot)
        np_mon_ch = np_rec["cost"]["monetary"]
        if np_mon_ch.get("invoice_actual_usd") is not None:
            study_inv_sum = round(study_inv_sum + float(np_mon_ch["invoice_actual_usd"]), 8)
            study_inv_any = True
        if np_mon_ch.get("local_incremental_compute_usd") is not None:
            study_loc_sum = round(study_loc_sum + float(np_mon_ch["local_incremental_compute_usd"]), 8)
            study_loc_any = True
        np_by = np_rec["by_category"]
        np_mon = np_by["cost_usd"]
        np_mon_k = np_by.get("monetary_known_calls") or {}
        np_mon_m = np_by["unknown_cost_calls"]
        np_syn = np_by.get("synthetic_cost_usd") or {}
        np_syn_c = np_by.get("synthetic_calls") or {}

        if np_mon_k.get("grading", 0) > 0:
            mon_elig_grad_sum = round(mon_elig_grad_sum + float(np_mon.get("grading", 0.0)), 8)
            mon_elig_grad_known += int(np_mon_k["grading"])
        mon_elig_grad_missing += int(np_mon_m.get("grading", 0))
        if np_syn_c.get("grading", 0) > 0:
            syn_elig_grad_sum = round(syn_elig_grad_sum + float(np_syn.get("grading", 0.0)), 8)
            syn_elig_grad_known += int(np_syn_c["grading"])

        if np_mon_k.get("rehearsal", 0) > 0:
            mon_reh_sum = round(mon_reh_sum + float(np_mon.get("rehearsal", 0.0)), 8)
            mon_reh_known += int(np_mon_k["rehearsal"])
        mon_reh_missing += int(np_mon_m.get("rehearsal", 0))
        if np_syn_c.get("rehearsal", 0) > 0:
            syn_reh_sum = round(syn_reh_sum + float(np_syn.get("rehearsal", 0.0)), 8)
            syn_reh_known += int(np_syn_c["rehearsal"])

        if np_mon_k.get("setup", 0) > 0:
            mon_setup_sum = round(mon_setup_sum + float(np_mon.get("setup", 0.0)), 8)
            mon_setup_known += int(np_mon_k["setup"])
        mon_setup_missing += int(np_mon_m.get("setup", 0))
        if np_syn_c.get("setup", 0) > 0:
            syn_setup_sum = round(syn_setup_sum + float(np_syn.get("setup", 0.0)), 8)
            syn_setup_known += int(np_syn_c["setup"])

        if np_mon_k.get("training", 0) > 0:
            mon_train_sum = round(mon_train_sum + float(np_mon.get("training", 0.0)), 8)
            mon_train_known += int(np_mon_k["training"])
        mon_train_missing += int(np_mon_m.get("training", 0))
        if np_syn_c.get("training", 0) > 0:
            syn_train_sum = round(syn_train_sum + float(np_syn.get("training", 0.0)), 8)
            syn_train_known += int(np_syn_c["training"])

    # Per-arm summaries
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

        elig_tok_sum = 0
        elig_tok_known = 0
        elig_tok_missing = 0
        all_tok_sum = 0
        all_tok_known = 0

        # Confirmed monetary participant accumulators for this arm (total + channel-specific)
        elig_mon_sum = 0.0
        elig_mon_known = 0
        elig_mon_any_confirmed = False
        elig_mon_missing = 0
        elig_mon_inapp = 0
        all_mon_sum = 0.0
        all_mon_known = 0
        all_mon_any_confirmed = False
        all_mon_missing = 0

        elig_inv_sum = 0.0
        elig_inv_any = False
        all_inv_sum = 0.0
        all_inv_any = False
        elig_loc_sum = 0.0
        elig_loc_any = False
        all_loc_sum = 0.0
        all_loc_any = False

        # Synthetic participant accumulators for this arm
        elig_syn_sum = 0.0
        elig_syn_known = 0
        all_syn_sum = 0.0
        all_syn_known = 0

        # API-equivalent participant accumulators for this arm
        elig_api_sum = 0.0
        elig_api_known = 0
        elig_api_any_sub = False
        elig_api_missing = 0
        all_api_sum = 0.0
        all_api_known = 0
        all_api_any_sub = False
        arm_api_reasons: list[str] = []

        elig_wall_sec_sum = 0.0
        all_non_rehearsal_wall_sec_sum = 0.0
        elig_accum_sec_sum = 0.0
        elig_accum_missing = 0
        success_latencies_ms: list[float] = []
        failure_latencies_ms: list[float] = []
        interventions_total = 0
        avoidable_rescues = 0
        outcome_status_counts: dict[str, int] = {}

        for a in items:
            if not a.get("is_rehearsal", False):
                os_key = str((a.get("verdict") or {}).get("outcome_status") or "unknown")
                outcome_status_counts[os_key] = outcome_status_counts.get(os_key, 0) + 1
            rec = a["reconciled_usage"]
            by_c = rec["by_category"]
            p_tok = by_c["tokens"].get("participant")
            p_unk_t = by_c["unknown_tokens_calls"].get("participant", 0)
            p_mon_k = (by_c.get("monetary_known_calls") or {}).get("participant", 0)
            p_mon_sum = by_c["cost_usd"].get("participant")
            p_mon_miss = by_c["unknown_cost_calls"].get("participant", 0)
            p_inv_k = (by_c.get("invoice_actual_calls") or {}).get("participant", 0)
            p_inv_sum = (by_c.get("invoice_actual_cost_usd") or {}).get("participant")
            p_loc_k = (by_c.get("local_incremental_compute_calls") or {}).get("participant", 0)
            p_loc_sum = (by_c.get("local_incremental_compute_cost_usd") or {}).get("participant")
            p_syn_k = (by_c.get("synthetic_calls") or {}).get("participant", 0)
            p_syn_sum = (by_c.get("synthetic_cost_usd") or {}).get("participant")
            p_api_k = (by_c.get("api_equivalent_calls") or {}).get("participant", 0)
            p_api_part = (by_c.get("api_equivalent_partial_calls") or {}).get("participant", 0)
            p_api_sum = (by_c.get("api_equivalent_cost_usd") or {}).get("participant")
            p_api_miss = (by_c.get("api_equivalent_missing_calls") or {}).get("participant", 0)
            for rc in rec["cost"]["api_equivalent"].get("reason_codes") or ():
                arm_api_reasons.append(rc)

            wall_ms_any = float(a.get("elapsed_ms", rec["latency"]["elapsed_ms"]) or 0.0)
            study_all_wall_seconds += wall_ms_any / 1000.0
            if not a.get("is_rehearsal", False):
                all_non_rehearsal_wall_sec_sum += wall_ms_any / 1000.0

            if p_tok is not None:
                all_tok_sum += int(p_tok)
                all_tok_known += 1

            if not a.get("is_rehearsal", False):
                if p_mon_k > 0 and p_mon_sum is not None:
                    all_mon_sum = round(all_mon_sum + float(p_mon_sum), 8)
                    all_mon_any_confirmed = True
                    if p_mon_miss == 0:
                        all_mon_known += 1
                if p_mon_miss > 0:
                    all_mon_missing += 1
                if p_inv_k > 0 and p_inv_sum is not None:
                    all_inv_sum = round(all_inv_sum + float(p_inv_sum), 8)
                    all_inv_any = True
                if p_loc_k > 0 and p_loc_sum is not None:
                    all_loc_sum = round(all_loc_sum + float(p_loc_sum), 8)
                    all_loc_any = True
                if p_syn_k > 0 and p_syn_sum is not None:
                    all_syn_sum = round(all_syn_sum + float(p_syn_sum), 8)
                    all_syn_known += 1
                if (p_api_k > 0 or p_api_part > 0) and p_api_sum is not None:
                    all_api_sum = round(all_api_sum + float(p_api_sum), 8)
                    all_api_any_sub = True
                    if p_api_k > 0 and p_api_miss == 0 and p_api_part == 0:
                        all_api_known += 1

            if a in eligible:
                if p_tok is not None and p_unk_t == 0:
                    elig_tok_sum += int(p_tok)
                    elig_tok_known += 1
                else:
                    if p_tok is not None:
                        elig_tok_sum += int(p_tok)
                    elig_tok_missing += 1

                if p_mon_k > 0 and p_mon_miss == 0 and p_mon_sum is not None:
                    elig_mon_sum = round(elig_mon_sum + float(p_mon_sum), 8)
                    elig_mon_known += 1
                    elig_mon_any_confirmed = True
                elif p_syn_k > 0 and p_mon_k == 0 and p_mon_miss == 0:
                    elig_mon_inapp += 1
                else:
                    if p_mon_k > 0 and p_mon_sum is not None:
                        elig_mon_sum = round(elig_mon_sum + float(p_mon_sum), 8)
                        elig_mon_any_confirmed = True
                    elig_mon_missing += 1

                if p_inv_k > 0 and p_inv_sum is not None:
                    elig_inv_sum = round(elig_inv_sum + float(p_inv_sum), 8)
                    elig_inv_any = True
                if p_loc_k > 0 and p_loc_sum is not None:
                    elig_loc_sum = round(elig_loc_sum + float(p_loc_sum), 8)
                    elig_loc_any = True

                if p_syn_k > 0 and p_syn_sum is not None:
                    elig_syn_sum = round(elig_syn_sum + float(p_syn_sum), 8)
                    elig_syn_known += 1

                if p_api_k > 0 and p_api_miss == 0 and p_api_part == 0 and p_api_sum is not None:
                    elig_api_sum = round(elig_api_sum + float(p_api_sum), 8)
                    elig_api_known += 1
                    elig_api_any_sub = True
                elif p_syn_k == 0:
                    if (p_api_k > 0 or p_api_part > 0) and p_api_sum is not None:
                        elig_api_sum = round(elig_api_sum + float(p_api_sum), 8)
                        elig_api_any_sub = True
                    elig_api_missing += 1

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

        # Confirmed monetary arm completeness: EVERY eligible attempt must have confirmed monetary cost!
        mon_elig_complete = n_elig > 0 and elig_mon_missing == 0 and elig_mon_inapp == 0 and elig_mon_known == n_elig
        mon_all_complete = len(eligible) + len(infra_invalid_items) > 0 and all_mon_missing == 0 and all_mon_known == (len(eligible) + len(infra_invalid_items))
        arm_mon_subtotal = round(elig_mon_sum, 6) if elig_mon_any_confirmed else None
        arm_all_mon_subtotal = round(all_mon_sum, 6) if all_mon_any_confirmed else None

        syn_elig_complete = n_elig > 0 and elig_syn_known == n_elig and elig_mon_known == 0 and elig_mon_missing == 0
        api_elig_complete = n_elig > 0 and elig_api_missing == 0 and elig_api_known == n_elig

        tokens_per_attempt = round(elig_tok_sum / n_elig, 4) if tok_complete else None
        tokens_per_success = round(elig_tok_sum / n_succ, 4) if (n_succ > 0 and tok_complete) else None

        cost_per_attempt = round(elig_mon_sum / n_elig, 6) if mon_elig_complete else None
        cost_per_success = round(elig_mon_sum / n_succ, 6) if (n_succ > 0 and mon_elig_complete) else None
        syn_per_attempt = round(elig_syn_sum / n_elig, 6) if syn_elig_complete else None
        syn_per_success = round(elig_syn_sum / n_succ, 6) if (n_succ > 0 and syn_elig_complete) else None
        attempt_sec_per_success = round(elig_wall_sec_sum / n_succ, 6) if n_succ > 0 else None

        cost_reason_codes: list[str] = []
        if syn_elig_complete:
            cost_reason_codes.append("simulation_only_not_real_money")
        elif not mon_elig_complete:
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
            "outcome_status_counts": dict(sorted(outcome_status_counts.items())),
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
                "eligible_total_usd": round(elig_mon_sum, 6) if mon_elig_complete else None,
                "known_monetary_subtotal_usd": arm_mon_subtotal,
                "invoiced_subtotal_usd": round(elig_inv_sum, 6) if elig_inv_any else None,
                "local_incremental_compute_subtotal_usd": round(elig_loc_sum, 6) if elig_loc_any else None,
                "all_run_total_usd": round(all_mon_sum, 6) if mon_all_complete else None,
                "all_run_known_monetary_subtotal_usd": arm_all_mon_subtotal,
                "all_run_invoiced_subtotal_usd": round(all_inv_sum, 6) if all_inv_any else None,
                "all_run_local_incremental_compute_subtotal_usd": round(all_loc_sum, 6) if all_loc_any else None,
                "per_eligible_attempt_usd": cost_per_attempt,
                "per_verified_success_usd": cost_per_success,
                "coverage": {
                    "known_attempts": elig_mon_known,
                    "missing_attempts": elig_mon_missing,
                    "inapplicable_attempts": elig_mon_inapp,
                    "complete": mon_elig_complete,
                    "status": (
                        "not_applicable"
                        if (elig_mon_known == 0 and elig_mon_missing == 0 and elig_mon_inapp > 0)
                        else ("complete" if mon_elig_complete else ("partial" if arm_mon_subtotal is not None else "unavailable"))
                    ),
                },
                "bargain_ranking_eligible": mon_elig_complete,
                "simulation_ranking_eligible": syn_elig_complete,
                "simulation_only": syn_elig_complete,
                "reason_codes": cost_reason_codes,
                "synthetic": {
                    "eligible_total_usd": round(elig_syn_sum, 6) if elig_syn_known > 0 else None,
                    "all_run_total_usd": round(all_syn_sum, 6) if all_syn_known > 0 else None,
                    "per_eligible_attempt_usd": syn_per_attempt,
                    "per_verified_success_usd": syn_per_success,
                    "complete": syn_elig_complete,
                    "simulation_only": True,
                },
                "api_equivalent": {
                    "eligible_total_usd": round(elig_api_sum, 6) if api_elig_complete else None,
                    "known_subtotal_usd": round(elig_api_sum, 6) if elig_api_any_sub else None,
                    "all_run_total_usd": round(all_api_sum, 6) if (all_api_known > 0 and all_api_known == (len(eligible) + len(infra_invalid_items))) else None,
                    "all_run_known_subtotal_usd": round(all_api_sum, 6) if all_api_any_sub else None,
                    "complete": api_elig_complete,
                    "status": "derived" if api_elig_complete else ("partial" if elig_api_any_sub else "unavailable"),
                    "reason_codes": sorted(set(arm_api_reasons)),
                },
                "channels_summary": {
                    "subscription_invoiced_usd": metric(None, units="USD", source="subscription_unpriced", status="unavailable"),
                    "known_invoiced_usd": metric(round(all_inv_sum, 6) if all_inv_any else None, units="USD", source="invoice_actual", status="measured" if all_inv_any else "unavailable"),
                    "local_incremental_compute_usd": metric(round(all_loc_sum, 6) if all_loc_any else None, units="USD", source="local_incremental_compute", status="measured" if all_loc_any else "unavailable"),
                    "known_confirmed_monetary_usd": metric(arm_all_mon_subtotal, units="USD", source="confirmed_monetary", status="measured" if arm_all_mon_subtotal is not None else "unavailable"),
                    "estimated_api_equivalent_usd": metric(
                        round(all_api_sum, 6) if (all_api_known > 0 and all_api_known == (len(eligible) + len(infra_invalid_items))) else None,
                        units="USD",
                        source="published_rate_equivalent",
                        status="derived" if (all_api_known > 0 and all_api_known == (len(eligible) + len(infra_invalid_items))) else "unavailable",
                    ),
                    "synthetic_fixture_usd": metric(round(all_syn_sum, 6) if all_syn_known > 0 else None, units="USD", source="synthetic_fixture", status="synthetic" if all_syn_known > 0 else "unavailable"),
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
            syn_diffs: list[float] = []
            token_diffs: list[int] = []
            intervention_diffs: list[int] = []

            for k in shared_keys:
                ba = base_by_pair[k]
                oa = other_by_pair[k]
                b_pass = 1.0 if bool((ba.get("verdict") or {}).get("passed")) else 0.0
                o_pass = 1.0 if bool((oa.get("verdict") or {}).get("passed")) else 0.0
                q_diff = o_pass - b_pass
                quality_diffs.append(q_diff)
                cluster_quality.setdefault(str(ba.get("family_id") or ba.get("case_id") or k), []).append(q_diff)

                if b_pass > 0.0 and o_pass > 0.0:
                    b_s = float(ba.get("elapsed_ms", ba["reconciled_usage"]["latency"]["elapsed_ms"])) / 1000.0
                    o_s = float(oa.get("elapsed_ms", oa["reconciled_usage"]["latency"]["elapsed_ms"])) / 1000.0
                    both_pass_time_diffs_s.append(o_s - b_s)
                else:
                    unmatched_count += 1

                # Confirmed monetary delta ONLY when both arms have confirmed monetary participant costs!
                b_by = ba["reconciled_usage"]["by_category"]
                o_by = oa["reconciled_usage"]["by_category"]
                b_mk = (b_by.get("monetary_known_calls") or {}).get("participant", 0) > 0 and b_by["unknown_cost_calls"].get("participant", 0) == 0
                o_mk = (o_by.get("monetary_known_calls") or {}).get("participant", 0) > 0 and o_by["unknown_cost_calls"].get("participant", 0) == 0
                if b_mk and o_mk:
                    bc = b_by["cost_usd"].get("participant")
                    oc = o_by["cost_usd"].get("participant")
                    if bc is not None and oc is not None:
                        money_diffs.append(float(oc) - float(bc))

                # Separate synthetic delta ONLY when both arms have synthetic participant costs!
                b_sk = (b_by.get("synthetic_calls") or {}).get("participant", 0) > 0
                o_sk = (o_by.get("synthetic_calls") or {}).get("participant", 0) > 0
                if b_sk and o_sk:
                    bs = (b_by.get("synthetic_cost_usd") or {}).get("participant")
                    os_v = (o_by.get("synthetic_cost_usd") or {}).get("participant")
                    if bs is not None and os_v is not None:
                        syn_diffs.append(float(os_v) - float(bs))

                bt = b_by["tokens"].get("participant")
                ot = o_by["tokens"].get("participant")
                if bt is not None and ot is not None:
                    token_diffs.append(int(ot) - int(bt))

                bi = len(ba.get("interventions") or ())
                oi = len(oa.get("interventions") or ())
                intervention_diffs.append(oi - bi)

            mean_q_pp = round((sum(quality_diffs) / len(quality_diffs)) * 100.0, 4) if quality_diffs else None
            mean_time_saved_s = round(-sum(both_pass_time_diffs_s) / len(both_pass_time_diffs_s), 6) if both_pass_time_diffs_s else None
            mon_pair_complete = len(shared_keys) > 0 and len(money_diffs) == len(shared_keys)
            syn_pair_complete = len(shared_keys) > 0 and len(syn_diffs) == len(shared_keys)
            mean_cost_delta = round(sum(money_diffs) / len(money_diffs), 6) if mon_pair_complete else None
            mean_cost_saved_usd = round(-mean_cost_delta, 6) if mean_cost_delta is not None else None
            mean_syn_delta = round(sum(syn_diffs) / len(syn_diffs), 6) if syn_pair_complete else None
            pair_family_deltas = {
                fam: round(sum(vals) / len(vals), 6)
                for fam, vals in sorted(cluster_quality.items())
                if vals
            }
            pf_vals = list(pair_family_deltas.values())
            pair_worst_family_delta = min(pf_vals) if pf_vals else None
            pair_slice_spread = round(max(pf_vals) - min(pf_vals), 6) if len(pf_vals) >= 2 else (0.0 if pf_vals else None)

            paired_comparisons[f"{other_name}_vs_{base_name}"] = {
                "baseline_arm": base_name,
                "treatment_arm": other_name,
                "paired_samples": len(shared_keys),
                "infra_excluded_pairs": infra_excluded_pairs,
                "both_pass_samples": len(both_pass_time_diffs_s),
                "unmatched_samples": unmatched_count,
                "success_delta_pp": mean_q_pp,
                "clustered_ci_95_quality_diff": _clustered_bootstrap_diff_ci(cluster_quality),
                "family_deltas": pair_family_deltas,
                "worst_family_delta": pair_worst_family_delta,
                "slice_spread": pair_slice_spread,
                "both_pass_mean_time_delta_seconds": round(sum(both_pass_time_diffs_s) / len(both_pass_time_diffs_s), 6) if both_pass_time_diffs_s else None,
                "mean_cost_delta_usd": mean_cost_delta,
                "mean_synthetic_cost_delta_usd": mean_syn_delta,
                "simulation_only_cost_comparison": bool(syn_pair_complete and not mon_pair_complete),
                "mean_token_delta": round(sum(token_diffs) / len(token_diffs), 4) if token_diffs else None,
                "mean_intervention_delta": round(sum(intervention_diffs) / len(intervention_diffs), 4) if intervention_diffs else None,
                "break_even": compute_break_even(
                    setup_effort_seconds=setup_effort_seconds,
                    recurring_saved_seconds=mean_time_saved_s,
                    setup_cost_usd=setup_cost_usd,
                    recurring_saved_usd=mean_cost_saved_usd,
                ),
            }

    # Study-level Confirmed Monetary Scope Completeness & Totals
    part_mon_known_total = mon_elig_part_known + mon_invalid_part_known
    part_mon_missing_total = mon_elig_part_missing + mon_invalid_part_missing
    part_mon_inapp_total = mon_elig_part_inapp + mon_invalid_part_inapp
    part_mon_sum_total = round(mon_elig_part_sum + mon_invalid_part_sum, 6)

    elig_mon_known_total = mon_elig_part_known + mon_elig_grad_known
    elig_mon_missing_total = mon_elig_part_missing + mon_elig_grad_missing
    elig_mon_inapp_total = mon_elig_part_inapp + mon_elig_grad_inapp
    elig_mon_subtotal = round(mon_elig_part_sum + mon_elig_grad_sum, 6) if elig_mon_known_total > 0 else None

    whole_mon_known_total = (
        mon_elig_part_known
        + mon_invalid_part_known
        + mon_elig_grad_known
        + mon_invalid_grad_known
        + mon_reh_known
        + mon_setup_known
        + mon_train_known
    )
    whole_mon_missing_total = (
        mon_elig_part_missing
        + mon_invalid_part_missing
        + mon_elig_grad_missing
        + mon_invalid_grad_missing
        + mon_reh_missing
        + mon_setup_missing
        + mon_train_missing
    )
    whole_mon_inapp_total = mon_elig_part_inapp + mon_invalid_part_inapp + mon_elig_grad_inapp + mon_reh_inapp
    whole_mon_subtotal = (
        round(
            mon_elig_part_sum
            + mon_invalid_part_sum
            + mon_elig_grad_sum
            + mon_invalid_grad_sum
            + mon_reh_sum
            + mon_setup_sum
            + mon_train_sum,
            6,
        )
        if whole_mon_known_total > 0
        else None
    )

    elig_reasons: list[str] = []
    if mon_elig_part_missing > 0:
        elig_reasons.append("missing_eligible_participant_cost")
    if mon_elig_grad_missing > 0:
        elig_reasons.append("missing_eligible_grading_cost")
    if unclassified_legacy_elig_any:
        elig_reasons.append("unclassified_legacy_cost")
    if cost_integrity_errors_all:
        elig_reasons.append("invalid_cost_input")
    if elig_mon_known_total == 0 and elig_mon_missing_total == 0 and elig_mon_inapp_total > 0:
        elig_reasons.append("synthetic_only")

    whole_reasons: list[str] = list(elig_reasons)
    if mon_invalid_part_missing > 0:
        whole_reasons.append("missing_invalid_participant_cost")
    if mon_invalid_grad_missing > 0:
        whole_reasons.append("missing_invalid_grading_cost")
    if mon_reh_missing > 0:
        whole_reasons.append("missing_rehearsal_cost")
    if mon_setup_missing > 0:
        whole_reasons.append("missing_setup_cost")
    if mon_train_missing > 0:
        whole_reasons.append("missing_training_cost")
    if unclassified_legacy_any and "unclassified_legacy_cost" not in whole_reasons:
        whole_reasons.append("unclassified_legacy_cost")
    if whole_mon_known_total == 0 and whole_mon_missing_total == 0 and whole_mon_inapp_total > 0:
        if "synthetic_only" not in whole_reasons:
            whole_reasons.append("synthetic_only")

    # Complete confirmed monetary totals MUST be None if ANY applicable component is missing or unclassified!
    elig_mon_complete = (
        elig_mon_known_total > 0
        and elig_mon_missing_total == 0
        and not unclassified_legacy_elig_any
        and not cost_integrity_errors_all
    )
    whole_mon_complete = (
        whole_mon_known_total > 0
        and whole_mon_missing_total == 0
        and not unclassified_legacy_any
        and not cost_integrity_errors_all
    )

    eligible_study_usd = elig_mon_subtotal if elig_mon_complete else None
    actual_study_usd = whole_mon_subtotal if whole_mon_complete else None

    # Synthetic / simulation totals (disjoint breakdown, NEVER added to confirmed monetary totals!)
    syn_elig_count = syn_elig_part_known + syn_elig_grad_known
    syn_invalid_count = syn_invalid_part_known + syn_invalid_grad_known
    syn_whole_count = syn_elig_count + syn_invalid_count + syn_reh_known + syn_setup_known + syn_train_known

    syn_elig_usd = round(syn_elig_part_sum + syn_elig_grad_sum, 6) if syn_elig_count > 0 else None
    syn_invalid_usd = round(syn_invalid_part_sum + syn_invalid_grad_sum, 6) if syn_invalid_count > 0 else None
    syn_whole_usd = (
        round(
            syn_elig_part_sum
            + syn_invalid_part_sum
            + syn_elig_grad_sum
            + syn_invalid_grad_sum
            + syn_reh_sum
            + syn_setup_sum
            + syn_train_sum,
            6,
        )
        if syn_whole_count > 0
        else None
    )
    study_simulation_only = bool(syn_whole_count > 0 and whole_mon_known_total == 0 and whole_mon_missing_total == 0)

    # API-equivalent totals (independent of confirmed invoices!)
    api_elig_complete = api_elig_known > 0 and api_elig_missing == 0
    api_whole_complete = api_whole_known > 0 and api_whole_missing == 0

    mon_grading_all_known = mon_elig_grad_known + mon_invalid_grad_known
    mon_grading_all_sum = round(mon_elig_grad_sum + mon_invalid_grad_sum, 6)
    mon_invalid_all_known = mon_invalid_part_known + mon_invalid_grad_known
    mon_invalid_all_sum = round(mon_invalid_part_sum + mon_invalid_grad_sum, 6)

    # Per-family breakdown across all eligible non-rehearsal attempts
    fam_arm_counts: dict[str, dict[str, int]] = {}
    fam_arm_passes: dict[str, dict[str, int]] = {}
    for arm_name, items in sorted(arms_map.items()):
        for a in items:
            if not a.get("eligible", True) or a.get("is_rehearsal", False):
                continue
            fam = str(a.get("family_id") or a.get("case_id") or "unknown")
            fam_arm_counts.setdefault(fam, {})
            fam_arm_passes.setdefault(fam, {})
            fam_arm_counts[fam][arm_name] = fam_arm_counts[fam].get(arm_name, 0) + 1
            if bool((a.get("verdict") or {}).get("passed")):
                fam_arm_passes[fam][arm_name] = fam_arm_passes[fam].get(arm_name, 0) + 1

    by_family_summary: dict[str, dict[str, Any]] = {}
    all_deltas_vs_base: list[float] = []
    for fam in sorted(fam_arm_counts.keys()):
        counts_map = dict(sorted(fam_arm_counts[fam].items()))
        pass_rates: dict[str, float] = {}
        for aname, cnt in counts_map.items():
            pass_rates[aname] = round(fam_arm_passes[fam].get(aname, 0) / cnt, 6)
        deltas: dict[str, float] = {}
        if base_name is not None and base_name in pass_rates:
            b_rate = pass_rates[base_name]
            for aname, rate in pass_rates.items():
                if aname == base_name:
                    continue
                d = round(rate - b_rate, 6)
                deltas[aname] = d
                all_deltas_vs_base.append(d)
        by_family_summary[fam] = {
            "attempts": sum(counts_map.values()),
            "attempts_by_arm": counts_map,
            "pass_rate_by_arm": pass_rates,
            "delta_vs_baseline": deltas,
        }
    worst_family_delta = min(all_deltas_vs_base) if all_deltas_vs_base else None
    slice_spread = (
        round(max(all_deltas_vs_base) - min(all_deltas_vs_base), 6)
        if len(all_deltas_vs_base) >= 2
        else (0.0 if all_deltas_vs_base else None)
    )

    return {
        "arms": arm_summaries,
        "paired_comparisons": paired_comparisons,
        "by_family": {
            "baseline_arm": base_name,
            "families": by_family_summary,
            "worst_family_delta": worst_family_delta,
            "slice_spread": slice_spread,
        },
        "study_totals": {
            "accounting_model_version": ACCOUNTING_MODEL_VERSION,
            "participant_tokens_all_runs": study_participant_tokens_known if study_participant_tokens_any else None,
            "participant_tokens_complete": study_participant_tokens_any and not study_participant_tokens_incomplete,
            "participant_cost_all_runs_usd": part_mon_sum_total if (part_mon_known_total > 0 and part_mon_missing_total == 0) else None,
            "participant_known_monetary_subtotal_usd": part_mon_sum_total if part_mon_known_total > 0 else None,
            "participant_cost_complete": part_mon_known_total > 0 and part_mon_missing_total == 0,
            "grading_cost_usd": mon_grading_all_sum if mon_grading_all_known > 0 else None,
            "rehearsal_cost_usd": round(mon_reh_sum, 6) if mon_reh_known > 0 else None,
            "invalid_attempts_cost_usd": mon_invalid_all_sum if mon_invalid_all_known > 0 else None,
            "setup_cost_usd": round(mon_setup_sum, 6) if mon_setup_known > 0 else None,
            "training_cost_usd": round(mon_train_sum, 6) if mon_train_known > 0 else None,
            "eligible_study_cost_usd": eligible_study_usd,
            "actual_study_cost_usd": actual_study_usd,
            "eligible_known_monetary_subtotal_usd": elig_mon_subtotal,
            "known_monetary_subtotal_usd": whole_mon_subtotal,
            "known_monetary_subtotal_partial": bool(whole_mon_subtotal is not None and not whole_mon_complete),
            "confirmed_monetary_by_channel": {
                "invoice_actual_usd": round(study_inv_sum, 6) if study_inv_any else None,
                "local_incremental_compute_usd": round(study_loc_sum, 6) if study_loc_any else None,
            },
            "unclassified_legacy_cost_usd": round(unclassified_legacy_sum, 6) if unclassified_legacy_any else None,
            "simulation_only": study_simulation_only,
            "api_equivalent_study_cost": {
                "eligible_usd": round(api_elig_sum, 6) if api_elig_complete else None,
                "eligible_known_subtotal_usd": round(api_elig_sum, 6) if api_elig_any_sub else None,
                "whole_study_usd": round(api_whole_sum, 6) if api_whole_complete else None,
                "known_subtotal_usd": round(api_whole_sum, 6) if api_whole_any_sub else None,
                "coverage": _build_channel_coverage(
                    known=api_whole_known,
                    missing=api_whole_missing,
                    inapplicable=whole_mon_inapp_total,
                    reason_codes=api_reasons_all,
                ),
                "sources": api_sources_all,
                "assumptions": [
                    "Derived independently from measured token counts and pinned pricing_snapshot rates.",
                    "Never added to confirmed monetary totals for the same usage.",
                    "Missing applicable rates never default to zero; suppressed when model identity is unconfirmed or rates are missing.",
                ],
            },
            "synthetic_study_cost": {
                "participant_eligible_usd": round(syn_elig_part_sum, 6) if syn_elig_part_known > 0 else None,
                "participant_all_runs_usd": round(syn_elig_part_sum + syn_invalid_part_sum, 6) if (syn_elig_part_known + syn_invalid_part_known) > 0 else None,
                "grading_eligible_usd": round(syn_elig_grad_sum, 6) if syn_elig_grad_known > 0 else None,
                "grading_all_runs_usd": round(syn_elig_grad_sum + syn_invalid_grad_sum, 6) if (syn_elig_grad_known + syn_invalid_grad_known) > 0 else None,
                "rehearsal_usd": round(syn_reh_sum, 6) if syn_reh_known > 0 else None,
                "invalid_attempts_usd": syn_invalid_usd,
                "setup_usd": round(syn_setup_sum, 6) if syn_setup_known > 0 else None,
                "training_usd": round(syn_train_sum, 6) if syn_train_known > 0 else None,
                "eligible_usd": syn_elig_usd,
                "whole_study_usd": syn_whole_usd,
                "complete": syn_whole_count > 0,
                "simulation_only": True,
            },
            "cost_coverage": {
                "participant": {
                    "monetary": _build_channel_coverage(
                        known=part_mon_known_total,
                        missing=part_mon_missing_total,
                        inapplicable=part_mon_inapp_total,
                        reason_codes=["missing_participant_cost"] if part_mon_missing_total > 0 else (["synthetic_only"] if (part_mon_known_total == 0 and part_mon_inapp_total > 0) else []),
                    ),
                },
                "eligible": {
                    "monetary": _build_channel_coverage(
                        known=elig_mon_known_total,
                        missing=elig_mon_missing_total + (1 if unclassified_legacy_elig_any else 0),
                        inapplicable=elig_mon_inapp_total,
                        reason_codes=elig_reasons,
                    ),
                    "api_equivalent": _build_channel_coverage(
                        known=api_elig_known,
                        missing=api_elig_missing,
                        inapplicable=elig_mon_inapp_total,
                        reason_codes=api_reasons_all,
                    ),
                    "synthetic": _build_channel_coverage(
                        known=syn_elig_count,
                        missing=0,
                        inapplicable=elig_mon_known_total + elig_mon_missing_total,
                    ),
                },
                "whole_study": {
                    "monetary": _build_channel_coverage(
                        known=whole_mon_known_total,
                        missing=whole_mon_missing_total + (1 if unclassified_legacy_any else 0),
                        inapplicable=whole_mon_inapp_total,
                        reason_codes=whole_reasons,
                    ),
                    "api_equivalent": _build_channel_coverage(
                        known=api_whole_known,
                        missing=api_whole_missing,
                        inapplicable=whole_mon_inapp_total,
                        reason_codes=api_reasons_all,
                    ),
                    "synthetic": _build_channel_coverage(
                        known=syn_whole_count,
                        missing=0,
                        inapplicable=whole_mon_known_total + whole_mon_missing_total,
                    ),
                },
            },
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
    uncertain_reservations: int = 0,
    observed_synthetic_cost_usd: float | None = None,
    simulation_mode: bool = False,
    scope: str = "study",
    require_enforceable_cost: bool = False,
    upcoming_dispatch_max_cost_usd: float | None = None,
    executor_enforces_cost_cap: bool = False,
    executor_max_cost_usd: float | None = None,
    observed_arm_cost_usd: float | None = None,
    active_reserved_cost_usd: float = 0.0,
    reservation_overruns: int = 0,
    capacity_unverifiable: bool = False,
) -> dict[str, Any]:
    """Check pre-dispatch budgets; require executor-enforced bounds and enforce the tightest ceiling."""
    budgets = budgets or {}
    breached: list[str] = []
    warnings: list[str] = []

    if capacity_unverifiable:
        breached.append("capacity_unverifiable: durable dispatch/reservation ledger is missing or unreadable")

    # Compute the tightest applicable monetary ceiling across experiment, rehearsal, and executor caps
    cap_candidates: list[float] = []
    if budgets.get("max_cost_usd") is not None:
        cap_candidates.append(float(budgets["max_cost_usd"]))
    if scope == "rehearsal" and budgets.get("rehearsal_max_cost_usd") is not None:
        cap_candidates.append(float(budgets["rehearsal_max_cost_usd"]))
    if executor_max_cost_usd is not None:
        parsed_ex_cap, ex_cap_err = _parse_nonneg_float(executor_max_cost_usd, "executor_max_cost_usd")
        if ex_cap_err is None and parsed_ex_cap is not None:
            cap_candidates.append(parsed_ex_cap)
    max_cost: float | None = min(cap_candidates) if cap_candidates else None

    max_syn_cost = budgets.get("max_synthetic_cost_usd")
    if max_syn_cost is not None:
        syn_cap = float(max_syn_cost)
        if syn_cap <= 0.0 or (observed_synthetic_cost_usd is not None and observed_synthetic_cost_usd >= syn_cap):
            breached.append(
                f"max_synthetic_cost_usd reached ({observed_synthetic_cost_usd or 0.0:.6f} >= {syn_cap:.6f})"
            )

    upcoming_bound: float | None = None
    if upcoming_dispatch_max_cost_usd is not None:
        parsed_bound, bound_err = _parse_nonneg_float(upcoming_dispatch_max_cost_usd, "upcoming_dispatch_max_cost_usd")
        if bound_err is None:
            upcoming_bound = parsed_bound
    upcoming_enforced = bool(upcoming_bound is not None and executor_enforces_cost_cap)

    eff_study_committed = round(float(observed_cost_usd or 0.0) + max(0.0, float(active_reserved_cost_usd)), 8)
    eff_arm_committed = (
        round(float(observed_arm_cost_usd) + max(0.0, float(active_reserved_cost_usd)), 8)
        if observed_arm_cost_usd is not None
        else eff_study_committed
    )
    # Tightest remaining monetary headroom across study, rehearsal, and arm/executor caps
    remaining_candidates: list[float] = []
    if budgets.get("max_cost_usd") is not None:
        remaining_candidates.append(round(float(budgets["max_cost_usd"]) - eff_study_committed, 8))
    if scope == "rehearsal" and budgets.get("rehearsal_max_cost_usd") is not None:
        remaining_candidates.append(round(float(budgets["rehearsal_max_cost_usd"]) - eff_study_committed, 8))
    if executor_max_cost_usd is not None:
        parsed_ex_cap2, ex_cap_err2 = _parse_nonneg_float(executor_max_cost_usd, "executor_max_cost_usd")
        if ex_cap_err2 is None and parsed_ex_cap2 is not None:
            remaining_candidates.append(round(parsed_ex_cap2 - eff_arm_committed, 8))
    remaining_cost_headroom: float | None = min(remaining_candidates) if remaining_candidates else None

    hard_cost_cap = bool(budgets.get("hard_cost_cap", False) or require_enforceable_cost)
    if max_cost is not None:
        cap_val = float(max_cost)
        if cap_val <= 0.0:
            breached.append(f"max_cost_usd exhausted ({eff_study_committed:.6f} >= {cap_val:.6f})")
        elif simulation_mode and not require_enforceable_cost:
            if observed_synthetic_cost_usd is not None and observed_synthetic_cost_usd >= cap_val:
                breached.append(
                    f"max_cost_usd (simulation_only) reached ({observed_synthetic_cost_usd:.6f} >= {cap_val:.6f})"
                )
        else:
            if reservation_overruns > 0:
                if hard_cost_cap:
                    breached.append(
                        f"budget_integrity_failure: {reservation_overruns} prior dispatch(es) exceeded their reserved bound"
                    )
                else:
                    warnings.append(
                        f"Budget integrity warning: {reservation_overruns} prior dispatch(es) exceeded declared bound."
                    )
            if not pricing_known or unknown_cost_dispatches > 0 or uncertain_reservations > 0:
                if hard_cost_cap:
                    breached.append(
                        "unenforceable_cost_cap: unknown pricing/usage or uncertain reservations cannot guarantee max_cost_usd"
                    )
                else:
                    warnings.append(
                        "Pricing is unavailable for one or more arms; a hard dollar cap "
                        "cannot be guaranteed. Enforcing attempt, call, and time budgets."
                    )
            elif not upcoming_enforced:
                if hard_cost_cap:
                    if upcoming_bound is None:
                        breached.append(
                            "unenforceable_cost_cap: upcoming dispatch maximum cost is unbounded; "
                            "configure an executor-enforced per-dispatch cap (cost_cap_enforcement='executor_enforced' + "
                            "max_cost_per_dispatch_usd) or use retrospective cost tracking"
                        )
                    else:
                        breached.append(
                            "unenforceable_cost_cap: declared max_cost_per_dispatch_usd is not mechanically enforced "
                            "by the executor (cost_cap_enforcement != 'executor_enforced'); cannot guarantee hard ceiling"
                        )
                else:
                    warnings.append(
                        "Executor does not mechanically enforce a per-dispatch spend ceiling; max_cost_usd is "
                        "enforced retrospectively between dispatches rather than as a hard pre-dispatch ceiling."
                    )

            if remaining_cost_headroom is not None and remaining_cost_headroom <= 1e-12:
                breached.append(
                    f"max_cost_usd reached (tightest_cap={cap_val:.6f}, committed_study={eff_study_committed:.6f}, "
                    f"committed_arm={eff_arm_committed:.6f})"
                )
            elif upcoming_bound is not None and remaining_cost_headroom is not None and (upcoming_bound > remaining_cost_headroom + 1e-12):
                breached.append(
                    f"max_cost_usd reservation would exceed tightest ceiling "
                    f"(reservation={upcoming_bound:.6f} > remaining_headroom={remaining_cost_headroom:.6f}, cap={cap_val:.6f})"
                )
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
        max_cost is not None
        and float(max_cost) > 0.0
        and not simulation_mode
        and not capacity_unverifiable
        and pricing_known
        and unknown_cost_dispatches == 0
        and uncertain_reservations == 0
        and reservation_overruns == 0
        and upcoming_enforced
    )
    if simulation_mode and (max_cost is not None or max_syn_cost is not None):
        mode_str = "simulation_ceiling"
    elif enforceable_ceiling:
        mode_str = "enforceable_ceiling"
    else:
        mode_str = "retrospective_estimate"

    enforced_dispatch_cap: float | None = None
    if len(breached) == 0 and upcoming_enforced and upcoming_bound is not None:
        enforced_dispatch_cap = (
            min(upcoming_bound, max(0.0, remaining_cost_headroom))
            if remaining_cost_headroom is not None
            else upcoming_bound
        )

    return {
        "allow_dispatch": len(breached) == 0,
        "breached": breached,
        "warnings": warnings,
        "hard_dollar_cap_guaranteed": enforceable_ceiling,
        "cost_enforcement_mode": mode_str,
        "effective_max_cost_usd": max_cost,
        "remaining_cost_headroom_usd": remaining_cost_headroom,
        "reserved_cost_usd": enforced_dispatch_cap,
        "remaining_wall_seconds": remaining_wall_seconds,
    }


def reclassify_legacy_grader_rows(
    rows: Sequence[dict[str, Any]],
    *,
    run_state: Mapping[str, Any],
    manifest_overrides: Sequence[Mapping[str, Any]] = (),
) -> list[dict[str, Any]]:
    """Return in-memory copies of legacy ledger rows with explicit grader provenance.

    Never mutates input rows or on-disk files. For legacy v1 runs (lacking
    `accounting_model_version`), unannotated `phase == "grader"` spans that
    previously defaulted to `invoice_actual` are reclassified as
    `unclassified_legacy` unless an external offline evidence manifest provides
    an explicit `cost_basis` override.
    """
    is_v2_run = bool(run_state.get("accounting_model_version"))
    if is_v2_run and not manifest_overrides:
        return list(rows)

    run_id = str(run_state.get("run_id") or "")
    suite_id = str(run_state.get("suite_id") or "")

    def _find_override(amount: float | None) -> Mapping[str, Any] | None:
        for ov in manifest_overrides:
            ov_rid = ov.get("run_id")
            ov_sid = ov.get("suite_id")
            if ov_rid not in (None, "*", run_id):
                continue
            if ov_sid not in (None, "*", suite_id):
                continue
            ov_amt = ov.get("grader_cost_usd")
            if ov_amt is not None and amount is not None:
                if abs(float(ov_amt) - float(amount)) > 1e-9:
                    continue
            return ov
        return None

    out: list[dict[str, Any]] = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        verdict_val = row.get("verdict")
        verdict: dict[str, Any] = verdict_val if isinstance(verdict_val, dict) else {}
        has_ver_basis = verdict.get("grader_cost_basis") is not None
        raw_events_val = row.get("events")
        raw_events: list[Any] = raw_events_val if isinstance(raw_events_val, list) else []

        modified = False
        new_events: list[dict[str, Any]] = []
        for ev in raw_events:
            if not isinstance(ev, dict):
                continue
            ev_cost = ev.get("cost") if isinstance(ev.get("cost"), dict) else None
            if (
                ev.get("phase") == "grader"
                and ev_cost is not None
                and "cost_basis" not in ev_cost
                and "invoice_actual" in ev_cost
                and not is_v2_run
                and not has_ver_basis
            ):
                amt_raw = ev_cost.get("invoice_actual")
                amt_f = float(amt_raw) if isinstance(amt_raw, (int, float)) and not isinstance(amt_raw, bool) else None
                ov = _find_override(amt_f)
                ev_copy = dict(ev)
                cur = ev_cost.get("currency", "USD")
                if ov is not None:
                    basis = str(ov.get("cost_basis") or "unknown")
                    if basis == "synthetic_fixture":
                        ev_copy["cost"] = {
                            "synthetic_fixture": amt_raw,
                            "currency": cur,
                            "cost_basis": "synthetic_fixture",
                            "provenance_source": "external_evidence_manifest",
                        }
                    elif basis == "invoice_actual":
                        ev_copy["cost"] = {
                            "invoice_actual": amt_raw,
                            "currency": cur,
                            "cost_basis": "invoice_actual",
                            "provenance_source": "external_evidence_manifest",
                        }
                    elif basis in ("unpriced", "not_applicable"):
                        ev_copy["cost"] = None
                        ev_copy["cost_applicable"] = False
                    else:
                        ev_copy["cost"] = {
                            "unclassified_legacy": amt_raw,
                            "currency": cur,
                            "cost_basis": "unknown",
                            "legacy_raw_channel": "invoice_actual",
                        }
                else:
                    ev_copy["cost"] = {
                        "unclassified_legacy": amt_raw,
                        "currency": cur,
                        "cost_basis": "unknown",
                        "legacy_raw_channel": "invoice_actual",
                    }
                new_events.append(ev_copy)
                modified = True
            else:
                new_events.append(ev)

        new_verdict = dict(verdict) if isinstance(verdict, dict) else verdict
        if isinstance(new_verdict, dict) and not has_ver_basis and new_verdict.get("grader_cost_usd") is not None:
            v_amt = new_verdict.get("grader_cost_usd")
            v_amt_f = float(v_amt) if isinstance(v_amt, (int, float)) and not isinstance(v_amt, bool) else None
            ov = _find_override(v_amt_f)
            if ov is not None and ov.get("cost_basis"):
                new_verdict["grader_cost_basis"] = str(ov["cost_basis"])
                modified = True

        if modified:
            row_copy = dict(row)
            row_copy["events"] = new_events
            row_copy["verdict"] = new_verdict
            row_copy.pop("reconciled_usage", None)
            out.append(row_copy)
        else:
            out.append(row)
    return out

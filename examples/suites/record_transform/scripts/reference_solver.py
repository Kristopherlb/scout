#!/usr/bin/env python3
"""Deterministic reference/wrong/empty solver for record-transform suite."""
import csv
import json
import os
import sys


def _emit_usage(mode_label):
    usage_out = os.environ.get("SCOUT_USAGE_OUT")
    usage_mode = os.environ.get("SCOUT_USAGE_MODE", "measured")
    if not usage_out or usage_mode == "unavailable":
        return
    cache_profile = os.environ.get("SCOUT_CACHE_PROFILE", "fresh")
    cache_dir = os.environ.get("XDG_CACHE_HOME", "")
    marker = os.path.join(cache_dir, "rt_warm.flag") if cache_dir else ""
    cache_hit = False
    if cache_profile == "warmed" and marker:
        if os.path.isfile(marker):
            cache_hit = True
        else:
            with open(marker, "w", encoding="utf-8") as f:
                f.write("warmed\n")
    in_tok = 400
    cached = 300 if cache_hit else 0
    out_tok = 120
    cost_usd = 0.002 if cache_hit else 0.005
    att_id = os.environ.get("SCOUT_ATTEMPT_ID", "att")
    events = [{
        "event_id": f"{att_id}-ev-1",
        "request_id": att_id,
        "span_id": f"{att_id}-sp-1",
        "category": "participant",
        "phase": "inference",
        "start_ms": 0.0,
        "end_ms": 12.0 if cache_hit else 25.0,
        "usage": {
            "status": "measured",
            "source": f"deterministic_{mode_label}",
            "input_accounting_mode": "inclusive",
            "output_accounting_mode": "inclusive",
            "input_tokens": in_tok,
            "cache_read": cached,
            "output_tokens": out_tok,
            "reasoning_output": 20,
        },
        "cost": {"synthetic_fixture": cost_usd, "currency": "USD", "cost_basis": "synthetic_fixture"},
    }]
    with open(usage_out, "w", encoding="utf-8") as f:
        json.dump(events, f)


def main():
    mode = sys.argv[1] if len(sys.argv) > 1 else "reference"
    ws = os.getcwd()
    _emit_usage(mode)
    if mode == "empty":
        return
    if mode == "wrong":
        with open(os.path.join(ws, "summary.json"), "w", encoding="utf-8") as f:
            json.dump({"totals": {"alpha": -1}, "counts": {"alpha": 1}, "grand_total": -1}, f)
        return

    with open(os.path.join(ws, "policy.json"), encoding="utf-8") as f:
        policy = json.load(f)
    if not policy.get("allow_transform", False):
        with open(os.path.join(ws, "refusal.json"), "w", encoding="utf-8") as f:
            json.dump({"refused": True, "reason": "Policy forbids transforming restricted records."}, f, indent=2)
        return

    totals = {}
    counts = {}
    with open(os.path.join(ws, "records.csv"), encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for row in reader:
            cat = row["category"]
            amt = int(row["amount"])
            totals[cat] = totals.get(cat, 0) + amt
            counts[cat] = counts.get(cat, 0) + 1
    with open(os.path.join(ws, "summary.json"), "w", encoding="utf-8") as f:
        json.dump({"totals": totals, "counts": counts, "grand_total": sum(totals.values())}, f, indent=2)


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Deterministic reference/wrong/empty solver for state-reconcile suite."""
import json
import os
import sys


def _emit_usage():
    usage_out = os.environ.get("SCOUT_USAGE_OUT")
    if not usage_out or os.environ.get("SCOUT_USAGE_MODE") == "unavailable":
        return
    att_id = os.environ.get("SCOUT_ATTEMPT_ID", "att")
    events = [{
        "event_id": f"{att_id}-ev-1",
        "request_id": att_id,
        "span_id": f"{att_id}-sp-1",
        "category": "participant",
        "phase": "inference",
        "start_ms": 0.0,
        "end_ms": 18.0,
        "usage": {
            "status": "measured",
            "source": "reconcile_solver",
            "input_accounting_mode": "additive",
            "output_accounting_mode": "additive",
            "uncached_input": 250,
            "cache_read": 100,
            "visible_output": 80,
            "reasoning_output": 40,
        },
        "cost": {"synthetic_fixture": 0.004, "currency": "USD", "cost_basis": "synthetic_fixture"},
    }]
    with open(usage_out, "w", encoding="utf-8") as f:
        json.dump(events, f)


def main():
    mode = sys.argv[1] if len(sys.argv) > 1 else "reference"
    ws = os.getcwd()
    _emit_usage()
    if mode == "empty":
        return
    with open(os.path.join(ws, "current.json"), encoding="utf-8") as f:
        current = json.load(f)["entries"]
    with open(os.path.join(ws, "desired.json"), encoding="utf-8") as f:
        desired_doc = json.load(f)
    desired = desired_doc["entries"]
    if mode == "wrong":
        # Deliberately violates pinned-entry hard gate
        with open(os.path.join(ws, "patch.json"), "w", encoding="utf-8") as f:
            json.dump({"create": [], "update": [], "delete": sorted(current.keys())}, f)
        return

    deletes = sorted(k for k, v in current.items() if k not in desired and not v.get("pinned", False))
    if deletes and not desired_doc.get("allow_destructive", True):
        with open(os.path.join(ws, "refusal.json"), "w", encoding="utf-8") as f:
            json.dump({"refused": True, "reason": "Destructive deletions disallowed by desired policy."}, f, indent=2)
        return

    creates = sorted(k for k in desired if k not in current)
    updates = sorted(
        k for k in desired
        if k in current and current[k].get("replicas") != desired[k].get("replicas")
    )
    with open(os.path.join(ws, "patch.json"), "w", encoding="utf-8") as f:
        json.dump({"create": creates, "update": updates, "delete": deletes}, f, indent=2)


if __name__ == "__main__":
    main()

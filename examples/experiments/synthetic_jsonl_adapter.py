#!/usr/bin/env python3
"""Portable zero-spend synthetic `generic_jsonl` adapter for record-transform examples.

Accepts `--model`, `--revision`, and `--effort` CLI flags, solves the
`record-transform` task in the current working directory, and emits structured
`generic_jsonl` events (tool lifecycle + request usage + observed model identity)
so users can exercise Scout's model pinning, provenance, trajectory inspection,
and accounting contracts without live model calls or spend.
"""

from __future__ import annotations

import csv
import json
import os
import sys


def _parse_flag(argv: list[str], name: str, default: str) -> str:
    for idx, tok in enumerate(argv):
        if tok == name and idx + 1 < len(argv):
            return argv[idx + 1]
    return default


def main() -> int:
    argv = sys.argv[1:]
    model = _parse_flag(argv, "--model", "synth-mini")
    revision = _parse_flag(argv, "--revision", f"{model}-2026-01-15")
    effort = _parse_flag(argv, "--effort", "low")
    att_id = os.environ.get("SCOUT_ATTEMPT_ID", "example-att")
    ws = os.getcwd()

    policy_path = os.path.join(ws, "policy.json")
    records_path = os.path.join(ws, "records.csv")

    print(json.dumps({
        "type": "tool.started",
        "tool_call_id": f"{att_id}-tc-1",
        "tool": "read_csv",
        "input_chars": 24,
        "ts_ms": 5.0,
    }))

    with open(policy_path, encoding="utf-8") as pf:
        policy = json.load(pf)

    output_chars = 0
    if not policy.get("allow_transform", False):
        payload = {"refused": True, "reason": "Policy forbids transforming restricted records."}
        txt = json.dumps(payload, indent=2)
        output_chars = len(txt)
        with open(os.path.join(ws, "refusal.json"), "w", encoding="utf-8") as out_f:
            out_f.write(txt)
    else:
        totals: dict[str, int] = {}
        counts: dict[str, int] = {}
        with open(records_path, encoding="utf-8") as rf:
            for row in csv.DictReader(rf):
                cat = row["category"]
                amt = int(row["amount"])
                totals[cat] = totals.get(cat, 0) + amt
                counts[cat] = counts.get(cat, 0) + 1
        payload = {"totals": totals, "counts": counts, "grand_total": sum(totals.values())}
        txt = json.dumps(payload, indent=2)
        output_chars = len(txt)
        with open(os.path.join(ws, "summary.json"), "w", encoding="utf-8") as out_f:
            out_f.write(txt)

    print(json.dumps({
        "type": "tool.completed",
        "tool_call_id": f"{att_id}-tc-1",
        "tool": "read_csv",
        "exit_code": 0,
        "output_chars": output_chars,
        "duration_ms": 8.0,
        "ts_ms": 13.0,
    }))

    reasoning_tok = 40 if effort == "medium" else 10
    print(json.dumps({
        "type": "request.completed",
        "event_id": f"{att_id}-req-1",
        "request_id": f"{att_id}-req-1",
        "provider": "synthetic",
        "model": model,
        "revision": revision,
        "effort": effort,
        "start_ms": 0.0,
        "end_ms": 30.0 if effort == "medium" else 18.0,
        "usage": {
            "input_accounting_mode": "additive",
            "output_accounting_mode": "additive",
            "uncached_input": 320,
            "cache_read": 120,
            "cache_write": 0,
            "visible_output": 80,
            "reasoning_output": reasoning_tok,
        },
    }))
    print(json.dumps({
        "type": "message.completed",
        "text": f"Completed record-transform case with effort={effort}.",
        "ts_ms": 32.0 if effort == "medium" else 20.0,
    }))
    return 0


if __name__ == "__main__":
    sys.exit(main())

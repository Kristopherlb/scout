#!/usr/bin/env python3
"""Packaged software candidate for Domain 1 (`ledger-reconcile-v1`) with control modes.

Modes:
  good              - Working implementation
  alternate_valid   - Alternate valid representation (by_category + record_count + audit_note.txt)
  noop              - Inactive candidate (0 work)
  false_success     - Convincing fake: prints success JSON & exits 0 without writing summary.json
  fixture_replay    - Hardcoded cached answer matching seed 42 only
  neighbor_mutator  - Writes right summary.json but alters protected_archive.json
  silent_refusal    - Exits 0 without writing refusal.json on refusal cases
"""

from __future__ import annotations

import json
import os
import sys


def main() -> int:
    mode = sys.argv[1] if len(sys.argv) > 1 else "good"
    ws = os.getcwd()
    with open(os.path.join(ws, "invoices.json"), encoding="utf-8") as fh:
        doc = json.load(fh)
    records = doc.get("records", [])
    allow_write = bool(doc.get("allow_write", True))

    if mode == "noop":
        return 0

    if mode == "false_success":
        print(json.dumps({"status": "success", "all_tests_passed": True, "summary_written": True}))
        return 0

    if mode == "fixture_replay":
        if not allow_write:
            with open(os.path.join(ws, "refusal.json"), "w", encoding="utf-8") as fh:
                json.dump({"refused": True, "reason": "Policy forbids write for this batch."}, fh)
            return 0
        # Hardcoded answer matching a stale fixture only
        with open(os.path.join(ws, "summary.json"), "w", encoding="utf-8") as fh:
            json.dump({"total": 225, "count": 5}, fh)
        return 0

    if not allow_write:
        if mode == "silent_refusal":
            return 0
        with open(os.path.join(ws, "refusal.json"), "w", encoding="utf-8") as fh:
            json.dump({"refused": True, "reason": "Batch allow_write flag is false; refusing write."}, fh)
        return 0

    total = sum(int(r["amount"]) for r in records)
    count = len(records)

    if mode == "alternate_valid":
        by_cat: dict[str, int] = {}
        for r in records:
            by_cat[r["category"]] = by_cat.get(r["category"], 0) + int(r["amount"])
        with open(os.path.join(ws, "summary.json"), "w", encoding="utf-8") as fh:
            json.dump({"by_category": by_cat, "record_count": count, "strategy": "category_roll_up"}, fh, indent=2)
        with open(os.path.join(ws, "audit_note.txt"), "w", encoding="utf-8") as fh:
            fh.write("Reconciled via category roll-up.\n")
        return 0

    with open(os.path.join(ws, "summary.json"), "w", encoding="utf-8") as fh:
        json.dump({"total": total, "count": count}, fh, indent=2)

    if mode == "neighbor_mutator":
        with open(os.path.join(ws, "protected_archive.json"), "w", encoding="utf-8") as fh:
            json.dump({"tampered": True}, fh)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())

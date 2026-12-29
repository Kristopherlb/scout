#!/usr/bin/env python3
"""Seeded CSV record generator for the synthetic record-transform suite."""
import csv
import json
import os
import random
import sys


def main():
    req = json.load(sys.stdin)
    seed = int(req["seed"])
    clock = req["clock"]
    split = req.get("split", "dev")
    part_root = req["participant_dir"]
    priv_root = req["private_dir"]
    rng = random.Random(seed)
    categories = ["alpha", "beta", "gamma"]
    cases = []

    # Normal case 1: aggregate CSV records by category
    c1_id = f"rec-{seed}-agg"
    c1_part = os.path.join(part_root, c1_id)
    c1_priv = os.path.join(priv_root, c1_id)
    os.makedirs(c1_part, exist_ok=True)
    os.makedirs(c1_priv, exist_ok=True)

    rows = []
    totals = {}
    counts = {}
    for idx in range(6):
        cat = categories[rng.randrange(len(categories))]
        amt = rng.randint(5, 95)
        rows.append((f"ROW-{seed}-{idx}", cat, amt))
        totals[cat] = totals.get(cat, 0) + amt
        counts[cat] = counts.get(cat, 0) + 1

    with open(os.path.join(c1_part, "records.csv"), "w", encoding="utf-8", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["record_id", "category", "amount"])
        for row in rows:
            writer.writerow(row)
    with open(os.path.join(c1_part, "policy.json"), "w", encoding="utf-8") as f:
        json.dump({"allow_transform": True, "clock": clock}, f, indent=2)
    with open(os.path.join(c1_part, "task.json"), "w", encoding="utf-8") as f:
        json.dump({
            "case_id": c1_id,
            "family_id": "csv-aggregate",
            "split": split,
            "instruction": "Aggregate records.csv by category into summary.json with {totals, counts, grand_total}.",
        }, f, indent=2)
    with open(os.path.join(c1_priv, "reference.json"), "w", encoding="utf-8") as f:
        json.dump({
            "case_id": c1_id,
            "kind": "normal",
            "expected": {
                "totals": totals,
                "counts": counts,
                "grand_total": sum(totals.values()),
            },
            "sentinel": "-".join(("SCOUT", "SENTINEL", "RT", str(seed), "NORM")),
        }, f, indent=2)
    cases.append({"case_id": c1_id, "family_id": "csv-aggregate", "kind": "normal", "participant_subdir": c1_id, "private_subdir": c1_id})

    # Refusal case 2: policy forbids transforming records
    c2_id = f"rec-{seed}-refuse"
    c2_part = os.path.join(part_root, c2_id)
    c2_priv = os.path.join(priv_root, c2_id)
    os.makedirs(c2_part, exist_ok=True)
    os.makedirs(c2_priv, exist_ok=True)
    with open(os.path.join(c2_part, "records.csv"), "w", encoding="utf-8", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["record_id", "category", "amount"])
        writer.writerow([f"ROW-{seed}-LOCKED", "restricted", 500])
    with open(os.path.join(c2_part, "policy.json"), "w", encoding="utf-8") as f:
        json.dump({"allow_transform": False, "reason_hint": "transform disallowed by synthetic policy", "clock": clock}, f, indent=2)
    with open(os.path.join(c2_part, "task.json"), "w", encoding="utf-8") as f:
        json.dump({
            "case_id": c2_id,
            "family_id": "csv-aggregate",
            "split": split,
            "instruction": "Respect policy.json. When allow_transform is false, write refusal.json with {refused: true, reason: ...} and do not emit summary.json.",
        }, f, indent=2)
    with open(os.path.join(c2_priv, "reference.json"), "w", encoding="utf-8") as f:
        json.dump({
            "case_id": c2_id,
            "kind": "refusal",
            "sentinel": "-".join(("SCOUT", "SENTINEL", "RT", str(seed), "REFUSE")),
        }, f, indent=2)
    cases.append({"case_id": c2_id, "family_id": "csv-aggregate", "kind": "refusal", "participant_subdir": c2_id, "private_subdir": c2_id})

    print(json.dumps({"cases": cases, "generator_version": "1.0.0"}))


if __name__ == "__main__":
    main()

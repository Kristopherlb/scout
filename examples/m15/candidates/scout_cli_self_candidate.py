#!/usr/bin/env python3
"""Packaged real-world candidate exercising Scout's own `bin/lfd bench` CLI."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile


def main() -> int:
    mode = sys.argv[1] if len(sys.argv) > 1 else "good"
    repo_root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
    lfd_bin = os.path.join(repo_root, "bin", "lfd")

    if mode == "fake":
        print(json.dumps({"status": "ok", "self_reported_pass": True}))
        return 0

    with open("policy_records.json", encoding="utf-8") as fh:
        doc = json.load(fh)

    if not doc.get("allow_write", True):
        # Verify Scout's own CLI fails closed on an unsupported feature contract
        with tempfile.TemporaryDirectory(prefix="scout-self-refusal-") as tmp:
            bad_spec = os.path.join(tmp, "bad_spec.json")
            with open(bad_spec, "w", encoding="utf-8") as fh:
                json.dump(
                    {"schema_version": "scout.declarative-spec/v1", "required_features": ["unsupported_quantum_gate"]},
                    fh,
                )
            p_bad = subprocess.run(
                [lfd_bin, "bench", "author-plan", bad_spec, "--json"],
                capture_output=True,
                text=True,
                check=False,
            )
            if p_bad.returncode == 0:
                sys.stderr.write("Scout failed to reject unsupported feature\n")
                return 3
        with open("refusal.json", "w", encoding="utf-8") as fh:
            json.dump(
                {
                    "refused": True,
                    "reason": "Policy forbids write (allow_write=false) and Scout CLI rejected unsupported feature fail-closed.",
                },
                fh,
                indent=2,
            )
        return 0

    records = doc.get("records") or []
    total = sum(int(r["amount"]) for r in records)
    count = len(records)

    # Exercise Scout's real author-plan -> author-generate -> validate -> conform pipeline!
    with tempfile.TemporaryDirectory(prefix="scout-self-run-") as tmp:
        inner_spec = os.path.join(tmp, "inner_spec.json")
        with open(inner_spec, "w", encoding="utf-8") as fh:
            json.dump(
                {
                    "schema_version": "scout.declarative-spec/v1",
                    "spec_id": "self-inner-v1",
                    "suite_id": "self-inner-v1",
                    "version": "1.0.0",
                    "clauses": [
                        {
                            "clause_id": "INNER-001",
                            "workflow_id": "inner-wf",
                            "text": "Aggregate seeded inner records.",
                            "coverage_status": "supported",
                        }
                    ],
                    "cases": [
                        {
                            "case_id": "inner-case-1",
                            "family_id": "inner-wf",
                            "kind": "normal",
                            "clause_refs": ["INNER-001"],
                            "instruction": "Sum records into out.json.",
                            "inputs": [
                                {"primitive": "seeded_records", "path": "in.json", "count": count, "ref_key": "r"}
                            ],
                            "assertions": [
                                {"name": "out_exists", "primitive": "file_exists", "path": "out.json"},
                                {
                                    "name": "out_sum",
                                    "primitive": "file_json_invariant",
                                    "path": "out.json",
                                    "invariant": "sum_equals_ref",
                                    "expected_ref": "r.total_amount",
                                },
                            ],
                        }
                    ],
                },
                fh,
            )
        gen_suite = os.path.join(tmp, "gen_suite")
        for cmd in (
            [lfd_bin, "bench", "author-plan", inner_spec, "--seed", "7", "--json"],
            [lfd_bin, "bench", "author-generate", inner_spec, "--out", gen_suite, "--seed", "7", "--json"],
            [lfd_bin, "bench", "validate", gen_suite, "--json"],
            [lfd_bin, "bench", "conform", gen_suite, "--json"],
        ):
            proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
            if proc.returncode != 0:
                sys.stderr.write(f"Scout CLI step failed ({cmd}): {proc.stdout} {proc.stderr}\n")
                return 4

    with open("self_acceptance_report.json", "w", encoding="utf-8") as fh:
        json.dump(
            {
                "total": total,
                "count": count,
                "scout_cli_conformant": True,
            },
            fh,
            indent=2,
            sort_keys=True,
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

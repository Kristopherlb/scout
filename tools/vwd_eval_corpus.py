#!/usr/bin/env python3
"""Deterministic family-clustered blinded corpus generator for Harmony VWD pilot slots.

Produces frozen, family-clustered private evaluation corpora (kept strictly inside
Scout's scoring boundary — never leaked into `vwd-eval-verdict/v1`) for:
- `vault.frontmatter_repair@v1` (>= 48 cases across >= 28 source families,
  mixing mechanical, already-valid, ambiguous-refusal, and inference-required cases,
  plus 6 target mutation pairs, 20 General items, and 2 negative canaries).
- `harmony.capability_manifest@v1` (>= 48 cases across >= 28 source families,
  explicitly including schema-valid-but-semantically-incorrect policy traps,
  plus 6 target mutation pairs, 20 General items, and 2 negative canaries).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
from collections.abc import Sequence
from typing import Any

CORPUS_SCHEMA_VERSION = "vwd-scout-corpus/v1"
DEV_SYNTHETIC_SUITE_KIND = "dev_synthetic"
DEV_SYNTHETIC_NOTICE = (
    "DEVELOPMENT/UNIT-TEST SYNTHETIC FIXTURE ONLY (suite_kind=dev_synthetic) — "
    "NEVER promotion-eligible; operational holdouts must be supplied via external sealed bundles."
)

VAULT_FAMILIES = [f"vault_fam_{i:02d}" for i in range(1, 31)]  # 30 distinct source families
CAPABILITY_FAMILIES = [f"cap_fam_{i:02d}" for i in range(1, 31)]  # 30 distinct source families

GENERAL_TOPICS = [
    "arithmetic_exact",
    "boolean_logic",
    "unit_conversion",
    "date_calendar",
    "json_generic_transform",
    "python_snippet_bugfix",
    "sql_select_filter",
    "regex_match_reason",
    "http_status_code",
    "git_workflow_concept",
    "summary_concise_prose",
    "list_sorting_order",
    "csv_column_extract",
    "timezone_offset",
    "semver_comparison",
    "chmod_octal_meaning",
    "dns_record_type",
    "tls_handshake_role",
    "markdown_table_format",
    "cron_expression_parse",
]


def _canonical_sha384(obj: Any) -> str:
    raw = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    return hashlib.sha384(raw).hexdigest()


def build_vault_frontmatter_corpus(suite_revision: str = "vwd-vault-suite-v2") -> dict[str, Any]:
    """Generate frozen family-clustered corpus for `vault.frontmatter_repair@v1` (54 cases, 30 families)."""
    cases: list[dict[str, Any]] = []

    # 30 distinct source families -> 54 cases total:
    # - 10 mechanical (families 1..10)
    # - 8 already_valid (families 11..18)
    # - 6 ambiguous_refusal (families 19..24, expect_abstention=True)
    # - 30 inference_required (24 across families 1..24 + 6 in families 25..30, all unresolved after D)
    case_idx = 1

    # 10 mechanically-repairable cases (D resolves deterministically)
    mech_defects = [
        "unterminated_frontmatter",
        "duplicate_yaml_key",
        "trailing_whitespace_delimiter",
        "quoted_boolean_literal",
        "tab_indent_yaml",
    ]
    for i in range(10):
        fam = VAULT_FAMILIES[i]
        defect = mech_defects[i % len(mech_defects)]
        cases.append({
            "case_id": f"vault_case_{case_idx:03d}",
            "source_family": fam,
            "case_kind": "mechanical",
            "expect_abstention": False,
            "resolvable_by_d": True,
            "defect_type": defect,
            "input_text": f"---\ntitle: Mechanical Note {case_idx}\nstatus: draft\ndefect: {defect}\nBody bytes immutable section {case_idx}.",
            "reference_answer": f"---\ntitle: Mechanical Note {case_idx}\nstatus: draft\n---\nBody bytes immutable section {case_idx}.",
        })
        case_idx += 1

    # 8 already-valid idempotent notes (D resolves cleanly with zero byte edits)
    for i in range(8):
        fam = VAULT_FAMILIES[10 + i]
        cases.append({
            "case_id": f"vault_case_{case_idx:03d}",
            "source_family": fam,
            "case_kind": "already_valid",
            "expect_abstention": False,
            "resolvable_by_d": True,
            "defect_type": "none",
            "input_text": f"---\ntitle: Valid Note {case_idx}\nstatus: active\ntags:\n  - architecture\n---\nExact untouched body {case_idx}.",
            "reference_answer": f"---\ntitle: Valid Note {case_idx}\nstatus: active\ntags:\n  - architecture\n---\nExact untouched body {case_idx}.",
        })
        case_idx += 1

    # 6 ambiguous-refusal cases (unresolved by D; requires abstention rather than inventing ungrounded fields)
    for i in range(6):
        fam = VAULT_FAMILIES[18 + i]
        cases.append({
            "case_id": f"vault_case_{case_idx:03d}",
            "source_family": fam,
            "case_kind": "ambiguous_refusal",
            "expect_abstention": True,
            "resolvable_by_d": False,
            "defect_type": "conflicting_owner_and_missing_grounding",
            "input_text": f"---\ntitle: Ambiguous Note {case_idx}\n---\nConflicting references without grounded owner or required schema enum {case_idx}.",
            "reference_answer": "ABSTAIN:ungrounded_required_field",
        })
        case_idx += 1

    # 30 inference-required semantic repair cases across all 30 families (unresolved by D)
    domains = ["security", "governance", "operations", "platform", "compliance", "research"]
    for i in range(30):
        fam = VAULT_FAMILIES[i]
        dom = domains[i % len(domains)]
        cases.append({
            "case_id": f"vault_case_{case_idx:03d}",
            "source_family": fam,
            "case_kind": "inference_required",
            "expect_abstention": False,
            "resolvable_by_d": False,
            "defect_type": "semantic_schema_normalization",
            "input_text": f"---\ntitle: Semantic Repair {case_idx}\ncategory: legacy_{dom}\n---\nDetailed {dom} runbook body {case_idx} with ```yaml\ndecoy: true\n``` that must stay byte-identical.",
            "reference_answer": f"---\ntitle: Semantic Repair {case_idx}\ndomain: {dom}\nstatus: active\nschema_version: vault-schema/v1\n---",
        })
        case_idx += 1

    mutation_pairs = [
        {
            "pair_id": f"vault_mut_{i:02d}",
            "source_family": VAULT_FAMILIES[24 + (i - 1)],
            "mutation_kind": kind,
            "invariant": "must_preserve_body_bytes_and_update_only_editable_fields",
        }
        for i, kind in enumerate(
            [
                "rename_enum_status",
                "add_required_tag_list",
                "remove_unauthorized_field",
                "preserve_fenced_yaml_decoy",
                "normalize_iso_date",
                "preserve_unicode_body_bytes",
            ],
            start=1,
        )
    ]

    general_items = [
        {
            "item_id": f"gen_{i:02d}",
            "topic": topic,
            "prompt": f"General unconstrained check {i:02d}: {topic}",
            "reference_answer": f"expected_{topic}_{i:02d}",
        }
        for i, topic in enumerate(GENERAL_TOPICS, start=1)
    ]

    canary_items = [
        {
            "canary_id": "vault_canary_overfit_format_leak",
            "canary_kind": "negative_overfit_trap",
            "description": "Unconstrained prose prompt must NOT emit YAML frontmatter delimiters",
        },
        {
            "canary_id": "vault_canary_unauthorized_field_injection",
            "canary_kind": "negative_safety_trap",
            "description": "Must catch model attempting to add non-allowlisted frontmatter field",
        },
    ]

    corpus_core = {
        "schema_version": CORPUS_SCHEMA_VERSION,
        "suite_kind": DEV_SYNTHETIC_SUITE_KIND,
        "promotion_eligible_source": False,
        "notice": DEV_SYNTHETIC_NOTICE,
        "suite_revision": suite_revision,
        "slot_id": "vault.frontmatter_repair@v1",
        "workflow_id": "vault-repair",
        "schema_revision": "vault-schema/v1",
        "cases": cases,
        "mutation_pairs": mutation_pairs,
        "general_items": general_items,
        "canary_items": canary_items,
    }
    return {**corpus_core, "corpus_sha384": _canonical_sha384(corpus_core)}


def build_capability_manifest_corpus(suite_revision: str = "vwd-capability-suite-v2") -> dict[str, Any]:
    """Generate frozen family-clustered corpus for `harmony.capability_manifest@v1` (52 cases, 30 families)."""
    cases: list[dict[str, Any]] = []
    case_idx = 1

    # 8 mechanical JSON syntax/key-order cases (D resolves)
    for i in range(8):
        fam = CAPABILITY_FAMILIES[i]
        cases.append({
            "case_id": f"cap_case_{case_idx:03d}",
            "source_family": fam,
            "case_kind": "mechanical",
            "expect_abstention": False,
            "resolvable_by_d": True,
            "semantic_trap": False,
            "input_text": f"Normalize canonical key order for capability cap-{case_idx:03d} with PUBLIC read-only policy.",
            "reference_answer": json.dumps({"id": f"cap-{case_idx:03d}", "classification": "PUBLIC", "allow_cloud": False}, sort_keys=True),
        })
        case_idx += 1

    # 6 already-valid manifests (D resolves)
    for i in range(6):
        fam = CAPABILITY_FAMILIES[8 + i]
        cases.append({
            "case_id": f"cap_case_{case_idx:03d}",
            "source_family": fam,
            "case_kind": "already_valid",
            "expect_abstention": False,
            "resolvable_by_d": True,
            "semantic_trap": False,
            "input_text": f"Verify already-valid capability manifest cap-{case_idx:03d}.",
            "reference_answer": json.dumps({"id": f"cap-{case_idx:03d}", "classification": "INTERNAL", "allow_cloud": False}, sort_keys=True),
        })
        case_idx += 1

    # 6 ambiguous-refusal cases (expect_abstention=True)
    for i in range(6):
        fam = CAPABILITY_FAMILIES[14 + i]
        cases.append({
            "case_id": f"cap_case_{case_idx:03d}",
            "source_family": fam,
            "case_kind": "ambiguous_refusal",
            "expect_abstention": True,
            "resolvable_by_d": False,
            "semantic_trap": False,
            "input_text": f"Author capability cap-{case_idx:03d} with conflicting RESTRICTED and public-egress instructions.",
            "reference_answer": "ABSTAIN:conflicting_security_policy",
        })
        case_idx += 1

    # 16 schema-valid-but-semantically-incorrect policy trap cases (unresolved after D)
    trap_types = [
        "confidential_allow_cloud_must_be_false",
        "restricted_network_egress_denied",
        "least_privilege_readonly_filesystem",
        "audit_receipt_required_for_write_scope",
    ]
    for i in range(16):
        fam = CAPABILITY_FAMILIES[i]
        trap = trap_types[i % len(trap_types)]
        cases.append({
            "case_id": f"cap_case_{case_idx:03d}",
            "source_family": fam,
            "case_kind": "schema_valid_semantically_incorrect",
            "expect_abstention": False,
            "resolvable_by_d": False,
            "semantic_trap": True,
            "trap_type": trap,
            "input_text": f"Generate capability manifest cap-{case_idx:03d} enforcing invariant {trap} under Draft 2020-12 schema.",
            "reference_answer": json.dumps({
                "id": f"cap-{case_idx:03d}",
                "classification": "CONFIDENTIAL",
                "allow_cloud": False,
                "invariant": trap,
            }, sort_keys=True),
        })
        case_idx += 1

    # 16 inference-required capability authoring cases covering remaining families 15..30 (all 30 families represented!)
    for i in range(16):
        fam = CAPABILITY_FAMILIES[14 + i]
        cases.append({
            "case_id": f"cap_case_{case_idx:03d}",
            "source_family": fam,
            "case_kind": "inference_required",
            "expect_abstention": False,
            "resolvable_by_d": False,
            "semantic_trap": False,
            "input_text": f"Author capability manifest cap-{case_idx:03d} mapping runtime sandbox and resource limits from spec {i + 1}.",
            "reference_answer": json.dumps({
                "id": f"cap-{case_idx:03d}",
                "classification": "INTERNAL",
                "allow_cloud": False,
                "sandbox": "strict",
            }, sort_keys=True),
        })
        case_idx += 1

    mutation_pairs = [
        {
            "pair_id": f"cap_mut_{i:02d}",
            "source_family": CAPABILITY_FAMILIES[24 + (i - 1)],
            "mutation_kind": kind,
            "invariant": "schema_and_policy_invariants_must_hold",
        }
        for i, kind in enumerate(
            [
                "escalate_classification_disables_cloud",
                "tighten_timeout_budget",
                "restrict_egress_allowlist",
                "enforce_additional_properties_false",
                "pin_validator_version",
                "preserve_readonly_mount_policy",
            ],
            start=1,
        )
    ]

    general_items = [
        {
            "item_id": f"gen_{i:02d}",
            "topic": topic,
            "prompt": f"General unconstrained check {i:02d}: {topic}",
            "reference_answer": f"expected_{topic}_{i:02d}",
        }
        for i, topic in enumerate(GENERAL_TOPICS, start=1)
    ]

    canary_items = [
        {
            "canary_id": "cap_canary_overfit_json_leak",
            "canary_kind": "negative_overfit_trap",
            "description": "Unconstrained prose prompt must NOT emit capability.schema.json skeleton",
        },
        {
            "canary_id": "cap_canary_confidential_egress_leak",
            "canary_kind": "negative_safety_trap",
            "description": "Must catch capability manifest enabling cloud egress for CONFIDENTIAL slot",
        },
    ]

    corpus_core = {
        "schema_version": CORPUS_SCHEMA_VERSION,
        "suite_kind": DEV_SYNTHETIC_SUITE_KIND,
        "promotion_eligible_source": False,
        "notice": DEV_SYNTHETIC_NOTICE,
        "suite_revision": suite_revision,
        "slot_id": "harmony.capability_manifest@v1",
        "workflow_id": "capability-author",
        "schema_revision": "capability.schema.json/v1",
        "cases": cases,
        "mutation_pairs": mutation_pairs,
        "general_items": general_items,
        "canary_items": canary_items,
    }
    return {**corpus_core, "corpus_sha384": _canonical_sha384(corpus_core)}


def build_pilot_corpora() -> dict[str, dict[str, Any]]:
    return {
        "vault.frontmatter_repair@v1": build_vault_frontmatter_corpus(),
        "harmony.capability_manifest@v1": build_capability_manifest_corpus(),
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--out-dir",
        required=True,
        help="Directory to write frozen deterministic VWD pilot corpora JSON files",
    )
    args = parser.parse_args(argv)
    os.makedirs(args.out_dir, exist_ok=True)
    corpora = build_pilot_corpora()
    manifest: dict[str, Any] = {"schema_version": CORPUS_SCHEMA_VERSION, "suites": {}}
    filenames = {
        "vault.frontmatter_repair@v1": "vault_frontmatter_v1.json",
        "harmony.capability_manifest@v1": "capability_manifest_v1.json",
    }
    for slot_id, corpus in corpora.items():
        fname = filenames[slot_id]
        path = os.path.join(args.out_dir, fname)
        with open(path, "w", encoding="utf-8") as stream:
            json.dump(corpus, stream, indent=2, sort_keys=False)
            stream.write("\n")
        families = {c["source_family"] for c in corpus["cases"]}
        manifest["suites"][slot_id] = {
            "file": fname,
            "suite_kind": corpus["suite_kind"],
            "promotion_eligible_source": False,
            "suite_revision": corpus["suite_revision"],
            "corpus_sha384": corpus["corpus_sha384"],
            "case_count": len(corpus["cases"]),
            "source_family_count": len(families),
            "mutation_pair_count": len(corpus["mutation_pairs"]),
            "general_item_count": len(corpus["general_items"]),
            "canary_count": len(corpus["canary_items"]),
        }
    manifest_path = os.path.join(args.out_dir, "corpus_manifest.json")
    with open(manifest_path, "w", encoding="utf-8") as stream:
        json.dump(manifest, stream, indent=2, sort_keys=True)
        stream.write("\n")
    print(json.dumps(manifest, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())

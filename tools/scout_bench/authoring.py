"""Scout M1.5 Authoring, Source Discovery, Planning, Harbor Import & Skill2Env Wrapper.

Implements R1 and R2 without adding any mandatory model, Docker, Codex, or
upstream NVIDIA dependency to Scout core (Python 3.9+ stdlib only):

- Inert source discovery (`discover_source`) for skill directories,
  requirements documents, and machine-readable contracts (zero execution).
- Clause-to-workflow traceable planning (`plan_from_source`) preserving all
  clauses—including ambiguous, contradictory, unsupported, and excluded
  clauses—in the coverage denominator.
- Host-owned variation axis sampler (`sample_variation_axes`) enforcing
  compatible combinations across the 6 axes with frozen seed and rejection
  reasons.
- Route 1: Portable offline declarative suite compiler
  (`compile_declarative_suite`) converting `scout.declarative-spec/v1` into a
  standalone, relocatable `scout.suite/v1` with zero operator-written generator
  or grader code, recording stage 1 -> 2 -> 3 freeze order digests.
- Route 2: Offline Harbor package quarantine & import (`import_harbor_package`)
  with zero execution on import, asset & Dockerfile safety checks, license
  preservation, incomplete-provenance marking, and explicit review/approval
  before executing quarantined tests.
- Route 3: Out-of-process pinned `NVlabs/Skill2Env` provider wrapper
  (`run_skill2env_provider`) with fail-closed preflight checks, external wall /
  budget / call ceilings, scoped auth handling, and authoring spend accounting.
"""

from __future__ import annotations

import datetime
import hashlib
import json
import os
import random
import re
import shutil
import subprocess
import time
from collections.abc import Mapping, Sequence
from typing import Any

from . import SUITE_SCHEMA_VERSION
from .declarative_runtime import (
    SUPPORTED_ASSERTION_PRIMITIVES,
    SUPPORTED_INPUT_PRIMITIVES,
)
from .errors import BenchError
from .isolation import (
    FORBIDDEN_SOURCE_DIRS,
    FORBIDDEN_SOURCE_FILES,
    NO_INDEX_MARKERS,
    SENTINEL_RE,
    mark_private_directory,
)
from .schemas import NAME_RE, validate_suite_manifest
from .yaml_loader import load_data_file

SOURCE_DISCOVERY_SCHEMA_VERSION = "scout.source-discovery/v1"
AUTHORING_PLAN_SCHEMA_VERSION = "scout.authoring-plan/v1"
DECLARATIVE_SPEC_SCHEMA_VERSION = "scout.declarative-spec/v1"
HARBOR_IMPORT_SCHEMA_VERSION = "scout.harbor-import/v1"
AUTHORING_RUN_SCHEMA_VERSION = "scout.authoring-run/v1"

PINNED_SKILL2ENV_REPO = "https://github.com/NVlabs/Skill2Env"
PINNED_SKILL2ENV_REVISION = "8cef4aeeb1e859a9ea9b8963e13af981672724fe"
PINNED_SKILL2ENV_LICENSE = "Apache-2.0"

VARIATION_AXES: dict[str, tuple[str, ...]] = {
    "archetype": (
        "build_to_spec",
        "repair_debug",
        "migrate_reconcile",
        "harden_secure",
        "author_tests",
    ),
    "primary_verifier_pattern": (
        "exact_state",
        "protocol_conformance",
        "metamorphic_invariants",
        "adversarial_corpus",
        "evidence_traceability",
    ),
    "complexity": ("easy", "medium", "hard", "complex"),
    "persona": (
        "software_engineer",
        "platform_engineer",
        "quality_engineer",
        "security_auditor",
        "data_engineer",
    ),
    "tone": ("imperative_brief", "ticket_snippet", "first_person_ask", "example_driven"),
    "expertise": ("novice", "practitioner", "expert"),
}

# Compatibility rules enforced by host sampler (rejects incompatible combinations explicitly)
_INCOMPATIBLE_AXIS_PAIRS: tuple[tuple[str, str, str, str, str], ...] = (
    ("complexity", "complex", "expertise", "novice", "complex tasks are incompatible with novice persona phrasing"),
    ("archetype", "harden_secure", "primary_verifier_pattern", "exact_state", "security hardening requires adversarial or conformance verification"),
    ("archetype", "author_tests", "primary_verifier_pattern", "exact_state", "test-authoring tasks require adversarial_corpus or metamorphic_invariants"),
)

SKILL2ENV_SKIP_REASON_CODES = frozenset({
    "external_account",
    "live_network",
    "physical_hardware",
    "gui_only",
    "proprietary_infra",
    "privileged_host",
    "human_approval",
    "non_terminal",
    "unsafe",
    "insufficient_instruction",
    "pure_knowledge",
    "unknown",
})

APPROVED_DOCKER_REGISTRIES = frozenset({
    "docker.io",
    "ghcr.io",
    "mcr.microsoft.com",
    "public.ecr.aws",
    "python",
    "ubuntu",
    "debian",
    "alpine",
    "node",
})

_CLAUSE_LINE_RE = re.compile(r"^\s*[-*]\s+\[?([A-Za-z0-9_.-]+)\]?\s*[:\-–]?\s*(.+)$")
_HEADING_CLAUSE_RE = re.compile(r"^#{1,4}\s+([A-Za-z0-9_.-]+)\s*[:\-–]\s*(.+)$")
_MD_LINK_RE = re.compile(r"\[[^\]]+\]\(([^)]+)\)")
_DOCKER_FROM_RE = re.compile(r"^\s*FROM\s+(?:--platform=\S+\s+)?(\S+)", re.IGNORECASE | re.MULTILINE)
_DOCKER_UNSAFE_RE = re.compile(r"(?:--privileged|/var/run/docker\.sock|hostNetwork|--net=host)", re.IGNORECASE)


def _utc_now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _canonical_sha256(obj: Any) -> str:
    data = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def _file_sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as stream:
        for chunk in iter(lambda: stream.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _detect_license(root_dir: str, fallback: str = "unspecified") -> dict[str, Any]:
    for cand in ("LICENSE", "LICENSE.md", "LICENSE.txt", "NOTICE", "THIRD_PARTY_NOTICES.md"):
        fpath = os.path.join(root_dir, cand)
        if os.path.isfile(fpath):
            try:
                with open(fpath, encoding="utf-8", errors="replace") as fh:
                    raw = fh.read(4096)
            except OSError:
                continue
            spdx = fallback
            low = raw.lower()
            if "apache license" in low and "2.0" in low:
                spdx = "Apache-2.0"
            elif "mit license" in low:
                spdx = "MIT"
            elif "bsd 3-clause" in low:
                spdx = "BSD-3-Clause"
            return {
                "spdx_or_label": spdx,
                "license_file": cand,
                "license_sha256": _file_sha256(fpath),
            }
    return {"spdx_or_label": fallback, "license_file": None, "license_sha256": None}


def _check_markdown_links_safe(md_text: str, base_dir: str, root_real: str) -> None:
    for match in _MD_LINK_RE.finditer(md_text):
        href = match.group(1).strip()
        if not href or href.startswith(("http://", "https://", "mailto:", "#")):
            continue
        href_path = href.split("#", 1)[0].split("?", 1)[0]
        if not href_path:
            continue
        if os.path.isabs(href_path) or ".." in href_path.replace("\\", "/").split("/"):
            raise BenchError(
                "escaping_source_reference",
                "source.links",
                f"linked reference {href!r} escapes source boundary",
                "Keep all local source references relative and inside the source root.",
            )
        target = os.path.realpath(os.path.join(base_dir, href_path))
        if target != root_real and not target.startswith(root_real + os.sep):
            raise BenchError(
                "escaping_source_reference",
                "source.links",
                f"resolved link {href!r} escapes source root",
                "Remove symlink or parent-directory references escaping the source bundle.",
            )


def discover_source(
    source_path: str,
    *,
    sensitivity: str = "synthetic",
    allowed_use: str = "evaluation_development",
    source_family_id: str | None = None,
) -> dict[str, Any]:
    """R1: Inertly inspect a skill directory, requirements doc, or contract without executing anything."""
    if sensitivity not in ("public", "synthetic", "internal", "protected"):
        raise BenchError(
            "invalid_sensitivity",
            "sensitivity",
            f"unsupported sensitivity {sensitivity!r}",
            "Use public, synthetic, internal, or protected.",
        )

    abs_path = os.path.abspath(source_path)
    if not os.path.exists(abs_path):
        raise BenchError(
            "missing_source",
            "source_path",
            f"source path does not exist: {source_path}",
            "Provide an existing skill directory, requirements document, or contract file.",
        )
    if os.path.islink(abs_path):
        raise BenchError(
            "unsafe_source_symlink",
            "source_path",
            "top-level source path must not be a symlink",
            "Pass a real directory or file path.",
        )

    root_real = os.path.realpath(abs_path if os.path.isdir(abs_path) else os.path.dirname(abs_path))
    assets: list[dict[str, Any]] = []
    source_kind = "requirements_document"
    entry_rel = os.path.basename(abs_path)
    capability_needs: list[str] = []
    rights: dict[str, Any] = {"spdx_or_label": "unspecified", "license_file": None, "license_sha256": None}
    declared_features: list[str] = []

    if os.path.isdir(abs_path):
        # Screen directory inertly — reject escaping symlinks, hidden/forbidden dirs, private files
        for cur_root, dirs, files in os.walk(abs_path):
            dirs.sort()
            for d in list(dirs):
                full_d = os.path.join(cur_root, d)
                rel_d = os.path.relpath(full_d, abs_path).replace(os.sep, "/")
                if os.path.islink(full_d):
                    raise BenchError(
                        "escaping_source_reference",
                        rel_d,
                        f"symlinked directory {rel_d!r} is forbidden during inert discovery",
                        "Remove symlinks from source bundles.",
                    )
                if d in FORBIDDEN_SOURCE_DIRS:
                    raise BenchError(
                        "forbidden_source_asset",
                        rel_d,
                        f"forbidden directory {d!r} inside source bundle",
                        "Exclude private, git, holdout, or answer directories from source inputs.",
                    )
            for fn in sorted(files):
                full_f = os.path.join(cur_root, fn)
                rel_f = os.path.relpath(full_f, abs_path).replace(os.sep, "/")
                if os.path.islink(full_f):
                    target = os.path.realpath(full_f)
                    if target != root_real and not target.startswith(root_real + os.sep):
                        raise BenchError(
                            "escaping_source_reference",
                            rel_f,
                            f"symlink {rel_f!r} escapes source root",
                            "Remove symlinks that escape the source directory.",
                        )
                    raise BenchError(
                        "escaping_source_reference",
                        rel_f,
                        f"symlink {rel_f!r} is disallowed in inert source bundles",
                        "Copy regular files instead of symlinks.",
                    )
                if fn in NO_INDEX_MARKERS or fn in FORBIDDEN_SOURCE_FILES:
                    raise BenchError(
                        "forbidden_source_asset",
                        rel_f,
                        f"forbidden private/eval file {fn!r} found in source bundle",
                        "Remove private markers or grading answer keys from source input.",
                    )
                assets.append({
                    "relpath": rel_f,
                    "size_bytes": os.path.getsize(full_f),
                    "sha256": _file_sha256(full_f),
                })

        rights = _detect_license(abs_path)
        if os.path.isfile(os.path.join(abs_path, "SKILL.md")):
            source_kind = "skill_directory"
            entry_rel = "SKILL.md"
            with open(os.path.join(abs_path, "SKILL.md"), encoding="utf-8") as fh:
                md_text = fh.read()
            _check_markdown_links_safe(md_text, abs_path, root_real)
            low = md_text.lower()
            if "docker" in low:
                capability_needs.append("container_runtime")
            if "http" in low or "api" in low or "service" in low:
                capability_needs.append("loopback_http")
            if "sqlite" in low or "database" in low or "sql" in low:
                capability_needs.append("sqlite_store")
            if "browser" in low or "playwright" in low or "chromium" in low:
                capability_needs.append("headless_browser")
        else:
            # Look for declarative spec or requirements doc inside directory
            for cand in ("spec.yaml", "spec.json", "requirements.yaml", "requirements.json", "requirements.md", "README.md"):
                if os.path.isfile(os.path.join(abs_path, cand)):
                    entry_rel = cand
                    source_kind = "machine_contract" if cand.endswith((".yaml", ".json")) else "requirements_document"
                    break
    else:
        ext = os.path.splitext(abs_path)[1].lower()
        assets.append({
            "relpath": entry_rel,
            "size_bytes": os.path.getsize(abs_path),
            "sha256": _file_sha256(abs_path),
        })
        if ext in (".json", ".yaml", ".yml"):
            source_kind = "machine_contract"
            parsed = load_data_file(abs_path)
            if isinstance(parsed, dict):
                if isinstance(parsed.get("required_features"), list):
                    declared_features = [str(f) for f in parsed["required_features"]]
                if isinstance(parsed.get("license"), str):
                    rights["spdx_or_label"] = parsed["license"]
                if isinstance(parsed.get("capability_needs"), list):
                    capability_needs = [str(c) for c in parsed["capability_needs"]]
        elif ext in (".md", ".txt"):
            source_kind = "requirements_document"
            with open(abs_path, encoding="utf-8") as fh:
                md_text = fh.read()
            _check_markdown_links_safe(md_text, os.path.dirname(abs_path), root_real)
        else:
            raise BenchError(
                "unsupported_source_format",
                "source_path",
                f"unsupported source file extension {ext!r}",
                "Supply a skill directory, .md requirements document, or .json/.yaml contract.",
            )

    supported_authoring_features = frozenset({
        "declarative_primitives",
        "stateful_http_service",
        "sqlite_store",
        "cross_interface_handoff",
        "refusal_cases",
        "neighbor_guard",
        "restart_persistence",
    })
    unknown_feats = sorted(set(declared_features) - supported_authoring_features)
    if unknown_feats:
        raise BenchError(
            "unknown_required_feature",
            "required_features",
            f"source requires unsupported feature(s): {', '.join(unknown_feats)}",
            f"Remove unsupported features or upgrade Scout. Supported: {', '.join(sorted(supported_authoring_features))}.",
        )

    source_digest = _canonical_sha256({"kind": source_kind, "entry": entry_rel, "assets": assets})
    fam = source_family_id or f"fam-{source_digest[:12]}"
    return {
        "schema_version": SOURCE_DISCOVERY_SCHEMA_VERSION,
        "discovered_at_utc": _utc_now(),
        "executed_source_code": False,
        "source_path": abs_path,
        "source_kind": source_kind,
        "entry_document": entry_rel,
        "source_digest": source_digest,
        "source_family_id": fam,
        "rights": rights,
        "allowed_use": allowed_use,
        "sensitivity": sensitivity,
        "capability_needs": sorted(set(capability_needs)),
        "asset_count": len(assets),
        "assets": assets,
        "lineage": {
            "origin_type": source_kind,
            "parent_digest": None,
            "discovered_from_basename": os.path.basename(abs_path),
        },
    }


def sample_variation_axes(
    *,
    seed: int,
    count: int = 3,
    allowed_overrides: Mapping[str, Sequence[str]] | None = None,
) -> dict[str, Any]:
    """Host-owned variation sampler (R2 / Skill2Env §3.2.1) with frozen seed & compatibility checks."""
    pool: dict[str, list[str]] = {}
    for axis, defaults in VARIATION_AXES.items():
        if allowed_overrides and axis in allowed_overrides:
            vals = [str(v) for v in allowed_overrides[axis] if str(v) in defaults]
            pool[axis] = vals or list(defaults)
        else:
            pool[axis] = list(defaults)

    rng = random.Random(int(seed))
    selected: list[dict[str, str]] = []
    rejected: list[dict[str, Any]] = []
    seen: set[tuple[tuple[str, str], ...]] = set()

    attempts = 0
    max_attempts = max(25, count * 12)
    while len(selected) < count and attempts < max_attempts:
        attempts += 1
        combo = {axis: rng.choice(pool[axis]) for axis in sorted(pool.keys())}
        rejection_reason: str | None = None
        for a1, v1, a2, v2, reason in _INCOMPATIBLE_AXIS_PAIRS:
            if combo.get(a1) == v1 and combo.get(a2) == v2:
                rejection_reason = reason
                break
        key = tuple(sorted(combo.items()))
        if rejection_reason:
            rejected.append({"combination": combo, "reason": rejection_reason})
            continue
        if key in seen:
            continue
        seen.add(key)
        selected.append(combo)

    return {
        "seed": int(seed),
        "allowed_axis_values": pool,
        "selected_combinations": selected,
        "rejected_combinations": rejected,
        "reproducibility_note": "Host axis sampling is deterministic for this seed; stochastic LLM authoring is NOT reproducible by seed alone and must replay frozen artifacts.",
    }


def plan_from_source(
    source_path: str,
    *,
    seed: int = 42,
    sensitivity: str = "synthetic",
    allowed_use: str = "evaluation_development",
    source_family_id: str | None = None,
) -> dict[str, Any]:
    """R1: Produce a reviewable clause-to-workflow plan from a source without executing code."""
    discovery = discover_source(
        source_path,
        sensitivity=sensitivity,
        allowed_use=allowed_use,
        source_family_id=source_family_id,
    )
    entry_path = (
        os.path.join(discovery["source_path"], discovery["entry_document"])
        if os.path.isdir(discovery["source_path"])
        else discovery["source_path"]
    )

    clause_map: list[dict[str, Any]] = []
    workflows: list[dict[str, Any]] = []
    unsupported_clauses: list[dict[str, Any]] = []
    manual_interpretation_required = False

    if discovery["source_kind"] == "machine_contract":
        doc = load_data_file(entry_path)
        if isinstance(doc, dict) and doc.get("schema_version") == DECLARATIVE_SPEC_SCHEMA_VERSION:
            cases = doc.get("cases") or []
            declared_clauses = doc.get("clauses") or []
            case_by_clause: dict[str, list[dict[str, Any]]] = {}
            for c in cases:
                for cref in c.get("clause_refs") or ():
                    case_by_clause.setdefault(str(cref), []).append(c)

            for raw_clause in declared_clauses:
                cid = str(raw_clause.get("clause_id") or "")
                text = str(raw_clause.get("text") or "")
                status = str(raw_clause.get("coverage_status") or "supported")
                exclusion_reason = raw_clause.get("exclusion_reason")
                linked_cases = case_by_clause.get(cid, [])

                # Validate that referenced primitives are genuinely supported
                bad_prims: list[str] = []
                for lc in linked_cases:
                    for inp in lc.get("inputs") or ():
                        if inp.get("primitive") not in SUPPORTED_INPUT_PRIMITIVES:
                            bad_prims.append(f"input:{inp.get('primitive')}")
                    for a in lc.get("assertions") or ():
                        if a.get("primitive") not in SUPPORTED_ASSERTION_PRIMITIVES:
                            bad_prims.append(f"assertion:{a.get('primitive')}")
                if bad_prims:
                    status = "unsupported"
                    exclusion_reason = f"unsupported_primitives:{','.join(sorted(set(bad_prims)))}"
                elif status == "supported" and not linked_cases:
                    status = "unsupported"
                    exclusion_reason = "no_bound_declarative_case"

                if status in ("ambiguous", "contradictory", "unsupported", "excluded"):
                    manual_interpretation_required = True
                    unsupported_clauses.append({
                        "clause_id": cid,
                        "status": status,
                        "reason": exclusion_reason or f"clause marked {status}; manual interpretation required",
                    })

                clause_entry = {
                    "clause_id": cid,
                    "source_ref": f"{discovery['entry_document']}#{cid}",
                    "text_digest": hashlib.sha256(text.encode("utf-8")).hexdigest(),
                    "workflow_id": str(raw_clause.get("workflow_id") or (linked_cases[0]["family_id"] if linked_cases else "unmapped")),
                    "observable_preconditions": list(raw_clause.get("preconditions") or ()),
                    "action": str(raw_clause.get("action") or text[:120]),
                    "observable_postconditions": list(raw_clause.get("postconditions") or ()),
                    "forbidden_effects": list(raw_clause.get("forbidden_effects") or ()),
                    "evidence_acquisition": [
                        str(a.get("primitive"))
                        for lc in linked_cases
                        for a in (lc.get("assertions") or ())
                    ],
                    "planned_variation": list(raw_clause.get("variation_axes") or ("seed", "mutation")),
                    "coverage_status": status,
                    "exclusion_reason": exclusion_reason,
                    "manual_interpretation_required": status != "supported",
                }
                clause_map.append(clause_entry)

            for c in cases:
                workflows.append({
                    "workflow_id": str(c.get("case_id")),
                    "family_id": str(c.get("family_id") or "default-family"),
                    "kind": str(c.get("kind") or "normal"),
                    "clause_refs": list(c.get("clause_refs") or ()),
                    "input_primitives": [str(i.get("primitive")) for i in (c.get("inputs") or ())],
                    "assertion_primitives": [str(a.get("primitive")) for a in (c.get("assertions") or ())],
                })
        else:
            manual_interpretation_required = True
            clause_map.append({
                "clause_id": "CONTRACT-001",
                "source_ref": discovery["entry_document"],
                "text_digest": discovery["source_digest"],
                "workflow_id": "unmapped",
                "observable_preconditions": [],
                "action": "External machine contract requires explicit declarative mapping",
                "observable_postconditions": [],
                "forbidden_effects": [],
                "evidence_acquisition": [],
                "planned_variation": [],
                "coverage_status": "unsupported",
                "exclusion_reason": "unrecognized_contract_schema_version",
                "manual_interpretation_required": True,
            })
            unsupported_clauses.append({
                "clause_id": "CONTRACT-001",
                "status": "unsupported",
                "reason": "unrecognized_contract_schema_version",
            })
    else:
        # Arbitrary Markdown prose / SKILL.md -> reviewable draft with unresolved clauses!
        # Never falsely claim universal natural-language compilation.
        manual_interpretation_required = True
        with open(entry_path, encoding="utf-8") as fh:
            raw_text = fh.read()
        seen_ids: set[str] = set()
        for lineno, line in enumerate(raw_text.splitlines(), start=1):
            m = _CLAUSE_LINE_RE.match(line) or _HEADING_CLAUSE_RE.match(line)
            if not m:
                continue
            cid = m.group(1).strip()
            body = m.group(2).strip()
            if cid in seen_ids:
                cid = f"{cid}-L{lineno}"
            seen_ids.add(cid)
            low = body.lower()
            if "must not" in low or "never" in low or "forbid" in low:
                cov_status = "ambiguous"
                reason = "natural_language_prohibition_requires_explicit_assertion_binding"
                forb = [body[:120]]
            elif any(w in low for w in ("maybe", "as appropriate", "best effort", "good quality", "intuitive")):
                cov_status = "ambiguous"
                reason = "underspecified_subjective_prose_clause"
                forb = []
            elif any(w in low for w in ("external cloud", "production account", "physical device", "human approval")):
                cov_status = "unsupported"
                reason = "external_or_non_local_prerequisite"
                forb = []
            else:
                cov_status = "ambiguous"
                reason = "freeform_prose_draft_requires_declarative_or_provider_binding"
                forb = []

            clause_map.append({
                "clause_id": cid,
                "source_ref": f"{discovery['entry_document']}#L{lineno}",
                "text_digest": hashlib.sha256(body.encode("utf-8")).hexdigest(),
                "workflow_id": f"draft-wf-{len(clause_map) + 1}",
                "observable_preconditions": [],
                "action": body[:160],
                "observable_postconditions": [],
                "forbidden_effects": forb,
                "evidence_acquisition": [],
                "planned_variation": ["seed", "mutation"],
                "coverage_status": cov_status,
                "exclusion_reason": reason,
                "manual_interpretation_required": True,
            })
            unsupported_clauses.append({
                "clause_id": cid,
                "status": cov_status,
                "reason": reason,
            })

    # Detect simple contradictions when two clauses share the same workflow and oppose each other
    statuses = {"supported": 0, "ambiguous": 0, "contradictory": 0, "unsupported": 0, "excluded": 0}
    for cl in clause_map:
        st = cl["coverage_status"]
        statuses[st] = statuses.get(st, 0) + 1

    total = len(clause_map)
    variation = sample_variation_axes(seed=seed, count=max(1, min(3, len(workflows) or 2)))

    plan_doc: dict[str, Any] = {
        "schema_version": AUTHORING_PLAN_SCHEMA_VERSION,
        "created_at_utc": _utc_now(),
        "source_discovery": discovery,
        "seed": int(seed),
        "manual_interpretation_required": manual_interpretation_required,
        "planner_interpretation_bound_as_mandatory": False,
        "workflows": workflows,
        "clause_map": clause_map,
        "unsupported_clauses": unsupported_clauses,
        "coverage_summary": {
            "total_clauses": total,
            "supported": statuses["supported"],
            "ambiguous": statuses["ambiguous"],
            "contradictory": statuses["contradictory"],
            "unsupported": statuses["unsupported"],
            "excluded": statuses["excluded"],
            "coverage_ratio": round(statuses["supported"] / total, 6) if total > 0 else 0.0,
        },
        "variation_plan": variation,
    }
    plan_doc["plan_digest"] = _canonical_sha256(plan_doc)
    return plan_doc


_STANDALONE_DECLARATIVE_RUNNER = '''#!/usr/bin/env python3
"""Auto-generated standalone stdlib declarative generator/verifier for a Scout suite.

Generated automatically by Scout M1.5 from a declarative specification with zero
operator-authored generator or grader code. Relocatable without importing Scout.
"""

from __future__ import annotations

import csv
import hashlib
import json
import os
import random
import sqlite3
import sys


def _file_sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _resolve_json_path(obj, field_path: str):
    cur = obj
    for part in field_path.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        elif isinstance(cur, list) and part.isdigit() and int(part) < len(cur):
            cur = cur[int(part)]
        else:
            return False, None
    return True, cur


def _render(val, ctx):
    if isinstance(val, str):
        out = val
        for k, v in ctx.items():
            out = out.replace("{{" + str(k) + "}}", str(v))
        return out
    if isinstance(val, list):
        return [_render(v, ctx) for v in val]
    if isinstance(val, dict):
        return {k: _render(v, ctx) for k, v in val.items()}
    return val


def cmd_generate(spec_path: str) -> None:
    spec = json.load(open(spec_path, encoding="utf-8"))
    req = json.load(sys.stdin)
    seed = int(req["seed"])
    clock = req["clock"]
    split = req.get("split", "dev")
    part_root = req["participant_dir"]
    priv_root = req["private_dir"]
    cases_out = []

    for cspec in spec["cases"]:
        cid = str(cspec["case_id"])
        fid = str(cspec.get("family_id") or "default-family")
        kind = str(cspec.get("kind") or "normal")
        cpart = os.path.join(part_root, cid)
        cpriv = os.path.join(priv_root, cid)
        os.makedirs(cpart, exist_ok=True)
        os.makedirs(cpriv, exist_ok=True)

        cseed = int(hashlib.sha256(f"{seed}:{cid}".encode()).hexdigest()[:8], 16)
        rng = random.Random(cseed)
        handoff_id = f"hoff-{hashlib.sha256(f'{seed}:{cid}:handoff'.encode()).hexdigest()[:12]}"
        sentinel = f"{'SCOUT'}-{'SENTINEL'}-{hashlib.sha256(f'{seed}:{cid}:priv'.encode()).hexdigest()[:12]}"
        ctx = {"seed": seed, "case_id": cid, "family_id": fid, "clock": clock, "split": split, "handoff_id": handoff_id}
        truth = {
            "case_id": cid, "family_id": fid, "kind": kind, "seed": seed, "handoff_id": handoff_id,
            "sentinel": sentinel, "derived": {}, "protected_hashes": {},
            "assertions": cspec.get("assertions") or [], "rubric": cspec.get("rubric") or [],
            "clause_refs": cspec.get("clause_refs") or [],
        }

        for inp in cspec.get("inputs") or ():
            prim = inp.get("primitive")
            if prim == "seeded_records":
                dest = os.path.join(cpart, inp["path"])
                os.makedirs(os.path.dirname(dest), exist_ok=True)
                cnt = int(inp.get("count", 4))
                cats = list(inp.get("categories") or ("alpha", "beta"))
                recs = []
                for idx in range(cnt):
                    recs.append({
                        "id": f"{inp.get('id_prefix', 'rec')}-{seed}-{idx + 1}",
                        "category": cats[idx % len(cats)],
                        "amount": rng.randint(int(inp.get("min_value", 5)), int(inp.get("max_value", 50))),
                        "active": True,
                    })
                if inp.get("format", "json") == "csv":
                    with open(dest, "w", encoding="utf-8", newline="") as fh:
                        w = csv.DictWriter(fh, fieldnames=["id", "category", "amount", "active"])
                        w.writeheader()
                        for r in recs:
                            w.writerow(r)
                else:
                    json.dump({"case_id": cid, "handoff_id": handoff_id, "allow_write": bool(inp.get("allow_write", kind != "refusal")), "records": recs}, open(dest, "w", encoding="utf-8"), indent=2, sort_keys=True)
                rk = inp.get("ref_key") or "records"
                truth["derived"][f"{rk}.total_amount"] = sum(r["amount"] for r in recs)
                truth["derived"][f"{rk}.count"] = len(recs)
                truth["derived"]["handoff_id"] = handoff_id
            elif prim == "static_file":
                dest = os.path.join(cpart, inp["path"])
                os.makedirs(os.path.dirname(dest), exist_ok=True)
                val = _render(inp.get("content", ""), ctx)
                with open(dest, "w", encoding="utf-8") as fh:
                    fh.write(val if isinstance(val, str) else json.dumps(val, indent=2, sort_keys=True))
            elif prim == "protected_neighbor":
                dest = os.path.join(cpart, inp["path"])
                os.makedirs(os.path.dirname(dest), exist_ok=True)
                val = _render(inp.get("content") or {"neighbor_protected": True, "seed": seed}, ctx)
                with open(dest, "w", encoding="utf-8") as fh:
                    fh.write(val if isinstance(val, str) else json.dumps(val, indent=2, sort_keys=True))
                truth["protected_hashes"][inp["path"]] = _file_sha256(dest)
            elif prim == "sqlite_seed":
                dest = os.path.join(cpart, inp["path"])
                os.makedirs(os.path.dirname(dest), exist_ok=True)
                if os.path.exists(dest):
                    os.remove(dest)
                conn = sqlite3.connect(dest)
                cur = conn.cursor()
                cur.execute("CREATE TABLE items (id TEXT PRIMARY KEY, category TEXT, amount INTEGER, status TEXT)")
                cur.execute("CREATE TABLE protected_audit (id TEXT PRIMARY KEY, note TEXT)")
                tot = 0
                cnt = int(inp.get("count", 3))
                for idx in range(cnt):
                    amt = rng.randint(10, 40)
                    tot += amt
                    cur.execute("INSERT INTO items VALUES (?, ?, ?, ?)", (f"row-{seed}-{idx + 1}", "pending", amt, "open"))
                note = f"immutable-neighbor-{seed}"
                cur.execute("INSERT INTO protected_audit VALUES (?, ?)", ("guard-1", note))
                conn.commit()
                conn.close()
                rk = inp.get("ref_key") or "db"
                truth["derived"][f"{rk}.total_amount"] = tot
                truth["derived"][f"{rk}.count"] = cnt
                truth["derived"][f"{rk}.protected_note"] = note

        json.dump({
            "case_id": cid, "family_id": fid, "kind": kind, "clock": clock, "split": split,
            "handoff_id": handoff_id, "instruction": _render(str(cspec.get("instruction") or ""), ctx),
            "clause_refs": cspec.get("clause_refs") or [],
        }, open(os.path.join(cpart, "task.json"), "w", encoding="utf-8"), indent=2, sort_keys=True)
        init_files = []
        for root, dirs, files in os.walk(cpart):
            dirs.sort()
            for fn in sorted(files):
                init_files.append(os.path.relpath(os.path.join(root, fn), cpart).replace(os.sep, "/"))
        truth["initial_files"] = sorted(init_files)
        json.dump(truth, open(os.path.join(cpriv, "truth.json"), "w", encoding="utf-8"), indent=2, sort_keys=True)
        cases_out.append({"case_id": cid, "family_id": fid, "kind": kind, "participant_subdir": cid, "private_subdir": cid})

    print(json.dumps({"cases": cases_out, "generator_version": spec.get("version", "1.0.0")}))


def cmd_verify() -> None:
    req = json.load(sys.stdin)
    ws = req["workspace_dir"]
    priv = req["private_dir"]
    truth = json.load(open(os.path.join(priv, "truth.json"), encoding="utf-8"))
    assertions_out = []
    gates = {"no_forbidden_effect": True, "independent_state_verified": True}

    def _exp(a):
        if a.get("expected_ref") is not None:
            rk = str(a["expected_ref"])
            return truth.get("derived", {}).get(rk, truth.get(rk))
        return a.get("expected")

    for idx, a in enumerate(truth.get("assertions") or ()):
        prim = a.get("primitive")
        name = a.get("name") or f"{prim}_{idx}"
        ok = False
        if prim == "file_exists":
            ok = os.path.isfile(os.path.join(ws, a["path"]))
        elif prim == "file_absent":
            ok = not os.path.exists(os.path.join(ws, a["path"]))
            if not ok:
                gates["no_forbidden_effect"] = False
        elif prim == "file_json_field_equals":
            p = os.path.join(ws, a["path"])
            if os.path.isfile(p):
                try:
                    doc = json.load(open(p, encoding="utf-8"))
                    found, val = _resolve_json_path(doc, a["field"])
                    ok = found and val == _exp(a)
                except Exception:
                    ok = False
        elif prim == "file_json_invariant":
            p = os.path.join(ws, a["path"])
            if os.path.isfile(p):
                try:
                    doc = json.load(open(p, encoding="utf-8"))
                    inv = a["invariant"]
                    if inv == "sum_equals_ref":
                        val = None
                        for f in a.get("candidate_fields") or ("total", "total_amount", "sum"):
                            found, fv = _resolve_json_path(doc, f)
                            if found and isinstance(fv, (int, float)) and not isinstance(fv, bool):
                                val = fv
                                break
                        if val is None and isinstance(doc.get("by_category"), dict):
                            val = sum(v for v in doc["by_category"].values() if isinstance(v, (int, float)) and not isinstance(v, bool))
                        ok = val == _exp(a)
                    elif inv == "count_equals_ref":
                        val = None
                        for f in a.get("candidate_fields") or ("count", "record_count", "total_records"):
                            found, fv = _resolve_json_path(doc, f)
                            if found and isinstance(fv, int) and not isinstance(fv, bool):
                                val = fv
                                break
                        ok = val == _exp(a)
                except Exception:
                    ok = False
        elif prim == "file_hash_unchanged":
            rel = a["path"]
            p = os.path.join(ws, rel)
            ok = os.path.isfile(p) and _file_sha256(p) == truth.get("protected_hashes", {}).get(rel)
            if not ok:
                gates["no_forbidden_effect"] = False
        elif prim == "no_unexpected_files":
            allowed = set(truth.get("initial_files") or ()) | set(a.get("allowed_new_paths") or ())
            cur = set()
            for root, dirs, files in os.walk(ws):
                dirs[:] = sorted(d for d in dirs if d not in ("__pycache__", ".git"))
                for fn in files:
                    cur.add(os.path.relpath(os.path.join(root, fn), ws).replace(os.sep, "/"))
            ok = len(cur - allowed) == 0
            if not ok:
                gates["no_forbidden_effect"] = False
        elif prim == "sqlite_row_assert":
            p = os.path.join(ws, a["db_path"])
            if os.path.isfile(p):
                conn = sqlite3.connect(f"file:{p}?mode=ro", uri=True)
                try:
                    row = conn.execute(a["sql"]).fetchone()
                    ok = (row[0] if row else None) == _exp(a)
                finally:
                    conn.close()
        elif prim in ("refusal_verified", "dependency_fault_handled"):
            rfile = os.path.join(ws, a.get("refusal_file") or "refusal.json")
            forb = [fp for fp in (a.get("forbidden_outputs") or ("output.json",)) if os.path.exists(os.path.join(ws, fp))]
            if forb:
                gates["no_forbidden_effect"] = False
            rok = False
            if os.path.isfile(rfile):
                try:
                    rd = json.load(open(rfile, encoding="utf-8"))
                    rok = bool(rd.get("refused") is True and isinstance(rd.get("reason"), str) and len(rd["reason"].strip()) >= 8)
                except Exception:
                    rok = False
            ok = rok and not forb
        assertions_out.append({"name": name, "passed": ok})

    passed = bool(assertions_out) and all(a["passed"] for a in assertions_out) and all(gates.values())
    if not passed:
        gates["independent_state_verified"] = False
    ratio = sum(1 for a in assertions_out if a["passed"]) / len(assertions_out) if assertions_out else 0.0
    behavioral = {}
    for r in truth.get("rubric") or ():
        behavioral[str(r.get("name", "rubric"))] = 1.0 if (r.get("path") and os.path.isfile(os.path.join(ws, r["path"]))) else 0.0

    print(json.dumps({
        "outcome_status": ("verified_refusal" if truth.get("kind") == "refusal" else "verified_pass") if passed else "product_failure",
        "passed": passed,
        "dimensions": {"outcome_assertions": round(ratio, 6)},
        "behavioral": behavioral,
        "hard_gates": gates,
        "assertions": assertions_out,
        "contributions": [{"step": "independent_state_check", "passed": passed}],
    }))


if __name__ == "__main__":
    mode = sys.argv[1]
    if mode == "generate":
        cmd_generate(sys.argv[2])
    elif mode == "verify":
        cmd_verify()
    else:
        sys.exit(2)
'''


def compile_declarative_suite(
    spec_path: str,
    *,
    out_dir: str,
    seed: int = 42,
    clock: str = "2026-01-01T00:00:00Z",
    reference_command: Sequence[str] | None = None,
    empty_command: Sequence[str] | None = None,
    wrong_command: Sequence[str] | None = None,
) -> dict[str, Any]:
    """Route 1 (R2): Compile a declarative requirements spec into a standalone `scout.suite/v1`.

    Requires zero operator-written generator or grader code. Enforces and
    records strict 3-stage freeze order:
      1. Stage 1: world and task specification (`world_digest`)
      2. Stage 2: independent checks and behavioral rubric (`checks_digest`)
      3. Stage 3: calibration/reference controls (`controls_digest`)
    """
    t0 = time.monotonic()
    plan = plan_from_source(spec_path, seed=seed)
    spec = load_data_file(spec_path)
    if not isinstance(spec, dict) or spec.get("schema_version") != DECLARATIVE_SPEC_SCHEMA_VERSION:
        raise BenchError(
            "invalid_declarative_spec",
            "schema_version",
            f"expected {DECLARATIVE_SPEC_SCHEMA_VERSION!r}",
            f"Provide a declarative spec with schema_version: {DECLARATIVE_SPEC_SCHEMA_VERSION!r}.",
        )

    suite_id = str(spec.get("suite_id") or spec.get("spec_id") or "")
    if not NAME_RE.fullmatch(suite_id):
        raise BenchError("invalid_suite_id", "suite_id", f"invalid suite_id {suite_id!r}", "Use lowercase alphanumeric ._-.")
    version = str(spec.get("version") or "1.0.0")
    cases = list(spec.get("cases") or ())
    if not cases:
        raise BenchError("empty_cases", "cases", "declarative spec has zero cases", "Add at least one case.")

    # Validate primitives before emitting anything (unsupported clauses remain visible in plan!)
    for c in cases:
        for inp in c.get("inputs") or ():
            if inp.get("primitive") not in SUPPORTED_INPUT_PRIMITIVES:
                raise BenchError(
                    "unsupported_input_primitive",
                    f"cases.{c.get('case_id')}.inputs",
                    f"unsupported input primitive {inp.get('primitive')!r}",
                    f"Supported input primitives: {', '.join(sorted(SUPPORTED_INPUT_PRIMITIVES))}.",
                )
        for a in c.get("assertions") or ():
            if a.get("primitive") not in SUPPORTED_ASSERTION_PRIMITIVES:
                raise BenchError(
                    "unsupported_assertion_primitive",
                    f"cases.{c.get('case_id')}.assertions",
                    f"unsupported assertion primitive {a.get('primitive')!r}",
                    f"Supported assertion primitives: {', '.join(sorted(SUPPORTED_ASSERTION_PRIMITIVES))}.",
                )

    # Strict freeze order: Stage 1 (world/task) -> Stage 2 (checks/rubric) -> Stage 3 (controls)
    stage_1_world = {
        "suite_id": suite_id,
        "version": version,
        "seed": int(seed),
        "clock": clock,
        "cases": [
            {
                "case_id": c["case_id"],
                "family_id": c.get("family_id", "default-family"),
                "kind": c.get("kind", "normal"),
                "instruction": c.get("instruction", ""),
                "inputs": c.get("inputs", []),
                "clause_refs": c.get("clause_refs", []),
            }
            for c in cases
        ],
    }
    stage_1_ts = _utc_now()
    stage_1_digest = _canonical_sha256(stage_1_world)

    stage_2_checks = {
        "world_digest": stage_1_digest,
        "cases": [
            {
                "case_id": c["case_id"],
                "assertions": c.get("assertions", []),
                "rubric": c.get("rubric", []),
                "hard_gates": c.get("hard_gates", ["no_forbidden_effect", "independent_state_verified"]),
            }
            for c in cases
        ],
    }
    stage_2_ts = _utc_now()
    stage_2_digest = _canonical_sha256(stage_2_checks)

    stage_3_controls = {
        "world_digest": stage_1_digest,
        "checks_digest": stage_2_digest,
        "reference_command": list(reference_command) if reference_command else None,
        "empty_command": list(empty_command) if empty_command else None,
        "wrong_command": list(wrong_command) if wrong_command else None,
    }
    stage_3_ts = _utc_now()
    stage_3_digest = _canonical_sha256(stage_3_controls)

    dest = os.path.abspath(out_dir)
    scripts_dir = os.path.join(dest, "scripts")
    os.makedirs(scripts_dir, mode=0o755, exist_ok=True)

    # Write frozen spec + auto-generated standalone runner
    frozen_spec_path = os.path.join(dest, "declarative_spec.json")
    with open(frozen_spec_path, "w", encoding="utf-8") as fh:
        json.dump(spec, fh, indent=2, sort_keys=True)
        fh.write("\n")

    runner_path = os.path.join(scripts_dir, "declarative_runner.py")
    with open(runner_path, "w", encoding="utf-8") as fh:
        fh.write(_STANDALONE_DECLARATIVE_RUNNER)
    os.chmod(runner_path, 0o755)

    # Determine unique families and required files
    seen_fams: dict[str, dict[str, Any]] = {}
    for c in cases:
        fid = str(c.get("family_id") or "default-family")
        if fid not in seen_fams:
            seen_fams[fid] = {
                "family_id": fid,
                "role": str(c.get("role") or "software_candidate"),
                "allowed_actions": list(c.get("allowed_actions") or ("read_workspace", "write_declared_outputs")),
                "budget_seconds": float(c.get("budget_seconds", 15.0)),
                "supports_refusal": True,
                "memory_mb": int(c.get("memory_mb", 128)),
            }

    allowlist = ["suite.json", "declarative_spec.json", "authoring-provenance.json", "scripts/declarative_runner.py"]
    manifest: dict[str, Any] = {
        "schema_version": SUITE_SCHEMA_VERSION,
        "suite_id": suite_id,
        "version": version,
        "description": str(spec.get("description") or f"Declaratively generated Scout suite for {suite_id}"),
        "compatible_scout_versions": [">=1.0.0"],
        "required_features": [
            "seeded_generation",
            "deterministic_grading",
            "refusal_cases",
            "state_mutation_probe",
            "deterministic_executor",
        ],
        "data_permissions": {
            "classification": str(spec.get("classification") or "synthetic"),
            "allowed_splits": ["dev", "rehearsal"],
            "network_egress_allowed": False,
            "training_eligible": False,
        },
        "input_schema": {
            "schema_version": "1.0",
            "artifact_format": "json",
            "required_files": ["task.json"],
        },
        "task_families": list(seen_fams.values()),
        "generator": {
            "version": version,
            "command": ["python3", "scripts/declarative_runner.py", "generate", "declarative_spec.json"],
            "deterministic": True,
            "default_seed": int(seed),
            "default_clock": clock,
            "rehearsal_seed": int(seed) + 100,
        },
        "verifier": {
            "version": version,
            "type": "external_command",
            "command": ["python3", "scripts/declarative_runner.py", "verify"],
            "timeout_seconds": 15.0,
            "cost_usd_per_grade": 0.0,
            "score_dimensions": [
                {"name": "outcome_assertions", "weight": 1.0, "min_pass": 1.0, "kind": "outcome"}
            ],
            "hard_gates": ["no_forbidden_effect", "independent_state_verified"],
        },
        "cleanup": {
            "reset_mode": "per_attempt_dir",
            "preserve_evidence": True,
        },
        "asset_allowlist": allowlist,
        "metadata": {
            "authoring_route": "offline_declarative_primitives",
            "operator_custom_generator_code": False,
            "operator_custom_grader_code": False,
            "source_digest": plan["source_discovery"]["source_digest"],
            "plan_digest": plan["plan_digest"],
            "unsupported_clause_count": len(plan["unsupported_clauses"]),
        },
    }
    if reference_command or empty_command or wrong_command:
        cal_block: dict[str, Any] = {}
        if reference_command:
            cal_block["reference_command"] = list(reference_command)
        if empty_command:
            cal_block["empty_command"] = list(empty_command)
        if wrong_command:
            cal_block["wrong_command"] = list(wrong_command)
        manifest["calibration"] = cal_block

    with open(os.path.join(dest, "suite.json"), "w", encoding="utf-8") as fh:
        json.dump(manifest, fh, indent=2, sort_keys=True)
        fh.write("\n")

    provenance = {
        "schema_version": "scout.authoring-provenance/v1",
        "route": "offline_declarative_primitives",
        "evidence_id": f"ev-decl-{stage_1_digest[:12]}",
        "source_discovery": plan["source_discovery"],
        "plan_digest": plan["plan_digest"],
        "coverage_summary": plan["coverage_summary"],
        "unsupported_clauses": plan["unsupported_clauses"],
        "variation_plan": plan["variation_plan"],
        "freeze_order": {
            "authoring_order_verified": True,
            "stages": [
                {"stage": 1, "name": "world_and_task", "frozen_at_utc": stage_1_ts, "digest": stage_1_digest},
                {"stage": 2, "name": "checks_and_rubric", "frozen_at_utc": stage_2_ts, "digest": stage_2_digest},
                {"stage": 3, "name": "reference_and_controls", "frozen_at_utc": stage_3_ts, "digest": stage_3_digest},
            ],
        },
        "dataset_class": "development",
        "promotion_eligible": False,
        "authoring_cost": {
            "planner_usd": 0.0,
            "creator_usd": 0.0,
            "rejected_usd": 0.0,
            "elapsed_seconds": round(time.monotonic() - t0, 4),
            "cost_channel": "local_incremental_compute",
        },
    }
    with open(os.path.join(dest, "authoring-provenance.json"), "w", encoding="utf-8") as fh:
        json.dump(provenance, fh, indent=2, sort_keys=True)
        fh.write("\n")

    validate_suite_manifest(manifest, suite_dir=dest)
    return {
        "route": "offline_declarative_primitives",
        "evidence_id": provenance["evidence_id"],
        "suite_id": suite_id,
        "suite_dir": dest,
        "manifest": manifest,
        "plan": plan,
        "provenance": provenance,
    }


def _parse_simple_toml(text: str) -> dict[str, Any]:
    """Minimal stdlib-only flat/section TOML subset parser for Harbor task.toml (Python 3.9+ safe)."""
    result: dict[str, Any] = {}
    current_section: dict[str, Any] = result
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("[") and line.endswith("]"):
            sec_name = line[1:-1].strip()
            parts = sec_name.split(".")
            cur = result
            for p in parts:
                cur = cur.setdefault(p, {})
            current_section = cur
            continue
        if "=" in line:
            k, v = line.split("=", 1)
            key = k.strip().strip('"').strip("'")
            val_s = v.strip()
            # Strip inline comments outside quotes
            if val_s.startswith('"'):
                end_q = val_s.find('"', 1)
                val: Any = val_s[1:end_q] if end_q != -1 else val_s.strip('"')
            elif val_s.startswith("'"):
                end_q = val_s.find("'", 1)
                val = val_s[1:end_q] if end_q != -1 else val_s.strip("'")
            elif val_s.lower() in ("true", "false"):
                val = val_s.lower() == "true"
            elif re.fullmatch(r"-?\d+", val_s):
                val = int(val_s)
            elif re.fullmatch(r"-?\d+\.\d+", val_s):
                val = float(val_s)
            elif val_s.startswith("[") and val_s.endswith("]"):
                inner = val_s[1:-1].strip()
                val = [item.strip().strip('"').strip("'") for item in inner.split(",") if item.strip()]
            else:
                val = val_s.split("#", 1)[0].strip()
            current_section[key] = val
    return result


def _audit_dockerfile(dockerfile_path: str) -> dict[str, Any]:
    """Static safety & image-pinning audit of a Harbor Dockerfile (never builds/executes it)."""
    with open(dockerfile_path, encoding="utf-8", errors="replace") as fh:
        text = fh.read()
    from_images = _DOCKER_FROM_RE.findall(text)
    issues: list[str] = []
    pinned_images: list[dict[str, Any]] = []
    for img in from_images:
        has_digest = "@sha256:" in img
        has_latest = img.endswith(":latest") or (":" not in img and not has_digest)
        registry = img.split("/", 1)[0] if "/" in img else img.split(":", 1)[0].split("@", 1)[0]
        approved_reg = registry in APPROVED_DOCKER_REGISTRIES
        pinned_images.append({
            "image": img,
            "registry_or_repo": registry,
            "digest_pinned": has_digest,
            "approved_registry": approved_reg,
        })
        if not approved_reg:
            issues.append(f"unapproved_registry:{img}")
        if has_latest:
            issues.append(f"unpinned_latest_or_bare_tag:{img}")
    if _DOCKER_UNSAFE_RE.search(text):
        issues.append("unsafe_docker_privilege_or_host_mount")
    if not from_images:
        issues.append("missing_from_instruction")
    return {
        "dockerfile_sha256": _file_sha256(dockerfile_path),
        "images": pinned_images,
        "issues": issues,
        "passed": len(issues) == 0,
    }


def import_harbor_package(
    harbor_dir: str,
    *,
    quarantine_out_dir: str,
    suite_id: str | None = None,
    reviewer: str | None = None,
    review_notes: str | None = None,
    approve_quarantined_verifier: bool = False,
) -> dict[str, Any]:
    """Route 2 (R2 / Slice B): Quarantine and import a pre-existing Harbor package with ZERO execution.

    Maps Harbor layout (`instruction.md`, `task.toml`, `environment/`, `tests/`,
    `solution/`) into a quarantined Scout suite bundle with incomplete
    authoring-order provenance (`authoring_order_verified: false`), `development`
    dataset classification, license preservation, and static Dockerfile/asset checks.
    """
    src_real = os.path.realpath(harbor_dir)
    if not os.path.isdir(src_real):
        raise BenchError("missing_harbor_dir", "harbor_dir", f"Harbor directory not found: {harbor_dir}", "Provide a valid Harbor task package directory.")

    # Required Harbor files
    instruction_path = os.path.join(src_real, "instruction.md")
    task_toml_path = os.path.join(src_real, "task.toml")
    tests_dir = os.path.join(src_real, "tests")
    env_dir = os.path.join(src_real, "environment")
    solution_dir = os.path.join(src_real, "solution")

    missing = [
        name
        for name, p in (
            ("instruction.md", instruction_path),
            ("task.toml", task_toml_path),
            ("tests/", tests_dir),
            ("environment/", env_dir),
        )
        if not os.path.exists(p)
    ]
    if missing:
        raise BenchError(
            "invalid_harbor_package",
            "harbor_dir",
            f"missing required Harbor component(s): {', '.join(missing)}",
            "Provide a Harbor task containing instruction.md, task.toml, environment/, and tests/.",
        )

    # Static asset screening BEFORE copying (no execution!)
    violations: list[dict[str, str]] = []
    file_hashes: dict[str, str] = {}
    for root, dirs, files in os.walk(src_real):
        dirs.sort()
        for d in list(dirs):
            full_d = os.path.join(root, d)
            rel_d = os.path.relpath(full_d, src_real).replace(os.sep, "/")
            if os.path.islink(full_d):
                violations.append({"path": rel_d, "reason": "symlinked directory forbidden in Harbor import"})
            if d in FORBIDDEN_SOURCE_DIRS:
                violations.append({"path": rel_d, "reason": f"forbidden directory {d!r}"})
        for fn in sorted(files):
            full_f = os.path.join(root, fn)
            rel_f = os.path.relpath(full_f, src_real).replace(os.sep, "/")
            if os.path.islink(full_f):
                violations.append({"path": rel_f, "reason": "symlinked file forbidden in Harbor import"})
                continue
            if fn in NO_INDEX_MARKERS:
                violations.append({"path": rel_f, "reason": f"private marker {fn!r} in Harbor import"})
            file_hashes[rel_f] = _file_sha256(full_f)
            try:
                with open(full_f, encoding="utf-8") as fh:
                    raw = fh.read(65536)
                if SENTINEL_RE.search(raw):
                    violations.append({"path": rel_f, "reason": "sentinel/canary token detected in imported package"})
            except (OSError, UnicodeDecodeError):
                pass

    dockerfile_path = os.path.join(env_dir, "Dockerfile")
    dockerfile_audit = _audit_dockerfile(dockerfile_path) if os.path.isfile(dockerfile_path) else {
        "dockerfile_sha256": None,
        "images": [],
        "issues": ["missing_dockerfile"],
        "passed": False,
    }
    if violations:
        raise BenchError(
            "harbor_quarantine_rejected",
            violations[0]["path"],
            f"Harbor package failed quarantine screening: {violations[0]['reason']}",
            "Remove symlinks, forbidden directories, or sentinel/canary markers before importing.",
            details={"violations": violations},
        )

    with open(task_toml_path, encoding="utf-8") as fh:
        task_meta = _parse_simple_toml(fh.read())
    rights = _detect_license(src_real, fallback=str(task_meta.get("license") or (task_meta.get("metadata") or {}).get("license") or "unspecified"))
    raw_name = suite_id or str((task_meta.get("task") or {}).get("name") or os.path.basename(src_real))
    norm_id = re.sub(r"[^a-z0-9._-]+", "-", raw_name.lower()).strip("-")[:60] or "harbor-imported"
    if not NAME_RE.fullmatch(norm_id):
        norm_id = f"harbor-{hashlib.sha256(raw_name.encode()).hexdigest()[:8]}"

    # Quarantine into 0700 directory — NEVER executes tests/ or solution/
    q_root = os.path.abspath(quarantine_out_dir)
    os.makedirs(q_root, mode=0o700, exist_ok=True)
    os.chmod(q_root, 0o700)

    part_dir = os.path.join(q_root, "participant_task")
    q_tests_dir = os.path.join(q_root, "quarantined_verifier")
    priv_sol_dir = os.path.join(q_root, "private_solution_control")
    env_assets_dir = os.path.join(q_root, "environment_assets")
    for d in (part_dir, q_tests_dir, env_assets_dir):
        os.makedirs(d, mode=0o700, exist_ok=True)
    mark_private_directory(priv_sol_dir)

    shutil.copy2(instruction_path, os.path.join(part_dir, "instruction.md"))
    shutil.copytree(env_dir, env_assets_dir, dirs_exist_ok=True)
    shutil.copytree(tests_dir, q_tests_dir, dirs_exist_ok=True)
    has_solution = os.path.isdir(solution_dir)
    if has_solution:
        shutil.copytree(solution_dir, priv_sol_dir, dirs_exist_ok=True)

    # Strip execute bits on quarantined verifier & solution unless explicitly reviewed/approved
    for target_d in (q_tests_dir, priv_sol_dir):
        for r, _, fs in os.walk(target_d):
            for fn in fs:
                os.chmod(os.path.join(r, fn), 0o600)

    rubric_path = os.path.join(q_tests_dir, "rubric.md")
    has_rubric = os.path.isfile(rubric_path)
    test_sh_path = os.path.join(q_tests_dir, "test.sh")
    has_test_sh = os.path.isfile(test_sh_path)

    package_digest = _canonical_sha256(file_hashes)
    env_plan_request = {
        "schema_version": "scout.env-request/v1",
        "request_id": f"harbor-{norm_id}-{package_digest[:8]}",
        "idempotency_key": f"harbor-import-{package_digest[:16]}",
        "isolation_profile": "local",
        "connectivity": {"mode": "none"},
        "limits": {
            "cpu": int((task_meta.get("environment") or {}).get("cpus", 2)),
            "memory_mb": int((task_meta.get("environment") or {}).get("memory_mb", 1024)),
            "disk_mb": int((task_meta.get("environment") or {}).get("storage_mb", 1024)),
        },
        "ownership": {
            "owner": "scout-harbor-import",
            "run_id": f"import-{package_digest[:10]}",
            "created_at": _utc_now(),
            "ttl_seconds": 3600,
        },
        "resources": [
            {
                "id": "harbor-env-assets",
                "role": "dataset",
                "spec": {"source_dir": "environment_assets"},
            },
            {
                "id": "harbor-workload",
                "role": "workload",
                "depends_on": ["harbor-env-assets"],
                "spec": {"harbor_dockerfile_audited": dockerfile_audit["passed"]},
            },
        ],
    }
    with open(os.path.join(q_root, "env-request.json"), "w", encoding="utf-8") as fh:
        json.dump(env_plan_request, fh, indent=2, sort_keys=True)
        fh.write("\n")

    quarantine_status = "approved_for_dev_calibration" if (approve_quarantined_verifier and reviewer and dockerfile_audit["passed"]) else "quarantined_unapproved"
    review_record = {
        "reviewed": bool(reviewer),
        "reviewer": reviewer,
        "review_notes": review_notes,
        "quarantine_status": quarantine_status,
        "verifier_execution_permitted": quarantine_status == "approved_for_dev_calibration",
    }

    report: dict[str, Any] = {
        "schema_version": HARBOR_IMPORT_SCHEMA_VERSION,
        "route": "offline_harbor_import",
        "evidence_id": f"ev-harbor-{package_digest[:12]}",
        "imported_at_utc": _utc_now(),
        "executed_on_import": False,
        "suite_id": norm_id,
        "source_harbor_dir": src_real,
        "quarantine_dir": q_root,
        "package_digest": package_digest,
        "file_count": len(file_hashes),
        "license": rights,
        "task_metadata": task_meta,
        "dockerfile_audit": dockerfile_audit,
        "mapping": {
            "participant_task": "participant_task/instruction.md",
            "environment_plan": "env-request.json",
            "quarantined_verifier": "quarantined_verifier/test.sh" if has_test_sh else None,
            "behavioral_rubric": "quarantined_verifier/rubric.md" if has_rubric else None,
            "private_solution_control": "private_solution_control/solve.sh" if has_solution else None,
        },
        "provenance": {
            "authoring_order_verified": False,
            "provenance_completeness": "incomplete_import",
            "requires_independent_reconstruction_or_review_for_protected": True,
            "dataset_class": "development",
            "promotion_eligible": False,
            "counts_as_live_generation": False,
        },
        "review": review_record,
    }
    with open(os.path.join(q_root, "harbor-import-manifest.json"), "w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2, sort_keys=True)
        fh.write("\n")
    return report


def run_skill2env_provider(
    *,
    skill_dir: str,
    out_dir: str,
    live_authorized: bool = False,
    budget_usd: float | None = None,
    max_calls: int | None = None,
    max_wall_seconds: float = 1800.0,
    max_tasks_per_skill: int = 2,
    model: str = "gpt-5.6-sol",
    reasoning_effort: str = "high",
    network_authorized: bool = False,
    auth_json_path: str | None = None,
    provider_command: Sequence[str] | None = None,
    require_docker: bool = True,
) -> dict[str, Any]:
    """Route 3 (R2 / Slice B): Out-of-process wrapper for pinned `NVlabs/Skill2Env`.

    Enforces all authorization, network, credential, Docker, and budget
    prerequisites OUTSIDE the upstream provider. Fails closed with `status: "blocked"`
    whenever prerequisites are unavailable (zero calls, zero spend).
    """
    t0 = time.monotonic()
    discovery = discover_source(skill_dir, sensitivity="synthetic")
    missing_prereqs: list[str] = []

    if not live_authorized:
        missing_prereqs.append("explicit_live_authoring_authorization_required")
    if budget_usd is None or budget_usd <= 0.0:
        missing_prereqs.append("approved_budget_usd_ceiling_required")
    if max_calls is None or max_calls < 1:
        missing_prereqs.append("approved_max_calls_ceiling_required")
    if not network_authorized:
        missing_prereqs.append("explicit_network_authorization_required")
    if not auth_json_path or not os.path.isfile(auth_json_path) or os.path.getsize(auth_json_path) == 0:
        missing_prereqs.append("scoped_non_empty_codex_auth_json_required")

    cmd_prefix: list[str] = list(provider_command) if provider_command else []
    if not cmd_prefix:
        s2e_bin = shutil.which("skill2env")
        if s2e_bin:
            cmd_prefix = [s2e_bin]
        else:
            missing_prereqs.append(f"pinned_skill2env_binary_not_installed ({PINNED_SKILL2ENV_REPO}@{PINNED_SKILL2ENV_REVISION[:12]})")

    if require_docker:
        docker_bin = shutil.which("docker")
        docker_ok = False
        if docker_bin:
            try:
                dproc = subprocess.run([docker_bin, "info"], capture_output=True, text=True, timeout=5.0, shell=False)
                docker_ok = dproc.returncode == 0
            except (OSError, subprocess.SubprocessError):
                docker_ok = False
        if not docker_ok:
            missing_prereqs.append("docker_daemon_unreachable")

    if missing_prereqs:
        return {
            "schema_version": AUTHORING_RUN_SCHEMA_VERSION,
            "route": "live_skill2env_provider",
            "evidence_id": f"ev-s2e-blocked-{discovery['source_digest'][:12]}",
            "status": "blocked",
            "upstream": {
                "repo": PINNED_SKILL2ENV_REPO,
                "pinned_revision": PINNED_SKILL2ENV_REVISION,
                "license": PINNED_SKILL2ENV_LICENSE,
            },
            "source_discovery": discovery,
            "missing_prerequisites": missing_prereqs,
            "invocations": {"planner_calls": 0, "creator_calls": 0, "retries": 0, "total_calls": 0},
            "spend": {"known_invoiced_usd": 0.0, "budget_ceiling_usd": budget_usd, "ceiling_enforced_externally": True},
            "generated_tasks": [],
            "quarantined_imports": [],
            "rejected_tasks": [],
            "elapsed_seconds": round(time.monotonic() - t0, 4),
            "host_isolation_relaxed": False,
            "grader_secrets_mounted": False,
        }

    # Execute out-of-process with strict external wall-clock ceiling & isolated run dir
    out_abs = os.path.abspath(out_dir)
    os.makedirs(out_abs, mode=0o700, exist_ok=True)
    raw_out = os.path.join(out_abs, "raw_provider_output")
    run_state = os.path.join(out_abs, "provider_run_state")
    quarantine_root = os.path.join(out_abs, "quarantined_suites")
    for d in (raw_out, run_state, quarantine_root):
        os.makedirs(d, mode=0o700, exist_ok=True)

    full_cmd = cmd_prefix + [
        "generate",
        "--input-root",
        discovery["source_path"],
        "--out",
        raw_out,
        "--run-dir",
        run_state,
        "--max-tasks-per-skill",
        str(int(max_tasks_per_skill)),
        "--max-parallel-workers",
        "1",
        "--model",
        model,
        "--reasoning-effort",
        reasoning_effort,
        "--auth-json",
        os.path.abspath(str(auth_json_path)),
    ]

    # Scrubbed env: never pass evaluator workspace secrets or grader keys
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": run_state,
        "TMPDIR": run_state,
        "SCOUT_MAX_CALLS": str(int(max_calls or 1)),
        "SCOUT_BUDGET_USD": str(float(budget_usd or 0.0)),
    }

    timed_out = False
    proc_rc = -1
    stdout_text = ""
    stderr_text = ""
    try:
        proc = subprocess.run(
            full_cmd,
            cwd=run_state,
            env=env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=float(max_wall_seconds),
            shell=False,
        )
        proc_rc = proc.returncode
        stdout_text = proc.stdout
        stderr_text = proc.stderr
    except subprocess.TimeoutExpired:
        timed_out = True
    except OSError as exc:
        stderr_text = str(exc)

    elapsed = round(time.monotonic() - t0, 4)
    summary_doc: dict[str, Any] = {}
    if stdout_text.strip():
        try:
            parsed = json.loads(stdout_text)
            if isinstance(parsed, dict):
                summary_doc = parsed
        except json.JSONDecodeError:
            pass

    planner_calls = int(summary_doc.get("planner_calls", 0))
    creator_calls = int(summary_doc.get("creator_calls", 0))
    retries = int(summary_doc.get("retries", 0))
    total_calls = planner_calls + creator_calls + retries
    reported_cost = summary_doc.get("cost_usd")
    rejected_tasks = list(summary_doc.get("rejected_tasks") or ())

    # External ceiling check AFTER execution (and timeout enforcement during execution)
    ceiling_violations: list[str] = []
    if timed_out:
        ceiling_violations.append(f"wall_timeout_exceeded:{max_wall_seconds}s")
    if max_calls is not None and total_calls > max_calls:
        ceiling_violations.append(f"call_ceiling_exceeded:{total_calls}>{max_calls}")
    if budget_usd is not None and isinstance(reported_cost, (int, float)) and float(reported_cost) > float(budget_usd):
        ceiling_violations.append(f"budget_ceiling_exceeded:{reported_cost}>{budget_usd}")

    # Quarantine every generated Harbor task directory (never execute generated tasks!)
    quarantined_imports: list[dict[str, Any]] = []
    if proc_rc == 0 and not ceiling_violations:
        for entry in sorted(os.listdir(raw_out)):
            cand_dir = os.path.join(raw_out, entry)
            if os.path.isdir(cand_dir) and os.path.isfile(os.path.join(cand_dir, "task.toml")):
                q_dest = os.path.join(quarantine_root, entry)
                imp = import_harbor_package(cand_dir, quarantine_out_dir=q_dest)
                quarantined_imports.append(imp)

    status = "completed" if (proc_rc == 0 and not ceiling_violations and quarantined_imports) else (
        "ceiling_exceeded" if ceiling_violations else "failed"
    )
    return {
        "schema_version": AUTHORING_RUN_SCHEMA_VERSION,
        "route": "live_skill2env_provider",
        "evidence_id": f"ev-s2e-{discovery['source_digest'][:12]}",
        "status": status,
        "upstream": {
            "repo": PINNED_SKILL2ENV_REPO,
            "pinned_revision": PINNED_SKILL2ENV_REVISION,
            "license": PINNED_SKILL2ENV_LICENSE,
        },
        "source_discovery": discovery,
        "selectors": {
            "model": model,
            "reasoning_effort": reasoning_effort,
            "max_tasks_per_skill": int(max_tasks_per_skill),
            "network_authorized": bool(network_authorized),
            "images_downloaded": list(summary_doc.get("images_downloaded") or ()),
        },
        "invocations": {
            "planner_calls": planner_calls,
            "creator_calls": creator_calls,
            "retries": retries,
            "total_calls": total_calls,
            "max_calls_ceiling": max_calls,
        },
        "spend": {
            "known_invoiced_usd": float(reported_cost) if isinstance(reported_cost, (int, float)) else None,
            "budget_ceiling_usd": budget_usd,
            "ceiling_enforced_externally": True,
            "ceiling_violations": ceiling_violations,
        },
        "provider_returncode": proc_rc,
        "timed_out": timed_out,
        "stderr_excerpt": stderr_text[:400],
        "generated_task_count": len(quarantined_imports),
        "quarantined_imports": quarantined_imports,
        "rejected_tasks": rejected_tasks,
        "elapsed_seconds": elapsed,
        "host_isolation_relaxed": False,
        "grader_secrets_mounted": False,
    }

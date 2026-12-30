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
import signal
import subprocess
import time
from collections.abc import Mapping, Sequence
from typing import Any

from . import EXPERIMENT_SCHEMA_VERSION, SUITE_SCHEMA_VERSION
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
from .schemas import NAME_RE, validate_experiment_config, validate_suite_manifest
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

    Uses the single canonical `declarative_runtime.py` packaged directly into the
    relocatable suite with default executable calibration controls and a
    self-contained `comparison.json` experiment config. Requires zero
    operator-written generator or grader code and enforces strict 3-stage freeze
    order:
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

    eff_ref_cmd = list(reference_command) if reference_command else [
        "python3",
        "scripts/declarative_runtime.py",
        "control",
        "reference",
        "declarative_spec.json",
    ]
    eff_empty_cmd = list(empty_command) if empty_command else [
        "python3",
        "scripts/declarative_runtime.py",
        "control",
        "empty",
        "declarative_spec.json",
    ]
    eff_wrong_cmd = list(wrong_command) if wrong_command else [
        "python3",
        "scripts/declarative_runtime.py",
        "control",
        "wrong",
        "declarative_spec.json",
    ]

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
                "hard_gates": c.get("hard_gates", ["no_forbidden_effect", "independent_state_verified", "process_exit_contract"]),
            }
            for c in cases
        ],
    }
    stage_2_ts = _utc_now()
    stage_2_digest = _canonical_sha256(stage_2_checks)

    stage_3_controls = {
        "world_digest": stage_1_digest,
        "checks_digest": stage_2_digest,
        "reference_command": eff_ref_cmd,
        "empty_command": eff_empty_cmd,
        "wrong_command": eff_wrong_cmd,
    }
    stage_3_ts = _utc_now()
    stage_3_digest = _canonical_sha256(stage_3_controls)

    dest = os.path.abspath(out_dir)
    scripts_dir = os.path.join(dest, "scripts")
    os.makedirs(scripts_dir, mode=0o755, exist_ok=True)

    # Write frozen spec + package the ONE canonical declarative_runtime.py (stdlib-only, standalone-capable)
    frozen_spec_path = os.path.join(dest, "declarative_spec.json")
    with open(frozen_spec_path, "w", encoding="utf-8") as fh:
        json.dump(spec, fh, indent=2, sort_keys=True)
        fh.write("\n")

    canonical_runtime_src = os.path.join(os.path.dirname(os.path.abspath(__file__)), "declarative_runtime.py")
    runtime_dest = os.path.join(scripts_dir, "declarative_runtime.py")
    shutil.copy2(canonical_runtime_src, runtime_dest)
    os.chmod(runtime_dest, 0o755)
    canonical_runtime_sha256 = _file_sha256(runtime_dest)

    # Determine unique families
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

    allowlist = [
        "suite.json",
        "declarative_spec.json",
        "authoring-provenance.json",
        "comparison.json",
        "scripts/declarative_runtime.py",
    ]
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
            "command": ["python3", "scripts/declarative_runtime.py", "generate", "declarative_spec.json"],
            "deterministic": True,
            "default_seed": int(seed),
            "default_clock": clock,
            "rehearsal_seed": int(seed) + 100,
        },
        "verifier": {
            "version": version,
            "type": "external_command",
            "command": ["python3", "scripts/declarative_runtime.py", "verify"],
            "timeout_seconds": 15.0,
            "cost_usd_per_grade": 0.0,
            "score_dimensions": [
                {"name": "outcome_assertions", "weight": 1.0, "min_pass": 1.0, "kind": "outcome"}
            ],
            "hard_gates": ["no_forbidden_effect", "independent_state_verified", "process_exit_contract"],
        },
        "calibration": {
            "reference_command": eff_ref_cmd,
            "empty_command": eff_empty_cmd,
            "wrong_command": eff_wrong_cmd,
        },
        "cleanup": {
            "reset_mode": "per_attempt_dir",
            "preserve_evidence": True,
        },
        "asset_allowlist": allowlist,
        "metadata": {
            "authoring_route": "offline_declarative_primitives",
            "canonical_runtime_sha256": canonical_runtime_sha256,
            "operator_custom_generator_code": False,
            "operator_custom_grader_code": False,
            "source_digest": plan["source_discovery"]["source_digest"],
            "plan_digest": plan["plan_digest"],
            "unsupported_clause_count": len(plan["unsupported_clauses"]),
        },
    }

    with open(os.path.join(dest, "suite.json"), "w", encoding="utf-8") as fh:
        json.dump(manifest, fh, indent=2, sort_keys=True)
        fh.write("\n")

    # Emit portable comparison.json so generated suites execute out of the box and through bundle/relocate/run/report
    comparison_doc: dict[str, Any] = {
        "schema_version": EXPERIMENT_SCHEMA_VERSION,
        "experiment_id": f"{suite_id}-baseline-compare",
        "suite_path": ".",
        "profile": "local",
        "seed": int(seed),
        "clock": clock,
        "split": "dev",
        "repeats": 1,
        "rehearse_before_run": True,
        "calibrate_before_run": True,
        "baseline_arm": "reference_control",
        "arms": [
            {
                "name": "reference_control",
                "executor": {
                    "kind": "deterministic",
                    "command": eff_ref_cmd,
                    "timeout_seconds": 15.0,
                },
            },
            {
                "name": "wrong_control",
                "rehearsal_command": eff_ref_cmd,
                "executor": {
                    "kind": "deterministic",
                    "command": eff_wrong_cmd,
                    "timeout_seconds": 15.0,
                },
            },
        ],
    }
    validate_experiment_config(comparison_doc)
    comparison_path = os.path.join(dest, "comparison.json")
    with open(comparison_path, "w", encoding="utf-8") as fh:
        json.dump(comparison_doc, fh, indent=2, sort_keys=True)
        fh.write("\n")

    provenance = {
        "schema_version": "scout.authoring-provenance/v1",
        "route": "offline_declarative_primitives",
        "evidence_id": f"ev-decl-{stage_1_digest[:12]}",
        "canonical_runtime_sha256": canonical_runtime_sha256,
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
        "comparison_path": comparison_path,
        "canonical_runtime_sha256": canonical_runtime_sha256,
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


_MODEL_BOUNDARY_GUARD_SHIM = '''#!/usr/bin/env python3
"""Scout pre-dispatch invocation-boundary guard shim for direct CLI model calls."""

import fcntl
import json
import os
import sys

res_path = os.environ["SCOUT_AUTHORING_RESERVATION_PATH"]
real_bin = os.environ["SCOUT_GUARDED_REAL_BIN"]
lock_path = res_path + ".lock"

with open(lock_path, "a+", encoding="utf-8") as lock_fh:
    fcntl.flock(lock_fh.fileno(), fcntl.LOCK_EX)
    try:
        with open(res_path, encoding="utf-8") as fh:
            state = json.load(fh)
        max_calls = int(state["max_calls"])
        used = int(state.get("boundary_dispatches", 0)) + int(state.get("uncertain_dispatches", 0))
        if used >= max_calls:
            state["boundary_blocked"] = int(state.get("boundary_blocked", 0)) + 1
            state["status"] = "ceiling_exceeded"
            tmp = f"{res_path}.tmp.{os.getpid()}"
            with open(tmp, "w", encoding="utf-8") as out:
                json.dump(state, out, indent=2, sort_keys=True)
                out.flush()
                os.fsync(out.fileno())
            os.replace(tmp, res_path)
            sys.stderr.write(f"SCOUT_CALL_CEILING_EXCEEDED: committed={used} >= max_calls={max_calls}\\n")
            sys.exit(97)
        state["boundary_dispatches"] = int(state.get("boundary_dispatches", 0)) + 1
        tmp = f"{res_path}.tmp.{os.getpid()}"
        with open(tmp, "w", encoding="utf-8") as out:
            json.dump(state, out, indent=2, sort_keys=True)
            out.flush()
            os.fsync(out.fileno())
        os.replace(tmp, res_path)
    finally:
        fcntl.flock(lock_fh.fileno(), fcntl.LOCK_UN)

os.execv(real_bin, [real_bin] + sys.argv[1:])
'''

_DOCKER_BOUNDARY_GUARD_SHIM = '''#!/usr/bin/env python3
"""Scout trusted container-launch invocation-boundary guard shim for Skill2Env Docker runs."""

import fcntl
import json
import os
import signal
import subprocess
import sys
import uuid

res_path = os.environ["SCOUT_AUTHORING_RESERVATION_PATH"]
real_docker = os.environ["SCOUT_GUARDED_REAL_DOCKER"]
trusted_control_dir = os.path.realpath(os.environ["SCOUT_TRUSTED_CONTROL_DIR"])
allowed_image = os.environ.get("SCOUT_ALLOWED_GENERATOR_IMAGE", "").strip()
run_token = os.environ.get("SCOUT_BOUNDARY_RUN_TOKEN", "run")
lock_path = res_path + ".lock"

argv = sys.argv[1:]

GLOBAL_VALUE_FLAGS = {"-H", "--host", "--context", "--config", "-l", "--log-level", "--tlscacert", "--tlscert", "--tlskey"}
RUN_VALUE_FLAGS = {
    "-a", "--attach", "--add-host", "--annotation", "--blkio-weight", "--cap-add", "--cap-drop",
    "--cgroup-parent", "--cgroupns", "--cidfile", "--cpu-period", "--cpu-quota", "--cpu-rt-period",
    "--cpu-rt-runtime", "-c", "--cpu-shares", "--cpus", "--cpuset-cpus", "--cpuset-mems",
    "--detach-keys", "--device", "--dns", "--dns-option", "--dns-search", "--domainname",
    "--entrypoint", "-e", "--env", "--env-file", "--expose", "--gpus", "--group-add",
    "-h", "--hostname", "--ip", "--ip6", "--ipc", "--isolation", "--kernel-memory",
    "-l", "--label", "--label-file", "--link", "--log-driver", "--log-opt", "--mac-address",
    "-m", "--memory", "--memory-reservation", "--memory-swap", "--memory-swappiness",
    "--mount", "--name", "--network", "--net", "--network-alias", "--pids-limit", "--platform",
    "-p", "--publish", "--pull", "--restart", "--runtime", "--security-opt", "--shm-size",
    "--stop-signal", "--stop-timeout", "--storage-opt", "--sysctl", "--tmpfs", "--ulimit",
    "-u", "--user", "--userns", "--uts", "-v", "--volume", "--volume-driver", "--volumes-from",
    "-w", "--workdir",
}


def _atomic_write(path: str, doc: dict) -> None:
    tmp = f"{path}.tmp.{os.getpid()}"
    with open(tmp, "w", encoding="utf-8") as out:
        json.dump(doc, out, indent=2, sort_keys=True)
        out.write("\\n")
        out.flush()
        os.fsync(out.fileno())
    os.replace(tmp, path)


def _find_subcommand(args: list) -> tuple:
    i = 0
    while i < len(args):
        tok = args[i]
        if tok == "--":
            return None, i
        if tok.startswith("-"):
            if "=" not in tok and tok in GLOBAL_VALUE_FLAGS:
                i += 2
            else:
                i += 1
            continue
        return tok, i
    return None, len(args)


def _extract_host_mount_paths(mount_vals: list, volume_vals: list) -> list:
    paths = []
    for mv in mount_vals:
        for part in mv.split(","):
            if "=" in part:
                k, v = part.split("=", 1)
                if k.strip() in ("src", "source") and v.strip():
                    paths.append(os.path.realpath(v.strip()))
    for vv in volume_vals:
        if ":" in vv:
            host_part = vv.split(":", 1)[0].strip()
            if host_part.startswith("/") or host_part.startswith("."):
                paths.append(os.path.realpath(host_part))
    return paths


def _overlaps(path_a: str, path_b: str) -> bool:
    return path_a == path_b or path_a.startswith(path_b + os.sep) or path_b.startswith(path_a + os.sep)


subcmd, sub_idx = _find_subcommand(argv)
if subcmd in ("exec", "create", "start"):
    sys.stderr.write(f"SCOUT_CONTAINER_BOUNDARY_DENIED: docker {subcmd} is forbidden under guarded execution\\n")
    sys.exit(96)

if subcmd != "run":
    os.execv(real_docker, [real_docker] + argv)

run_args = argv[sub_idx + 1:]
mount_vals = []
volume_vals = []
existing_name = None
entrypoint = None
image = None
container_args = []

i = 0
while i < len(run_args):
    tok = run_args[i]
    if tok == "--":
        i += 1
        if i < len(run_args):
            image = run_args[i]
            container_args = run_args[i + 1:]
        break
    if tok.startswith("-"):
        if "=" in tok:
            flag, val = tok.split("=", 1)
            if flag == "--mount":
                mount_vals.append(val)
            elif flag in ("-v", "--volume"):
                volume_vals.append(val)
            elif flag == "--name":
                existing_name = val
            elif flag == "--entrypoint":
                entrypoint = val
            i += 1
        elif tok in RUN_VALUE_FLAGS and i + 1 < len(run_args):
            val = run_args[i + 1]
            if tok == "--mount":
                mount_vals.append(val)
            elif tok in ("-v", "--volume"):
                volume_vals.append(val)
            elif tok == "--name":
                existing_name = val
            elif tok == "--entrypoint":
                entrypoint = val
            i += 2
        else:
            i += 1
        continue
    image = tok
    container_args = run_args[i + 1:]
    break

for mp in _extract_host_mount_paths(mount_vals, volume_vals):
    if _overlaps(mp, trusted_control_dir):
        sys.stderr.write(f"SCOUT_CONTAINER_BOUNDARY_DENIED: mount exposes trusted control dir: {mp}\\n")
        sys.exit(96)

if allowed_image and image != allowed_image:
    sys.stderr.write(f"SCOUT_CONTAINER_BOUNDARY_DENIED: unapproved image {image!r} (allowed={allowed_image!r})\\n")
    sys.exit(96)

# Harmless readiness check (`docker run --rm --entrypoint codex <image> --version`) does not invoke a model
is_version_probe = bool(
    container_args == ["--version"]
    and (entrypoint in (None, "codex") or os.path.basename(str(entrypoint)) == "codex")
)
if is_version_probe:
    os.execv(real_docker, [real_docker] + argv)

res_id = f"ctr-{run_token}-{uuid.uuid4().hex[:8]}"
cname = existing_name or f"scout-s2e-{run_token}-{uuid.uuid4().hex[:8]}"

with open(lock_path, "a+", encoding="utf-8") as lock_fh:
    fcntl.flock(lock_fh.fileno(), fcntl.LOCK_EX)
    try:
        with open(res_path, encoding="utf-8") as fh:
            state = json.load(fh)
        max_calls = int(state["max_calls"])
        committed = int(state.get("boundary_dispatches", 0)) + int(state.get("uncertain_dispatches", 0))
        if committed >= max_calls:
            state["boundary_blocked"] = int(state.get("boundary_blocked", 0)) + 1
            state["status"] = "ceiling_exceeded"
            _atomic_write(res_path, state)
            sys.stderr.write(f"SCOUT_CONTAINER_CALL_CEILING_EXCEEDED: committed={committed} >= max_calls={max_calls}\\n")
            sys.exit(97)
        state["boundary_dispatches"] = int(state.get("boundary_dispatches", 0)) + 1
        in_flight_res = list(state.get("in_flight_reservations") or ())
        in_flight_res.append(res_id)
        state["in_flight_reservations"] = in_flight_res
        in_flight_ctrs = list(state.get("in_flight_containers") or ())
        if cname not in in_flight_ctrs:
            in_flight_ctrs.append(cname)
        state["in_flight_containers"] = in_flight_ctrs
        _atomic_write(res_path, state)
    finally:
        fcntl.flock(lock_fh.fileno(), fcntl.LOCK_UN)

launch_argv = list(argv)
if not existing_name:
    launch_argv = argv[:sub_idx + 1] + ["--name", cname] + run_args

child = subprocess.Popen([real_docker] + launch_argv, shell=False)


def _handle_sig(signum, _frame):
    try:
        child.terminate()
    except OSError:
        pass
    try:
        subprocess.run([real_docker, "rm", "-f", cname], capture_output=True, timeout=5.0, shell=False)
    except (OSError, subprocess.SubprocessError):
        pass
    sys.exit(128 + signum)


signal.signal(signal.SIGTERM, _handle_sig)
signal.signal(signal.SIGINT, _handle_sig)

rc = 1
try:
    rc = child.wait()
finally:
    with open(lock_path, "a+", encoding="utf-8") as lock_fh:
        fcntl.flock(lock_fh.fileno(), fcntl.LOCK_EX)
        try:
            with open(res_path, encoding="utf-8") as fh:
                state = json.load(fh)
            state["in_flight_reservations"] = [x for x in (state.get("in_flight_reservations") or ()) if x != res_id]
            state["in_flight_containers"] = [x for x in (state.get("in_flight_containers") or ()) if x != cname]
            _atomic_write(res_path, state)
        finally:
            fcntl.flock(lock_fh.fileno(), fcntl.LOCK_UN)

sys.exit(rc)
'''


def _write_durable_json(path: str, doc: Mapping[str, Any]) -> None:
    tmp = f"{path}.tmp.{os.getpid()}"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(doc, fh, indent=2, sort_keys=True)
        fh.write("\n")
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, path)


def _extract_summary_doc(stdout_text: str, run_state_dir: str) -> tuple[dict[str, Any], str | None]:
    """Parse Skill2Env JSON summary even when progress logs precede the final JSON object."""
    text = stdout_text.strip()
    if text:
        try:
            parsed = json.loads(text)
            if isinstance(parsed, dict):
                return parsed, None
            return {}, "summary_root_not_object"
        except json.JSONDecodeError:
            pass
        # Scan backwards from every '{' line or brace offset to recover final JSON object after progress logs
        decoder = json.JSONDecoder()
        brace_positions = [idx for idx, ch in enumerate(text) if ch == "{"]
        for pos in reversed(brace_positions):
            try:
                candidate, end_idx = decoder.raw_decode(text, pos)
                if isinstance(candidate, dict) and not text[end_idx:].strip():
                    return candidate, None
            except json.JSONDecodeError:
                continue
        return {}, "malformed_provider_summary_json"

    # Optional fallback to run_dir/summary.json if stdout was empty
    summary_file = os.path.join(run_state_dir, "summary.json")
    if os.path.isfile(summary_file):
        try:
            with open(summary_file, encoding="utf-8") as fh:
                parsed = json.load(fh)
            if isinstance(parsed, dict):
                return parsed, None
        except (OSError, json.JSONDecodeError):
            return {}, "malformed_provider_summary_file"
    return {}, "missing_provider_summary"


def _discover_generated_harbor_tasks(raw_out: str) -> list[tuple[str, str]]:
    """Recursively locate all generated Harbor task directories (`task.toml`) without following symlinks."""
    found: list[tuple[str, str]] = []
    if not os.path.isdir(raw_out):
        return found
    for root, dirs, files in os.walk(raw_out, followlinks=False):
        dirs[:] = sorted(d for d in dirs if not d.startswith(".") and not os.path.islink(os.path.join(root, d)))
        if "task.toml" in files:
            rel = os.path.relpath(root, raw_out).replace(os.sep, "/")
            safe_slug = re.sub(r"[^a-zA-Z0-9._-]+", "__", rel).strip("_") or "task"
            found.append((safe_slug, root))
            dirs[:] = []  # Do not descend inside a task package
    return sorted(found, key=lambda item: item[0])


def _verify_skill2env_provenance(
    cmd_prefix: Sequence[str],
    *,
    skill2env_repo_dir: str | None,
    expected_executable_sha256: str | None,
) -> dict[str, Any]:
    """Verify upstream executable provenance BEFORE dispatch (fail closed on mismatch)."""
    target_path: str | None = None
    is_module_launch = bool(
        len(cmd_prefix) >= 3
        and os.path.basename(str(cmd_prefix[0])).startswith("python")
        and str(cmd_prefix[1]) == "-m"
        and str(cmd_prefix[2]).split(".")[0] == "skill2env"
    )
    if cmd_prefix and not is_module_launch:
        first = str(cmd_prefix[0])
        if os.path.basename(first).startswith("python") and len(cmd_prefix) >= 2 and os.path.isfile(str(cmd_prefix[1])):
            target_path = os.path.realpath(str(cmd_prefix[1]))
        else:
            resolved = first if os.path.isfile(first) else shutil.which(first)
            if resolved and os.path.isfile(resolved):
                target_path = os.path.realpath(resolved)

    exe_sha = _file_sha256(target_path) if target_path and os.path.isfile(target_path) else None

    if skill2env_repo_dir:
        repo_real = os.path.realpath(skill2env_repo_dir)
        try:
            rev_proc = subprocess.run(
                ["git", "-C", repo_real, "rev-parse", "HEAD"],
                capture_output=True,
                text=True,
                timeout=5.0,
                shell=False,
            )
            stat_proc = subprocess.run(
                ["git", "-C", repo_real, "status", "--porcelain"],
                capture_output=True,
                text=True,
                timeout=5.0,
                shell=False,
            )
            head_sha = rev_proc.stdout.strip()
            dirty = bool(stat_proc.stdout.strip())
            if rev_proc.returncode == 0 and head_sha == PINNED_SKILL2ENV_REVISION and not dirty:
                if is_module_launch:
                    # Verify via safe spec lookup that `skill2env` ACTUALLY resolves inside `repo_real`!
                    probe_env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "PYTHONPATH": repo_real}
                    spec_proc = subprocess.run(
                        [
                            str(cmd_prefix[0]),
                            "-c",
                            "import importlib.util, os; s = importlib.util.find_spec('skill2env'); "
                            "print(os.path.realpath(s.origin) if (s and s.origin) else '')",
                        ],
                        env=probe_env,
                        capture_output=True,
                        text=True,
                        timeout=5.0,
                        shell=False,
                    )
                    resolved_origin = spec_proc.stdout.strip()
                    origin_in_repo = bool(
                        spec_proc.returncode == 0
                        and resolved_origin
                        and (resolved_origin == repo_real or resolved_origin.startswith(repo_real + os.sep))
                    )
                    origin_sha = _file_sha256(resolved_origin) if origin_in_repo and os.path.isfile(resolved_origin) else None
                    if origin_in_repo:
                        return {
                            "verified": True,
                            "method": "git_checkout_module_pin",
                            "observed_revision": head_sha,
                            "executable_path": resolved_origin,
                            "executable_sha256": origin_sha,
                            "detail": "clean git checkout matches pinned revision and module resolves inside repo",
                        }
                    return {
                        "verified": False,
                        "method": "git_checkout_module_pin",
                        "observed_revision": head_sha,
                        "executable_path": resolved_origin or None,
                        "executable_sha256": None,
                        "detail": f"launched python -m skill2env resolves outside pinned repo ({resolved_origin!r})",
                    }
                # Non-module launch: executable MUST reside inside verified repo OR match expected_executable_sha256
                in_repo = bool(target_path and (target_path == repo_real or target_path.startswith(repo_real + os.sep)))
                sha_ok = bool(expected_executable_sha256 and exe_sha == expected_executable_sha256.lower())
                if in_repo or sha_ok:
                    return {
                        "verified": True,
                        "method": "git_checkout_pin",
                        "observed_revision": head_sha,
                        "executable_path": target_path,
                        "executable_sha256": exe_sha,
                        "detail": "clean git checkout matches pinned revision and launched executable is verified",
                    }
                return {
                    "verified": False,
                    "method": "git_checkout_pin",
                    "observed_revision": head_sha,
                    "executable_path": target_path,
                    "executable_sha256": exe_sha,
                    "detail": f"launched executable {target_path!r} is outside pinned repo {repo_real!r}",
                }
            return {
                "verified": False,
                "method": "git_checkout_pin",
                "observed_revision": head_sha if rev_proc.returncode == 0 else None,
                "executable_path": target_path,
                "executable_sha256": exe_sha,
                "detail": f"git checkout mismatch or dirty (head={head_sha!r}, dirty={dirty})",
            }
        except (OSError, subprocess.SubprocessError) as exc:
            return {
                "verified": False,
                "method": "git_checkout_pin",
                "observed_revision": None,
                "executable_path": target_path,
                "executable_sha256": exe_sha,
                "detail": f"git provenance check failed: {exc}",
            }

    if expected_executable_sha256:
        matched = bool(exe_sha and exe_sha == expected_executable_sha256.lower())
        return {
            "verified": matched,
            "method": "executable_sha256_pin",
            "observed_revision": None,
            "executable_path": target_path,
            "executable_sha256": exe_sha,
            "detail": "executable SHA-256 matches expected pin" if matched else f"executable SHA-256 mismatch (observed={exe_sha})",
        }

    return {
        "verified": False,
        "method": "none",
        "observed_revision": None,
        "executable_path": target_path,
        "executable_sha256": exe_sha,
        "detail": "neither skill2env_repo_dir nor expected_executable_sha256 supplied",
    }


def _verify_generator_image_provenance(
    *,
    docker_bin: str | None,
    generator_image: str | None,
    expected_generator_image_digest: str | None,
) -> dict[str, Any]:
    """Verify container image provenance before launching Docker-backed Skill2Env."""
    if not generator_image:
        return {
            "verified": not bool(expected_generator_image_digest),
            "image": None,
            "observed_digest": None,
            "detail": "no generator_image override supplied" if not expected_generator_image_digest else "expected_generator_image_digest requires generator_image",
        }
    embedded_digest: str | None = None
    if "@sha256:" in generator_image:
        embedded_digest = "sha256:" + generator_image.split("@sha256:", 1)[1].strip().lower()
    if expected_generator_image_digest:
        exp_norm = expected_generator_image_digest.strip().lower()
        if not exp_norm.startswith("sha256:"):
            exp_norm = "sha256:" + exp_norm
        if embedded_digest and embedded_digest == exp_norm:
            return {
                "verified": True,
                "image": generator_image,
                "observed_digest": embedded_digest,
                "detail": "generator_image digest pin matches expected_generator_image_digest",
            }
        if docker_bin and os.path.isfile(docker_bin):
            try:
                iproc = subprocess.run(
                    [docker_bin, "image", "inspect", "--format", "{{.Id}} {{json .RepoDigests}}", generator_image],
                    capture_output=True,
                    text=True,
                    timeout=5.0,
                    shell=False,
                )
                if iproc.returncode == 0:
                    out_txt = iproc.stdout.strip().lower()
                    if exp_norm in out_txt:
                        return {
                            "verified": True,
                            "image": generator_image,
                            "observed_digest": exp_norm,
                            "detail": "local docker image inspect matches expected_generator_image_digest",
                        }
                    return {
                        "verified": False,
                        "image": generator_image,
                        "observed_digest": out_txt[:120],
                        "detail": f"generator_image digest mismatch (expected={exp_norm})",
                    }
            except (OSError, subprocess.SubprocessError) as exc:
                return {
                    "verified": False,
                    "image": generator_image,
                    "observed_digest": None,
                    "detail": f"docker image inspect failed: {exc}",
                }
        return {
            "verified": False,
            "image": generator_image,
            "observed_digest": embedded_digest,
            "detail": f"generator_image digest could not be verified against {exp_norm}",
        }
    return {
        "verified": True,
        "image": generator_image,
        "observed_digest": embedded_digest,
        "detail": "generator_image locked in container boundary guard",
    }


def _kill_process_group(proc: subprocess.Popen[str]) -> None:
    pgid = proc.pid
    try:
        os.killpg(pgid, signal.SIGTERM)
    except (ProcessLookupError, OSError):
        pass
    deadline = time.monotonic() + 2.0
    while time.monotonic() < deadline:
        try:
            os.killpg(pgid, 0)
            time.sleep(0.05)
        except (ProcessLookupError, PermissionError):
            return
    try:
        os.killpg(pgid, signal.SIGKILL)
    except (ProcessLookupError, OSError):
        pass


def run_skill2env_provider(
    *,
    skill_dir: str,
    out_dir: str,
    live_authorized: bool = False,
    budget_usd: float | None = None,
    subscription_authorized: bool = False,
    max_calls: int | None = None,
    max_wall_seconds: float = 1800.0,
    max_tasks_per_skill: int = 2,
    codex_max_attempts: int = 1,
    max_parallel_workers: int = 1,
    model: str = "gpt-5.6-sol",
    reasoning_effort: str = "high",
    network_authorized: bool = False,
    auth_json_path: str | None = None,
    provider_command: Sequence[str] | None = None,
    require_docker: bool = True,
    skill2env_repo_dir: str | None = None,
    expected_executable_sha256: str | None = None,
    generator_image: str | None = None,
    expected_generator_image_digest: str | None = None,
    guarded_binary_name: str = "codex",
    guarded_binary_path: str | None = None,
    guarded_docker_path: str | None = None,
    host_path: str | None = None,
    summary_contract: str = "nvidia_v3",
) -> dict[str, Any]:
    """Route 3 (R2 / Slice B): Out-of-process wrapper for pinned `NVlabs/Skill2Env`.

    Enforces all authorization (invoiced budget OR subscription-only), provider
    code & container image provenance, durable pre-dispatch reservation outside
    the provider's writable mount scope, trusted Docker container-launch
    invocation-boundary enforcement (planner + creator + retries + workers),
    process-group timeout & orphaned-container cleanup, and exact pinned NVIDIA
    Skill2Env batch.py v3.0 summary accounting (`terminal_records` as int,
    `requested_skills`, `generator_invocations`, `attempts`, `retained_tasks`,
    `status_counts`, `acceptance_gate`) OUTSIDE the upstream provider. Fails
    closed with `status: "blocked"` whenever prerequisites, provenance, or
    container-boundary enforcement cannot be established (zero calls, zero spend).
    """
    t0 = time.monotonic()
    discovery = discover_source(skill_dir, sensitivity="synthetic")
    missing_prereqs: list[str] = []

    if not live_authorized:
        missing_prereqs.append("explicit_live_authoring_authorization_required")

    if budget_usd is not None and budget_usd > 0.0:
        authorization_mode = "invoiced_budget"
    elif subscription_authorized:
        authorization_mode = "subscription_only"
    else:
        authorization_mode = "unauthorized"
        missing_prereqs.append("approved_budget_usd_or_subscription_authorization_required")

    if max_calls is None or max_calls < 1:
        missing_prereqs.append("approved_max_calls_ceiling_required")
    elif max_tasks_per_skill < 1 or codex_max_attempts < 1 or max_parallel_workers < 1:
        missing_prereqs.append("invalid_task_or_attempt_bound")
    elif int(max_tasks_per_skill) * int(codex_max_attempts) > int(max_calls):
        missing_prereqs.append(
            f"pre_dispatch_call_ceiling_insufficient:max_tasks_per_skill({max_tasks_per_skill})*codex_max_attempts({codex_max_attempts})>max_calls({max_calls})"
        )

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

    provenance = _verify_skill2env_provenance(
        cmd_prefix,
        skill2env_repo_dir=skill2env_repo_dir,
        expected_executable_sha256=expected_executable_sha256,
    )
    if cmd_prefix and not provenance["verified"]:
        missing_prereqs.append(f"unverified_skill2env_executable_provenance ({provenance['detail']})")

    base_path = os.environ.get("PATH", "/usr/bin:/bin") if host_path is None else str(host_path)
    if summary_contract not in ("nvidia_v3", "legacy"):
        missing_prereqs.append(f"unsupported_summary_contract:{summary_contract}")
    real_docker_bin = (
        os.path.realpath(guarded_docker_path)
        if guarded_docker_path and os.path.isfile(guarded_docker_path)
        else shutil.which("docker", path=base_path)
    )
    if require_docker:
        docker_ok = False
        if real_docker_bin and os.path.isfile(real_docker_bin):
            try:
                dproc = subprocess.run([real_docker_bin, "info"], capture_output=True, text=True, timeout=5.0, shell=False)
                docker_ok = dproc.returncode == 0
            except (OSError, subprocess.SubprocessError):
                docker_ok = False
        if not docker_ok:
            missing_prereqs.append("docker_daemon_unreachable")
        if not (real_docker_bin and os.path.isfile(real_docker_bin)):
            missing_prereqs.append("container_boundary_guard_unavailable")

    image_prov = _verify_generator_image_provenance(
        docker_bin=real_docker_bin,
        generator_image=generator_image,
        expected_generator_image_digest=expected_generator_image_digest,
    )
    if not image_prov["verified"]:
        missing_prereqs.append(f"unverified_generator_image_provenance ({image_prov['detail']})")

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
                "provenance_verified": bool(provenance["verified"]),
                "provenance_method": provenance["method"],
                "observed_revision": provenance["observed_revision"],
                "executable_sha256": provenance["executable_sha256"],
                "generator_image": image_prov["image"],
                "generator_image_verified": bool(image_prov["verified"]),
                "generator_image_digest": image_prov["observed_digest"],
            },
            "source_discovery": discovery,
            "missing_prerequisites": missing_prereqs,
            "reservation": {
                "reserved": False,
                "reservation_path": None,
                "boundary_guard_active": False,
                "boundary_guard_kind": "none",
                "status": "not_reserved",
            },
            "invocations": {
                "planner_calls": 0,
                "creator_calls": 0,
                "retries": 0,
                "generator_invocations": 0,
                "attempts_count": 0,
                "boundary_dispatches": 0,
                "uncertain_dispatches": 0,
                "boundary_blocked": 0,
                "total_calls": 0,
                "max_calls_ceiling": max_calls,
            },
            "spend": {
                "authorization_mode": authorization_mode,
                "known_invoiced_usd": 0.0,
                "budget_ceiling_usd": budget_usd,
                "subscription_billed_externally": authorization_mode == "subscription_only",
                "ceiling_enforced_externally": True,
                "ceiling_violations": [],
            },
            "generated_tasks": [],
            "quarantined_imports": [],
            "rejected_tasks": [],
            "elapsed_seconds": round(time.monotonic() - t0, 4),
            "host_isolation_relaxed": False,
            "grader_secrets_mounted": False,
        }

    # Execute out-of-process with trusted control state OUTSIDE raw_out / run_state mounts!
    out_abs = os.path.abspath(out_dir)
    os.makedirs(out_abs, mode=0o700, exist_ok=True)
    trusted_control_dir = os.path.join(out_abs, ".scout_trusted_control")
    raw_out = os.path.join(out_abs, "raw_provider_output")
    run_state = os.path.join(out_abs, "provider_run_state")
    quarantine_root = os.path.join(out_abs, "quarantined_suites")
    shim_bin_dir = os.path.join(trusted_control_dir, "boundary_shims")
    for d in (trusted_control_dir, raw_out, run_state, quarantine_root, shim_bin_dir):
        os.makedirs(d, mode=0o700, exist_ok=True)

    reservation_path = os.path.join(trusted_control_dir, "authoring-reservation.json")
    prior_boundary_dispatches = 0
    prior_boundary_blocked = 0
    prior_uncertain = 0
    prior_in_flight: list[str] = []
    if os.path.isfile(reservation_path):
        try:
            with open(reservation_path, encoding="utf-8") as fh:
                prev_res = json.load(fh)
            if isinstance(prev_res, dict):
                prior_boundary_dispatches = int(prev_res.get("boundary_dispatches", 0))
                prior_boundary_blocked = int(prev_res.get("boundary_blocked", 0))
                prior_uncertain = int(prev_res.get("uncertain_dispatches", 0))
                prev_in_flight = list(prev_res.get("in_flight_reservations") or ())
                if prev_in_flight:
                    prior_uncertain += len(prev_in_flight)
                    prior_in_flight = prev_in_flight
        except (OSError, ValueError, json.JSONDecodeError):
            # Corrupt prior reservation fails closed!
            return {
                "schema_version": AUTHORING_RUN_SCHEMA_VERSION,
                "route": "live_skill2env_provider",
                "evidence_id": f"ev-s2e-corrupt-{discovery['source_digest'][:12]}",
                "status": "blocked",
                "missing_prerequisites": ["corrupt_prior_authoring_reservation"],
                "reservation": {
                    "reserved": False,
                    "reservation_path": reservation_path,
                    "boundary_guard_active": False,
                    "boundary_guard_kind": "none",
                    "status": "corrupt_reservation",
                },
                "invocations": {
                    "planner_calls": 0,
                    "creator_calls": 0,
                    "retries": 0,
                    "generator_invocations": 0,
                    "attempts_count": 0,
                    "boundary_dispatches": 0,
                    "uncertain_dispatches": 0,
                    "boundary_blocked": 0,
                    "total_calls": 0,
                    "max_calls_ceiling": max_calls,
                },
                "spend": {
                    "authorization_mode": authorization_mode,
                    "known_invoiced_usd": 0.0,
                    "budget_ceiling_usd": budget_usd,
                    "subscription_billed_externally": authorization_mode == "subscription_only",
                    "ceiling_enforced_externally": True,
                    "ceiling_violations": ["corrupt_prior_authoring_reservation"],
                },
                "elapsed_seconds": round(time.monotonic() - t0, 4),
                "host_isolation_relaxed": False,
                "grader_secrets_mounted": False,
            }

    # If prior dispatches + uncertain dispatches in this same run directory ALREADY reached max_calls, block BEFORE launching!
    if max_calls is not None and (prior_boundary_dispatches + prior_uncertain) >= int(max_calls):
        return {
            "schema_version": AUTHORING_RUN_SCHEMA_VERSION,
            "route": "live_skill2env_provider",
            "evidence_id": f"ev-s2e-exhausted-{discovery['source_digest'][:12]}",
            "status": "ceiling_exceeded",
            "upstream": {
                "repo": PINNED_SKILL2ENV_REPO,
                "pinned_revision": PINNED_SKILL2ENV_REVISION,
                "license": PINNED_SKILL2ENV_LICENSE,
                "provenance_verified": True,
                "provenance_method": provenance["method"],
                "observed_revision": provenance["observed_revision"],
                "executable_sha256": provenance["executable_sha256"],
                "generator_image": image_prov["image"],
                "generator_image_verified": bool(image_prov["verified"]),
                "generator_image_digest": image_prov["observed_digest"],
            },
            "source_discovery": discovery,
            "reservation": {
                "reserved": True,
                "reservation_path": reservation_path,
                "boundary_guard_active": True,
                "boundary_guard_kind": "prior_reservation_exhausted",
                "reconciled_prior_in_flight": len(prior_in_flight),
                "status": "ceiling_exceeded",
            },
            "invocations": {
                "planner_calls": 0,
                "creator_calls": 0,
                "retries": 0,
                "generator_invocations": 0,
                "attempts_count": 0,
                "retained_tasks": 0,
                "boundary_dispatches": prior_boundary_dispatches,
                "uncertain_dispatches": prior_uncertain,
                "boundary_blocked": prior_boundary_blocked + 1,
                "total_calls": prior_boundary_dispatches + prior_uncertain,
                "max_calls_ceiling": max_calls,
            },
            "spend": {
                "authorization_mode": authorization_mode,
                "known_invoiced_usd": 0.0 if authorization_mode == "invoiced_budget" else None,
                "budget_ceiling_usd": budget_usd,
                "subscription_billed_externally": authorization_mode == "subscription_only",
                "ceiling_enforced_externally": True,
                "ceiling_violations": [
                    f"prior_call_ceiling_exhausted:{prior_boundary_dispatches + prior_uncertain}>={max_calls}"
                ],
            },
            "generated_task_count": 0,
            "quarantined_imports": [],
            "rejected_tasks": [],
            "elapsed_seconds": round(time.monotonic() - t0, 4),
            "host_isolation_relaxed": False,
            "grader_secrets_mounted": False,
        }

    run_token = _canonical_sha256({"src": discovery["source_digest"], "t": time.monotonic_ns()})[:8]
    reservation_doc: dict[str, Any] = {
        "schema_version": "scout.authoring-reservation/v1",
        "evidence_id": f"ev-s2e-{discovery['source_digest'][:12]}",
        "created_at_utc": _utc_now(),
        "status": "reserved_pre_dispatch",
        "authorization_mode": authorization_mode,
        "budget_ceiling_usd": budget_usd,
        "max_calls": int(max_calls or 1),
        "max_tasks_per_skill": int(max_tasks_per_skill),
        "codex_max_attempts": int(codex_max_attempts),
        "boundary_dispatches": prior_boundary_dispatches,
        "uncertain_dispatches": prior_uncertain,
        "boundary_blocked": prior_boundary_blocked,
        "in_flight_reservations": [],
        "in_flight_containers": [],
        "observed_total_calls": prior_boundary_dispatches + prior_uncertain,
        "provenance_verified": True,
        "executable_sha256": provenance["executable_sha256"],
        "generator_image": image_prov["image"],
        "generator_image_digest": image_prov["observed_digest"],
    }
    _write_durable_json(reservation_path, reservation_doc)

    # Install trusted invocation-boundary guard shims (Docker container boundary + optional direct CLI boundary)
    eff_path = base_path
    env_extra: dict[str, str] = {}
    boundary_guard_active = False
    boundary_guard_kind = "none"

    use_docker_guard = bool((require_docker or guarded_docker_path) and real_docker_bin and os.path.isfile(real_docker_bin))
    if use_docker_guard and real_docker_bin:
        docker_shim = os.path.join(shim_bin_dir, "docker")
        with open(docker_shim, "w", encoding="utf-8") as fh:
            fh.write(_DOCKER_BOUNDARY_GUARD_SHIM)
        os.chmod(docker_shim, 0o700)
        eff_path = f"{shim_bin_dir}{os.pathsep}{eff_path}"
        env_extra["SCOUT_GUARDED_REAL_DOCKER"] = os.path.realpath(real_docker_bin)
        env_extra["SCOUT_TRUSTED_CONTROL_DIR"] = os.path.realpath(trusted_control_dir)
        env_extra["SCOUT_BOUNDARY_RUN_TOKEN"] = run_token
        if generator_image:
            env_extra["SCOUT_ALLOWED_GENERATOR_IMAGE"] = generator_image
        boundary_guard_active = True
        boundary_guard_kind = "docker_container_boundary"

    real_guarded_bin = guarded_binary_path or shutil.which(guarded_binary_name, path=base_path)
    if real_guarded_bin and os.path.isfile(real_guarded_bin):
        shim_path = os.path.join(shim_bin_dir, os.path.basename(guarded_binary_name))
        with open(shim_path, "w", encoding="utf-8") as fh:
            fh.write(_MODEL_BOUNDARY_GUARD_SHIM)
        os.chmod(shim_path, 0o700)
        if shim_bin_dir not in eff_path.split(os.pathsep):
            eff_path = f"{shim_bin_dir}{os.pathsep}{eff_path}"
        env_extra["SCOUT_GUARDED_REAL_BIN"] = os.path.realpath(real_guarded_bin)
        boundary_guard_active = True
        if boundary_guard_kind == "none":
            boundary_guard_kind = "host_cli_boundary"
        else:
            boundary_guard_kind = "docker_and_host_cli_boundary"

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
        "--codex-max-attempts",
        str(int(codex_max_attempts)),
        "--max-parallel-workers",
        str(int(max_parallel_workers)),
        "--model",
        model,
        "--reasoning-effort",
        reasoning_effort,
        "--auth-json",
        os.path.abspath(str(auth_json_path)),
    ]
    if generator_image:
        full_cmd.extend(["--generator-image", generator_image])

    # Scrubbed env: never pass evaluator workspace secrets or grader keys
    env = {
        "PATH": eff_path,
        "HOME": run_state,
        "TMPDIR": run_state,
        "SCOUT_MAX_CALLS": str(int(max_calls or 1)),
        "SCOUT_BUDGET_USD": "" if budget_usd is None else str(float(budget_usd)),
        "SCOUT_AUTHORIZATION_MODE": authorization_mode,
        "SCOUT_AUTHORING_RESERVATION_PATH": reservation_path,
        **env_extra,
    }
    if skill2env_repo_dir:
        env["PYTHONPATH"] = os.path.realpath(skill2env_repo_dir)

    timed_out = False
    proc_rc = -1
    stdout_text = ""
    stderr_text = ""
    cleaned_orphaned_containers: list[str] = []
    proc: subprocess.Popen[str] | None = None
    try:
        proc = subprocess.Popen(
            full_cmd,
            cwd=run_state,
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            start_new_session=True,
            shell=False,
        )
        try:
            stdout_text, stderr_text = proc.communicate(timeout=float(max_wall_seconds))
            proc_rc = proc.returncode
        except subprocess.TimeoutExpired:
            timed_out = True
            _kill_process_group(proc)
            try:
                stdout_text, stderr_text = proc.communicate(timeout=2.0)
            except subprocess.SubprocessError:
                pass
    except OSError as exc:
        stderr_text = str(exc)
    finally:
        if proc is not None:
            _kill_process_group(proc)
        # Guaranteed cleanup of any tracked containers still recorded in_flight after timeout/crash
        if use_docker_guard and real_docker_bin and os.path.isfile(reservation_path):
            try:
                with open(reservation_path, encoding="utf-8") as fh:
                    cur_res = json.load(fh)
                for orphan_cname in list(cur_res.get("in_flight_containers") or ()):
                    try:
                        subprocess.run(
                            [real_docker_bin, "rm", "-f", str(orphan_cname)],
                            capture_output=True,
                            timeout=5.0,
                            shell=False,
                        )
                        cleaned_orphaned_containers.append(str(orphan_cname))
                    except (OSError, subprocess.SubprocessError):
                        pass
            except (OSError, json.JSONDecodeError):
                pass

    elapsed = round(time.monotonic() - t0, 4)

    # Read updated durable boundary reservation counts
    with open(reservation_path, encoding="utf-8") as fh:
        post_res = json.load(fh)
    boundary_dispatches = int(post_res.get("boundary_dispatches", 0))
    boundary_blocked = int(post_res.get("boundary_blocked", 0))
    lingering_in_flight = list(post_res.get("in_flight_reservations") or ())
    uncertain_dispatches = int(post_res.get("uncertain_dispatches", 0)) + len(lingering_in_flight)

    summary_doc, summary_parse_error = _extract_summary_doc(stdout_text, run_state)

    def _as_nonneg_int(val: Any) -> int | None:
        if isinstance(val, int) and not isinstance(val, bool) and val >= 0:
            return int(val)
        return None

    # Parse accounting fields without masking missing/wrong types during validation
    raw_gen_inv = summary_doc.get("generator_invocations")
    parsed_gen_inv = _as_nonneg_int(raw_gen_inv)
    nvidia_gen_invocations = parsed_gen_inv if parsed_gen_inv is not None else 0
    raw_attempts = summary_doc.get("attempts")
    parsed_attempts_int = _as_nonneg_int(raw_attempts)
    if isinstance(raw_attempts, list):
        nvidia_attempts_count = len(raw_attempts)
    elif parsed_attempts_int is not None:
        nvidia_attempts_count = parsed_attempts_int
    else:
        nvidia_attempts_count = 0

    raw_term = summary_doc.get("terminal_records")
    parsed_term = _as_nonneg_int(raw_term)
    if parsed_term is not None:
        terminal_records_count = parsed_term
    elif isinstance(raw_term, list):
        terminal_records_count = len(raw_term)
    else:
        terminal_records_count = 0

    raw_req_skills = summary_doc.get("requested_skills")
    requested_skills_count = _as_nonneg_int(raw_req_skills)

    parsed_pc = _as_nonneg_int(summary_doc.get("planner_calls", 0))
    parsed_cc = _as_nonneg_int(summary_doc.get("creator_calls", 0))
    parsed_rt = _as_nonneg_int(summary_doc.get("retries", 0))
    planner_calls = parsed_pc if parsed_pc is not None else 0
    creator_calls = parsed_cc if parsed_cc is not None else 0
    retries = parsed_rt if parsed_rt is not None else 0
    legacy_calls = planner_calls + creator_calls + retries

    has_summary_accounting = any(
        k in summary_doc for k in ("generator_invocations", "attempts", "planner_calls", "creator_calls", "retries")
    )
    total_calls = max(boundary_dispatches + uncertain_dispatches, nvidia_gen_invocations, nvidia_attempts_count, legacy_calls)

    raw_retained = summary_doc.get("retained_tasks")
    parsed_retained = _as_nonneg_int(raw_retained)
    retained_tasks_count = (
        len(raw_retained) if isinstance(raw_retained, list) else (parsed_retained if parsed_retained is not None else 0)
    )
    reported_cost = summary_doc.get("cost_usd")
    rejected_tasks = list(summary_doc.get("rejected_tasks") or ())
    acceptance_gate = summary_doc.get("acceptance_gate")

    # Always quarantine any discovered Harbor task directories statically (NEVER execute them!),
    # even if the run is rejected or exceeds a ceiling, so diagnostic & artifact evidence is preserved safely.
    quarantined_imports: list[dict[str, Any]] = []
    for safe_slug, cand_dir in _discover_generated_harbor_tasks(raw_out):
        q_dest = os.path.join(quarantine_root, safe_slug)
        imp = import_harbor_package(cand_dir, quarantine_out_dir=q_dest)
        quarantined_imports.append(imp)
    disk_task_count = len(quarantined_imports)

    ceiling_violations: list[str] = []
    if timed_out:
        ceiling_violations.append(f"wall_timeout_exceeded:{max_wall_seconds}s")
    if boundary_blocked > prior_boundary_blocked or boundary_blocked > 0:
        ceiling_violations.append(f"boundary_call_ceiling_enforced:blocked={boundary_blocked},max_calls={max_calls}")
    if max_calls is not None and total_calls > max_calls:
        ceiling_violations.append(f"call_ceiling_exceeded:{total_calls}>{max_calls}")
    if proc_rc == 0 and not has_summary_accounting and boundary_dispatches == 0:
        ceiling_violations.append("unaccounted_provider_invocations")
    if (
        authorization_mode == "invoiced_budget"
        and budget_usd is not None
        and isinstance(reported_cost, (int, float))
        and not isinstance(reported_cost, bool)
        and float(reported_cost) > float(budget_usd)
    ):
        ceiling_violations.append(f"budget_ceiling_exceeded:{reported_cost}>{budget_usd}")

    failure_reasons: list[str] = []
    if proc_rc != 0:
        failure_reasons.append(f"provider_nonzero_exit:{proc_rc}")
    if summary_parse_error:
        failure_reasons.append(summary_parse_error)

    if not summary_parse_error:
        if summary_contract == "nvidia_v3":
            # Strict pinned NVlabs/Skill2Env@8cef4aee batch.py / pipeline.py v3.0 contract validation
            sv = summary_doc.get("schema_version")
            if sv != "3.0":
                failure_reasons.append(f"v3_invalid_schema_version:{sv!r}")
            if requested_skills_count is None or requested_skills_count < 1:
                failure_reasons.append("v3_missing_or_invalid_field:requested_skills")
            if parsed_term is None:
                failure_reasons.append("v3_missing_or_invalid_field:terminal_records")
            raw_sc = summary_doc.get("status_counts")
            sc_ints: dict[str, int] | None = None
            if isinstance(raw_sc, dict):
                tmp_sc: dict[str, int] = {}
                sc_ok = True
                for k, v in raw_sc.items():
                    pv = _as_nonneg_int(v)
                    if not isinstance(k, str) or pv is None:
                        sc_ok = False
                        break
                    tmp_sc[k] = pv
                if sc_ok:
                    sc_ints = tmp_sc
            if sc_ints is None:
                failure_reasons.append("v3_missing_or_invalid_field:status_counts")
            if parsed_retained is None:
                failure_reasons.append("v3_missing_or_invalid_field:retained_tasks")
            if parsed_gen_inv is None:
                failure_reasons.append("v3_missing_or_invalid_field:generator_invocations")
            attempts_valid = isinstance(raw_attempts, list) and all(isinstance(a, dict) for a in raw_attempts)
            if not attempts_valid:
                failure_reasons.append("v3_missing_or_invalid_field:attempts")
            gate_valid = (
                isinstance(acceptance_gate, dict)
                and isinstance(acceptance_gate.get("passed"), bool)
                and isinstance(acceptance_gate.get("all_retained_tasks_host_accepted"), bool)
                and isinstance(acceptance_gate.get("no_generation_failures"), bool)
            )
            if not gate_valid:
                if isinstance(acceptance_gate, dict) and acceptance_gate.get("passed") is False:
                    failure_reasons.append("acceptance_gate_failed")
                else:
                    failure_reasons.append("v3_missing_or_invalid_field:acceptance_gate")
            else:
                assert isinstance(acceptance_gate, dict)
                if acceptance_gate["passed"] is not True:
                    failure_reasons.append("acceptance_gate_failed")
                if acceptance_gate["all_retained_tasks_host_accepted"] is not True:
                    failure_reasons.append("acceptance_gate_host_acceptance_false")
                if acceptance_gate["no_generation_failures"] is not True:
                    failure_reasons.append("acceptance_gate_generation_failures_present")

            # Cross-field consistency & inventory checks (respecting skills vs tasks vs invocations)
            if requested_skills_count is not None and requested_skills_count >= 1 and parsed_term is not None:
                if parsed_term < requested_skills_count:
                    failure_reasons.append(f"v3_terminal_records_insufficient:{parsed_term}<{requested_skills_count}")
            if sc_ints is not None and parsed_term is not None:
                sc_sum = sum(sc_ints.values())
                if sc_sum != parsed_term:
                    failure_reasons.append(f"v3_status_counts_mismatch_terminal_records:{sc_sum}!={parsed_term}")
            if parsed_retained is not None:
                if parsed_retained <= 0:
                    failure_reasons.append("v3_no_retained_tasks")
                if parsed_retained != disk_task_count:
                    failure_reasons.append(
                        f"v3_retained_tasks_inventory_mismatch:summary={parsed_retained}!=disk={disk_task_count}"
                    )
                if attempts_valid:
                    assert isinstance(raw_attempts, list)
                    att_retained = sum(1 for a in raw_attempts if a.get("status") == "retained")
                    att_failed = sum(1 for a in raw_attempts if a.get("status") in ("failed", "infra_failed"))
                    if att_retained != parsed_retained:
                        failure_reasons.append(f"v3_attempts_retained_mismatch:attempts={att_retained}!=retained_tasks={parsed_retained}")
                    if att_failed > 0:
                        failure_reasons.append(f"v3_failed_attempts_present:{att_failed}")
                if parsed_gen_inv is not None and parsed_gen_inv < parsed_retained:
                    failure_reasons.append(f"v3_invocations_insufficient:{parsed_gen_inv}<{parsed_retained}")
        else:
            # Explicit documented legacy summary mode (`planner_calls`/`creator_calls`/`retries`)
            if isinstance(acceptance_gate, dict) and acceptance_gate.get("passed") is False:
                failure_reasons.append("acceptance_gate_failed")
            if disk_task_count <= 0:
                failure_reasons.append("legacy_no_generated_tasks")

    status = (
        "completed"
        if (
            proc_rc == 0
            and not ceiling_violations
            and not failure_reasons
            and quarantined_imports
        )
        else ("ceiling_exceeded" if ceiling_violations else "failed")
    )

    # Reconcile durable reservation record post-exit (preserving in_flight_reservations as uncertain if interrupted!)
    post_res.update({
        "reconciled_at_utc": _utc_now(),
        "status": status,
        "provider_returncode": proc_rc,
        "observed_total_calls": total_calls,
        "uncertain_dispatches": uncertain_dispatches,
        "in_flight_reservations": [],
        "in_flight_containers": [],
        "cleaned_orphaned_containers": cleaned_orphaned_containers,
        "generator_invocations": nvidia_gen_invocations,
        "attempts_count": nvidia_attempts_count,
        "retained_tasks": retained_tasks_count,
        "terminal_records_count": terminal_records_count,
        "summary_parse_error": summary_parse_error,
        "ceiling_violations": ceiling_violations,
        "failure_reasons": failure_reasons,
    })
    _write_durable_json(reservation_path, post_res)

    return {
        "schema_version": AUTHORING_RUN_SCHEMA_VERSION,
        "route": "live_skill2env_provider",
        "evidence_id": f"ev-s2e-{discovery['source_digest'][:12]}",
        "status": status,
        "upstream": {
            "repo": PINNED_SKILL2ENV_REPO,
            "pinned_revision": PINNED_SKILL2ENV_REVISION,
            "license": PINNED_SKILL2ENV_LICENSE,
            "provenance_verified": True,
            "provenance_method": provenance["method"],
            "observed_revision": provenance["observed_revision"],
            "executable_sha256": provenance["executable_sha256"],
            "generator_image": image_prov["image"],
            "generator_image_verified": bool(image_prov["verified"]),
            "generator_image_digest": image_prov["observed_digest"],
        },
        "source_discovery": discovery,
        "reservation": {
            "reserved": True,
            "reservation_path": reservation_path,
            "trusted_control_dir": trusted_control_dir,
            "boundary_guard_active": boundary_guard_active,
            "boundary_guard_kind": boundary_guard_kind,
            "cleaned_orphaned_containers": cleaned_orphaned_containers,
            "status": status,
        },
        "selectors": {
            "model": model,
            "reasoning_effort": reasoning_effort,
            "max_tasks_per_skill": int(max_tasks_per_skill),
            "codex_max_attempts": int(codex_max_attempts),
            "max_parallel_workers": int(max_parallel_workers),
            "generator_image": image_prov["image"],
            "network_authorized": bool(network_authorized),
            "images_downloaded": list(summary_doc.get("images_downloaded") or ()),
        },
        "invocations": {
            "planner_calls": planner_calls,
            "creator_calls": creator_calls,
            "retries": retries,
            "generator_invocations": nvidia_gen_invocations,
            "attempts_count": nvidia_attempts_count,
            "retained_tasks": retained_tasks_count,
            "boundary_dispatches": boundary_dispatches,
            "uncertain_dispatches": uncertain_dispatches,
            "boundary_blocked": boundary_blocked,
            "total_calls": total_calls,
            "max_calls_ceiling": max_calls,
        },
        "upstream_summary": {
            "schema_version": summary_doc.get("schema_version"),
            "requested_skills": requested_skills_count,
            "status_counts": summary_doc.get("status_counts"),
            "acceptance_gate": acceptance_gate,
            "terminal_records_count": terminal_records_count,
            "summary_parse_error": summary_parse_error,
        },
        "spend": {
            "authorization_mode": authorization_mode,
            "known_invoiced_usd": (
                float(reported_cost)
                if isinstance(reported_cost, (int, float)) and not isinstance(reported_cost, bool)
                else None
            ),
            "budget_ceiling_usd": budget_usd,
            "subscription_billed_externally": authorization_mode == "subscription_only",
            "ceiling_enforced_externally": True,
            "ceiling_violations": ceiling_violations,
        },
        "failure_reasons": failure_reasons,
        "provider_returncode": proc_rc,
        "timed_out": timed_out,
        "stdout_excerpt": stdout_text[:400],
        "stderr_excerpt": stderr_text[:400],
        "generated_task_count": len(quarantined_imports),
        "quarantined_imports": quarantined_imports,
        "rejected_tasks": rejected_tasks,
        "elapsed_seconds": elapsed,
        "host_isolation_relaxed": False,
        "grader_secrets_mounted": False,
    }

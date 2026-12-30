"""Scout M1.5 Independent Protected Holdout Lifecycle & Custodian Protocol (R5).

Implements:
- Three orthogonal dataset classes: `development`, `blind_validation`,
  `sealed_confirmation` (never conflated with `isolation_profile` or
  `candidate_kind`).
- Partition-before-expansion with structural skeleton & n-gram family grouping
  preventing cross-split family leakage.
- Contamination checking with exact hash, n-gram overlap, family similarity,
  canary detection, and explicit missing-corpus gap reporting.
- Single authoritative custodian per dataset revision:
  * `NativeFileCustodian` backed by a `0700` `.scout-no-index` private hub
    using OS-level `fcntl.flock` exclusive locking + `os.fsync` atomic commits.
  * `DelegatedCustodianAdapter` delegating every exposure transition to an
    external authoritative custodian without maintaining a second counter in
    Scout.
- Request identity binding, preflight denial (0 exposures, 0 candidate calls),
  pre-disclosure atomic commitment, 4 crash-point reconciliations with zero
  accidental redisclosure or silent refunds, retirement, cooldown,
  diminishing-return halts, controlled graduation, and strict 3-class bounded
  feedback projection.

Python 3.9+ stdlib only.
"""

from __future__ import annotations

import contextlib
import datetime
import fcntl
import hashlib
import json
import os
import re
import subprocess
import time
from collections.abc import Iterator, Mapping, Sequence
from typing import Any

from .errors import BenchError
from .isolation import SENTINEL_RE, mark_private_directory

DATASET_CLASSES = frozenset({"development", "blind_validation", "sealed_confirmation"})
EXPOSURE_UNITS = frozenset({"single_arm", "paired_comparison"})
CUSTODIAN_SCHEMA_VERSION = "scout.custodian/v1"
FEEDBACK_SCHEMA_VERSION = "scout.bounded-feedback/v1"

_TOKEN_RE = re.compile(r"[a-z0-9_]+")
_SKELETON_ID_RE = re.compile(r"\b[a-z]+[-_]\d+\b|\b[0-9a-f]{8,}\b", re.IGNORECASE)
_SKELETON_NUM_RE = re.compile(r"\b\d+\b")
_FORBIDDEN_FEEDBACK_PATH_RE = re.compile(r"(?:/Users/|/home/|/tmp/|/var/|/private/|Traceback\s*\()")

ALLOWED_BLIND_ERROR_CATEGORIES = frozenset({
    "schema_violation",
    "semantic_violation",
    "forbidden_side_effect",
    "stale_state",
    "missed_refusal",
    "spurious_refusal",
    "handoff_loss",
    "timeout",
    "other_bounded_error",
})


def _utc_now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _canonical_sha256(obj: Any) -> str:
    data = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def _normalize_tokens(text: str) -> list[str]:
    return _TOKEN_RE.findall(text.lower())


def _skeleton_tokens(text: str) -> list[str]:
    s = _SKELETON_ID_RE.sub("<ID>", text.lower())
    s = _SKELETON_NUM_RE.sub("<NUM>", s)
    return re.findall(r"[a-z_<>]+", s)


def _ngrams(tokens: Sequence[str], n: int) -> set[tuple[str, ...]]:
    if len(tokens) < n or n <= 0:
        return set()
    return {tuple(tokens[i : i + n]) for i in range(len(tokens) - n + 1)}


def _item_text(item: Mapping[str, Any]) -> str:
    chunks: list[str] = []
    for k in ("prompt", "instruction", "text", "input", "document", "description"):
        v = item.get(k)
        if isinstance(v, str) and v.strip():
            chunks.append(v)
    if not chunks:
        filtered = {
            k: v
            for k, v in item.items()
            if k not in ("id", "case_id", "source_family_id", "family_id", "split", "dataset_class")
        }
        chunks.append(json.dumps(filtered, sort_keys=True))
    return "\n".join(chunks)


def partition_source_families(
    items: Sequence[Mapping[str, Any]],
    *,
    template_similarity_threshold: float = 0.80,
    ngram_size: int = 4,
    known_training_ancestry: bool = False,
) -> dict[str, Any]:
    """R5.1: Group forks/paraphrases/shared templates into families BEFORE split assignment."""
    if not items:
        raise BenchError("empty_items", "items", "cannot partition empty source item list", "Provide at least one source item.")

    skeletons: list[set[tuple[str, ...]]] = []
    exact_skeletons: list[tuple[str, ...]] = []
    for item in items:
        sk = _skeleton_tokens(_item_text(item))
        exact_skeletons.append(tuple(sk))
        skeletons.append(_ngrams(sk, min(ngram_size, max(1, len(sk)))))

    # Union-Find grouping by explicit family_id OR identical/near-identical skeleton
    parent = list(range(len(items)))

    def find(i: int) -> int:
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    def union(a: int, b: int) -> None:
        ra, rb = find(a), find(b)
        if ra != rb:
            parent[rb] = ra

    by_explicit_fam: dict[str, int] = {}
    for idx, item in enumerate(items):
        fid = str(item.get("source_family_id") or item.get("family_id") or "").strip()
        if fid:
            if fid in by_explicit_fam:
                union(by_explicit_fam[fid], idx)
            else:
                by_explicit_fam[fid] = idx

    template_clones: list[dict[str, Any]] = []
    for i in range(len(items)):
        for j in range(i + 1, len(items)):
            same_exact = exact_skeletons[i] == exact_skeletons[j] and len(exact_skeletons[i]) > 0
            a, b = skeletons[i], skeletons[j]
            sim = (len(a & b) / len(a | b)) if (a and b) else 0.0
            if same_exact or sim >= template_similarity_threshold:
                union(i, j)
                template_clones.append({
                    "item_a": str(items[i].get("id") or items[i].get("case_id") or i),
                    "item_b": str(items[j].get("id") or items[j].get("case_id") or j),
                    "similarity": round(1.0 if same_exact else sim, 6),
                })

    clusters: dict[int, list[int]] = {}
    for idx in range(len(items)):
        clusters.setdefault(find(idx), []).append(idx)

    split_conflicts: list[dict[str, Any]] = []
    family_assignments: list[dict[str, Any]] = []
    for root_idx, member_indices in sorted(clusters.items()):
        fam_label = str(
            items[root_idx].get("source_family_id")
            or items[root_idx].get("family_id")
            or f"fam-{root_idx}"
        )
        splits = sorted({
            str(items[m].get("dataset_class") or items[m].get("split") or "development")
            for m in member_indices
        })
        if len(splits) > 1:
            split_conflicts.append({
                "family_id": fam_label,
                "conflicting_splits": splits,
                "member_ids": [str(items[m].get("id") or items[m].get("case_id") or m) for m in member_indices],
            })
        family_assignments.append({
            "family_id": fam_label,
            "splits": splits,
            "member_count": len(member_indices),
            "member_ids": [str(items[m].get("id") or items[m].get("case_id") or m) for m in member_indices],
        })

    if split_conflicts:
        raise BenchError(
            "cross_split_family_leak",
            "partition",
            f"related source family spans multiple splits: {split_conflicts[0]['family_id']} -> {split_conflicts[0]['conflicting_splits']}",
            "Keep all forks, paraphrases, and shared templates in the same split before expansion.",
            details={"conflicts": split_conflicts},
        )

    claim_scope = "unseen_families" if (known_training_ancestry and len(clusters) >= 2) else "limited_unknown_training_ancestry"
    return {
        "passed": True,
        "distinct_family_count": len(clusters),
        "template_clone_pairs": template_clones,
        "family_assignments": family_assignments,
        "generalization_claim_scope": claim_scope,
        "known_training_ancestry": bool(known_training_ancestry),
    }


def check_contamination(
    eval_items: Sequence[Mapping[str, Any]],
    *,
    reference_corpora: Mapping[str, Sequence[str] | None],
    required_corpora: Sequence[str] = ("development", "training", "previous_evaluations", "public_corpora"),
    ngram_size: int = 8,
    max_allowed_overlap: float = 0.05,
    known_canaries: Sequence[str] = (),
) -> dict[str, Any]:
    """R5.2: Contamination attestation with exact hash, n-gram overlap, canaries, and explicit gaps."""
    checked_corpora: list[str] = []
    missing_corpora: list[str] = []
    conflicts: list[dict[str, Any]] = []
    canary_hits: list[str] = []
    per_corpus_results: dict[str, Any] = {}

    eval_texts: list[tuple[str, str, str, set[tuple[str, ...]]]] = []
    for idx, item in enumerate(eval_items):
        iid = str(item.get("id") or item.get("case_id") or f"item-{idx}")
        txt = _item_text(item)
        digest = hashlib.sha256(txt.strip().lower().encode("utf-8")).hexdigest()
        ng = _ngrams(_normalize_tokens(txt), ngram_size)
        eval_texts.append((iid, txt, digest, ng))
        # Check names/paths/keys for answer/canary leaks
        for k, v in item.items():
            s = f"{k}:{v}"
            if SENTINEL_RE.search(s):
                canary_hits.append(f"{iid}:{k}:sentinel_pattern")
            for c in known_canaries:
                if c and c in s:
                    canary_hits.append(f"{iid}:{k}:known_canary")

    for corpus_name in sorted(set(required_corpora) | set(reference_corpora.keys())):
        texts = reference_corpora.get(corpus_name)
        if texts is None:
            missing_corpora.append(corpus_name)
            per_corpus_results[corpus_name] = {
                "checked": False,
                "status": "missing_gap",
                "note": "Missing corpus CANNOT count as a clean negative match.",
            }
            continue
        checked_corpora.append(corpus_name)
        corpus_hashes = {hashlib.sha256(t.strip().lower().encode("utf-8")).hexdigest() for t in texts}
        corpus_ng: set[tuple[str, ...]] = set()
        for t in texts:
            corpus_ng.update(_ngrams(_normalize_tokens(t), ngram_size))
        max_ratio = 0.0
        exact_hits = 0
        overlap_hits = 0
        for iid, _txt, digest, ng in eval_texts:
            if digest in corpus_hashes:
                exact_hits += 1
                conflicts.append({"corpus": corpus_name, "item_id": iid, "kind": "exact_hash_match"})
            if ng and corpus_ng:
                ratio = len(ng & corpus_ng) / len(ng)
                if ratio > max_ratio:
                    max_ratio = ratio
                if ratio > max_allowed_overlap:
                    overlap_hits += 1
                    conflicts.append({
                        "corpus": corpus_name,
                        "item_id": iid,
                        "kind": "ngram_overlap",
                        "ratio": round(ratio, 6),
                    })
        per_corpus_results[corpus_name] = {
            "checked": True,
            "corpus_size": len(texts),
            "exact_hash_hits": exact_hits,
            "overlap_hits": overlap_hits,
            "max_overlap_ratio": round(max_ratio, 6),
            "status": "conflict" if (exact_hits or overlap_hits) else "clean",
        }

    if conflicts or canary_hits:
        status = "conflict_rejected"
        passed = False
    elif missing_corpora:
        status = "quarantined_unresolved"
        passed = False
    else:
        status = "clean"
        passed = True

    return {
        "schema_version": "scout.contamination-attestation/v1",
        "attested_at_utc": _utc_now(),
        "status": status,
        "passed": passed,
        "attestation_complete": len(missing_corpora) == 0,
        "checked_corpora": sorted(checked_corpora),
        "missing_corpora": sorted(missing_corpora),
        "conflicts": conflicts,
        "canary_hits": canary_hits,
        "per_corpus": per_corpus_results,
    }


def compute_request_binding_digest(request_payload: Mapping[str, Any]) -> str:
    """R5.4: Bind request identity to all frozen artifacts, policy, arms, and exposure unit."""
    required = (
        "dataset_id",
        "revision",
        "suite_digest",
        "candidate_digest",
        "verifier_digest",
        "environment_digest",
        "policy_digest",
        "permitted_arms",
    )
    missing = [k for k in required if not request_payload.get(k)]
    if missing:
        raise BenchError(
            "incomplete_request_binding",
            missing[0],
            f"request missing required binding field(s): {', '.join(missing)}",
            "Bind request identity to dataset revision, suite, candidate, verifier, environment, policy, and arms.",
        )
    exp_unit = str(request_payload.get("exposure_unit") or "single_arm")
    if exp_unit not in EXPOSURE_UNITS:
        raise BenchError("invalid_exposure_unit", "exposure_unit", f"unsupported exposure_unit {exp_unit!r}", "Use 'single_arm' or 'paired_comparison'.")
    bound = {
        "dataset_id": str(request_payload["dataset_id"]),
        "revision": str(request_payload["revision"]),
        "suite_digest": str(request_payload["suite_digest"]),
        "candidate_digest": str(request_payload["candidate_digest"]),
        "verifier_digest": str(request_payload["verifier_digest"]),
        "environment_digest": str(request_payload["environment_digest"]),
        "policy_digest": str(request_payload["policy_digest"]),
        "permitted_arms": sorted(str(a) for a in request_payload["permitted_arms"]),
        "exposure_unit": exp_unit,
    }
    return _canonical_sha256(bound)


def emit_bounded_feedback(
    *,
    request_id: str,
    dataset_class: str,
    verdict: str,
    aggregate_score: float,
    raw_failure_categories: Mapping[str, int] | None = None,
    diagnostics: Mapping[str, Any] | None = None,
    known_canaries: Sequence[str] = (),
    forbidden_markers: Sequence[str] = (),
    promotion_eligible: bool = False,
    exposures_used: int = 1,
    exposures_budget: int = 1,
    prior_scores: Sequence[float] = (),
    min_lift: float = 0.02,
    patience: int = 2,
) -> dict[str, Any]:
    """R5/R6: Strictly enforce 3-class feedback boundaries across CLI, logs, and exports."""
    if dataset_class not in DATASET_CLASSES:
        raise BenchError("invalid_dataset_class", "dataset_class", f"invalid class {dataset_class!r}", "Use development, blind_validation, or sealed_confirmation.")

    # Diminishing-return check for blind_validation
    diminishing = False
    history = [float(s) for s in prior_scores] + [float(aggregate_score)]
    if len(history) >= patience + 1:
        stalled = sum(1 for i in range(len(history) - patience, len(history)) if (history[i] - history[i - 1]) < min_lift)
        if stalled >= patience:
            diminishing = True

    if dataset_class == "sealed_confirmation":
        # HARD INVARIANT: Minimal decision receipt ONLY.
        # ZERO failure categories, ZERO structural weaknesses, ZERO case counts revealing composition.
        payload: dict[str, Any] = {
            "schema_version": FEEDBACK_SCHEMA_VERSION,
            "request_id": request_id,
            "dataset_class": "sealed_confirmation",
            "verdict": verdict,
            "promotion_eligible": bool(promotion_eligible),
            "refinement_allowed": False,
            "feedback_policy": "minimal_decision_receipt_only",
        }
    elif dataset_class == "blind_validation":
        sanitized_cats: dict[str, int] = {}
        for k, v in (raw_failure_categories or {}).items():
            if isinstance(v, int) and not isinstance(v, bool) and v >= 2:
                # Thresholded categories only (count >= 2 prevents single-case leakage!)
                bucket = k if k in ALLOWED_BLIND_ERROR_CATEGORIES else "other_bounded_error"
                sanitized_cats[bucket] = sanitized_cats.get(bucket, 0) + v
        payload = {
            "schema_version": FEEDBACK_SCHEMA_VERSION,
            "request_id": request_id,
            "dataset_class": "blind_validation",
            "verdict": verdict,
            "aggregate_score": round(float(aggregate_score), 6),
            "thresholded_failure_categories": dict(sorted(sanitized_cats.items())),
            "exposures_used": int(exposures_used),
            "exposures_budget": int(exposures_budget),
            "diminishing_returns_detected": diminishing,
            "refinement_allowed": (not diminishing) and (exposures_used < exposures_budget),
            "promotion_eligible": False,
            "feedback_policy": "policy_bounded_aggregate_and_thresholded_categories",
        }
    else:
        payload = {
            "schema_version": FEEDBACK_SCHEMA_VERSION,
            "request_id": request_id,
            "dataset_class": "development",
            "verdict": verdict,
            "aggregate_score": round(float(aggregate_score), 6),
            "failure_categories": dict(sorted((raw_failure_categories or {}).items())),
            "diagnostics": dict(diagnostics or {}),
            "refinement_allowed": True,
            "promotion_eligible": False,
            "feedback_policy": "development_detailed_non_promotable",
        }

    # Pre-egress leak check across EVERY class
    serialized = json.dumps(payload, sort_keys=True)
    if SENTINEL_RE.search(serialized):
        raise BenchError("feedback_leak_blocked", "feedback", "canary or sentinel pattern detected in outbound feedback", "Strip all sentinel markers before emission.", exit_code=4)
    if dataset_class != "development" and _FORBIDDEN_FEEDBACK_PATH_RE.search(serialized):
        raise BenchError("feedback_leak_blocked", "feedback", "filesystem path or traceback detected in protected feedback", "Strip local paths from protected feedback.", exit_code=4)
    for c in known_canaries:
        if c and c in serialized:
            raise BenchError("feedback_leak_blocked", "feedback", "known canary leaked into outbound feedback", "Remove private canary values.", exit_code=4)
    for m in forbidden_markers:
        if m and m in serialized:
            raise BenchError("feedback_leak_blocked", "feedback", "forbidden private marker leaked into outbound feedback", "Remove private case content.", exit_code=4)

    return payload


class NativeFileCustodian:
    """Single authoritative native Scout custodian with OS-level `fcntl.flock` atomicity."""

    custodian_kind = "native_scout_hub"

    def __init__(self, hub_dir: str) -> None:
        self.hub_dir = os.path.abspath(hub_dir)
        mark_private_directory(self.hub_dir)
        self.state_path = os.path.join(self.hub_dir, "custodian-state.json")
        self.lock_path = os.path.join(self.hub_dir, "custodian.lock")
        self.spend_ledger_path = os.path.join(self.hub_dir, "execution-spend.jsonl")
        with self._exclusive_lock():
            if not os.path.isfile(self.state_path):
                self._write_state_unlocked({
                    "schema_version": CUSTODIAN_SCHEMA_VERSION,
                    "custodian_id": f"native-{_canonical_sha256({'hub': self.hub_dir})[:12]}",
                    "datasets": {},
                    "requests": {},
                })

    @contextlib.contextmanager
    def _exclusive_lock(self) -> Iterator[None]:
        fd = os.open(self.lock_path, os.O_CREAT | os.O_RDWR, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            yield
        finally:
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            finally:
                os.close(fd)

    def _read_state_unlocked(self) -> dict[str, Any]:
        with open(self.state_path, encoding="utf-8") as fh:
            return json.load(fh)

    def _write_state_unlocked(self, state: Mapping[str, Any]) -> None:
        tmp = f"{self.state_path}.tmp.{os.getpid()}"
        raw = json.dumps(state, indent=2, sort_keys=True) + "\n"
        fd = os.open(tmp, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600)
        try:
            os.write(fd, raw.encode("utf-8"))
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp, self.state_path)

    def register_dataset(
        self,
        *,
        dataset_id: str,
        revision: str,
        dataset_class: str,
        suite_digest: str,
        max_exposures: int,
        cooldown_seconds: float = 0.0,
        allow_paired_single_exposure: bool = False,
        source_families: Sequence[str] = (),
        contamination_attestation: Mapping[str, Any] | None = None,
        parent_revision: str | None = None,
    ) -> dict[str, Any]:
        if dataset_class not in DATASET_CLASSES:
            raise BenchError("invalid_dataset_class", "dataset_class", f"invalid class {dataset_class!r}", "Use development, blind_validation, or sealed_confirmation.")
        if max_exposures < 1:
            raise BenchError("invalid_budget", "max_exposures", "max_exposures must be >= 1", "Set max_exposures >= 1.")
        if dataset_class in ("blind_validation", "sealed_confirmation"):
            if contamination_attestation is not None and not contamination_attestation.get("passed"):
                raise BenchError(
                    "contamination_blocked",
                    "contamination_attestation",
                    f"refusing to register {dataset_class!r} revision with contamination status={contamination_attestation.get('status')!r}",
                    "Resolve conflicts or supply missing reference corpora before registering.",
                    exit_code=4,
                )

        key = f"{dataset_id}@{revision}"
        with self._exclusive_lock():
            state = self._read_state_unlocked()
            if key in state["datasets"]:
                existing = state["datasets"][key]
                if existing["suite_digest"] != suite_digest or existing["dataset_class"] != dataset_class or existing["max_exposures"] != int(max_exposures):
                    raise BenchError(
                        "immutable_revision_conflict",
                        key,
                        f"revision {key} already exists with different content or budget",
                        "Mint a new revision instead of mutating an existing one.",
                    )
                return dict(existing)

            rec = {
                "dataset_key": key,
                "dataset_id": dataset_id,
                "revision": revision,
                "dataset_class": dataset_class,
                "suite_digest": suite_digest,
                "parent_revision": parent_revision,
                "source_families": sorted(set(source_families)),
                "status": "active",
                "policy_revoked": False,
                "max_exposures": int(max_exposures),
                "exposures_used": 0,
                "cooldown_seconds": float(cooldown_seconds),
                "last_exposed_epoch": None,
                "allow_paired_single_exposure": bool(allow_paired_single_exposure),
                "committed_request_ids": [],
                "retired_reason": None,
                "graduated_to": None,
                "created_at_utc": _utc_now(),
            }
            state["datasets"][key] = rec
            self._write_state_unlocked(state)
            return dict(rec)

    def revoke_policy(self, dataset_id: str, revision: str, *, reason: str) -> dict[str, Any]:
        key = f"{dataset_id}@{revision}"
        with self._exclusive_lock():
            state = self._read_state_unlocked()
            if key not in state["datasets"]:
                raise BenchError("missing_dataset", key, f"dataset {key} not found", "Register dataset first.")
            state["datasets"][key]["policy_revoked"] = True
            state["datasets"][key]["revoked_reason"] = reason
            self._write_state_unlocked(state)
            return dict(state["datasets"][key])

    def check_eligibility(
        self,
        *,
        request_id: str,
        request_payload: Mapping[str, Any],
        isolation_verified: bool,
        calibration_verified: bool,
        now_epoch: float | None = None,
    ) -> dict[str, Any]:
        """Read-only preflight check. Denials spend 0 exposures and trigger 0 candidate calls."""
        binding_digest = compute_request_binding_digest(request_payload)
        key = f"{request_payload['dataset_id']}@{request_payload['revision']}"
        exp_unit = str(request_payload.get("exposure_unit") or "single_arm")
        now = time.time() if now_epoch is None else float(now_epoch)

        with self._exclusive_lock():
            state = self._read_state_unlocked()
            if request_id in state["requests"]:
                existing = state["requests"][request_id]
                if existing["binding_digest"] != binding_digest:
                    return {"eligible": False, "reason": "request_payload_conflict", "existing_state": existing["state"]}
                return {
                    "eligible": False,
                    "idempotent_existing": True,
                    "reason": f"request_already_recorded:{existing['state']}",
                    "existing_record": dict(existing),
                }
            ds = state["datasets"].get(key)
            if not ds:
                return {"eligible": False, "reason": "dataset_revision_not_found"}
            if ds["status"] != "active":
                return {"eligible": False, "reason": f"dataset_not_active:{ds['status']}"}
            if ds.get("policy_revoked"):
                return {"eligible": False, "reason": "policy_revoked"}
            if ds["suite_digest"] != str(request_payload["suite_digest"]):
                return {"eligible": False, "reason": "suite_digest_mismatch"}
            if exp_unit == "paired_comparison" and not ds.get("allow_paired_single_exposure"):
                return {"eligible": False, "reason": "paired_single_exposure_not_authorized"}
            if ds["exposures_used"] >= ds["max_exposures"]:
                return {"eligible": False, "reason": "exposure_budget_exhausted"}
            if ds["cooldown_seconds"] > 0 and ds.get("last_exposed_epoch") is not None:
                rem = ds["cooldown_seconds"] - (now - float(ds["last_exposed_epoch"]))
                if rem > 0:
                    return {"eligible": False, "reason": f"cooldown_active:{round(rem, 2)}s_remaining"}
            if not calibration_verified:
                return {"eligible": False, "reason": "calibration_not_verified"}
            if ds["dataset_class"] in ("blind_validation", "sealed_confirmation") and not isolation_verified:
                return {"eligible": False, "reason": "protected_isolation_not_verified"}
            return {
                "eligible": True,
                "dataset_key": key,
                "dataset_class": ds["dataset_class"],
                "binding_digest": binding_digest,
                "exposures_remaining": ds["max_exposures"] - ds["exposures_used"],
            }

    def commit_exposure(
        self,
        *,
        request_id: str,
        request_payload: Mapping[str, Any],
        isolation_verified: bool,
        calibration_verified: bool,
        now_epoch: float | None = None,
        simulate_crash_before_commit: bool = False,
    ) -> dict[str, Any]:
        """R5.5: Atomically commit exposure BEFORE protected material reaches candidate.

        Uses OS-level `fcntl.flock` so concurrent callers racing for the final
        exposure can NEVER double-spend.
        """
        binding_digest = compute_request_binding_digest(request_payload)
        key = f"{request_payload['dataset_id']}@{request_payload['revision']}"
        exp_unit = str(request_payload.get("exposure_unit") or "single_arm")
        now = time.time() if now_epoch is None else float(now_epoch)

        with self._exclusive_lock():
            state = self._read_state_unlocked()

            # Idempotent retry / conflict check on existing request_id
            if request_id in state["requests"]:
                existing = state["requests"][request_id]
                if existing["binding_digest"] != binding_digest:
                    raise BenchError(
                        "request_payload_conflict",
                        "request_id",
                        f"request_id {request_id!r} already bound to a different payload digest",
                        "Use a fresh request_id for modified payloads.",
                        exit_code=2,
                    )
                # NEVER silently refund or redisclose on retry!
                return {
                    "committed": False,
                    "idempotent_replay": True,
                    "redisclosure_permitted": False,
                    "request_record": dict(existing),
                    "exposures_used": state["datasets"][existing["dataset_key"]]["exposures_used"],
                }

            ds = state["datasets"].get(key)
            if not ds:
                raise BenchError("dataset_revision_not_found", key, f"dataset {key} not registered", "Register dataset first.", exit_code=2)
            if ds["status"] != "active":
                raise BenchError("dataset_not_active", key, f"dataset {key} status is {ds['status']!r}", "Create a fresh revision.", exit_code=4)
            if ds.get("policy_revoked"):
                raise BenchError("policy_revoked", key, f"policy revoked for {key}", "Cannot dispatch under revoked policy.", exit_code=4)
            if ds["suite_digest"] != str(request_payload["suite_digest"]):
                raise BenchError("suite_digest_mismatch", "suite_digest", "suite_digest does not match registered dataset revision", "Pin the exact registered suite_digest.", exit_code=2)
            if exp_unit == "paired_comparison" and not ds.get("allow_paired_single_exposure"):
                raise BenchError("paired_single_exposure_not_authorized", "exposure_unit", "authority has not granted paired single-exposure billing", "Use single_arm or obtain explicit paired authority.", exit_code=4)
            if not calibration_verified:
                raise BenchError("calibration_not_verified", "calibration", "suite calibration has not passed", "Calibrate suite before committing exposure.", exit_code=4)
            if ds["dataset_class"] in ("blind_validation", "sealed_confirmation") and not isolation_verified:
                raise BenchError("protected_isolation_not_verified", "isolation", "observed host isolation is required before protected exposure", "Run on a qualified isolated host.", exit_code=4)
            if ds["exposures_used"] >= ds["max_exposures"]:
                ds["status"] = "exhausted"
                self._write_state_unlocked(state)
                raise BenchError("exposure_budget_exhausted", key, f"exposure budget exhausted ({ds['exposures_used']}/{ds['max_exposures']})", "Retire and rotate dataset.", exit_code=4)
            if ds["cooldown_seconds"] > 0 and ds.get("last_exposed_epoch") is not None:
                rem = ds["cooldown_seconds"] - (now - float(ds["last_exposed_epoch"]))
                if rem > 0:
                    raise BenchError("cooldown_active", key, f"cooldown active ({rem:.2f}s remaining)", "Wait for cooldown window to expire.", exit_code=4)

            if simulate_crash_before_commit:
                raise RuntimeError("simulated_crash_before_commit")

            # Commit atomically BEFORE disclosure
            ds["exposures_used"] = int(ds["exposures_used"]) + 1
            ds["last_exposed_epoch"] = now
            ds["committed_request_ids"].append(request_id)
            if ds["exposures_used"] >= ds["max_exposures"] and ds["dataset_class"] != "development":
                ds["status"] = "exhausted"

            req_rec = {
                "request_id": request_id,
                "dataset_key": key,
                "dataset_class": ds["dataset_class"],
                "binding_digest": binding_digest,
                "exposure_unit": exp_unit,
                "state": "committed_pre_disclosure",
                "exposure_committed": True,
                "disclosed": False,
                "terminal_receipt": None,
                "committed_at_utc": _utc_now(),
                "updated_at_utc": _utc_now(),
                "reconciled": False,
            }
            state["requests"][request_id] = req_rec
            self._write_state_unlocked(state)
            return {
                "committed": True,
                "idempotent_replay": False,
                "redisclosure_permitted": False,
                "request_record": dict(req_rec),
                "exposures_used": ds["exposures_used"],
                "exposures_remaining": ds["max_exposures"] - ds["exposures_used"],
            }

    def transition_request(
        self,
        request_id: str,
        *,
        new_state: str,
        terminal_receipt: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        allowed_transitions = {
            "committed_pre_disclosure": ("disclosed_executing", "reconciled_suspended"),
            "disclosed_executing": ("executed_unpersisted", "terminal_persisted", "reconciled_interrupted"),
            "executed_unpersisted": ("terminal_persisted", "reconciled_interrupted"),
        }
        with self._exclusive_lock():
            state = self._read_state_unlocked()
            req = state["requests"].get(request_id)
            if not req:
                raise BenchError("unknown_request", "request_id", f"request {request_id!r} not found", "Commit request first.")
            cur = req["state"]
            if new_state not in allowed_transitions.get(cur, ()):
                raise BenchError("invalid_state_transition", "state", f"cannot transition {cur!r} -> {new_state!r}", "Follow custodian lifecycle states.")
            req["state"] = new_state
            if new_state == "disclosed_executing":
                req["disclosed"] = True
            if terminal_receipt is not None:
                req["terminal_receipt"] = dict(terminal_receipt)
            if new_state.startswith("reconciled_"):
                req["reconciled"] = True
            req["updated_at_utc"] = _utc_now()
            self._write_state_unlocked(state)
            return dict(req)

    def reconcile_request(self, request_id: str, *, owner_decision: str = "suspend_no_refund") -> dict[str, Any]:
        """Reconcile ambiguous/crashed request states without ever silently refunding or redisclosing."""
        with self._exclusive_lock():
            state = self._read_state_unlocked()
            req = state["requests"].get(request_id)
            if not req:
                return {"found": False, "exposure_committed": False, "safe_to_retry_fresh": True}
            cur = req["state"]
            if cur == "terminal_persisted":
                return {
                    "found": True,
                    "state": cur,
                    "exposure_committed": True,
                    "refunded": False,
                    "redisclosure_permitted": False,
                    "terminal_receipt": req["terminal_receipt"],
                }
            if cur == "committed_pre_disclosure":
                req["state"] = "reconciled_suspended"
                req["reconciled"] = True
                req["reconciliation_note"] = f"crashed_after_commit_before_disclosure:{owner_decision}"
            elif cur in ("disclosed_executing", "executed_unpersisted"):
                req["state"] = "reconciled_interrupted"
                req["reconciled"] = True
                req["reconciliation_note"] = f"crashed_during_or_after_execution:{owner_decision}"
            req["updated_at_utc"] = _utc_now()
            self._write_state_unlocked(state)
            return {
                "found": True,
                "state": req["state"],
                "exposure_committed": True,
                "refunded": False,
                "redisclosure_permitted": False,
                "reconciled": True,
                "reconciliation_note": req.get("reconciliation_note"),
            }

    def retire_dataset(self, dataset_id: str, revision: str, *, reason: str, compromised: bool = False) -> dict[str, Any]:
        key = f"{dataset_id}@{revision}"
        with self._exclusive_lock():
            state = self._read_state_unlocked()
            ds = state["datasets"].get(key)
            if not ds:
                raise BenchError("missing_dataset", key, f"dataset {key} not found", "Register dataset first.")
            ds["status"] = "compromised" if compromised else "retired"
            ds["retired_reason"] = reason
            ds["retired_at_utc"] = _utc_now()
            self._write_state_unlocked(state)
            return dict(ds)

    def graduate_to_development(
        self,
        dataset_id: str,
        revision: str,
        *,
        new_dev_dataset_id: str,
        reviewed: bool,
        authorized: bool,
        new_suite_digest: str,
    ) -> dict[str, Any]:
        """R5.6: Only an authorized, retired, reviewed derivative may graduate to development."""
        if not reviewed or not authorized:
            raise BenchError(
                "graduation_denied",
                "graduation",
                "graduation requires both explicit independent review and authorization",
                "Complete review and obtain authorization before graduating retired material.",
                exit_code=4,
            )
        key = f"{dataset_id}@{revision}"
        with self._exclusive_lock():
            state = self._read_state_unlocked()
            ds = state["datasets"].get(key)
            if not ds:
                raise BenchError("missing_dataset", key, f"dataset {key} not found", "Register dataset first.")
            if ds["status"] not in ("retired", "exhausted", "compromised"):
                raise BenchError("graduation_active_denied", key, f"cannot graduate active dataset {key} (status={ds['status']!r})", "Retire or exhaust dataset first.", exit_code=4)
            dev_rev = f"graduated-from-{revision}"
            dev_key = f"{new_dev_dataset_id}@{dev_rev}"
            dev_rec = {
                "dataset_key": dev_key,
                "dataset_id": new_dev_dataset_id,
                "revision": dev_rev,
                "dataset_class": "development",
                "suite_digest": new_suite_digest,
                "parent_revision": key,
                "source_families": list(ds["source_families"]),
                "status": "active",
                "policy_revoked": False,
                "max_exposures": 10000,
                "exposures_used": 0,
                "cooldown_seconds": 0.0,
                "last_exposed_epoch": None,
                "allow_paired_single_exposure": True,
                "committed_request_ids": [],
                "retired_reason": None,
                "graduated_from": key,
                "auto_training_conversion_blocked": True,
                "created_at_utc": _utc_now(),
            }
            ds["graduated_to"] = dev_key
            state["datasets"][dev_key] = dev_rec
            self._write_state_unlocked(state)
            return dict(dev_rec)

    def get_dataset_status(self, dataset_id: str, revision: str) -> dict[str, Any]:
        key = f"{dataset_id}@{revision}"
        with self._exclusive_lock():
            state = self._read_state_unlocked()
            ds = state["datasets"].get(key)
            if not ds:
                raise BenchError("missing_dataset", key, f"dataset {key} not found", "Register dataset first.")
            return dict(ds)

    def record_execution_spend(
        self,
        *,
        request_id: str,
        category: str,
        cost_usd: float | None,
        wall_seconds: float,
    ) -> dict[str, Any]:
        """Keep execution spend strictly separate from dataset exposure counts."""
        row = {
            "recorded_at_utc": _utc_now(),
            "request_id": request_id,
            "category": category,
            "cost_usd": cost_usd,
            "wall_seconds": round(float(wall_seconds), 4),
        }
        with self._exclusive_lock():
            with open(self.spend_ledger_path, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(row, sort_keys=True) + "\n")
                fh.flush()
                os.fsync(fh.fileno())
        return row


class DelegatedCustodianAdapter:
    """R5.3: Delegates every exposure decision to an external authoritative custodian.

    Maintains ZERO mutable exposure counters in Scout (never double-spends an
    exposure in both Scout and a consumer). Keeps Scout execution spend in its
    own separate ledger.
    """

    custodian_kind = "delegated_external"

    def __init__(self, *, adapter_command: Sequence[str], spend_ledger_path: str) -> None:
        if not adapter_command:
            raise BenchError("missing_adapter_command", "adapter_command", "delegated custodian requires an external adapter command", "Supply the external custodian CLI command.")
        self.adapter_command = list(adapter_command)
        self.spend_ledger_path = os.path.abspath(spend_ledger_path)
        self.local_exposure_counter_maintained = False

    def _call(self, action: str, payload: Mapping[str, Any]) -> dict[str, Any]:
        req = {"schema_version": CUSTODIAN_SCHEMA_VERSION, "action": action, "payload": dict(payload)}
        try:
            proc = subprocess.run(
                self.adapter_command,
                input=json.dumps(req),
                capture_output=True,
                text=True,
                timeout=30.0,
                shell=False,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise BenchError("delegated_custodian_error", "custodian", f"delegated custodian invocation failed: {exc}", "Verify external custodian adapter command.", exit_code=4) from exc
        if proc.returncode != 0:
            raise BenchError("delegated_custodian_rejected", "custodian", proc.stderr.strip() or proc.stdout.strip() or f"exit {proc.returncode}", "Inspect external custodian rejection.", exit_code=4)
        try:
            out = json.loads(proc.stdout)
        except json.JSONDecodeError as exc:
            raise BenchError("delegated_custodian_invalid_json", "custodian", f"invalid JSON from external custodian: {exc}", "Fix external custodian JSON envelope.", exit_code=4) from exc
        if not isinstance(out, dict):
            raise BenchError("delegated_custodian_invalid_json", "custodian", "external custodian must return a JSON object", "Return a JSON object.", exit_code=4)
        return out

    def check_eligibility(self, payload: Mapping[str, Any]) -> dict[str, Any]:
        return self._call("check_eligibility", payload)

    def commit_exposure(self, payload: Mapping[str, Any]) -> dict[str, Any]:
        return self._call("commit_exposure", payload)

    def get_status(self, payload: Mapping[str, Any]) -> dict[str, Any]:
        return self._call("status", payload)

    def retire(self, payload: Mapping[str, Any]) -> dict[str, Any]:
        return self._call("retire", payload)

    def record_execution_spend(self, *, request_id: str, category: str, cost_usd: float | None, wall_seconds: float) -> dict[str, Any]:
        os.makedirs(os.path.dirname(self.spend_ledger_path), mode=0o700, exist_ok=True)
        row = {
            "recorded_at_utc": _utc_now(),
            "request_id": request_id,
            "category": category,
            "cost_usd": cost_usd,
            "wall_seconds": round(float(wall_seconds), 4),
            "custodian_kind": self.custodian_kind,
        }
        with open(self.spend_ledger_path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(row, sort_keys=True) + "\n")
        return row

"""Scout M1.5 Generic Target Bindings, Specialization Evaluation & R8 Economics (R7 & R8).

Domain-neutral, stdlib-only (Python 3.9+) implementation:
- `validate_target_binding`: validates `scout.target-binding/v1` for all 5
  target kinds (`software`, `frontier_harness`, `local_inference`,
  `model_specialization`, `rl_policy_contract`).
- `evaluate_specialization_observations`: evaluates matched base-only vs
  specialized observations using consumer-supplied independent serving
  attestations. Strictly enforces:
  * unique `case_id` membership (duplicate case IDs rejected as `invalid_evidence`)
  * explicit boolean `base_passed` AND `specialized_passed` (missing outcomes -> `invalid_evidence`)
  * independent serving attestation for BOTH `observed_served_base_digest` AND
    `observed_served_adapter_digest` on every `model_invoked` row
  * mandatory confirmed general-purpose regression coverage (missing -> `invalid_evidence`)
  * monotonic `calibration_only_non_promotable` enforcement (never overridden)
  * fail-closed artifact verification when `spec.verified_on_disk` reports missing/unverified files
  * family-clustered paired deltas with uncertainty and mandatory regression gate.
- `summarize_m15_economics`: accounts for authoring (planner/creator/rejected),
  environment creation, calibration, participant, and verification spend,
  preserving unknown costs (`None`) and separating cost channels.
- `build_evidence_reference`: emits stable, scoped `scout.evidence-ref/v1`
  references keeping protected case details strictly opaque inside the custodian.
"""

from __future__ import annotations

import datetime
import hashlib
import json
import math
from collections.abc import Mapping, Sequence
from typing import Any

from .errors import BenchError
from .isolation import SENTINEL_RE

TARGET_BINDING_SCHEMA_VERSION = "scout.target-binding/v1"
EVALUATION_POPULATION_SCHEMA_VERSION = "scout.evaluation-population/v1"
EVIDENCE_REF_SCHEMA_VERSION = "scout.evidence-ref/v1"
M15_ECONOMICS_SCHEMA_VERSION = "scout.m15-economics/v1"

ALLOWED_POPULATION_CASE_KINDS = frozenset({
    "ordinary",
    "mutation",
    "general",
    "refusal",
    "control",
})

ALLOWED_TARGET_KINDS = frozenset({
    "software",
    "frontier_harness",
    "local_inference",
    "model_specialization",
    "rl_policy_contract",
})

ALLOWED_VERDICT_STATES = frozenset({
    "pass",
    "fail",
    "unverified",
    "blocked",
    "invalid_evidence",
})

ALLOWED_AUDIENCES = frozenset({
    "public",
    "development",
    "custodian_private",
})


def _utc_now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _canonical_sha256(obj: Any) -> str:
    data = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def validate_target_binding(binding: Mapping[str, Any]) -> dict[str, Any]:
    """R7: Validate a generic `scout.target-binding/v1` target contract."""
    if not isinstance(binding, Mapping):
        raise BenchError("invalid_target_binding", "$", "target binding must be a mapping", "Provide a JSON/YAML object.")
    if binding.get("schema_version") != TARGET_BINDING_SCHEMA_VERSION:
        raise BenchError(
            "unsupported_version",
            "schema_version",
            f"expected {TARGET_BINDING_SCHEMA_VERSION!r}",
            f"Set schema_version to {TARGET_BINDING_SCHEMA_VERSION!r}.",
        )
    kind = str(binding.get("target_kind") or "")
    if kind not in ALLOWED_TARGET_KINDS:
        raise BenchError(
            "invalid_target_kind",
            "target_kind",
            f"unsupported target_kind {kind!r}",
            f"Use one of: {', '.join(sorted(ALLOWED_TARGET_KINDS))}.",
        )
    tid = str(binding.get("target_id") or "").strip()
    if not tid:
        raise BenchError("missing_field", "target_id", "target_id must be non-empty", "Provide a target_id.")

    req_by_kind: dict[str, tuple[str, ...]] = {
        "software": ("package_digest", "interface", "configuration"),
        "frontier_harness": ("harness_version", "available_tools", "role", "model_policy"),
        "local_inference": ("model_artifact_digest", "runtime", "decoding_policy"),
        "model_specialization": (
            "base_model_digest",
            "adapter_digest",
            "serving_scale",
            "runtime",
            "tokenizer_digest",
            "routing_policy",
        ),
        "rl_policy_contract": ("candidate_identity", "environment_revision", "named_outcome_metrics"),
    }
    spec = binding.get("spec")
    if not isinstance(spec, Mapping):
        raise BenchError("missing_field", "spec", "spec must be a mapping", "Add a spec object matching target_kind.")
    missing = [f for f in req_by_kind[kind] if f not in spec or spec[f] is None or spec[f] == ""]
    if missing:
        raise BenchError(
            "missing_field",
            f"spec.{missing[0]}",
            f"target_kind={kind!r} missing required spec field(s): {', '.join(missing)}",
            f"Populate required fields for {kind!r}.",
        )

    out: dict[str, Any] = {
        "schema_version": TARGET_BINDING_SCHEMA_VERSION,
        "target_id": tid,
        "target_kind": kind,
        "spec": dict(spec),
        "binding_digest": _canonical_sha256({"target_id": tid, "target_kind": kind, "spec": dict(spec)}),
    }
    if kind == "rl_policy_contract":
        out["synthetic_contract_only"] = True
        out["training_external"] = True
    return out


def build_evaluation_population_manifest(
    *,
    dataset_id: str,
    dataset_revision: str,
    cases: Sequence[Mapping[str, Any]],
    source_manifest_digest: str | None = None,
    frozen_before_execution: bool = True,
) -> dict[str, Any]:
    """Build a canonical, tamper-evident `scout.evaluation-population/v1` manifest."""
    did = str(dataset_id).strip()
    drev = str(dataset_revision).strip()
    if not did:
        raise BenchError("missing_field", "dataset_id", "dataset_id must be non-empty", "Provide a dataset_id.")
    if not drev:
        raise BenchError("missing_field", "dataset_revision", "dataset_revision must be non-empty", "Provide a dataset_revision.")
    if not cases:
        raise BenchError("empty_population", "cases", "population manifest must contain at least one case", "Add expected cases.")

    norm_cases: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    for idx, raw_c in enumerate(cases):
        if not isinstance(raw_c, Mapping):
            raise BenchError("invalid_population_case", f"cases[{idx}]", "case entry must be a mapping", "Provide a case object.")
        cid = str(raw_c.get("case_id") or "").strip()
        fam = str(raw_c.get("source_family_id") or "").strip()
        ckind = str(raw_c.get("case_kind") or "ordinary").strip()
        req_ctrl = bool(raw_c.get("required_control", ckind == "general"))
        if not cid:
            raise BenchError("missing_field", f"cases[{idx}].case_id", "case_id must be non-empty", "Provide case_id.")
        if cid in seen_ids:
            raise BenchError("duplicate_case_id", f"cases[{idx}].case_id", f"duplicate case_id {cid!r}", "Ensure every population case_id is unique.")
        if not fam or fam.lower() == "unknown":
            raise BenchError("missing_field", f"cases[{idx}].source_family_id", f"case {cid!r} missing source_family_id", "Provide source_family_id.")
        if ckind not in ALLOWED_POPULATION_CASE_KINDS:
            raise BenchError(
                "invalid_case_kind",
                f"cases[{idx}].case_kind",
                f"unsupported case_kind {ckind!r}",
                f"Use one of: {', '.join(sorted(ALLOWED_POPULATION_CASE_KINDS))}.",
            )
        seen_ids.add(cid)
        norm_cases.append({
            "case_id": cid,
            "source_family_id": fam,
            "case_kind": ckind,
            "required_control": req_ctrl,
        })

    norm_cases.sort(key=lambda c: c["case_id"])
    body: dict[str, Any] = {
        "schema_version": EVALUATION_POPULATION_SCHEMA_VERSION,
        "dataset_id": did,
        "dataset_revision": drev,
        "source_manifest_digest": str(source_manifest_digest).strip() if source_manifest_digest else None,
        "frozen_before_execution": bool(frozen_before_execution),
        "cases": norm_cases,
    }
    pop_digest = _canonical_sha256(body)
    out = dict(body)
    out["case_count"] = len(norm_cases)
    out["population_digest"] = pop_digest
    return out


def validate_evaluation_population_manifest(doc: Mapping[str, Any]) -> dict[str, Any]:
    """Validate an authoritative `scout.evaluation-population/v1` manifest fail-closed."""
    if not isinstance(doc, Mapping):
        raise BenchError("invalid_population_manifest", "$", "population manifest must be a mapping", "Provide a JSON/YAML object.")
    if doc.get("schema_version") != EVALUATION_POPULATION_SCHEMA_VERSION:
        raise BenchError(
            "unsupported_version",
            "schema_version",
            f"expected {EVALUATION_POPULATION_SCHEMA_VERSION!r}",
            f"Set schema_version to {EVALUATION_POPULATION_SCHEMA_VERSION!r}.",
        )
    if doc.get("derived_from_observations") is True:
        raise BenchError(
            "observation_derived_population_forbidden",
            "derived_from_observations",
            "population manifest cannot be derived from observations",
            "Freeze the authoritative population manifest independently before execution.",
        )
    if doc.get("frozen_before_execution") is not True:
        raise BenchError(
            "unfrozen_population_manifest",
            "frozen_before_execution",
            "population manifest must declare frozen_before_execution=true",
            "Freeze the authoritative population manifest independently before execution.",
        )
    raw_cases = doc.get("cases")
    if not isinstance(raw_cases, Sequence) or isinstance(raw_cases, (str, bytes)) or not raw_cases:
        raise BenchError("empty_population", "cases", "cases must be a non-empty list", "Include all expected dataset cases.")

    rebuilt = build_evaluation_population_manifest(
        dataset_id=str(doc.get("dataset_id") or ""),
        dataset_revision=str(doc.get("dataset_revision") or ""),
        cases=raw_cases,
        source_manifest_digest=str(doc["source_manifest_digest"]) if doc.get("source_manifest_digest") else None,
        frozen_before_execution=True,
    )
    claimed_digest = str(doc.get("population_digest") or "").strip()
    if not claimed_digest or claimed_digest != rebuilt["population_digest"]:
        raise BenchError(
            "population_digest_mismatch",
            "population_digest",
            f"population_digest mismatch (claimed={claimed_digest!r}, computed={rebuilt['population_digest']!r})",
            "Use an unmodified authoritative population manifest whose population_digest matches its canonical contents.",
        )
    rebuilt["case_map"] = {c["case_id"]: c for c in rebuilt["cases"]}
    return rebuilt


def evaluate_specialization_observations(
    *,
    target_binding: Mapping[str, Any],
    observations: Sequence[Mapping[str, Any]],
    min_lift_over_base: float = 0.15,
    max_general_regression: float = -0.05,
    max_family_regression: float = -0.05,
    required_families: Sequence[str] | None = None,
    min_mutation_pass_rate: float = 0.80,
    require_positive_family_ci_lower: bool = True,
    dataset_class: str = "development",
    consumer_promotion_policy_allows: bool = False,
    expected_case_ids: Sequence[str] | None = None,
    population_manifest: Mapping[str, Any] | None = None,
    expected_population_digest: str | None = None,
    exploratory_unqualified: bool = False,
    require_population_manifest: bool = False,
) -> dict[str, Any]:
    """R7 / G7 / F01: Evaluate matched base-only vs specialized observations fail-closed.

    Enforces:
    - Non-empty observations with unique `case_id`s and explicit `source_family_id`s.
    - Explicit boolean `base_passed` AND `specialized_passed` on every row (missing -> `invalid_evidence`).
    - Independent serving attestation for BOTH `observed_served_base_digest` AND
      `observed_served_adapter_digest` on every `model_invoked` row.
    - Mandatory general-purpose regression coverage (`len(general_confirmed) >= 1`).
    - Monotonic non-promotability when `calibration_only_non_promotable` is True.
    - Fail-closed rejection when `spec.verified_on_disk` reports missing/unverified artifacts.
    - Optional immutable dataset membership verification via `expected_case_ids`.
    """
    validated = validate_target_binding(target_binding)
    if validated["target_kind"] != "model_specialization":
        raise BenchError("wrong_target_kind", "target_kind", "requires target_kind='model_specialization'", "Pass a model_specialization binding.")

    spec = validated["spec"]
    expected_base = str(spec["base_model_digest"])
    expected_adapter = str(spec["adapter_digest"])

    # Monotonic non-promotability flag (cannot be overridden by dataset_class or caller policy!)
    calibration_only = bool(
        spec.get("calibration_only_non_promotable", False)
        or target_binding.get("calibration_only_non_promotable", False)
    )

    invalid_reasons: list[str] = []

    # M15-R03: Propagate source benchmark run invalidation fail-closed
    raw_src_reasons = spec.get("source_run_invalid_reasons")
    src_reasons = (
        [str(r) for r in raw_src_reasons]
        if isinstance(raw_src_reasons, Sequence) and not isinstance(raw_src_reasons, (str, bytes))
        else []
    )
    if spec.get("source_run_eval_valid") is False or src_reasons:
        detail = ",".join(sorted(set(src_reasons))) if src_reasons else "source_eval_valid_false"
        invalid_reasons.append(f"source_run_invalid:{detail}")

    # Check disk artifact verification block if present on the binding
    vod = spec.get("verified_on_disk")
    if isinstance(vod, Mapping):
        failed_vod = [k for k, v in sorted(vod.items()) if v is not True]
        if failed_vod:
            invalid_reasons.append(f"unverified_target_artifacts:{','.join(failed_vod)}")
    if bool(spec.get("metadata_only_unverified", False)):
        invalid_reasons.append("metadata_only_unverified_binding")

    if not observations:
        invalid_reasons.append("empty_observations")

    total_assigned = len(observations)
    confirmed_rows: list[Mapping[str, Any]] = []
    unconfirmed_rows: list[Mapping[str, Any]] = []
    wrong_adapter_cases: list[str] = []
    wrong_base_cases: list[str] = []
    unconfirmed_base_cases: list[str] = []
    bypass_cases: list[str] = []
    routing_failures: list[str] = []
    configured_only_cases: list[str] = []
    duplicate_case_ids: list[str] = []
    missing_outcome_cases: list[str] = []
    missing_family_cases: list[str] = []
    seen_case_ids: set[str] = set()
    obs_by_case_id: dict[str, Mapping[str, Any]] = {}

    for idx, row in enumerate(observations):
        if not isinstance(row, Mapping):
            invalid_reasons.append(f"malformed_observation_row:{idx}")
            continue
        raw_cid = row.get("case_id")
        cid = str(raw_cid).strip() if isinstance(raw_cid, str) else ""
        if not cid:
            invalid_reasons.append(f"missing_case_id:{idx}")
            continue
        if cid in seen_case_ids:
            duplicate_case_ids.append(cid)
            continue
        seen_case_ids.add(cid)
        obs_by_case_id[cid] = row

        raw_fam = row.get("source_family_id")
        fam = str(raw_fam).strip() if isinstance(raw_fam, str) else ""
        if not fam or fam.lower() == "unknown":
            missing_family_cases.append(cid)

        # Require explicit boolean paired outcomes (never default missing to False!)
        bp = row.get("base_passed")
        sp = row.get("specialized_passed")
        if not isinstance(bp, bool) or not isinstance(sp, bool):
            missing_outcome_cases.append(cid)
            unconfirmed_rows.append(row)
            continue

        # Validate incomplete mutation pairs whenever twin outcomes are reported
        if str(row.get("case_kind") or "ordinary").strip() == "mutation":
            has_ta = "twin_a_passed" in row
            has_tb = "twin_b_passed" in row
            if has_ta or has_tb:
                ta = row.get("twin_a_passed")
                tb = row.get("twin_b_passed")
                if not isinstance(ta, bool) or not isinstance(tb, bool):
                    invalid_reasons.append(f"incomplete_mutation_pair:{cid}")
                    unconfirmed_rows.append(row)
                    continue
                if sp != (ta and tb):
                    invalid_reasons.append(f"mutation_pair_outcome_mismatch:{cid}")
                    unconfirmed_rows.append(row)
                    continue

        # Validate optional tokenizer digest attestation when reported
        obs_tok = row.get("observed_tokenizer_digest")
        if obs_tok is not None and str(obs_tok).strip() != str(spec["tokenizer_digest"]).strip():
            invalid_reasons.append(f"tokenizer_digest_mismatch:{cid}")
            unconfirmed_rows.append(row)
            continue

        path = str(row.get("execution_path") or "model_invoked")
        obs_adapter = row.get("observed_served_adapter_digest")
        obs_base = row.get("observed_served_base_digest")

        if path == "deterministic_bypass":
            bypass_cases.append(cid)
            continue
        if path == "routing_failure":
            routing_failures.append(cid)
            unconfirmed_rows.append(row)
            continue
        if path != "model_invoked":
            invalid_reasons.append(f"unknown_execution_path:{cid}:{path}")
            unconfirmed_rows.append(row)
            continue

        # Model invoked: BOTH base and adapter serving attestations are MANDATORY!
        if not isinstance(obs_base, str) or not obs_base.strip():
            unconfirmed_base_cases.append(cid)
            unconfirmed_rows.append(row)
            continue
        if obs_base.strip() != expected_base:
            wrong_base_cases.append(cid)
            unconfirmed_rows.append(row)
            continue
        if not isinstance(obs_adapter, str) or not obs_adapter.strip():
            configured_only_cases.append(cid)
            unconfirmed_rows.append(row)
            continue
        if obs_adapter.strip() != expected_adapter:
            wrong_adapter_cases.append(cid)
            unconfirmed_rows.append(row)
            continue
        confirmed_rows.append(row)

    # M15-R04 / F1: Authoritative immutable dataset population membership check
    # Require agreement among EVERY supplied authoritative digest (binding pin,
    # explicit caller pin, and independently recomputed manifest digest). A caller
    # may add an extra constraint, but NEVER override a frozen binding pin.
    confirmed_ids = {str(r.get("case_id") or "").strip() for r in confirmed_rows}
    binding_pop_digest = (
        str(spec.get("expected_population_digest")).strip()
        if spec.get("expected_population_digest")
        else None
    )
    explicit_pop_digest = (
        str(expected_population_digest).strip()
        if expected_population_digest
        else None
    )
    req_pop_digest = binding_pop_digest or explicit_pop_digest
    pin_conflict = bool(
        binding_pop_digest and explicit_pop_digest and binding_pop_digest != explicit_pop_digest
    )
    if pin_conflict:
        assert binding_pop_digest is not None and explicit_pop_digest is not None
        invalid_reasons.append(
            f"population_digest_pin_conflict:binding={binding_pop_digest[:12]}!=explicit={explicit_pop_digest[:12]}"
        )
    manifest_required = bool(
        require_population_manifest
        or binding_pop_digest
        or explicit_pop_digest
        or dataset_class in ("blind_validation", "sealed_confirmation")
    )

    pop_manifest_verified = False
    pop_digest_used: str | None = None
    pop_expected_count: int | None = None
    pop_missing_cases: list[str] = []
    pop_extra_cases: list[str] = []
    pop_family_mismatches: list[str] = []
    pop_kind_mismatches: list[str] = []
    pop_missing_controls: list[str] = []

    if population_manifest is not None:
        try:
            vpop = validate_evaluation_population_manifest(population_manifest)
            pop_digest_used = vpop["population_digest"]
            pop_expected_count = int(vpop["case_count"])
            binding_match = (not binding_pop_digest) or (pop_digest_used == binding_pop_digest)
            explicit_match = (not explicit_pop_digest) or (pop_digest_used == explicit_pop_digest)
            if binding_pop_digest and not binding_match:
                invalid_reasons.append(
                    f"binding_population_manifest_digest_mismatch:{pop_digest_used[:12]}!={binding_pop_digest[:12]}"
                )
            if explicit_pop_digest and not explicit_match:
                invalid_reasons.append(
                    f"explicit_population_manifest_digest_mismatch:{pop_digest_used[:12]}!={explicit_pop_digest[:12]}"
                )
            if not pin_conflict and binding_match and explicit_match:
                pop_manifest_verified = True
            pop_case_map: dict[str, dict[str, Any]] = vpop["case_map"]
            exp_set = set(pop_case_map.keys())
            pop_missing_cases = sorted(exp_set - seen_case_ids)
            pop_extra_cases = sorted(seen_case_ids - exp_set)
            for cid, exp_meta in sorted(pop_case_map.items()):
                obs_row = obs_by_case_id.get(cid)
                if obs_row is None:
                    if exp_meta.get("required_control"):
                        pop_missing_controls.append(cid)
                    continue
                obs_fam = str(obs_row.get("source_family_id") or "").strip()
                if obs_fam != exp_meta["source_family_id"]:
                    pop_family_mismatches.append(cid)
                obs_kind = str(obs_row.get("case_kind") or "ordinary").strip()
                if obs_kind != exp_meta["case_kind"]:
                    pop_kind_mismatches.append(cid)
                if exp_meta.get("required_control") and cid not in confirmed_ids:
                    pop_missing_controls.append(cid)
            if pop_missing_cases:
                invalid_reasons.append(f"dataset_membership_missing_cases:{len(pop_missing_cases)}")
            if pop_extra_cases:
                invalid_reasons.append(f"dataset_membership_unexpected_cases:{len(pop_extra_cases)}")
            if pop_family_mismatches:
                invalid_reasons.append(f"dataset_membership_family_mismatch:{len(pop_family_mismatches)}")
            if pop_kind_mismatches:
                invalid_reasons.append(f"dataset_membership_kind_mismatch:{len(pop_kind_mismatches)}")
            if pop_missing_controls:
                invalid_reasons.append(f"dataset_membership_missing_required_control:{len(pop_missing_controls)}")
        except BenchError as exc:
            invalid_reasons.append(f"invalid_population_manifest:{exc.code}")
    else:
        if expected_case_ids is not None:
            exp_set = {str(c).strip() for c in expected_case_ids if str(c).strip()}
            pop_expected_count = len(exp_set)
            pop_missing_cases = sorted(exp_set - seen_case_ids)
            pop_extra_cases = sorted(seen_case_ids - exp_set)
            if pop_missing_cases:
                invalid_reasons.append(f"dataset_membership_missing_cases:{len(pop_missing_cases)}")
            if pop_extra_cases:
                invalid_reasons.append(f"dataset_membership_unexpected_cases:{len(pop_extra_cases)}")
        # Legacy expected_case_ids NEVER sidesteps a required population digest or manifest!
        if manifest_required and not exploratory_unqualified:
            invalid_reasons.append("missing_authoritative_population_manifest")

    if duplicate_case_ids:
        invalid_reasons.append(f"duplicate_case_ids:{len(duplicate_case_ids)}")
    if missing_outcome_cases:
        invalid_reasons.append(f"missing_paired_outcomes:{len(missing_outcome_cases)}")
    if missing_family_cases:
        invalid_reasons.append(f"missing_source_family_id:{len(missing_family_cases)}")
    if wrong_adapter_cases:
        invalid_reasons.append(f"wrong_adapter_detected:{len(wrong_adapter_cases)}")
    if wrong_base_cases:
        invalid_reasons.append(f"wrong_base_model_detected:{len(wrong_base_cases)}")
    if unconfirmed_base_cases:
        invalid_reasons.append(f"unconfirmed_base_model_serving:{len(unconfirmed_base_cases)}")
    if configured_only_cases:
        invalid_reasons.append(f"unconfirmed_adapter_serving_configured_only:{len(configured_only_cases)}")

    def _rate(rows: Sequence[Mapping[str, Any]], key: str) -> float | None:
        valid_rows = [r for r in rows if isinstance(r.get(key), bool)]
        if not valid_rows:
            return None
        return round(sum(1 for r in valid_rows if r[key] is True) / len(valid_rows), 6)

    # Split target cases vs unrelated general-purpose regression cases
    target_all = [r for r in observations if isinstance(r, Mapping) and r.get("case_kind") != "general"]
    general_all = [r for r in observations if isinstance(r, Mapping) and r.get("case_kind") == "general"]
    target_confirmed = [r for r in confirmed_rows if r.get("case_kind") != "general"]
    general_confirmed = [r for r in confirmed_rows if r.get("case_kind") == "general"]

    if not general_confirmed:
        invalid_reasons.append("missing_general_regression_coverage")
    if not target_confirmed:
        invalid_reasons.append("no_confirmed_specialized_target_executions")

    # Family-clustered paired deltas and rates on confirmed target rows (unique case_ids already enforced!)
    by_family: dict[str, list[float]] = {}
    by_family_base: dict[str, list[float]] = {}
    by_family_spec: dict[str, list[float]] = {}
    for r in target_confirmed:
        fid = str(r.get("source_family_id") or "").strip()
        if not fid or fid.lower() == "unknown":
            continue
        bval = 1.0 if r["base_passed"] else 0.0
        sval = 1.0 if r["specialized_passed"] else 0.0
        by_family.setdefault(fid, []).append(sval - bval)
        by_family_base.setdefault(fid, []).append(bval)
        by_family_spec.setdefault(fid, []).append(sval)

    family_base_rates = {fid: round(sum(vals) / len(vals), 6) for fid, vals in sorted(by_family_base.items())}
    family_spec_rates = {fid: round(sum(vals) / len(vals), 6) for fid, vals in sorted(by_family_spec.items())}
    family_deltas = {fid: round(sum(vals) / len(vals), 6) for fid, vals in sorted(by_family.items())}
    fam_vals = list(family_deltas.values())
    mean_family_lift = round(sum(fam_vals) / len(fam_vals), 6) if fam_vals else None
    if len(fam_vals) >= 2 and mean_family_lift is not None:
        var = sum((x - mean_family_lift) ** 2 for x in fam_vals) / (len(fam_vals) - 1)
        se = math.sqrt(var / len(fam_vals))
        uncertainty_half_width: float | None = round(1.96 * se, 6)
    else:
        uncertainty_half_width = None

    # Mutation-pair pass rate on confirmed mutation rows (when present)
    mutation_confirmed = [r for r in target_confirmed if str(r.get("case_kind") or "ordinary").strip() == "mutation"]
    mutation_pass_rate = _rate(mutation_confirmed, "specialized_passed")

    # Required control failures from authoritative population_manifest (if provided)
    required_control_failures: list[str] = []
    required_control_regressions: list[str] = []
    if population_manifest is not None and isinstance(population_manifest.get("cases"), Sequence):
        for pcase in population_manifest["cases"]:
            if not isinstance(pcase, Mapping) or not pcase.get("required_control"):
                continue
            cid = str(pcase.get("case_id") or "").strip()
            obs_row = obs_by_case_id.get(cid)
            if obs_row is None or cid not in confirmed_ids:
                continue
            bp = bool(obs_row.get("base_passed"))
            sp = bool(obs_row.get("specialized_passed"))
            if str(pcase.get("case_kind") or "ordinary").strip() == "general":
                # General controls block regressions (base passed, specialized failed) without
                # blocking shared base+specialized false negatives.
                if bp and not sp:
                    required_control_regressions.append(cid)
                continue
            if (not sp) or (bp and not sp):
                required_control_failures.append(cid)
        required_control_failures.sort()
        required_control_regressions.sort()

    # General-purpose regression delta (specialized - base on confirmed general cases)
    gen_base = _rate(general_confirmed, "base_passed")
    gen_spec = _rate(general_confirmed, "specialized_passed")
    general_delta = round(gen_spec - gen_base, 6) if (gen_base is not None and gen_spec is not None) else None

    target_base_all = _rate(target_all, "base_passed")
    target_spec_all = _rate(target_all, "specialized_passed")
    target_base_conf = _rate(target_confirmed, "base_passed")
    target_spec_conf = _rate(target_confirmed, "specialized_passed")
    confirmed_lift = (
        round(target_spec_conf - target_base_conf, 6)
        if (target_spec_conf is not None and target_base_conf is not None)
        else None
    )

    product_blockers: list[str] = []
    if routing_failures:
        product_blockers.append(f"routing_failures:{len(routing_failures)}")
    if general_delta is not None and general_delta < max_general_regression:
        product_blockers.append(f"mandatory_general_regression:{general_delta:.4f}<{max_general_regression:.4f}")
    if confirmed_lift is not None and confirmed_lift < min_lift_over_base:
        product_blockers.append(f"insufficient_confirmed_lift:{confirmed_lift:.4f}<{min_lift_over_base:.4f}")

    # Per-family regression gate (prevents bulk aggregate gains from masking required family collapse!)
    checked_req_families = (
        [str(f).strip() for f in required_families if str(f).strip()]
        if required_families is not None
        else sorted(family_deltas.keys())
    )
    for fid in checked_req_families:
        if required_families is not None and fid not in family_deltas:
            product_blockers.append(f"required_family_missing:{fid}")
        elif fid in family_deltas and family_deltas[fid] < max_family_regression:
            product_blockers.append(
                f"required_family_regression:{fid}:{family_deltas[fid]:.4f}<{max_family_regression:.4f}"
            )

    for cid in required_control_failures:
        product_blockers.append(f"required_control_failed:{cid}")
    for cid in required_control_regressions:
        product_blockers.append(f"required_control_regression:{cid}")

    if mutation_pass_rate is not None and mutation_pass_rate < min_mutation_pass_rate:
        product_blockers.append(
            f"mutation_pass_rate_below_floor:{mutation_pass_rate:.4f}<{min_mutation_pass_rate:.4f}"
        )

    if require_positive_family_ci_lower:
        if (
            len(fam_vals) >= 2
            and mean_family_lift is not None
            and uncertainty_half_width is not None
        ):
            ci_low = round(mean_family_lift - uncertainty_half_width, 6)
            if ci_low <= 0.0:
                product_blockers.append(f"family_ci_includes_zero_or_negative:{ci_low:.4f}<=0.0000")
        elif len(fam_vals) == 1 and mean_family_lift is not None and mean_family_lift <= 0.0:
            product_blockers.append(f"family_ci_single_family_nonpositive:{mean_family_lift:.4f}<=0.0000")

    all_blockers = list(invalid_reasons) + list(product_blockers)

    if invalid_reasons:
        verdict_status = "invalid_evidence"
        passed = False
        eval_valid = False
    elif product_blockers:
        verdict_status = "fail"
        passed = False
        eval_valid = True
    else:
        verdict_status = "pass"
        passed = True
        eval_valid = True

    # Monotonic promotion gate: calibration-only bindings, exploratory runs, missing authoritative manifests,
    # non-sealed datasets, or invalid evidence NEVER qualify/promote!
    qualifying = bool(
        eval_valid
        and not exploratory_unqualified
        and pop_manifest_verified
    )
    promotion_eligible = bool(
        eval_valid
        and qualifying
        and passed
        and not calibration_only
        and not exploratory_unqualified
        and dataset_class == "sealed_confirmation"
        and consumer_promotion_policy_allows
        and len(fam_vals) >= 2
        and len(general_confirmed) >= 1
    )

    return {
        "schema_version": "scout.specialization-eval/v1",
        "evaluated_at_utc": _utc_now(),
        "target_id": validated["target_id"],
        "binding_digest": validated["binding_digest"],
        "dataset_class": dataset_class,
        "calibration_only_non_promotable": calibration_only,
        "exploratory_unqualified": bool(exploratory_unqualified),
        "qualifying": qualifying,
        "eval_valid": eval_valid,
        "verdict_status": verdict_status,
        "passed": passed,
        "promotion_eligible": promotion_eligible,
        "invalid_reasons": invalid_reasons,
        "blockers": all_blockers,
        "population_membership": {
            "authoritative_manifest_verified": pop_manifest_verified,
            "binding_population_digest": binding_pop_digest,
            "explicit_population_digest": explicit_pop_digest,
            "expected_population_digest": req_pop_digest,
            "observed_population_digest": pop_digest_used,
            "expected_case_count": pop_expected_count,
            "observed_unique_case_count": len(seen_case_ids),
            "missing_cases": pop_missing_cases,
            "extra_cases": pop_extra_cases,
            "family_mismatches": pop_family_mismatches,
            "kind_mismatches": pop_kind_mismatches,
            "missing_required_controls": pop_missing_controls,
        },
        "attribution": {
            "total_assigned_cases": total_assigned,
            "unique_case_count": len(seen_case_ids),
            "duplicate_case_count": len(duplicate_case_ids),
            "missing_paired_outcome_count": len(missing_outcome_cases),
            "confirmed_adapter_served_count": len(confirmed_rows),
            "configured_only_unconfirmed_count": len(configured_only_cases),
            "unconfirmed_base_model_count": len(unconfirmed_base_cases),
            "wrong_adapter_count": len(wrong_adapter_cases),
            "wrong_base_model_count": len(wrong_base_cases),
            "deterministic_bypass_count": len(bypass_cases),
            "routing_failure_count": len(routing_failures),
            "wrong_adapter_cases": wrong_adapter_cases,
            "deterministic_bypass_cases": bypass_cases,
            "configured_only_cases": configured_only_cases,
            "duplicate_case_ids": duplicate_case_ids,
        },
        "complete_assigned_population": {
            "target_count": len(target_all),
            "target_base_pass_rate": target_base_all,
            "target_specialized_pass_rate": target_spec_all,
            "general_count": len(general_all),
        },
        "confirmed_execution_subset": {
            "target_count": len(target_confirmed),
            "target_base_pass_rate": target_base_conf,
            "target_specialized_pass_rate": target_spec_conf,
            "confirmed_lift_over_base": confirmed_lift,
            "mutation_count": len(mutation_confirmed),
            "mutation_pass_rate": mutation_pass_rate,
            "required_control_failures": required_control_failures,
            "general_count": len(general_confirmed),
            "general_base_pass_rate": gen_base,
            "general_specialized_pass_rate": gen_spec,
            "general_delta": general_delta,
        },
        "family_clustered_paired": {
            "distinct_family_count": len(fam_vals),
            "family_base_rates": family_base_rates,
            "family_spec_rates": family_spec_rates,
            "family_deltas": family_deltas,
            "mean_family_lift": mean_family_lift,
            "ci95_half_width": uncertainty_half_width,
            "claim_scope": "statistical_family_clustered" if len(fam_vals) >= 2 else "deterministic_named_cases_only",
        },
    }


def summarize_m15_economics(
    *,
    authoring_events: Sequence[Mapping[str, Any]],
    evaluation_events: Sequence[Mapping[str, Any]],
    accepted_suites: int,
    generated_suites: int,
    rejection_reasons: Mapping[str, int],
    unique_families: Sequence[str],
    time_to_first_valid_suite_seconds: float | None,
    deterministic_replay_marginal_usd: float = 0.0,
) -> dict[str, Any]:
    """R8 / G8: Reconcile authoring, rejected work, environment, calibration, participant & verification spend."""
    categories = (
        "authoring_planner",
        "authoring_creator",
        "authoring_rejected",
        "environment_creation",
        "calibration",
        "participant",
        "verification",
        "setup",
        "rehearsal",
    )
    by_category: dict[str, dict[str, Any]] = {
        cat: {"known_usd": 0.0, "unknown_events": 0, "wall_seconds": 0.0, "event_count": 0}
        for cat in categories
    }
    by_channel: dict[str, float] = {
        "invoiced": 0.0,
        "subscription": 0.0,
        "synthetic": 0.0,
        "estimated": 0.0,
    }
    unknown_cost_events = 0
    total_known_usd = 0.0
    total_wall_s = 0.0

    for ev in list(authoring_events) + list(evaluation_events):
        cat = str(ev.get("category") or "participant")
        if cat not in by_category:
            by_category[cat] = {"known_usd": 0.0, "unknown_events": 0, "wall_seconds": 0.0, "event_count": 0}
        bucket = by_category[cat]
        bucket["event_count"] += 1
        wall = float(ev.get("wall_seconds") or 0.0)
        bucket["wall_seconds"] = round(bucket["wall_seconds"] + wall, 4)
        total_wall_s += wall

        cost = ev.get("cost_usd")
        channel = str(ev.get("cost_channel") or "invoiced")
        if cost is None or isinstance(cost, bool):
            bucket["unknown_events"] += 1
            unknown_cost_events += 1
        else:
            f_cost = float(cost)
            bucket["known_usd"] = round(bucket["known_usd"] + f_cost, 6)
            total_known_usd += f_cost
            if channel in by_channel:
                by_channel[channel] = round(by_channel[channel] + f_cost, 6)

    authoring_known_usd = round(
        by_category["authoring_planner"]["known_usd"]
        + by_category["authoring_creator"]["known_usd"]
        + by_category["authoring_rejected"]["known_usd"]
        + by_category["environment_creation"]["known_usd"],
        6,
    )
    authoring_unknown = (
        by_category["authoring_planner"]["unknown_events"]
        + by_category["authoring_creator"]["unknown_events"]
        + by_category["authoring_rejected"]["unknown_events"]
        + by_category["environment_creation"]["unknown_events"]
    )
    cost_per_accepted: float | None = None
    if accepted_suites > 0 and authoring_unknown == 0:
        cost_per_accepted = round(authoring_known_usd / accepted_suites, 6)

    return {
        "schema_version": M15_ECONOMICS_SCHEMA_VERSION,
        "generated_at_utc": _utc_now(),
        "by_category": by_category,
        "by_channel": by_channel,
        "totals": {
            "known_total_usd": round(total_known_usd, 6),
            "unknown_cost_events": unknown_cost_events,
            "cost_completeness": "complete" if unknown_cost_events == 0 else "partial_unknown_preserved",
            "total_wall_seconds": round(total_wall_s, 4),
        },
        "authoring_yield": {
            "generated_count": int(generated_suites),
            "accepted_count": int(accepted_suites),
            "rejected_count": max(0, int(generated_suites) - int(accepted_suites)),
            "acceptance_rate": round(accepted_suites / generated_suites, 6) if generated_suites > 0 else None,
            "rejection_reasons": dict(sorted((str(k), int(v)) for k, v in rejection_reasons.items())),
            "cost_per_accepted_environment_usd": cost_per_accepted,
            "time_to_first_valid_suite_seconds": time_to_first_valid_suite_seconds,
            "unique_family_coverage": len(set(unique_families)),
            "marginal_cost_per_rerun_usd": round(float(deterministic_replay_marginal_usd), 6),
            "requires_model_for_deterministic_replay": False,
        },
    }


def build_evidence_reference(
    *,
    requirement_id: str,
    case_id: str,
    control_id: str,
    observation_source: str,
    verdict_status: str,
    dataset_class: str,
    eligible_audience: str,
    artifact_digest: str,
    custodian_handle: str | None = None,
) -> dict[str, Any]:
    """R8: Create a stable, scoped evidence reference that never leaks protected details."""
    if verdict_status not in ALLOWED_VERDICT_STATES:
        raise BenchError("invalid_verdict_status", "verdict_status", f"invalid status {verdict_status!r}", f"Use one of: {', '.join(sorted(ALLOWED_VERDICT_STATES))}.")
    if eligible_audience not in ALLOWED_AUDIENCES:
        raise BenchError("invalid_audience", "eligible_audience", f"invalid audience {eligible_audience!r}", f"Use one of: {', '.join(sorted(ALLOWED_AUDIENCES))}.")

    # Protected datasets MUST stay opaque outside custodian_private
    is_protected = dataset_class in ("blind_validation", "sealed_confirmation")
    effective_audience = "custodian_private" if is_protected else eligible_audience
    opaque_case = f"opaque-{hashlib.sha256(case_id.encode()).hexdigest()[:12]}" if is_protected else case_id
    opaque_obs = "custodian_opaque_observation" if is_protected else observation_source

    body = {
        "schema_version": EVIDENCE_REF_SCHEMA_VERSION,
        "requirement_id": requirement_id,
        "case_ref": opaque_case,
        "control_ref": control_id,
        "observation_source": opaque_obs,
        "verdict_status": verdict_status,
        "dataset_class": dataset_class,
        "eligible_audience": effective_audience,
        "artifact_digest": artifact_digest,
        "custodian_handle": custodian_handle if is_protected else None,
    }
    serialized = json.dumps(body, sort_keys=True)
    if SENTINEL_RE.search(serialized):
        raise BenchError("sentinel_in_evidence_ref", "evidence_ref", "sentinel token forbidden in evidence reference", "Strip sentinel tokens.")
    body["ref_id"] = f"eref-{_canonical_sha256(body)[:16]}"
    return body

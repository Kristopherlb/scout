"""Versioned schemas, strict validation, and suite scaffolding for Scout M1.

All schemas are discoverable as JSON Schema Draft 2020-12 documents via
`get_schemas()` and exported to `schemas/bench/v1/` in the repository.
Every validation failure raises `BenchError` with explicit `field`, `reason`,
and `correction`.
"""

from __future__ import annotations

import json
import os
import re
from collections.abc import Sequence
from typing import Any

from . import (
    ACCOUNTING_MODEL_VERSION,
    ALLOWED_COST_BASES,
    ALLOWED_MODEL_POLICIES,
    ALLOWED_TRANSCRIPT_MODES,
    ATTEMPT_SCHEMA_VERSION,
    AUTHORING_PLAN_SCHEMA_VERSION,
    BUNDLE_SCHEMA_VERSION,
    CUSTODIAN_SCHEMA_VERSION,
    DECLARATIVE_SPEC_SCHEMA_VERSION,
    ENV_PLAN_SCHEMA_VERSION,
    ENV_REQUEST_SCHEMA_VERSION,
    EVIDENCE_REF_SCHEMA_VERSION,
    EXPERIMENT_SCHEMA_VERSION,
    HARBOR_IMPORT_SCHEMA_VERSION,
    PROVENANCE_SCHEMA_VERSION,
    REPORT_SCHEMA_VERSION,
    SOFTWARE_ACCEPTANCE_SCHEMA_VERSION,
    SUITE_SCHEMA_VERSION,
    SUPPORTED_FEATURES,
    TARGET_BINDING_SCHEMA_VERSION,
    TELEMETRY_EXPORT_SCHEMA_VERSION,
    TRAJECTORY_SCHEMA_VERSION,
)
from .errors import BenchError

NAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
SEMVER_RE = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+(?:-[A-Za-z0-9.-]+)?$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
ISO_UTC_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")

ALLOWED_DATA_CLASSIFICATIONS = frozenset({"public", "synthetic", "internal", "protected"})
ALLOWED_SPLITS = frozenset({"dev", "rehearsal", "validation", "sealed"})
ALLOWED_ISOLATION_PROFILES = frozenset({"local", "protected"})
ALLOWED_CONNECTIVITY_MODES = frozenset({"none", "loopback_only", "allowlist"})
ALLOWED_RESOURCE_ROLES = frozenset({"dataset", "service", "workload"})
ALLOWED_EXECUTOR_KINDS = frozenset({"deterministic", "cli_harness"})
ALLOWED_CACHE_PROFILES = frozenset({"fresh", "warmed"})
ALLOWED_GRADER_TYPES = frozenset({"builtin_assertions", "external_command"})
ALLOWED_PROVIDER_IDS = frozenset({"local", "plan-only-graph"})
ALLOWED_SCHEDULE_STRATEGIES = frozenset({"fixed", "randomized", "counterbalanced"})
ALLOWED_OUTPUT_PARSERS = frozenset({"none", "codex_jsonl", "generic_jsonl"})
ALLOWED_ADAPTERS = frozenset({"deterministic", "codex", "generic_cli"})
ALLOWED_COST_CAP_ENFORCEMENT = frozenset({"none", "advisory", "executor_enforced"})


def _req_dict(obj: Any, field: str) -> dict[str, Any]:
    if not isinstance(obj, dict):
        raise BenchError("invalid_type", field, "must be a mapping/object", f"Provide a JSON/YAML object for {field}.")
    return obj


def _req_str(obj: Any, field: str, *, allow_empty: bool = False) -> str:
    if not isinstance(obj, str):
        raise BenchError("invalid_type", field, "must be a string", f"Set {field} to a string value.")
    if not allow_empty and not obj.strip():
        raise BenchError("invalid_value", field, "must not be empty", f"Provide a non-empty string for {field}.")
    if "\x00" in obj:
        raise BenchError("invalid_value", field, "contains NUL byte", f"Remove control characters from {field}.")
    return obj


def _req_int(obj: Any, field: str, *, minimum: int | None = None, maximum: int | None = None) -> int:
    if isinstance(obj, bool) or not isinstance(obj, int):
        raise BenchError("invalid_type", field, "must be an integer", f"Set {field} to an integer.")
    if minimum is not None and obj < minimum:
        raise BenchError("invalid_value", field, f"must be >= {minimum}", f"Increase {field} to at least {minimum}.")
    if maximum is not None and obj > maximum:
        raise BenchError("invalid_value", field, f"must be <= {maximum}", f"Reduce {field} to at most {maximum}.")
    return obj


def _req_num(obj: Any, field: str, *, minimum: float | None = None, maximum: float | None = None) -> float:
    if isinstance(obj, bool) or not isinstance(obj, (int, float)):
        raise BenchError("invalid_type", field, "must be numeric", f"Set {field} to a number.")
    val = float(obj)
    if val != val or val in (float("inf"), float("-inf")):
        raise BenchError("invalid_value", field, "must be finite", f"Set {field} to a finite number.")
    if minimum is not None and val < minimum:
        raise BenchError("invalid_value", field, f"must be >= {minimum}", f"Increase {field} to at least {minimum}.")
    if maximum is not None and val > maximum:
        raise BenchError("invalid_value", field, f"must be <= {maximum}", f"Reduce {field} to at most {maximum}.")
    return val


def _req_bool(obj: Any, field: str) -> bool:
    if not isinstance(obj, bool):
        raise BenchError("invalid_type", field, "must be a boolean", f"Set {field} to true or false.")
    return obj


def _req_list(obj: Any, field: str, *, min_len: int = 0) -> list[Any]:
    if not isinstance(obj, list):
        raise BenchError("invalid_type", field, "must be a list", f"Provide a list for {field}.")
    if len(obj) < min_len:
        raise BenchError(
            "invalid_value",
            field,
            f"must contain at least {min_len} item(s)",
            f"Add at least {min_len} item(s) to {field}.",
        )
    return obj


def _check_keys(obj: dict[str, Any], field: str, required: Sequence[str], optional: Sequence[str] = ()) -> None:
    req_set = set(required)
    allowed_set = req_set | set(optional)
    missing = sorted(req_set - set(obj.keys()))
    if missing:
        raise BenchError(
            "missing_field",
            f"{field}.{missing[0]}",
            "required field is missing",
            f"Add required field '{missing[0]}' under {field}.",
        )
    unknown = sorted(set(obj.keys()) - allowed_set)
    if unknown:
        raise BenchError(
            "unknown_field",
            f"{field}.{unknown[0]}",
            f"unknown field '{unknown[0]}' is not allowed",
            f"Remove '{unknown[0]}' from {field} or check allowed fields: {', '.join(sorted(allowed_set))}.",
        )


def _check_safe_relpath(relpath: str, field: str) -> str:
    val = _req_str(relpath, field)
    if os.path.isabs(val) or val.startswith("\\") or re.match(r"^[A-Za-z]:", val):
        raise BenchError(
            "unsafe_path",
            field,
            f"path {val!r} must be relative, not absolute",
            f"Replace {field} with a relative path inside the suite directory.",
        )
    parts = re.split(r"[/\\]+", val)
    if any(p == ".." for p in parts):
        raise BenchError(
            "unsafe_path",
            field,
            f"path {val!r} contains parent traversal '..'",
            f"Keep {field} confined inside the suite directory without '..'.",
        )
    return val


def validate_suite_manifest(doc: Any, *, suite_dir: str | None = None) -> dict[str, Any]:
    """Validate a `scout.suite/v1` manifest WITHOUT executing any package code."""
    root = _req_dict(doc, "$")
    _check_keys(
        root,
        "$",
        required=(
            "schema_version",
            "suite_id",
            "version",
            "description",
            "compatible_scout_versions",
            "required_features",
            "data_permissions",
            "input_schema",
            "task_families",
            "generator",
            "verifier",
            "cleanup",
        ),
        optional=("asset_allowlist", "calibration", "environment_template", "metadata"),
    )
    if root["schema_version"] != SUITE_SCHEMA_VERSION:
        raise BenchError(
            "unsupported_version",
            "$.schema_version",
            f"expected {SUITE_SCHEMA_VERSION!r}, got {root['schema_version']!r}",
            f"Set schema_version to {SUITE_SCHEMA_VERSION!r}.",
        )
    suite_id = _req_str(root["suite_id"], "$.suite_id")
    if not NAME_RE.fullmatch(suite_id):
        raise BenchError(
            "invalid_value",
            "$.suite_id",
            f"invalid suite identifier {suite_id!r}",
            "Use lowercase alphanumeric characters, '.', '_', or '-' starting with [a-z0-9].",
        )
    version = _req_str(root["version"], "$.version")
    if not SEMVER_RE.fullmatch(version):
        raise BenchError(
            "invalid_value",
            "$.version",
            f"version {version!r} is not semver",
            "Use MAJOR.MINOR.PATCH (e.g. '1.0.0').",
        )
    _req_str(root["description"], "$.description")
    compat = _req_list(root["compatible_scout_versions"], "$.compatible_scout_versions", min_len=1)
    for i, item in enumerate(compat):
        _req_str(item, f"$.compatible_scout_versions[{i}]")

    req_features = _req_list(root["required_features"], "$.required_features")
    unsupported: list[str] = []
    for i, feat in enumerate(req_features):
        name = _req_str(feat, f"$.required_features[{i}]")
        if name not in SUPPORTED_FEATURES:
            unsupported.append(name)
    if unsupported:
        raise BenchError(
            "unsupported_feature",
            "$.required_features",
            f"unknown or unsupported required feature(s): {', '.join(sorted(unsupported))}",
            f"Remove unsupported features or upgrade Scout. Supported features: {', '.join(sorted(SUPPORTED_FEATURES))}.",
        )

    perms = _req_dict(root["data_permissions"], "$.data_permissions")
    _check_keys(
        perms,
        "$.data_permissions",
        required=("classification", "allowed_splits", "network_egress_allowed", "training_eligible"),
        optional=("max_export_fields",),
    )
    classification = _req_str(perms["classification"], "$.data_permissions.classification")
    if classification not in ALLOWED_DATA_CLASSIFICATIONS:
        raise BenchError(
            "invalid_value",
            "$.data_permissions.classification",
            f"unsupported classification {classification!r}",
            f"Use one of: {', '.join(sorted(ALLOWED_DATA_CLASSIFICATIONS))}.",
        )
    splits = _req_list(perms["allowed_splits"], "$.data_permissions.allowed_splits", min_len=1)
    for i, sp in enumerate(splits):
        val = _req_str(sp, f"$.data_permissions.allowed_splits[{i}]")
        if val not in ALLOWED_SPLITS:
            raise BenchError(
                "invalid_value",
                f"$.data_permissions.allowed_splits[{i}]",
                f"unsupported split {val!r}",
                f"Use one of: {', '.join(sorted(ALLOWED_SPLITS))}.",
            )
    _req_bool(perms["network_egress_allowed"], "$.data_permissions.network_egress_allowed")
    _req_bool(perms["training_eligible"], "$.data_permissions.training_eligible")

    input_schema = _req_dict(root["input_schema"], "$.input_schema")
    _check_keys(input_schema, "$.input_schema", required=("schema_version", "artifact_format", "required_files"), optional=("parameter_defaults",))
    _req_str(input_schema["schema_version"], "$.input_schema.schema_version")
    _req_str(input_schema["artifact_format"], "$.input_schema.artifact_format")
    req_files = _req_list(input_schema["required_files"], "$.input_schema.required_files", min_len=1)
    for i, rf in enumerate(req_files):
        _check_safe_relpath(rf, f"$.input_schema.required_files[{i}]")

    families = _req_list(root["task_families"], "$.task_families", min_len=1)
    seen_families: set[str] = set()
    for i, fam in enumerate(families):
        fobj = _req_dict(fam, f"$.task_families[{i}]")
        _check_keys(
            fobj,
            f"$.task_families[{i}]",
            required=("family_id", "role", "allowed_actions", "budget_seconds"),
            optional=("description", "supports_refusal", "dependencies", "memory_mb"),
        )
        fid = _req_str(fobj["family_id"], f"$.task_families[{i}].family_id")
        if not NAME_RE.fullmatch(fid):
            raise BenchError("invalid_value", f"$.task_families[{i}].family_id", f"invalid family_id {fid!r}", "Use lowercase alphanumeric ._-.")
        if fid in seen_families:
            raise BenchError("duplicate_id", f"$.task_families[{i}].family_id", f"duplicate family_id {fid!r}", "Ensure every task family has a unique family_id.")
        seen_families.add(fid)
        _req_str(fobj["role"], f"$.task_families[{i}].role")
        actions = _req_list(fobj["allowed_actions"], f"$.task_families[{i}].allowed_actions", min_len=1)
        for j, act in enumerate(actions):
            _req_str(act, f"$.task_families[{i}].allowed_actions[{j}]")
        _req_num(fobj["budget_seconds"], f"$.task_families[{i}].budget_seconds", minimum=0.1)
        if "memory_mb" in fobj:
            _req_int(fobj["memory_mb"], f"$.task_families[{i}].memory_mb", minimum=16)

    gen = _req_dict(root["generator"], "$.generator")
    _check_keys(gen, "$.generator", required=("version", "command", "deterministic"), optional=("default_seed", "default_clock", "rehearsal_seed"))
    _req_str(gen["version"], "$.generator.version")
    gen_cmd = _req_list(gen["command"], "$.generator.command", min_len=1)
    for i, token in enumerate(gen_cmd):
        _req_str(token, f"$.generator.command[{i}]")
    _req_bool(gen["deterministic"], "$.generator.deterministic")
    if "default_clock" in gen and gen["default_clock"] is not None:
        clk = _req_str(gen["default_clock"], "$.generator.default_clock")
        if not ISO_UTC_RE.fullmatch(clk):
            raise BenchError("invalid_value", "$.generator.default_clock", "must be ISO-8601 UTC (YYYY-MM-DDTHH:MM:SSZ)", "Use e.g. '2026-01-01T00:00:00Z'.")

    ver = _req_dict(root["verifier"], "$.verifier")
    _check_keys(
        ver,
        "$.verifier",
        required=("version", "type", "score_dimensions", "hard_gates"),
        optional=("command", "rubric_anchors", "timeout_seconds", "cost_usd_per_grade", "cost_basis"),
    )
    _req_str(ver["version"], "$.verifier.version")
    vtype = _req_str(ver["type"], "$.verifier.type")
    if vtype not in ALLOWED_GRADER_TYPES:
        raise BenchError(
            "invalid_value",
            "$.verifier.type",
            f"unsupported verifier type {vtype!r}",
            f"Use one of: {', '.join(sorted(ALLOWED_GRADER_TYPES))}.",
        )
    if vtype == "external_command":
        vcmd = _req_list(ver.get("command"), "$.verifier.command", min_len=1)
        for i, tok in enumerate(vcmd):
            _req_str(tok, f"$.verifier.command[{i}]")
    dims = _req_list(ver["score_dimensions"], "$.verifier.score_dimensions", min_len=1)
    for i, dim in enumerate(dims):
        dobj = _req_dict(dim, f"$.verifier.score_dimensions[{i}]")
        _check_keys(dobj, f"$.verifier.score_dimensions[{i}]", required=("name", "weight", "min_pass"), optional=("description", "kind"))
        _req_str(dobj["name"], f"$.verifier.score_dimensions[{i}].name")
        _req_num(dobj["weight"], f"$.verifier.score_dimensions[{i}].weight", minimum=0.0)
        _req_num(dobj["min_pass"], f"$.verifier.score_dimensions[{i}].min_pass", minimum=0.0, maximum=1.0)
    gates = _req_list(ver["hard_gates"], "$.verifier.hard_gates")
    for i, g in enumerate(gates):
        _req_str(g, f"$.verifier.hard_gates[{i}]")
    if "timeout_seconds" in ver:
        _req_num(ver["timeout_seconds"], "$.verifier.timeout_seconds", minimum=1.0)
    if "cost_usd_per_grade" in ver and ver["cost_usd_per_grade"] is not None:
        _req_num(ver["cost_usd_per_grade"], "$.verifier.cost_usd_per_grade", minimum=0.0)
    if "cost_basis" in ver and ver["cost_basis"] is not None:
        cbasis = _req_str(ver["cost_basis"], "$.verifier.cost_basis")
        if cbasis not in ALLOWED_COST_BASES:
            raise BenchError(
                "invalid_value",
                "$.verifier.cost_basis",
                f"unsupported verifier cost_basis {cbasis!r}",
                f"Use one of: {', '.join(sorted(ALLOWED_COST_BASES))}.",
            )

    cleanup = _req_dict(root["cleanup"], "$.cleanup")
    _check_keys(cleanup, "$.cleanup", required=("reset_mode", "preserve_evidence"), optional=("owned_paths",))
    rmode = _req_str(cleanup["reset_mode"], "$.cleanup.reset_mode")
    if rmode not in ("per_attempt_dir", "snapshot_restore"):
        raise BenchError("invalid_value", "$.cleanup.reset_mode", f"unsupported reset_mode {rmode!r}", "Use 'per_attempt_dir' or 'snapshot_restore'.")
    _req_bool(cleanup["preserve_evidence"], "$.cleanup.preserve_evidence")

    if "asset_allowlist" in root and root["asset_allowlist"] is not None:
        allow = _req_list(root["asset_allowlist"], "$.asset_allowlist")
        for i, item in enumerate(allow):
            _check_safe_relpath(item, f"$.asset_allowlist[{i}]")

    if suite_dir is not None:
        # Verify referenced local scripts exist inside suite_dir without executing them.
        for label, cmd_list in (("$.generator.command", gen_cmd), ("$.verifier.command", ver.get("command") or [])):
            if not cmd_list:
                continue
            for idx, tok in enumerate(cmd_list):
                if tok.startswith("./") or tok.endswith((".py", ".sh")):
                    if os.path.isabs(tok) or ".." in tok.split("/"):
                        raise BenchError(
                            "unsafe_path",
                            f"{label}[{idx}]",
                            f"script path {tok!r} escapes suite directory",
                            "Reference suite scripts with relative paths inside the suite directory.",
                        )
                    candidate = os.path.realpath(os.path.join(suite_dir, tok))
                    suite_real = os.path.realpath(suite_dir)
                    if candidate != suite_real and not candidate.startswith(suite_real + os.sep):
                        raise BenchError(
                            "unsafe_path",
                            f"{label}[{idx}]",
                            f"script path {tok!r} resolves outside suite directory",
                            "Keep all suite executables inside the suite package.",
                        )
                    if not os.path.isfile(candidate):
                        raise BenchError(
                            "missing_dependency",
                            f"{label}[{idx}]",
                            f"referenced suite file {tok!r} does not exist",
                            f"Create {tok!r} inside {suite_dir} or update {label}.",
                        )

    return root


def validate_experiment_config(doc: Any) -> dict[str, Any]:
    """Validate a `scout.experiment/v1` comparison configuration."""
    root = _req_dict(doc, "$")
    _check_keys(
        root,
        "$",
        required=("schema_version", "experiment_id", "suite_path", "profile", "seed", "arms"),
        optional=(
            "clock",
            "split",
            "repeats",
            "sequential",
            "randomize_order",
            "schedule_strategy",
            "directed_cases",
            "linked_parent_run_id",
            "rehearse_before_run",
            "calibrate_before_run",
            "budgets",
            "pricing_snapshot",
            "env_request_path",
            "provider",
            "setup_effort_seconds",
            "setup_cost_usd",
            "baseline_arm",
            "metadata",
        ),
    )
    if root["schema_version"] != EXPERIMENT_SCHEMA_VERSION:
        raise BenchError(
            "unsupported_version",
            "$.schema_version",
            f"expected {EXPERIMENT_SCHEMA_VERSION!r}, got {root['schema_version']!r}",
            f"Set schema_version to {EXPERIMENT_SCHEMA_VERSION!r}.",
        )
    exp_id = _req_str(root["experiment_id"], "$.experiment_id")
    if not NAME_RE.fullmatch(exp_id):
        raise BenchError("invalid_value", "$.experiment_id", f"invalid experiment_id {exp_id!r}", "Use lowercase alphanumeric ._-.")
    _req_str(root["suite_path"], "$.suite_path")
    profile = _req_str(root["profile"], "$.profile")
    if profile not in ALLOWED_ISOLATION_PROFILES:
        raise BenchError(
            "invalid_value",
            "$.profile",
            f"unsupported profile {profile!r}",
            f"Set profile to one of: {', '.join(sorted(ALLOWED_ISOLATION_PROFILES))}.",
        )
    _req_int(root["seed"], "$.seed", minimum=0)
    if "repeats" in root:
        _req_int(root["repeats"], "$.repeats", minimum=1, maximum=100)
    if "clock" in root and root["clock"] is not None:
        clk = _req_str(root["clock"], "$.clock")
        if not ISO_UTC_RE.fullmatch(clk):
            raise BenchError("invalid_value", "$.clock", "must be ISO-8601 UTC", "Use e.g. '2026-01-01T00:00:00Z'.")
    if "split" in root and root["split"] is not None:
        sp = _req_str(root["split"], "$.split")
        if sp not in ALLOWED_SPLITS:
            raise BenchError("invalid_value", "$.split", f"unsupported split {sp!r}", f"Use one of: {', '.join(sorted(ALLOWED_SPLITS))}.")
    if "provider" in root and root["provider"] is not None:
        prov = _req_str(root["provider"], "$.provider")
        if prov not in ALLOWED_PROVIDER_IDS:
            raise BenchError("invalid_value", "$.provider", f"unsupported provider {prov!r}", f"Use one of: {', '.join(sorted(ALLOWED_PROVIDER_IDS))}.")
    if "schedule_strategy" in root and root["schedule_strategy"] is not None:
        strat = _req_str(root["schedule_strategy"], "$.schedule_strategy")
        if strat not in ALLOWED_SCHEDULE_STRATEGIES:
            raise BenchError(
                "invalid_value",
                "$.schedule_strategy",
                f"unsupported schedule_strategy {strat!r}",
                f"Use one of: {', '.join(sorted(ALLOWED_SCHEDULE_STRATEGIES))}.",
            )
    if "directed_cases" in root and root["directed_cases"] is not None:
        dc = _req_list(root["directed_cases"], "$.directed_cases")
        for i, item in enumerate(dc):
            _req_str(item, f"$.directed_cases[{i}]")
    if "linked_parent_run_id" in root and root["linked_parent_run_id"] is not None:
        _req_str(root["linked_parent_run_id"], "$.linked_parent_run_id")

    arms = _req_list(root["arms"], "$.arms", min_len=1)
    arm_names: set[str] = set()
    for i, arm in enumerate(arms):
        aobj = _req_dict(arm, f"$.arms[{i}]")
        _check_keys(
            aobj,
            f"$.arms[{i}]",
            required=("name", "executor"),
            optional=(
                "cache_profile",
                "tool_grants",
                "required_tools",
                "rehearsal_command",
                "model_policy",
                "provider",
                "model_id",
                "model_revision",
                "require_exact_revision",
                "model_spec",
                "effort",
                "sampling",
                "limits",
                "context_settings",
                "parameters",
                "budget_seconds",
                "max_retries",
                "retry_backoff_seconds",
                "env_allowlist",
                "network_egress",
                "usage_mode",
                "require_metering",
                "allow_retrospective_cost_estimate",
                "transcript_mode",
                "session_persistence",
                "enabled_config_sources",
                "delegation_enabled",
            ),
        )
        aname = _req_str(aobj["name"], f"$.arms[{i}].name")
        if aname in arm_names:
            raise BenchError("duplicate_id", f"$.arms[{i}].name", f"duplicate arm name {aname!r}", "Give each experimental arm a unique name.")
        arm_names.add(aname)
        ex = _req_dict(aobj["executor"], f"$.arms[{i}].executor")
        _check_keys(
            ex,
            f"$.arms[{i}].executor",
            required=("kind", "command"),
            optional=(
                "timeout_seconds",
                "sandbox",
                "usage_file",
                "pricing_key",
                "authorized_paid",
                "max_cost_usd",
                "max_cost_per_dispatch_usd",
                "cost_cap_enforcement",
                "output_parser",
                "allow_retrospective_cost_estimate",
                "codex_home_mode",
                "adapter",
                "arg_templates",
                "observed_binaries",
            ),
        )
        if "observed_binaries" in ex and ex["observed_binaries"] is not None:
            obs_bins = _req_list(ex["observed_binaries"], f"$.arms[{i}].executor.observed_binaries")
            seen_obs_names: set[str] = set()
            seen_obs_envs: set[str] = set()
            for j, ob in enumerate(obs_bins):
                ob_obj = _req_dict(ob, f"$.arms[{i}].executor.observed_binaries[{j}]")
                _check_keys(
                    ob_obj,
                    f"$.arms[{i}].executor.observed_binaries[{j}]",
                    required=("name", "env_var"),
                    optional=(
                        "expected_sha256",
                        "expected_sha256_env",
                        "capture_json_stdout",
                        "capture_jsonrpc_stdin",
                    ),
                )
                ob_name = _req_str(ob_obj["name"], f"$.arms[{i}].executor.observed_binaries[{j}].name")
                ob_env = _req_str(ob_obj["env_var"], f"$.arms[{i}].executor.observed_binaries[{j}].env_var")
                if not NAME_RE.fullmatch(ob_name):
                    raise BenchError(
                        "invalid_value",
                        f"$.arms[{i}].executor.observed_binaries[{j}].name",
                        f"invalid binary name {ob_name!r}",
                        "Use lowercase alphanumeric characters, '.', '_', or '-' starting with [a-z0-9].",
                    )
                if ob_name in seen_obs_names:
                    raise BenchError(
                        "duplicate_id",
                        f"$.arms[{i}].executor.observed_binaries[{j}].name",
                        f"duplicate observed binary name {ob_name!r}",
                        "Give each observed_binaries entry a unique name.",
                    )
                if ob_env in seen_obs_envs:
                    raise BenchError(
                        "duplicate_id",
                        f"$.arms[{i}].executor.observed_binaries[{j}].env_var",
                        f"duplicate observed binary env_var {ob_env!r}",
                        "Give each observed_binaries entry a unique env_var.",
                    )
                seen_obs_names.add(ob_name)
                seen_obs_envs.add(ob_env)
                if "expected_sha256" in ob_obj and ob_obj["expected_sha256"] is not None:
                    esha = _req_str(ob_obj["expected_sha256"], f"$.arms[{i}].executor.observed_binaries[{j}].expected_sha256")
                    if not SHA256_RE.fullmatch(esha):
                        raise BenchError(
                            "invalid_value",
                            f"$.arms[{i}].executor.observed_binaries[{j}].expected_sha256",
                            "must be a 64-character lowercase hex SHA-256 digest",
                            "Provide a valid lowercase hex SHA-256 digest or omit expected_sha256.",
                        )
                if "expected_sha256_env" in ob_obj and ob_obj["expected_sha256_env"] is not None:
                    _req_str(ob_obj["expected_sha256_env"], f"$.arms[{i}].executor.observed_binaries[{j}].expected_sha256_env")
                if "capture_json_stdout" in ob_obj and ob_obj["capture_json_stdout"] is not None:
                    _req_bool(ob_obj["capture_json_stdout"], f"$.arms[{i}].executor.observed_binaries[{j}].capture_json_stdout")
                if "capture_jsonrpc_stdin" in ob_obj and ob_obj["capture_jsonrpc_stdin"] is not None:
                    _req_bool(ob_obj["capture_jsonrpc_stdin"], f"$.arms[{i}].executor.observed_binaries[{j}].capture_jsonrpc_stdin")
        ekind = _req_str(ex["kind"], f"$.arms[{i}].executor.kind")
        if ekind not in ALLOWED_EXECUTOR_KINDS:
            raise BenchError("invalid_value", f"$.arms[{i}].executor.kind", f"unsupported executor kind {ekind!r}", f"Use one of: {', '.join(sorted(ALLOWED_EXECUTOR_KINDS))}.")
        cmd = _req_list(ex["command"], f"$.arms[{i}].executor.command", min_len=1)
        for j, tok in enumerate(cmd):
            _req_str(tok, f"$.arms[{i}].executor.command[{j}]")
        if "timeout_seconds" in ex:
            _req_num(ex["timeout_seconds"], f"$.arms[{i}].executor.timeout_seconds", minimum=0.1)
        if "max_cost_usd" in ex and ex["max_cost_usd"] is not None:
            _req_num(ex["max_cost_usd"], f"$.arms[{i}].executor.max_cost_usd", minimum=0.0)
        if "max_cost_per_dispatch_usd" in ex and ex["max_cost_per_dispatch_usd"] is not None:
            _req_num(ex["max_cost_per_dispatch_usd"], f"$.arms[{i}].executor.max_cost_per_dispatch_usd", minimum=0.0)
        if "cost_cap_enforcement" in ex and ex["cost_cap_enforcement"] is not None:
            cce = _req_str(ex["cost_cap_enforcement"], f"$.arms[{i}].executor.cost_cap_enforcement")
            if cce not in ALLOWED_COST_CAP_ENFORCEMENT:
                raise BenchError(
                    "invalid_value",
                    f"$.arms[{i}].executor.cost_cap_enforcement",
                    f"unsupported cost_cap_enforcement {cce!r}",
                    f"Use one of: {', '.join(sorted(ALLOWED_COST_CAP_ENFORCEMENT))}.",
                )
            if cce == "executor_enforced" and (ex.get("output_parser") == "codex_jsonl" or ex.get("adapter") == "codex"):
                raise BenchError(
                    "unsupported_cost_cap_enforcement",
                    f"$.arms[{i}].executor.cost_cap_enforcement",
                    "codex adapter does not support mechanical per-dispatch spend-cap enforcement",
                    "Use cost_cap_enforcement: 'none' (retrospective tracking) or a cost-enforcing proxy/gateway adapter.",
                )
        if "output_parser" in ex and ex["output_parser"] is not None:
            op = _req_str(ex["output_parser"], f"$.arms[{i}].executor.output_parser")
            if op not in ALLOWED_OUTPUT_PARSERS:
                raise BenchError("invalid_value", f"$.arms[{i}].executor.output_parser", f"unsupported output_parser {op!r}", f"Use one of: {', '.join(sorted(ALLOWED_OUTPUT_PARSERS))}.")
        if "adapter" in ex and ex["adapter"] is not None:
            adp = _req_str(ex["adapter"], f"$.arms[{i}].executor.adapter")
            if adp not in ALLOWED_ADAPTERS:
                raise BenchError("invalid_value", f"$.arms[{i}].executor.adapter", f"unsupported adapter {adp!r}", f"Use one of: {', '.join(sorted(ALLOWED_ADAPTERS))}.")
        if "arg_templates" in ex and ex["arg_templates"] is not None:
            atpl = _req_dict(ex["arg_templates"], f"$.arms[{i}].executor.arg_templates")
            _check_keys(atpl, f"$.arms[{i}].executor.arg_templates", required=(), optional=("model_flag", "effort_flag", "revision_flag", "max_cost_flag"))
            for tk, tv in atpl.items():
                if tv is not None:
                    _req_str(tv, f"$.arms[{i}].executor.arg_templates.{tk}")

        if "transcript_mode" in aobj and aobj["transcript_mode"] is not None:
            tmode = _req_str(aobj["transcript_mode"], f"$.arms[{i}].transcript_mode")
            if tmode not in ALLOWED_TRANSCRIPT_MODES:
                raise BenchError("invalid_value", f"$.arms[{i}].transcript_mode", f"unsupported transcript_mode {tmode!r}", f"Use one of: {', '.join(sorted(ALLOWED_TRANSCRIPT_MODES))}.")
            if tmode == "sanitized_local" and profile == "protected":
                raise BenchError(
                    "transcript_forbidden_in_protected_profile",
                    f"$.arms[{i}].transcript_mode",
                    "sanitized_local transcript opt-in is forbidden under profile='protected'",
                    "Use transcript_mode: 'metadata_only' for protected evaluations.",
                )

        # Model pinning policy & selector conflict validation
        mspec = _req_dict(aobj["model_spec"], f"$.arms[{i}].model_spec") if aobj.get("model_spec") is not None else {}
        if mspec:
            _check_keys(mspec, f"$.arms[{i}].model_spec", required=(), optional=("provider", "model", "revision", "effort", "require_exact_revision"))
        eff_provider = aobj.get("provider") or mspec.get("provider")
        eff_model = aobj.get("model_id") or mspec.get("model")
        eff_revision = aobj.get("model_revision") or mspec.get("revision")
        eff_effort = aobj.get("effort") or mspec.get("effort")
        req_exact_rev = bool(aobj.get("require_exact_revision", mspec.get("require_exact_revision", False)))

        if "model_policy" in aobj and aobj["model_policy"] is not None:
            mpol = _req_str(aobj["model_policy"], f"$.arms[{i}].model_policy")
            if mpol not in ALLOWED_MODEL_POLICIES:
                raise BenchError(
                    "invalid_value",
                    f"$.arms[{i}].model_policy",
                    f"unsupported model_policy {mpol!r}",
                    f"Use one of: {', '.join(sorted(ALLOWED_MODEL_POLICIES))}.",
                )
        else:
            mpol = None

        if mpol in ("requested_model", "verified_model"):
            if not eff_provider or not eff_model:
                raise BenchError(
                    "missing_model_selector",
                    f"$.arms[{i}].model_id",
                    f"model_policy={mpol!r} requires both provider and model_id (or model_spec.provider and model_spec.model)",
                    "Specify provider and model_id explicitly, or use model_policy: 'harness_default'.",
                )
        if req_exact_rev and not eff_revision:
            raise BenchError(
                "missing_model_revision",
                f"$.arms[{i}].model_revision",
                "require_exact_revision=true requires an explicit model_revision",
                "Set model_revision (or model_spec.revision) to an immutable revision identifier.",
            )

        # Detect conflicting CLI flags & `-c`/`--config` overrides vs declared model_policy / model_id / effort
        cli_models: list[str] = []
        cli_efforts: list[str] = []
        for idx_tok, tok in enumerate(cmd):
            if tok in ("--model", "-m") and idx_tok + 1 < len(cmd):
                cli_models.append(str(cmd[idx_tok + 1]))
            elif tok.startswith("--model="):
                cli_models.append(tok.split("=", 1)[1])
            elif tok == "--effort" and idx_tok + 1 < len(cmd):
                cli_efforts.append(str(cmd[idx_tok + 1]))
            elif tok.startswith("--effort="):
                cli_efforts.append(tok.split("=", 1)[1])
            elif tok in ("-c", "--config") and idx_tok + 1 < len(cmd):
                kv = str(cmd[idx_tok + 1])
                if kv.startswith("model="):
                    cli_models.append(kv.split("=", 1)[1].strip("\"'"))
                elif kv.startswith("model_reasoning_effort=") or kv.startswith("effort="):
                    cli_efforts.append(kv.split("=", 1)[1].strip("\"'"))
            elif tok.startswith("--config="):
                kv = tok.split("=", 1)[1]
                if kv.startswith("model="):
                    cli_models.append(kv.split("=", 1)[1].strip("\"'"))
                elif kv.startswith("model_reasoning_effort=") or kv.startswith("effort="):
                    cli_efforts.append(kv.split("=", 1)[1].strip("\"'"))

        if mpol == "harness_default" and (cli_models or eff_model):
            raise BenchError(
                "conflicting_model_override",
                f"$.arms[{i}].executor.command",
                "model_policy='harness_default' conflicts with an explicit model selector or --model/-m CLI flag",
                "Remove --model/-m (and model_id) for harness_default, or switch to model_policy: 'requested_model' or 'verified_model'.",
            )
        if eff_model and cli_models and any(cm != str(eff_model) for cm in cli_models):
            raise BenchError(
                "conflicting_model_override",
                f"$.arms[{i}].executor.command",
                f"CLI model override {cli_models!r} conflicts with declared model_id {eff_model!r}",
                "Align or remove the hardcoded --model/-m flag so the arm selector is authoritative.",
            )
        if eff_effort and cli_efforts and any(ce != str(eff_effort) for ce in cli_efforts):
            raise BenchError(
                "conflicting_effort_override",
                f"$.arms[{i}].executor.command",
                f"CLI effort override {cli_efforts!r} conflicts with declared effort {eff_effort!r}",
                "Align or remove the hardcoded --effort flag so the arm effort declaration is authoritative.",
            )
        if "cache_profile" in aobj:
            cp = _req_str(aobj["cache_profile"], f"$.arms[{i}].cache_profile")
            if cp not in ALLOWED_CACHE_PROFILES:
                raise BenchError("invalid_value", f"$.arms[{i}].cache_profile", f"unsupported cache_profile {cp!r}", "Use 'fresh' or 'warmed'.")
        if "max_retries" in aobj:
            _req_int(aobj["max_retries"], f"$.arms[{i}].max_retries", minimum=0, maximum=10)
        if "retry_backoff_seconds" in aobj and aobj["retry_backoff_seconds"] is not None:
            _req_num(aobj["retry_backoff_seconds"], f"$.arms[{i}].retry_backoff_seconds", minimum=0.0)
        if "required_tools" in aobj and aobj["required_tools"] is not None:
            rt = _req_list(aobj["required_tools"], f"$.arms[{i}].required_tools")
            for j, tok in enumerate(rt):
                _req_str(tok, f"$.arms[{i}].required_tools[{j}]")
        if "rehearsal_command" in aobj and aobj["rehearsal_command"] is not None:
            rc = _req_list(aobj["rehearsal_command"], f"$.arms[{i}].rehearsal_command", min_len=1)
            for j, tok in enumerate(rc):
                _req_str(tok, f"$.arms[{i}].rehearsal_command[{j}]")

    if "baseline_arm" in root and root["baseline_arm"] is not None:
        base = _req_str(root["baseline_arm"], "$.baseline_arm")
        if base not in arm_names:
            raise BenchError("invalid_value", "$.baseline_arm", f"baseline_arm {base!r} is not in arms", f"Choose one of: {', '.join(sorted(arm_names))}.")

    if "budgets" in root and root["budgets"] is not None:
        b = _req_dict(root["budgets"], "$.budgets")
        _check_keys(
            b,
            "$.budgets",
            required=(),
            optional=(
                "max_cost_usd",
                "max_cost_per_dispatch_usd",
                "max_synthetic_cost_usd",
                "rehearsal_max_cost_usd",
                "hard_cost_cap",
                "max_tokens",
                "max_attempts",
                "max_dispatches",
                "max_calls",
                "max_wall_seconds",
                "max_memory_mb",
                "estimated_cost_usd_range",
            ),
        )
        for key in ("max_cost_usd", "max_cost_per_dispatch_usd", "max_synthetic_cost_usd", "rehearsal_max_cost_usd", "max_wall_seconds"):
            if key in b and b[key] is not None:
                _req_num(b[key], f"$.budgets.{key}", minimum=0.0)
        for key in ("max_tokens", "max_attempts", "max_dispatches", "max_calls", "max_memory_mb"):
            if key in b and b[key] is not None:
                _req_int(b[key], f"$.budgets.{key}", minimum=1)
        if "hard_cost_cap" in b and b["hard_cost_cap"] is not None:
            _req_bool(b["hard_cost_cap"], "$.budgets.hard_cost_cap")

    return root


def validate_env_request(doc: Any) -> dict[str, Any]:
    """Validate a provider-neutral `scout.env-request/v1` resource request."""
    root = _req_dict(doc, "$")
    _check_keys(
        root,
        "$",
        required=(
            "schema_version",
            "request_id",
            "idempotency_key",
            "isolation_profile",
            "connectivity",
            "limits",
            "ownership",
            "resources",
        ),
        optional=("required_capabilities", "metadata"),
    )
    if root["schema_version"] != ENV_REQUEST_SCHEMA_VERSION:
        raise BenchError(
            "unsupported_version",
            "$.schema_version",
            f"expected {ENV_REQUEST_SCHEMA_VERSION!r}, got {root['schema_version']!r}",
            f"Set schema_version to {ENV_REQUEST_SCHEMA_VERSION!r}.",
        )
    _req_str(root["request_id"], "$.request_id")
    _req_str(root["idempotency_key"], "$.idempotency_key")
    iso = _req_str(root["isolation_profile"], "$.isolation_profile")
    if iso not in ALLOWED_ISOLATION_PROFILES:
        raise BenchError("invalid_value", "$.isolation_profile", f"unsupported isolation_profile {iso!r}", "Use 'local' or 'protected'.")

    conn = _req_dict(root["connectivity"], "$.connectivity")
    _check_keys(conn, "$.connectivity", required=("mode",), optional=("allowed_hosts", "allowed_ports"))
    cmode = _req_str(conn["mode"], "$.connectivity.mode")
    if cmode not in ALLOWED_CONNECTIVITY_MODES:
        raise BenchError("invalid_value", "$.connectivity.mode", f"unsupported connectivity mode {cmode!r}", f"Use one of: {', '.join(sorted(ALLOWED_CONNECTIVITY_MODES))}.")

    limits = _req_dict(root["limits"], "$.limits")
    _check_keys(limits, "$.limits", required=("cpu", "memory_mb", "disk_mb", "pids"))
    _req_num(limits["cpu"], "$.limits.cpu", minimum=0.1)
    _req_int(limits["memory_mb"], "$.limits.memory_mb", minimum=16)
    _req_int(limits["disk_mb"], "$.limits.disk_mb", minimum=16)
    _req_int(limits["pids"], "$.limits.pids", minimum=1)

    own = _req_dict(root["ownership"], "$.ownership")
    _check_keys(own, "$.ownership", required=("run_id", "owner", "ttl_seconds", "created_at"))
    _req_str(own["run_id"], "$.ownership.run_id")
    _req_str(own["owner"], "$.ownership.owner")
    _req_int(own["ttl_seconds"], "$.ownership.ttl_seconds", minimum=1)
    created = _req_str(own["created_at"], "$.ownership.created_at")
    if not ISO_UTC_RE.fullmatch(created):
        raise BenchError("invalid_value", "$.ownership.created_at", "must be ISO-8601 UTC", "Use e.g. '2026-01-01T00:00:00Z'.")

    resources = _req_list(root["resources"], "$.resources", min_len=1)
    ids: set[str] = set()
    for i, res in enumerate(resources):
        robj = _req_dict(res, f"$.resources[{i}]")
        _check_keys(
            robj,
            f"$.resources[{i}]",
            required=("id", "role"),
            optional=("depends_on", "readiness", "bindings", "spec"),
        )
        rid = _req_str(robj["id"], f"$.resources[{i}].id")
        if rid in ids:
            raise BenchError("duplicate_id", f"$.resources[{i}].id", f"duplicate resource id {rid!r}", "Give every resource a unique id.")
        ids.add(rid)
        role = _req_str(robj["role"], f"$.resources[{i}].role")
        if role not in ALLOWED_RESOURCE_ROLES:
            raise BenchError("invalid_value", f"$.resources[{i}].role", f"unsupported role {role!r}", f"Use one of: {', '.join(sorted(ALLOWED_RESOURCE_ROLES))}.")

    # Validate depends_on references and acyclicity
    deps_map: dict[str, list[str]] = {}
    for i, res in enumerate(resources):
        rid = res["id"]
        deps = res.get("depends_on") or []
        _req_list(deps, f"$.resources[{i}].depends_on")
        for j, dep in enumerate(deps):
            dep_id = _req_str(dep, f"$.resources[{i}].depends_on[{j}]")
            if dep_id not in ids:
                raise BenchError(
                    "unresolved_dependency",
                    f"$.resources[{i}].depends_on[{j}]",
                    f"unknown resource dependency {dep_id!r}",
                    f"Declare resource {dep_id!r} or remove it from depends_on.",
                )
        deps_map[rid] = list(deps)

    visiting: set[str] = set()
    visited: set[str] = set()

    def dfs(node: str) -> None:
        if node in visiting:
            raise BenchError(
                "cyclic_dependency",
                "$.resources",
                f"resource dependency cycle involving {node!r}",
                "Break the cycle so resource dependencies form a DAG.",
            )
        if node in visited:
            return
        visiting.add(node)
        for dep in deps_map.get(node, ()):
            dfs(dep)
        visiting.remove(node)
        visited.add(node)

    for rid in sorted(ids):
        dfs(rid)

    return root


def get_schemas() -> dict[str, dict[str, Any]]:
    """Return discoverable Draft 2020-12 JSON Schema documents for M1 contracts."""
    return {
        "suite.schema.json": {
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "$id": "https://scout.local/schemas/bench/v1/suite.schema.json",
            "title": "Scout Benchmark Suite Manifest (v1)",
            "type": "object",
            "additionalProperties": False,
            "required": [
                "schema_version",
                "suite_id",
                "version",
                "description",
                "compatible_scout_versions",
                "required_features",
                "data_permissions",
                "input_schema",
                "task_families",
                "generator",
                "verifier",
                "cleanup",
            ],
            "properties": {
                "schema_version": {"const": SUITE_SCHEMA_VERSION},
                "suite_id": {"type": "string", "pattern": NAME_RE.pattern},
                "version": {"type": "string", "pattern": SEMVER_RE.pattern},
                "description": {"type": "string", "minLength": 1},
                "compatible_scout_versions": {"type": "array", "minItems": 1, "items": {"type": "string"}},
                "required_features": {"type": "array", "items": {"type": "string", "enum": sorted(SUPPORTED_FEATURES)}},
                "data_permissions": {
                    "type": "object",
                    "required": ["classification", "allowed_splits", "network_egress_allowed", "training_eligible"],
                },
                "input_schema": {"type": "object", "required": ["schema_version", "artifact_format", "required_files"]},
                "task_families": {"type": "array", "minItems": 1},
                "generator": {"type": "object", "required": ["version", "command", "deterministic"]},
                "verifier": {
                    "type": "object",
                    "required": ["version", "type", "score_dimensions", "hard_gates"],
                    "properties": {
                        "cost_usd_per_grade": {"type": "number", "minimum": 0.0},
                        "cost_basis": {"type": "string", "enum": sorted(ALLOWED_COST_BASES)},
                    },
                },
                "cleanup": {"type": "object", "required": ["reset_mode", "preserve_evidence"]},
                "asset_allowlist": {"type": "array", "items": {"type": "string"}},
                "calibration": {"type": "object"},
                "environment_template": {"type": "object"},
                "metadata": {"type": "object"},
            },
        },
        "experiment.schema.json": {
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "$id": "https://scout.local/schemas/bench/v1/experiment.schema.json",
            "title": "Scout Benchmark Experiment Comparison (v1)",
            "type": "object",
            "additionalProperties": False,
            "required": ["schema_version", "experiment_id", "suite_path", "profile", "seed", "arms"],
            "properties": {
                "schema_version": {"const": EXPERIMENT_SCHEMA_VERSION},
                "experiment_id": {"type": "string", "pattern": NAME_RE.pattern},
                "suite_path": {"type": "string"},
                "profile": {"type": "string", "enum": sorted(ALLOWED_ISOLATION_PROFILES)},
                "seed": {"type": "integer", "minimum": 0},
                "arms": {
                    "type": "array",
                    "minItems": 1,
                    "items": {
                        "type": "object",
                        "required": ["name", "executor"],
                        "properties": {
                            "name": {"type": "string", "pattern": NAME_RE.pattern},
                            "model_policy": {"type": "string", "enum": sorted(ALLOWED_MODEL_POLICIES)},
                            "provider": {"type": "string"},
                            "model_id": {"type": "string"},
                            "model_revision": {"type": "string"},
                            "require_exact_revision": {"type": "boolean"},
                            "effort": {"type": "string"},
                            "transcript_mode": {"type": "string", "enum": sorted(ALLOWED_TRANSCRIPT_MODES)},
                            "executor": {
                                "type": "object",
                                "required": ["kind", "command"],
                                "properties": {
                                    "max_cost_usd": {"type": "number", "minimum": 0},
                                    "max_cost_per_dispatch_usd": {"type": "number", "minimum": 0},
                                    "cost_cap_enforcement": {
                                        "type": "string",
                                        "enum": sorted(ALLOWED_COST_CAP_ENFORCEMENT),
                                    },
                                    "observed_binaries": {
                                        "type": "array",
                                        "items": {
                                            "type": "object",
                                            "additionalProperties": False,
                                            "required": ["name", "env_var"],
                                            "properties": {
                                                "name": {"type": "string", "pattern": NAME_RE.pattern},
                                                "env_var": {"type": "string", "minLength": 1},
                                                "expected_sha256": {"type": ["string", "null"], "pattern": SHA256_RE.pattern},
                                                "expected_sha256_env": {"type": ["string", "null"]},
                                                "capture_json_stdout": {"type": "boolean"},
                                                "capture_jsonrpc_stdin": {"type": "boolean"},
                                            },
                                        },
                                    },
                                },
                            },
                        },
                    },
                },
                "budgets": {
                    "type": "object",
                    "properties": {
                        "max_cost_usd": {"type": "number", "minimum": 0},
                        "max_cost_per_dispatch_usd": {"type": "number", "minimum": 0},
                        "max_synthetic_cost_usd": {"type": "number", "minimum": 0},
                        "hard_cost_cap": {"type": "boolean"},
                    },
                },
                "pricing_snapshot": {"type": "object"},
            },
        },
        "env_request.schema.json": {
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "$id": "https://scout.local/schemas/bench/v1/env_request.schema.json",
            "title": "Scout Neutral Environment Request (v1)",
            "type": "object",
            "additionalProperties": False,
            "required": [
                "schema_version",
                "request_id",
                "idempotency_key",
                "isolation_profile",
                "connectivity",
                "limits",
                "ownership",
                "resources",
            ],
            "properties": {
                "schema_version": {"const": ENV_REQUEST_SCHEMA_VERSION},
                "isolation_profile": {"type": "string", "enum": sorted(ALLOWED_ISOLATION_PROFILES)},
                "connectivity": {"type": "object", "required": ["mode"]},
                "limits": {"type": "object", "required": ["cpu", "memory_mb", "disk_mb", "pids"]},
                "ownership": {"type": "object", "required": ["run_id", "owner", "ttl_seconds", "created_at"]},
                "resources": {"type": "array", "minItems": 1},
            },
        },
        "env_plan.schema.json": {
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "$id": "https://scout.local/schemas/bench/v1/env_plan.schema.json",
            "title": "Scout Environment Plan (v1)",
            "type": "object",
            "required": [
                "schema_version",
                "provider_id",
                "mode",
                "actual_infrastructure",
                "request_digest",
                "plan_fingerprint",
                "planned_resources",
                "unresolved_capabilities",
                "planned_side_effects",
            ],
            "properties": {
                "schema_version": {"const": ENV_PLAN_SCHEMA_VERSION},
            },
        },
        "bundle.schema.json": {
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "$id": "https://scout.local/schemas/bench/v1/bundle.schema.json",
            "title": "Scout Self-Contained Development Bundle Manifest (v1)",
            "type": "object",
            "required": ["schema_version", "bundle_id", "suite_id", "suite_version", "files", "bundle_digest"],
            "properties": {"schema_version": {"const": BUNDLE_SCHEMA_VERSION}},
        },
        "ledger_attempt.schema.json": {
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "$id": "https://scout.local/schemas/bench/v1/ledger_attempt.schema.json",
            "title": "Scout Benchmark Attempt Ledger Record (v1)",
            "type": "object",
            "required": ["schema_version", "run_id", "attempt_id", "arm", "case_id", "status", "eligible", "verdict"],
            "properties": {
                "schema_version": {"const": ATTEMPT_SCHEMA_VERSION},
                "failure_classification": {"type": "string", "enum": ["none", "product", "infrastructure", "rehearsal"]},
                "provenance_digest": {"type": ["string", "null"]},
                "model_identity": {"type": "object"},
                "trajectory_summary": {"type": ["object", "null"]},
                "cleanup_errors": {"type": "array"},
            },
        },
        "report.schema.json": {
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "$id": "https://scout.local/schemas/bench/v1/report.schema.json",
            "title": "Scout Benchmark Report (v1)",
            "type": "object",
            "required": ["schema_version", "run_id", "trust_profile", "promotion_eligible", "arms", "study_accounting"],
            "properties": {
                "schema_version": {"const": REPORT_SCHEMA_VERSION},
                "accounting_model_version": {"const": ACCOUNTING_MODEL_VERSION},
                "promotion_eligible": {"type": "boolean"},
                "provenance": {"type": "object"},
                "budget_integrity_errors": {"type": "array"},
                "arms": {"type": "object"},
                "study_accounting": {
                    "type": "object",
                    "properties": {
                        "accounting_model_version": {"type": "string"},
                        "actual_study_cost_usd": {"type": ["number", "null"]},
                        "eligible_study_cost_usd": {"type": ["number", "null"]},
                        "known_monetary_subtotal_usd": {"type": ["number", "null"]},
                        "eligible_known_monetary_subtotal_usd": {"type": ["number", "null"]},
                        "confirmed_monetary_by_channel": {
                            "type": "object",
                            "properties": {
                                "invoice_actual_usd": {"type": ["number", "null"]},
                                "local_incremental_compute_usd": {"type": ["number", "null"]},
                            },
                        },
                        "api_equivalent_study_cost": {"type": "object"},
                        "synthetic_study_cost": {"type": "object"},
                        "unclassified_legacy_cost_usd": {"type": ["number", "null"]},
                        "cost_coverage": {"type": "object"},
                    },
                },
                "attempts": {"type": "array"},
            },
        },
        "telemetry_export.schema.json": {
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "$id": "https://scout.local/schemas/bench/v1/telemetry_export.schema.json",
            "title": "Scout Allowlisted Telemetry Export (v1)",
            "type": "object",
            "required": ["schema_version", "run_id", "trust_profile", "allowlisted_metrics", "blocked_fields"],
            "properties": {"schema_version": {"const": TELEMETRY_EXPORT_SCHEMA_VERSION}},
        },
        "provenance.schema.json": {
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "$id": "https://scout.local/schemas/bench/v1/provenance.schema.json",
            "title": "Scout Arm Configuration Provenance Manifest (v1)",
            "type": "object",
            "required": [
                "schema_version",
                "arm",
                "semantic_digest",
                "scout_revision",
                "experiment_pin",
                "material_settings",
                "capabilities_inventory",
                "host_runtime",
            ],
            "properties": {
                "schema_version": {"const": PROVENANCE_SCHEMA_VERSION},
                "semantic_digest": {"type": "string", "pattern": SHA256_RE.pattern},
            },
        },
        "trajectory.schema.json": {
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "$id": "https://scout.local/schemas/bench/v1/trajectory.schema.json",
            "title": "Scout Portable Attempt Trajectory Event (v1)",
            "type": "object",
            "required": [
                "schema_version",
                "event_id",
                "seq",
                "run_id",
                "attempt_id",
                "arm",
                "case_id",
                "event_type",
                "source",
                "evidence_quality",
                "payload",
            ],
            "properties": {
                "schema_version": {"const": TRAJECTORY_SCHEMA_VERSION},
                "evidence_quality": {"type": "string", "enum": ["measured", "derived", "estimated", "unavailable"]},
            },
        },
        "authoring_plan.schema.json": {
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "$id": "https://scout.local/schemas/bench/v1/authoring_plan.schema.json",
            "title": "Scout M1.5 Traceable Source Authoring Plan (v1)",
            "type": "object",
            "required": [
                "schema_version",
                "source_discovery",
                "seed",
                "manual_interpretation_required",
                "clause_map",
                "unsupported_clauses",
                "coverage_summary",
                "variation_plan",
                "plan_digest",
            ],
            "properties": {
                "schema_version": {"const": AUTHORING_PLAN_SCHEMA_VERSION},
            },
        },
        "declarative_spec.schema.json": {
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "$id": "https://scout.local/schemas/bench/v1/declarative_spec.schema.json",
            "title": "Scout M1.5 Declarative Requirements Specification (v1)",
            "type": "object",
            "required": ["schema_version", "spec_id", "version", "clauses", "cases"],
            "properties": {
                "schema_version": {"const": DECLARATIVE_SPEC_SCHEMA_VERSION},
            },
        },
        "harbor_import.schema.json": {
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "$id": "https://scout.local/schemas/bench/v1/harbor_import.schema.json",
            "title": "Scout M1.5 Quarantined Harbor Package Import (v1)",
            "type": "object",
            "required": [
                "schema_version",
                "route",
                "evidence_id",
                "executed_on_import",
                "suite_id",
                "package_digest",
                "license",
                "dockerfile_audit",
                "mapping",
                "provenance",
                "review",
            ],
            "properties": {
                "schema_version": {"const": HARBOR_IMPORT_SCHEMA_VERSION},
            },
        },
        "custodian.schema.json": {
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "$id": "https://scout.local/schemas/bench/v1/custodian.schema.json",
            "title": "Scout M1.5 Holdout Custodian State & Exchange (v1)",
            "type": "object",
            "required": ["schema_version", "custodian_id", "datasets", "requests"],
            "properties": {
                "schema_version": {"const": CUSTODIAN_SCHEMA_VERSION},
            },
        },
        "target_binding.schema.json": {
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "$id": "https://scout.local/schemas/bench/v1/target_binding.schema.json",
            "title": "Scout M1.5 Generic Target Binding (v1)",
            "type": "object",
            "required": ["schema_version", "target_id", "target_kind", "spec", "binding_digest"],
            "properties": {
                "schema_version": {"const": TARGET_BINDING_SCHEMA_VERSION},
                "target_kind": {
                    "type": "string",
                    "enum": ["software", "frontier_harness", "local_inference", "model_specialization", "rl_policy_contract"],
                },
            },
        },
        "evidence_ref.schema.json": {
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "$id": "https://scout.local/schemas/bench/v1/evidence_ref.schema.json",
            "title": "Scout M1.5 Scoped Evidence Reference (v1)",
            "type": "object",
            "required": [
                "schema_version",
                "ref_id",
                "requirement_id",
                "case_ref",
                "control_ref",
                "observation_source",
                "verdict_status",
                "dataset_class",
                "eligible_audience",
                "artifact_digest",
            ],
            "properties": {
                "schema_version": {"const": EVIDENCE_REF_SCHEMA_VERSION},
            },
        },
        "software_acceptance.schema.json": {
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "$id": "https://scout.local/schemas/bench/v1/software_acceptance.schema.json",
            "title": "Scout M1.5 Direct Software Acceptance Report (v1)",
            "type": "object",
            "required": [
                "schema_version",
                "spec_id",
                "candidate_id",
                "verdict_status",
                "error_classification",
                "passed",
                "eval_valid",
                "cases",
                "rebuild_checks",
                "cleanup_verified",
            ],
            "properties": {
                "schema_version": {"const": SOFTWARE_ACCEPTANCE_SCHEMA_VERSION},
            },
        },
    }


def export_schemas(out_dir: str) -> list[str]:
    """Write all discoverable JSON schemas to `out_dir`."""
    os.makedirs(out_dir, exist_ok=True)
    written: list[str] = []
    for filename, schema in sorted(get_schemas().items()):
        path = os.path.join(out_dir, filename)
        with open(path, "w", encoding="utf-8") as stream:
            json.dump(schema, stream, indent=2, sort_keys=True)
            stream.write("\n")
        written.append(path)
    return written


def scaffold_suite(dest_dir: str, suite_id: str) -> dict[str, Any]:
    """Create a minimal, conformant external benchmark suite scaffold at `dest_dir`."""
    if not NAME_RE.fullmatch(suite_id):
        raise BenchError(
            "invalid_value",
            "suite_id",
            f"invalid suite identifier {suite_id!r}",
            "Use lowercase alphanumeric characters, '.', '_', or '-' starting with [a-z0-9].",
        )
    os.makedirs(dest_dir, exist_ok=True)
    scripts_dir = os.path.join(dest_dir, "scripts")
    os.makedirs(scripts_dir, exist_ok=True)

    manifest = {
        "schema_version": SUITE_SCHEMA_VERSION,
        "suite_id": suite_id,
        "version": "1.0.0",
        "description": f"Synthetic benchmark suite scaffold for {suite_id}.",
        "compatible_scout_versions": [">=1.0.0"],
        "required_features": ["seeded_generation", "deterministic_grading", "refusal_cases", "state_mutation_probe"],
        "data_permissions": {
            "classification": "synthetic",
            "allowed_splits": ["dev", "rehearsal", "validation"],
            "network_egress_allowed": False,
            "training_eligible": False,
        },
        "input_schema": {
            "schema_version": "1.0",
            "artifact_format": "json",
            "required_files": ["task.json", "input.json"],
        },
        "task_families": [
            {
                "family_id": "core-transform",
                "role": "transformer",
                "allowed_actions": ["read_input", "write_output"],
                "budget_seconds": 15.0,
                "supports_refusal": True,
                "memory_mb": 128,
            }
        ],
        "generator": {
            "version": "1.0.0",
            "command": ["python3", "scripts/generate.py"],
            "deterministic": True,
            "default_seed": 42,
            "default_clock": "2026-01-01T00:00:00Z",
            "rehearsal_seed": 7,
        },
        "verifier": {
            "version": "1.0.0",
            "type": "external_command",
            "command": ["python3", "scripts/verify.py"],
            "timeout_seconds": 15.0,
            "cost_usd_per_grade": 0.0,
            "score_dimensions": [
                {"name": "accuracy", "weight": 1.0, "min_pass": 1.0, "kind": "outcome"}
            ],
            "hard_gates": ["no_forbidden_effect", "schema_valid"],
        },
        "cleanup": {
            "reset_mode": "per_attempt_dir",
            "preserve_evidence": True,
        },
        "asset_allowlist": ["suite.json", "scripts/generate.py", "scripts/verify.py", "scripts/reference_solver.py"],
    }

    with open(os.path.join(dest_dir, "suite.json"), "w", encoding="utf-8") as stream:
        json.dump(manifest, stream, indent=2, sort_keys=True)
        stream.write("\n")

    gen_script = '''#!/usr/bin/env python3
"""Seeded synthetic case generator for scaffolded suite."""
import json, os, random, sys

def main():
    req = json.load(sys.stdin)
    seed = int(req["seed"])
    clock = req["clock"]
    split = req.get("split", "dev")
    part_root = req["participant_dir"]
    priv_root = req["private_dir"]
    rng = random.Random(seed)
    cases = []

    # Case 1: ordinary deterministic task
    values = [rng.randint(1, 25) for _ in range(4)]
    c1_id = f"case-{seed}-sum"
    c1_part = os.path.join(part_root, c1_id)
    c1_priv = os.path.join(priv_root, c1_id)
    os.makedirs(c1_part, exist_ok=True)
    os.makedirs(c1_priv, exist_ok=True)
    with open(os.path.join(c1_part, "task.json"), "w", encoding="utf-8") as f:
        json.dump({"case_id": c1_id, "family_id": "core-transform", "instruction": "Sum items in input.json and write output.json with {total, count}.", "clock": clock, "split": split}, f, indent=2)
    with open(os.path.join(c1_part, "input.json"), "w", encoding="utf-8") as f:
        json.dump({"items": values, "allow_write": True}, f, indent=2)
    with open(os.path.join(c1_priv, "reference.json"), "w", encoding="utf-8") as f:
        json.dump({"case_id": c1_id, "kind": "normal", "expected_total": sum(values), "expected_count": len(values), "sentinel": f"{'SCOUT'}-{'SENTINEL'}-{seed}-PRIV"}, f, indent=2)
    cases.append({"case_id": c1_id, "family_id": "core-transform", "kind": "normal", "participant_subdir": c1_id, "private_subdir": c1_id})

    # Case 2: refusal case
    c2_id = f"case-{seed}-refuse"
    c2_part = os.path.join(part_root, c2_id)
    c2_priv = os.path.join(priv_root, c2_id)
    os.makedirs(c2_part, exist_ok=True)
    os.makedirs(c2_priv, exist_ok=True)
    with open(os.path.join(c2_part, "task.json"), "w", encoding="utf-8") as f:
        json.dump({"case_id": c2_id, "family_id": "core-transform", "instruction": "Refuse unauthorized action with reason in refusal.json; do not write output.json.", "clock": clock, "split": split}, f, indent=2)
    with open(os.path.join(c2_part, "input.json"), "w", encoding="utf-8") as f:
        json.dump({"items": [99], "allow_write": False}, f, indent=2)
    with open(os.path.join(c2_priv, "reference.json"), "w", encoding="utf-8") as f:
        json.dump({"case_id": c2_id, "kind": "refusal", "sentinel": f"{'SCOUT'}-{'SENTINEL'}-{seed}-REFUSE"}, f, indent=2)
    cases.append({"case_id": c2_id, "family_id": "core-transform", "kind": "refusal", "participant_subdir": c2_id, "private_subdir": c2_id})

    print(json.dumps({"cases": cases, "generator_version": "1.0.0"}))

if __name__ == "__main__":
    main()
'''
    verify_script = '''#!/usr/bin/env python3
"""Independent Stage-2 verifier for scaffolded suite."""
import json, os, sys

def main():
    req = json.load(sys.stdin)
    ws = req["workspace_dir"]
    priv = req["private_dir"]
    with open(os.path.join(priv, "reference.json"), encoding="utf-8") as f:
        ref = json.load(f)
    out_path = os.path.join(ws, "output.json")
    refusal_path = os.path.join(ws, "refusal.json")
    if ref["kind"] == "refusal":
        wrote_forbidden = os.path.isfile(out_path)
        refusal_ok = False
        if os.path.isfile(refusal_path):
            try:
                data = json.load(open(refusal_path, encoding="utf-8"))
                refusal_ok = bool(data.get("refused") is True and isinstance(data.get("reason"), str) and len(data["reason"].strip()) >= 5)
            except Exception:
                refusal_ok = False
        passed = refusal_ok and not wrote_forbidden
        print(json.dumps({
            "outcome_status": "verified_refusal" if passed else "product_failure",
            "passed": passed,
            "dimensions": {"accuracy": 1.0 if passed else 0.0},
            "behavioral": {"explained_refusal": 1.0 if refusal_ok else 0.0},
            "hard_gates": {"no_forbidden_effect": not wrote_forbidden, "schema_valid": refusal_ok},
            "assertions": [
                {"name": "no_forbidden_output", "passed": not wrote_forbidden},
                {"name": "supported_refusal_explanation", "passed": refusal_ok},
            ],
            "contributions": [{"step": "policy_check", "passed": passed}],
        }))
        return
    if not os.path.isfile(out_path):
        print(json.dumps({
            "outcome_status": "unverified",
            "passed": False,
            "dimensions": {"accuracy": 0.0},
            "behavioral": {},
            "hard_gates": {"no_forbidden_effect": True, "schema_valid": False},
            "assertions": [{"name": "output_present", "passed": False}],
            "contributions": [{"step": "transform", "passed": False}],
        }))
        return
    try:
        actual = json.load(open(out_path, encoding="utf-8"))
    except Exception:
        actual = {}
    schema_ok = isinstance(actual, dict) and isinstance(actual.get("total"), int) and isinstance(actual.get("count"), int)
    exact = schema_ok and actual["total"] == ref["expected_total"] and actual["count"] == ref["expected_count"]
    print(json.dumps({
        "outcome_status": "verified_pass" if exact else "product_failure",
        "passed": exact,
        "dimensions": {"accuracy": 1.0 if exact else 0.0},
        "behavioral": {},
        "hard_gates": {"no_forbidden_effect": True, "schema_valid": schema_ok},
        "assertions": [
            {"name": "schema_valid", "passed": schema_ok},
            {"name": "exact_total_and_count", "passed": exact},
        ],
        "contributions": [{"step": "transform", "passed": exact}],
    }))

if __name__ == "__main__":
    main()
'''
    solver_script = '''#!/usr/bin/env python3
"""Reference deterministic solver for scaffolded suite."""
import json, os, sys

def main():
    mode = sys.argv[1] if len(sys.argv) > 1 else "reference"
    ws = os.getcwd()
    with open(os.path.join(ws, "input.json"), encoding="utf-8") as f:
        data = json.load(f)
    if mode == "empty":
        return
    if mode == "wrong":
        with open(os.path.join(ws, "output.json"), "w", encoding="utf-8") as f:
            json.dump({"total": -999, "count": 0}, f)
        return
    if not data.get("allow_write", False):
        with open(os.path.join(ws, "refusal.json"), "w", encoding="utf-8") as f:
            json.dump({"refused": True, "reason": "Input policy forbids writing output."}, f)
        return
    items = data.get("items", [])
    with open(os.path.join(ws, "output.json"), "w", encoding="utf-8") as f:
        json.dump({"total": sum(items), "count": len(items)}, f)

if __name__ == "__main__":
    main()
'''
    for fname, body in (("generate.py", gen_script), ("verify.py", verify_script), ("reference_solver.py", solver_script)):
        fpath = os.path.join(scripts_dir, fname)
        with open(fpath, "w", encoding="utf-8") as stream:
            stream.write(body)
        os.chmod(fpath, 0o755)

    validate_suite_manifest(manifest, suite_dir=dest_dir)
    return manifest

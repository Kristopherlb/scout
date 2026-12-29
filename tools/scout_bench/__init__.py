"""Scout Milestone 1 reusable local evaluation pipeline (`bin/lfd bench`).

Zero-dependency (Python 3.9+ stdlib only), domain-neutral evaluation contracts,
providers, executors, accounting, isolation checks, bundles, and lifecycle
orchestration.
"""

BENCH_CONTRACT_VERSION = "scout.bench/v1"
SUITE_SCHEMA_VERSION = "scout.suite/v1"
EXPERIMENT_SCHEMA_VERSION = "scout.experiment/v1"
ENV_REQUEST_SCHEMA_VERSION = "scout.env-request/v1"
ENV_PLAN_SCHEMA_VERSION = "scout.env-plan/v1"
BUNDLE_SCHEMA_VERSION = "scout.bundle/v1"
ATTEMPT_SCHEMA_VERSION = "scout.attempt/v1"
REPORT_SCHEMA_VERSION = "scout.report/v1"
TELEMETRY_EXPORT_SCHEMA_VERSION = "scout.telemetry-export/v1"

SUPPORTED_FEATURES = frozenset({
    "seeded_generation",
    "deterministic_grading",
    "rubric_grading",
    "refusal_cases",
    "state_mutation_probe",
    "local_provider",
    "plan_only_provider",
    "deterministic_executor",
    "cli_harness_executor",
    "cache_profiles",
    "paired_comparison",
})

EXIT_SUCCESS = 0
EXIT_FAILURE = 1
EXIT_INVALID = 2
EXIT_PENDING = 3
EXIT_INFRASTRUCTURE = 4

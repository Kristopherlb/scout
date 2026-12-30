# Scout M1 Verification & Evidence Matrix

This map ties each Milestone 1 Definition-of-Done gate and ENV-01–08
requirement to executable commands in this repository.

## 1. Definition-of-Done Gate Evidence Map

| Gate | Requirement | Executable Proof Command |
| --- | --- | --- |
| **Core portability** | Clean relocated install validates and runs suites without private checkout or second host; macOS & Linux reported separately | `python3 -m unittest tools.tests.test_bench_cli.TestBenchCLIAndRelocation.test_clean_install_relocation_and_unattended_reset -v` |
| **Domain independence** | Two distinct synthetic suites (`record-transform` CSV/exact-match + `state-reconcile` JSON/rubric) plus a 3rd external suite authored outside Scout without modifying core | `bin/lfd bench conform examples/suites/record_transform && bin/lfd bench conform examples/suites/state_reconcile && python3 -m unittest tools.tests.test_bench_lifecycle_and_safety.TestBenchLifecycleAndSafety.test_third_external_suite_outside_scout_custom_arms_executor_switch_and_independent_grading -v` |
| **Real execution** | Deterministic executor and real authorized CLI harness via the same contracts, testing both measured and unavailable usage (never substituting 0) | `bin/lfd bench run --experiment examples/suites/record_transform/comparison.yaml && bin/lfd bench run --experiment examples/suites/state_reconcile/comparison.yaml` |
| **Economics & resilience** | ENV-01–08, exact PRD arithmetic example, missing costs/telemetry, overlapping spans, budget stop, mid-pair resume, cancellation, owned cleanup | `python3 -m unittest tools.tests.test_bench_accounting tools.tests.test_bench_lifecycle_and_safety -v` |
| **Existing controls** | Legacy protected sandbox, calibration, audit, activation, VWD signed verdict vectors, standards, zero-deps, public hygiene, and walkthrough still pass; local profile cannot promote or activate | `python3 tools/check_standards.py all && python3 tools/ci_checks.py all && python3 tools/ci_checks.py public-release && bin/lfd walkthrough --json && bin/lfd test` |
| **Future provider** | Neutral `scout.env-request/v1` planned across `local` and `plan-only-graph`, plus drift, insufficient isolation, expired lease, idempotency, partial cleanup, and `unsupported_operation` for `apply` | `bin/lfd bench plan --request examples/env-requests/neutral-lab-request.yaml --provider local && bin/lfd bench plan --request examples/env-requests/neutral-lab-request.yaml --provider plan-only-graph && python3 -m unittest tools.tests.test_bench_providers -v` |

## 2. ENV-01–08 Coverage Map

| ID | Verification Test |
| --- | --- |
| ENV-01 | `TestBenchLifecycleAndSafety.test_env01_relocatable_bundle_tamper_rejection_and_rebuild_identity` |
| ENV-02 | `TestBenchLifecycleAndSafety.test_env02_doctor_hides_secret_values_and_reports_profiles_honestly` |
| ENV-03 | `TestBenchLifecycleAndSafety.test_env03_broken_telemetry_fails_rehearsal_preflight` |
| ENV-04 | `TestBenchLifecycleAndSafety.test_env04_and_env07_cross_run_cache_separation_midpair_resume_and_clean` + `TestProviderInterchangeability.test_local_provider_realize_readiness_reset_idempotency_and_owned_destroy` |
| ENV-05 | `TestBenchLifecycleAndSafety.test_safety_negatives_preflight_dmz_env_scrub_cancellation_and_no_promotion` + `TestM1Accounting.test_missing_usage_and_cost_never_substitute_zero` |
| ENV-06 | `TestBenchLifecycleAndSafety.test_env06_contaminated_sources_rejected` |
| ENV-07 | `TestBenchLifecycleAndSafety.test_env04_and_env07_cross_run_cache_separation_midpair_resume_and_clean` |
| ENV-08 | `TestBenchLifecycleAndSafety.test_env08_budget_stop_and_selective_memory_blocking` |

## 3. M1 Closeout Remediation Map (F01–F06)

| Finding | Scope | Regression Proof |
| --- | --- | --- |
| F01 (P0) | Per-arm verifiable rehearsal, persisted arm-config receipts, zero counted dispatches on partial/failed rehearsal, unqualified comparison when rehearsal disabled | `tools.tests.test_bench_m1_regressions.TestF01RehearsalProtectsEveryArm` |
| F02 (P0) | Durable pre-dispatch budget enforcement across rehearsal, retries, grader charges, deadlines, unfinished reservations, and non-attempt-only paid CLI caps | `tools.tests.test_bench_m1_regressions.TestF02BudgetsAtEveryDispatch` |
| F03 (P1) | Complete monotonic latency across failed tries + backoff + grading, summed effort vs wall time, per-try grader charges, consistent JSON/CSV/summary/paired diffs | `tools.tests.test_bench_m1_regressions.TestF03CompleteLatencyAndSpend` |
| F04 (P1) | Precomputed frozen fixed/randomized/counterbalanced schedules (AB/BA & Latin square), residual imbalance reporting, directed phase separation, preserved resume order | `tools.tests.test_bench_m1_regressions.TestF04CounterbalancedSchedules` |
| F05 (P1) | Immutable resume pins across suite, verifier, generator, executor scripts, schedule, participant inputs, and private references; clean relocation and idempotent duplicate resume | `tools.tests.test_bench_m1_regressions.TestF05ImmutableResumeBinding` |
| F06 (P1) | Credential-free Codex JSONL usage parser + opt-in `bin/lfd bench smoke-harness` reporting `BLOCKED` when real-host auth/budget prerequisites are absent | `tools.tests.test_bench_m1_regressions.TestF06RealHarnessAdapterAndSmokeContract` |

## 4. M1 Benchmark Amendments Crosswalk

| Amendment Area | Scope & Contract Guarantees | Frozen Regression Proof |
| --- | --- | --- |
| **Model Pinning & 5-Way Eligibility** | Explicit `harness_default` / `requested_model` / `verified_model`; pre-dispatch refusal (`unsupported_model_verification`); separate `requested`/`applied`/`observed` identity; no inference from `models_cache.json`; 5-way eligibility (`task_verdict`, `infrastructure_validity`, `rehearsal_qualification`, `model_comparison`, `cost_ranking`); uncontrolled arm-difference reporting; `harness_stdin_blocked` vs product timeout | `tools.tests.test_bench_m1_amendments.TestAmendment01PinningPolicies` |
| **Configuration Provenance & Resume Binding** | Sanitized `scout.provenance/v1` manifests; canonical relocation-safe `semantic_digest` binding material settings + executable/wrapper digests; rehearsal + ledger + `immutable-pins.json` binding; `configured` vs `discovered_or_cached` (`prompt_injection_established: false`) vs `advertised` vs `actually_invoked`; legacy report backward compatibility | `tools.tests.test_bench_m1_amendments.TestAmendment02ProvenanceAndResume` |
| **Portable Trajectories & Read-Only Replay** | Normalized `scout.trajectory/v1` events across `codex_jsonl` & `generic_jsonl`; `bin/lfd bench inspect` and strictly read-only `bin/lfd bench replay` preserving source hashes; malformed/dropped/unknown/duplicate/out-of-order accounting; bounded `metadata_only` default vs opt-in `sanitized_local` | `tools.tests.test_bench_m1_amendments.TestAmendment03PortableTrajectoriesAndReplay` |
| **Honest Token, Latency & Cost Attribution** | Negative inclusive residual rejection; missing (`None`) vs explicit `0` preservation; multi-turn unmeasured timing (`start_ms=None, end_ms=None`, `per_turn_timing_status="unavailable"`); separated CLI invocations, turns, observable vs estimated requests, tool calls; subscription vs invoiced vs synthetic vs API-equivalent cost separation | `tools.tests.test_bench_m1_amendments.TestAmendment04HonestAttributionAndAccounting` |
| **Auth Hardening, Redaction & Crash Recovery** | Atomic `0600`/`O_NOFOLLOW` credential staging inside outer `try...finally`; observable `cleanup_errors`; abrupt-termination crash recovery; 3-level `smoke-harness` (`credential_presence`, `actual_login_status`, `verified_execution`) rejecting empty `auth.json`; pre-persistence secret/sentinel redaction & hidden reasoning stripping; protected transcript denial; concurrency | `tools.tests.test_bench_m1_amendments.TestAmendment05IsolationAuthAndCleanup` |
| **Multi-Adapter Generality & E2E CLI** | Second independent adapter (`generic_jsonl`) + external synthetic suite + full CLI workflow (`validate`, `run`, `inspect`, `report`, `resume`, `clean`) with cross-format JSON/CSV reconciliation and zero duplicate dispatches | `tools.tests.test_bench_m1_amendments.TestAmendment06GeneralityAndEndToEndCLI` |
| **Cross-Run Identity & Replay Isolation (F1)** | Globally run-scoped trajectory & ledger event IDs (`run_id:sub_attempt_id:...`), deterministic order-invariant replay with `attempts_index`, separate vs combined/repeated/relocated replay, and explicit fail-closed rejection of duplicate sources (`replay_duplicate_source`) and conflicting `run_id`s (`replay_run_id_conflict`) | `tools.tests.test_bench_m1_amendments.TestAmendment07CrossRunCollisionsAndReplay` |
| **Accounting Model v2 (`2.0.0`)** | Strict separation of confirmed monetary totals (`actual_study_cost_usd`, `eligible_study_cost_usd`), channel-specific confirmed subtotals (`invoice_actual` vs `local_incremental_compute`), partial monetary subtotals (`known_monetary_subtotal_usd`), independent API-equivalent estimates (missing rates never default to `0.0`), synthetic fixtures (`synthetic_study_cost`), unclassified legacy provenance (`unclassified_legacy_cost_usd`), per-scope/channel `cost_coverage`, mechanical executor-enforced per-dispatch spend caps (`cost_cap_enforcement: "executor_enforced"`) with tightest-ceiling enforcement (`min(budgets.max_cost_usd, rehearsal_max_cost_usd, executor.max_cost_usd)`), durable retry-aware budget recovery from ledger + reservations, read-only `--evidence-manifest` replay, and invalid numeric rejection | `tools.tests.test_bench_accounting_model.TestAccountingModelV2` |

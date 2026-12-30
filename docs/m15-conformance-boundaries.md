# Scout M1 & M1.5 Dependency-Derived Conformance Boundaries

Scout enforces permanent contract conformance across five critical integration boundaries so producer/consumer drift is caught before live verification:

1. **Upstream Skill2Env (`NVlabs/Skill2Env@8cef4aeeb1e859a9ea9b8963e13af981672724fe`) → Scout Authoring Wrapper (`tools/scout_bench/authoring.py`)**
   - Consumes the exact NVIDIA `batch.py` v3.0 summary contract (`terminal_records: int`, `requested_skills: int`, `retained_tasks`, `generator_invocations`, `attempts`, `status_counts`, `acceptance_gate`), handles progress logs preceding the final JSON summary, walks nested `<skill>/<task>/task.toml` outputs, and enforces `max_calls` at the actual Docker container launch boundary (`docker run`).
   - **Refresh procedure**: When bumping `PINNED_SKILL2ENV_REVISION`, check out the exact pinned commit into an isolated venv, run `SCOUT_TEST_SKILL2ENV_DIR=<checkout> python3 -m unittest tools/tests/test_bench_m15_boundary_conformance.py`, and update any changed summary contract fields before updating `PINNED_SKILL2ENV_REVISION`.

2. **Consumer Specialization Adapter → Scout Target Evaluator (`tools/scout_bench/targets.py` & `bin/lfd bench eval-target`)**
   - Public Scout CI stays 100% domain-independent using neutral `scout.target-binding/v1` and `scout.evaluation-population/v1` fixtures; private consumer repositories run paired cross-repo integration tests against their own frozen historical runs and pre-execution corpus manifests.
   - Enforces `source_run_eval_valid`, `source_run_invalid_reasons`, authoritative pre-execution population membership, and monotonic `calibration_only_non_promotable` restrictions.

3. **Scout Declarative Authoring → Canonical Packaged Runner (`tools/scout_bench/declarative_runtime.py` & `engine.py`)**
   - One canonical `declarative_runtime.py` is packaged directly into every compiled suite.
   - Permanent 10-step relocated lifecycle gate (`author-plan → author-generate → validate → conform → bundle → verify-bundle → relocate → conform → run → report`) plus direct acceptance against both Scout itself and an unrelated real installed CLI (`jq`).

4. **Accounting Engine → Reports, CSV, Inspect & Offline Replay (`tools/scout_bench/accounting.py`, `engine.py`, `trajectory.py`)**
   - Enforces atomic pre-dispatch spending reservations (`reservations.lock` + `reservations.jsonl`), separates `invoice_actual`, `local_incremental_compute`, `synthetic_fixture`, `published_rate_equivalent`, and `unclassified_legacy` across every view, excludes deterministic/grader leaf events from `model_calls`, and forbids silent cache/reasoning rate inheritance.

5. **Kernel Network & UID Isolation → Protected Execution Qualification (`tools/scout_bench/protected_runner.py`)**
   - Proves network isolation against a disposable controlled endpoint reachable from authorized host control context BEFORE and AFTER candidate execution (accepting only `ENETUNREACH` / `EHOSTUNREACH` / `ENETDOWN` with zero unexpected endpoint hits), enforces preflight-vs-execution agreement, UID/GID match, private hub invisibility, readable evidence, and verified cleanup.

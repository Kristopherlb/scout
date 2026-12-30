# Scout M1 Quickstart & External Suite Authoring

Scout M1 provides a zero-dependency, domain-neutral local evaluation pipeline
(`bin/lfd bench`) that runs on Python 3.9+ without a daemon, cloud account,
GPU, local model, or downstream repository.

## 1. Quickstart (Clean Environment)

```bash
# 1. Inspect host capabilities and trust status (prints credential names only, never values)
bin/lfd bench doctor --profile local

# 2. Discover versioned M1 contracts
bin/lfd bench schemas

# 3. Validate and run offline conformance on a suite without modifying Scout
bin/lfd bench validate examples/suites/record_transform
bin/lfd bench conform examples/suites/record_transform

# 4. Generate seeded immutable participant cases & sealed private references
bin/lfd bench generate examples/suites/record_transform --seed 42

# 5. Run a multi-arm comparison experiment, inspect trajectories/provenance, report, resume, and clean
bin/lfd bench run --experiment examples/suites/record_transform/comparison.yaml
bin/lfd bench inspect --last
bin/lfd bench report --last
bin/lfd bench report --last --format csv
bin/lfd bench resume --last
bin/lfd bench clean --last --dry-run
bin/lfd bench clean --last

# 6. Run a zero-spend pinned-model comparison and investigate token consumption & provenance
bin/lfd bench run --experiment examples/experiments/pinned-model-comparison.yaml
bin/lfd bench inspect --last --json
bin/lfd bench report --last --json

# 7. Strictly read-only offline replay of an existing run into a new output directory
# bin/lfd bench replay --source-run-dir <existing-run-dir> --out /tmp/scout-replay-out --json
# Optional external provenance manifest for historical runs (originals stay untouched):
# bin/lfd bench replay --source-run-dir <existing-run-dir> --out /tmp/scout-replay-out --evidence-manifest <manifest.json> --json

# 8. Plan a provider-neutral environment request across two providers
bin/lfd bench plan --request examples/env-requests/neutral-lab-request.yaml --provider local
bin/lfd bench plan --request examples/env-requests/neutral-lab-request.yaml --provider plan-only-graph
```

## 2. Model Pinning Policies, Provenance & Offline Inspection

Each arm in `scout.experiment/v1` declares an explicit `model_policy`:

- `harness_default` — harness chooses its own default model; marked `harness_observation_only` (never eligible for model-to-model comparison).
- `requested_model` — requires `provider` and `model_id`; Scout injects selectors via `arg_templates` or built-in CLI rules and records `requested`, `applied`, and `observed` model identity separately. Applying CLI flags proves argv injection only, not inference identity.
- `verified_model` — requires `provider` and `model_id` plus an adapter that directly observes serving model identity (`emits_observed_model_identity: true`, e.g. `generic_jsonl`). Adapters that do not emit serving model identity (such as `codex_jsonl`) fail fast before any dispatch with `unsupported_model_verification`.

Scout persists per-arm sanitized provenance manifests (`provenance/arms/<arm>.json`, schema `scout.provenance/v1`) with a canonical relocation-safe `semantic_digest` bound into rehearsal receipts, attempt ledger rows, and `immutable-pins.json`. Normalized portable trajectories (`trajectories/<attempt_id>.jsonl`, schema `scout.trajectory/v1`) default to bounded `metadata_only` mode (`sanitized_local` is opt-in locally and forbidden under `--profile protected`), with pre-persistence secret/sentinel redaction and hard exclusion of private reasoning content.

## 3. Authoring an External Suite Outside Scout

An unrelated team can scaffold, validate, bundle, and run a custom suite
anywhere on disk using only Scout's published contracts:

```bash
bin/lfd bench init /tmp/my-custom-suite --name my-custom-suite
bin/lfd bench validate /tmp/my-custom-suite
bin/lfd bench calibrate /tmp/my-custom-suite --seed 101
bin/lfd bench bundle /tmp/my-custom-suite --out /tmp/my-custom-bundle
bin/lfd bench verify-bundle /tmp/my-custom-bundle
```

### Contract Guarantees

- **Validation without execution:** `bin/lfd bench validate` inspects `suite.json` / `suite.yaml` and screens assets without executing package code. Unknown `required_features` block launch.
- **Actionable contract errors:** Every validation failure reports `field`, `reason`, and `correction`.
- **Stage-1 / Stage-2 boundary:** Generators write participant inputs to `participant_dir` and grading ground truth to `private_dir` (`0700` + `.scout-no-index`). Participants never see `private_dir` and cannot choose their grader.
- **Local vs Protected trust levels:** `--profile local` is for development benchmarking (`promotion_eligible: false`) and cannot sign promotion verdicts or activate protected `targets/<name>` entries. `--profile protected` fails closed and never falls back to `local`.

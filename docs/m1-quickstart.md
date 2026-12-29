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

# 5. Run a multi-arm comparison experiment, inspect report, resume, and clean
bin/lfd bench run --experiment examples/suites/record_transform/comparison.yaml
bin/lfd bench report --last
bin/lfd bench report --last --format csv
bin/lfd bench resume --last
bin/lfd bench clean --last --dry-run
bin/lfd bench clean --last

# 6. Plan a provider-neutral environment request across two providers
bin/lfd bench plan --request examples/env-requests/neutral-lab-request.yaml --provider local
bin/lfd bench plan --request examples/env-requests/neutral-lab-request.yaml --provider plan-only-graph
```

## 2. Authoring an External Suite Outside Scout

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

# Scout M1.5 Direct Software Acceptance — Zero-Spend Reproduction Guide

This guide provides a single documented, zero-spend, zero-model entry point to
reproduce Scout M1.5 from a clean checkout on macOS or Linux using Python 3.9+
stdlib only.

## 1. Requirements-Only Source -> Plan -> Standalone Suite (Zero Operator Code)

```bash
# 1. Inspect and plan from a declarative requirements spec (inert discovery, zero execution)
bin/lfd bench author-plan examples/m15/ledger_reconcile_spec.yaml --seed 42 --json

# 2. Observe honest ambiguity reporting on unstructured Markdown prose
bin/lfd bench author-plan examples/m15/unfamiliar_requirements.md --seed 42 --json

# 3. Compile declarative requirements into a standalone, relocatable scout.suite/v1
bin/lfd bench author-generate examples/m15/ledger_reconcile_spec.yaml --out /tmp/scout-m15-ledger-suite --seed 42 --json
bin/lfd bench validate /tmp/scout-m15-ledger-suite --json
```

## 2. Direct Packaged Software Acceptance (Good, Alternate Valid, Fake, Broken Verifier)

```bash
# Good candidate passes independent post-access verification
bin/lfd bench accept --spec examples/m15/ledger_reconcile_spec.yaml --candidate-id good-v1 --seed 42 \
  --candidate-cmd python3 examples/m15/candidates/ledger_candidate.py good --json

# Alternate valid candidate passes independent invariant checks
bin/lfd bench accept --spec examples/m15/ledger_reconcile_spec.yaml --candidate-id alt-v1 --seed 42 \
  --candidate-cmd python3 examples/m15/candidates/ledger_candidate.py alternate_valid --json

# Convincing fake (exits 0, emits success JSON, omits real effect) FAILS
bin/lfd bench accept --spec examples/m15/ledger_reconcile_spec.yaml --candidate-id liar-v1 --seed 42 \
  --candidate-cmd python3 examples/m15/candidates/ledger_candidate.py false_success --json

# Broken verifier is classified as infrastructure_failure / invalid_evidence (exit 4)
bin/lfd bench accept --spec examples/m15/ledger_reconcile_spec.yaml --candidate-id good-v1 --seed 42 \
  --simulate-broken-verifier --candidate-cmd python3 examples/m15/candidates/ledger_candidate.py good --json
```

## 3. Stateful HTTP Service, Restart Persistence & Cross-Interface Handoff (Domain 2)

```bash
bin/lfd bench accept --spec examples/m15/service_handoff_spec.yaml --candidate-id svc-good --seed 42 \
  --candidate-cmd python3 examples/m15/candidates/service_candidate.py good --json

bin/lfd bench accept --spec examples/m15/service_handoff_spec.yaml --candidate-id svc-stale --seed 42 \
  --candidate-cmd python3 examples/m15/candidates/service_candidate.py stale_state --json
```

## 4. Offline Harbor Quarantine Import & Out-of-Process Skill2Env Preflight

```bash
bin/lfd bench import-harbor examples/m15/sample_harbor_task --out /tmp/scout-m15-harbor-q --json
bin/lfd bench author-skill2env examples/m15/sample_skill --out /tmp/scout-m15-s2e --json
```

---
schema_version: 1
id: SCOUT-M15GEN000001
type: requirement
---
# Scout M1.5 Environment Generation, Software Acceptance, and Protected Holdouts

## Problem

Evaluating packaged software, harnesses, or specialized models requires turning
unfamiliar requirements or skills into repeatable environments with credible,
independent verification while protecting holdout confidentiality and accounting
for full authoring and execution economics.

## Requirements

- [REQ-001] Source discovery MUST inspect skills, requirements documents, and contracts inertly without executing code, reject escaping references and unknown required features, and produce a reviewable clause-to-workflow plan retaining unsupported or ambiguous clauses in the coverage denominator.
- [REQ-002] Suite generation MUST provide a portable offline declarative route with stage-ordered freeze digests, an offline Harbor quarantine importer that executes nothing on import and records incomplete provenance, and an optional out-of-process authoring provider wrapper that enforces authorization and budget ceilings externally.
- [REQ-003] Disposable environments MUST label dependency substitutes honestly, execute deterministic rebuild-twice initial-state fingerprint checks, reset cleanly across arms, and clean up owned resources after success or failure.
- [REQ-004] Independent verification MUST evaluate resulting state only after candidate access ends, reject self-reported success without required effects, separate mandatory outcome assertions from behavioral rubrics, and distinguish product failures, infrastructure failures, missing evidence, and authorization denials.
- [REQ-005] Protected holdout lifecycles MUST separate dataset class from isolation profile, enforce partition-before-expansion and contamination attestations with explicit missing-corpus gaps, bind one authoritative custodian per dataset revision with cross-process atomic pre-disclosure exposure commitment, and restrict sealed feedback to minimal decision receipts.
- [REQ-006] Single-host protected execution MUST verify distinct executed OS identities, kernel-enforced private storage denial, kernel-enforced egress denial, and allowlisted receipt projection mechanically without falling back to same-user local mode.
- [REQ-007] Target evaluation MUST validate software, frontier harnesses, local inference, model specializations, and synthetic RL policy contracts through one generic contract that distinguishes confirmed served specialization from configured-only, wrong-adapter, or deterministic-bypass paths and blocks mandatory regressions.
- [REQ-008] Reporting MUST reconcile authoring, rejected candidates, environment creation, calibration, participant, and verification spend while preserving unknown costs and emitting scoped evidence references that keep protected case details opaque inside the custodian.

## Success Metrics

An independent examiner can take an unfamiliar requirements-only source,
generate and run a zero-spend direct software acceptance check without writing
a bespoke generator or grader, observe a convincing fake rejected and a valid
alternative accepted, verify atomic single-custodian holdout protection, and
evaluate generic target bindings without domain-specific switches in Scout core.

## Risks

Natural-language prose cannot be compiled reliably into arbitrary executable
environments without human review. Scout flags ambiguous and unsupported prose
clauses explicitly instead of turning planner guesses into hidden mandatory
rules.

## Assumptions

Public source ships synthetic examples and offline fixtures only. Real private
holdouts, credentials, live authoring budgets, and consumer-specific serving
policies remain strictly outside Scout's public repository.

# Scout

Scout is an open-source toolkit for evaluating agents, models and software.
Keep domain-specific tasks, candidate configuration and private evidence in
your own project. Run Scout as an external CLI.

- For an external benchmark, start with the [M1 quickstart](docs/m1-quickstart.md).
- To check a program's effects without model calls, use the
  [direct software acceptance guide](docs/m15-direct-software-acceptance.md).
- For a blinded holdout check, follow the operational hub workflow below.

A development suite can be visible to contributors. Sealed evaluation requires
separate custody, verified isolation and controlled feedback. Promotion and
target-evaluation gates enforce per-family non-regression (blocking strong
aggregates from masking required family, mutation, or abstention collapses),
preserve non-product verifier statuses (`infra_invalid`, `invalid_evidence`,
`harness_failure`, `blocked`, `unsupported`), report `by_family` summaries with
family-clustered bootstrap intervals in `lfd bench report`, and restrict
`sealed_confirmation` feedback to `minimal_decision_receipt_only` (with
`count >= 2` failure category thresholding on `blind_validation`).

> [!IMPORTANT]
> This public source repository contains only the framework and synthetic
> examples. Real holdouts, canaries, target configuration, and score
> histories belong in a separate **private operational repository**. Never add
> real evaluation material to the public repository, even temporarily.

## How it works

```text
PUBLIC SOURCE                    PRIVATE OPERATIONAL HUB             TARGET REPO
framework + synthetic fixture → real holdouts + scoring runtime ← requests by tag
                                 results by commit status          agent works here
```

The target asks for a holdout check with an immutable annotated
`holdout-check-v1-<sha12>-<request-id>` tag. The private hub checks out the pinned commit, runs
untrusted target code without network access or holdout visibility, compares
outputs outside the sandbox, and returns only a bounded status result.

The framework includes:

- a target registry and onboarding CLI;
- two-stage, sandboxed scoring orchestration;
- liveness, calibration, and audit activation gates;
- canary, mutation, divergence, and coverage-variance checks;
- terminal status, review, retrospective, and HTML dashboard tools;
- narrow onboard, design, audit, execute, and patch skills with shared science;
- a synthetic fixture that exercises healthy and adversarial signals.

## Quick start

Requirements: Python 3.9 or newer, Git, and Bash. Docker is strongly
recommended for scoring untrusted target code. Development checks also use
ShellCheck, Ruff, Mypy, and Coverage.

```bash
bin/lfd walkthrough
bin/lfd status --json
bin/lfd dashboard
bin/lfd doctor
bin/lfd test
python3 tools/ci_checks.py all
python3 tools/ci_checks.py public-release
python3 tools/check_standards.py all
```

`bin/lfd walkthrough` executes the synthetic contract → bundle → scoring →
audit → activation lifecycle in a disposable copy, including the expected
activation refusal before independent judgment. See the
[walkthrough guide](docs/walkthrough.md) for its evidence and limits.
`bin/lfd status` and `bin/lfd dashboard` also work immediately against the
synthetic `targets/_example` history.

## Create a private operational hub

Do not put real eval data in a public GitHub fork. Create a separate private
repository from a source release instead:

1. Copy a tagged source release into a new directory without its `.git`
   directory.
2. Initialize a new Git repository and create a private remote.
3. Restrict read access to trusted humans. Evaluated agents and their
   credentials must never be able to read it.
4. Run `bin/lfd onboard start <name> <repo-url>` and follow
   [the onboarding guide](docs/onboarding-a-target.md).
5. Configure the target access token and polling schedule in the private
   repository only.

Keep the public project as a read-only upstream for framework updates. Review
every upstream change before applying it to the private hub, and never send
private hub commits back upstream.

## Repository layout

| Path | Purpose |
|---|---|
| `bin/lfd` | Command-line entry point |
| `tools/` | Registry, audit, status, dashboard, and policy tools |
| `ops/` | Trusted polling, sandboxing, scoring, and status runtime |
| `templates/target-repo/` | Files copied into a repository under evaluation |
| `skills/lfd-*/` | Narrow workflow skills plus non-invocable shared science and calculators |
| `targets/_example/` | Synthetic demonstration data only |
| `rac/` | Canonical requirements and architecture decisions |
| `standards/` | Requirement-to-control mappings and tool version pins |
| `docs/` | Executable walkthrough, architecture, onboarding, and release guidance |

The verified target bundle contains only `lfd-execute`. Equip writes bounded,
idempotent Codex, Claude, Cursor, and Copilot instruction blocks that point to
that single target-side skill while preserving caller-owned instructions.
Hub-side onboarding, design, audit, and patch skills never enter the target.

Agent-facing commands return a versioned JSON envelope with command, target,
status, stage, artifacts, stable errors, and next actions. Exit `0` means
success, `2` invalid input or contract, `3` pending judgment/external result,
and `4` infrastructure or transport failure.

## Standards as code

Scout keeps its canonical standards beside the source. RAC validates the
requirements and accepted decisions, while `tools/check_standards.py` enforces
deterministic dependency, control-coverage, and CI-contract rules. See
[`standards/README.md`](standards/README.md) for the control model and local
commands.

## Security boundary

The open-source framework is public; an operational hub with real evaluation
material is private. That separation is part of the design, not an optional
deployment preference. Read [SECURITY.md](SECURITY.md) and
[the architecture guide](docs/architecture.md) before onboarding a target.

## Contributing

Contributions are welcome. Start with [CONTRIBUTING.md](CONTRIBUTING.md).
Public pull requests must pass the `public-release` gate and therefore cannot
contain real target directories or generated evaluation artifacts.

## License

Licensed under the [Apache License 2.0](LICENSE).

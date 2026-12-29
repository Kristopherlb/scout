# Scout M1 Future Infrastructure Interoperability Mapping

This document maps Scout's provider-neutral environment contract
(`scout.env-request/v1` and `scout.env-plan/v1`) to possible future
`shinobi-wan` (`main` `35fc8ffed920`) service-graph semantics. It is an
interoperability check only: Scout M1 does **not** import Shinobi-wan, install
its toolchain, emit cloud credentials, or provision cloud infrastructure.

## 1. Logical Request → Shinobi-wan Concept Mapping

| Scout Neutral Concept (`scout.env-request/v1`) | Possible Shinobi-wan Representation (`35fc8ffed920`) | Binding / Semantics | Status & Unknowns |
| --- | --- | --- | --- |
| `resources[role="dataset"]` (immutable staged input + SHA-256) | `ManifestComponent` (`type: "platform"`, storage/bucket or read-only volume component) | `ManifestBinding` (`type: "bindsTo"`, `accessLevel: "read"`) → `iam` + `config` intents | **Partial / Unknown**: Shinobi-wan lowers storage infrastructure (`s3-lowerer`, etc.), not dataset snapshot hydration or digest verification at mount time; hydration requires a workload/init provider. |
| `resources[role="service"]` (long-lived target endpoint + readiness probe) | `ManifestComponent` (`type: "component"`, service/container platform) | Exposed endpoint via `config` + `network` intents (`port`, `protocol`) | **Mapped conceptually**: `Adapter.lower` + `generatePlan` produces `ResourcePlan.resources` and `outputs` (endpoint URLs). Active readiness polling semantics beyond infra deploy completion are **unknown / provider-owned**. |
| `resources[role="workload"]` (dependent execution environment) | **Not a pure service-graph node** — requires a workload job runner / testing pipeline provider (e.g., batch job, K8s Job, or CI runner) | `ManifestBinding` (`type: "dependsOn"`) from workload to dataset and service | **Explicit Boundary**: Shinobi-wan models declarative infrastructure graphs; ephemeral per-attempt benchmark execution, tool-grant enforcement, cancellation, and Stage-2 grading belong to Scout + a workload executor, not an IaC compiler. |
| `connectivity` (`mode: "loopback_only" \| "none" \| "allowlist"`, `allowed_hosts`) | `network` `Intent` (`sourceEdgeId`, port/protocol) + policy pack rules (`packages/policy`) | Lowered to security groups / network policies (`security-group-lowerer`, `network-firewall-lowerer`) | **Mapped conceptually**: Enforcement strength varies by provider (local `sandbox-exec` vs Linux `--network=none` vs VPC security groups); egress verification remains provider-specific. |
| `limits` (`cpu`, `memory_mb`, `disk_mb`, `pids`) & `isolation_profile` | Component `config` + `policyPack` validation (`packages/policy`) | Policy evaluator checks resource ceilings and forbidden public exposure before plan approval | **Unknown**: Mapping Scout's `protected` same-host principal/DMZ invariants to cloud microVM/enclave policy rules requires a future M2+ policy pack. |
| `ownership` (`run_id`, `owner`, `lease_ttl_seconds`, `created_at`) | `EphemeralTagMetadata` (`environment`, `ttl`, `owner`, `createdAt`) on `AdapterConfig` | Deterministic tag propagation without wall-clock `Date.now()` synthesis | **Strong Alignment**: Both contracts inject explicit timestamps and TTL metadata deterministically. |
| `plan_fingerprint` (SHA-256 of canonical plan + request digest) | Deterministic topological `ResourcePlan` (`resources`, `outputs`) | Verified before `apply()` to reject plan drift between planning and realization | **Unknown**: Shinobi-wan's `ResourcePlan` does not currently emit a single canonical `plan_fingerprint` field; a future bridge adapter would hash the canonicalized `ResourcePlan` and bind it to `AdapterConfig`. |
| `observed_outputs` (lease bindings, endpoints, readiness observations) | `DeployResult.outputs` + `DestroyResult` (`destroyed \| not_found \| failed`) | Returned back to Scout without raw provider credentials | **Mapped conceptually**: Secret references must stay scoped handles; Scout never persists raw cloud credentials in run artifacts. |

## 2. Responsibilities Outside a Service-Graph Compiler

Even with a future Shinobi-wan provider adapter, the following remain outside
infrastructure compilation and require separate workload or evaluation providers:

1. **Seeded scenario generation & private answer sealing** — owned by Scout and the suite package.
2. **Per-attempt workload job execution & cancellation** — requires a local executor, container job runner, or remote worker pool.
3. **Stage-2 trusted grading, accounting & verdict signing** — always owned by Scout outside candidate/infrastructure authority; a CI or testing pipeline may invoke Scout and consume bounded reports without owning grading.

## 3. M1 Conformance Verification

Scout M1 proves provider interchangeability using the exact same neutral request
(`examples/env-requests/neutral-lab-request.yaml`) across two providers:

- **`local`** (`LocalProvider`): plans, realizes (staged dataset, live dynamic loopback service with readiness probe, dependent workload dir), verifies lease/drift/isolation checks, and destroys owned resources idempotently.
- **`plan-only-graph`** (`PlanOnlyGraphAdapter`): maps the identical request to a service-graph + binding + intent + policy-check + ephemeral-tag plan with a distinct opaque `plan_fingerprint`, marks `actual_infrastructure: false`, and returns `unsupported_operation` for `apply`.

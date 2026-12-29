# Scout M1 Host-Neutral Requirements Manifest

This manifest describes the runtime capabilities Scout M1 requires from a host
without assuming specific hardware inventory, cloud accounts, or operator
deployment automation.

## 1. Core Local Benchmark Profile (`--profile local`)

| Capability | Requirement | Status When Absent |
| --- | --- | --- |
| Operating System | POSIX macOS (Darwin) or Linux (`x86_64` / `arm64`) | Unsupported |
| Python Runtime | Python `>= 3.9` (stdlib only; zero third-party packages required) | Blocked |
| Filesystem | Writable local state directory supporting `0700` permissions, atomic renames, and relocatable relative paths | Blocked |
| Loopback Networking | Ephemeral dynamic port allocation on `127.0.0.1:0` for local provider services | Degraded (service-backed requests blocked; file-only suites still runnable) |
| Process Control | POSIX process groups (`setsid` / `killpg`) for clean timeout and worker cancellation | Degraded (falls back to direct child termination) |
| Local Sandbox (Optional for Dev) | macOS `sandbox-exec` (Seatbelt) or Linux `docker`/`unshare` for restricting participant processes | Manual / Degraded (reported explicitly by `bin/lfd bench doctor`) |
| External CLI Harness (Optional) | Any authorized local executable configured in an experiment arm | Only arms referencing that binary are blocked |

## 2. Protected Evaluation Profile (`--profile protected`)

| Capability | Requirement | Status When Absent |
| --- | --- | --- |
| Networkless Container Jail | Docker daemon reachable with SHA-256 digest-pinned sandbox image (`--network=none --cap-drop=ALL --read-only --ipc=none`) | Blocked (fail-closed; never falls back to `local`) |
| Principal / Identity Separation | Distinct OS principal (`candidate_uid != evaluator_uid`) or verified isolated enclave boundary | Blocked (same-UID host cannot qualify for protected promotion) |
| Private Storage Boundary | `0700` private hub outside candidate workspace carrying `.scout-no-index` / `.harmony-no-index` markers | Blocked |
| Outbound Telemetry DMZ | Pre-egress allowlist serializer with synthetic sentinel/canary scanning | Blocked |

## 3. Resource & Budget Ceilings

- Sequential single-arm execution by default to avoid resource contention on constrained single-host workstations.
- Minimum recommended free disk for local runs and ledgers: `>= 256 MiB` (configurable per run).
- Minimum recommended available RAM for local Python/process suites: `>= 512 MiB` (tasks declare their own `memory_mb` ceilings; incompatible tasks block individually without failing compatible tasks).
- No GPU, local LLM server, database server, daemon, or cloud account is required for core M1 operation.

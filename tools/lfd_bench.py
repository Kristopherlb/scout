#!/usr/bin/env python3
"""Scout M1 CLI entry point (`bin/lfd bench <verb>`).

Compatible with Scout's version-1 JSON envelope (`tools/lfd_interface.py`) and
exit codes: 0 success, 1 gate/conformance failure, 2 invalid input/contract,
3 pending/partial result, 4 infrastructure/isolation failure.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections.abc import Sequence
from typing import Any

TOOLS_DIR = os.path.dirname(os.path.abspath(__file__))
if TOOLS_DIR not in sys.path:
    sys.path.insert(0, TOOLS_DIR)

import lfd_interface  # noqa: E402
from scout_bench import (  # noqa: E402
    EXIT_FAILURE,
    EXIT_INFRASTRUCTURE,
    EXIT_INVALID,
    EXIT_PENDING,
    EXIT_SUCCESS,
)
from scout_bench.authoring import (  # noqa: E402
    compile_declarative_suite,
    import_harbor_package,
    plan_from_source,
    run_skill2env_provider,
)
from scout_bench.bundle import pack_bundle, verify_bundle  # noqa: E402
from scout_bench.declarative_runtime import run_direct_software_acceptance  # noqa: E402
from scout_bench.engine import (  # noqa: E402
    calibrate_suite,
    clean_run,
    conform_suite,
    format_inspect_text,
    format_report_text,
    generate_cases,
    inspect_run,
    replay_runs,
    report_run,
    resume_run,
    run_experiment,
    validate_suite,
)
from scout_bench.errors import BenchError  # noqa: E402
from scout_bench.executors import smoke_check_harness  # noqa: E402
from scout_bench.isolation import doctor_host  # noqa: E402
from scout_bench.protected_runner import qualify_and_run_protected_surrogate  # noqa: E402
from scout_bench.providers import get_provider  # noqa: E402
from scout_bench.schemas import (  # noqa: E402
    export_schemas,
    get_schemas,
    scaffold_suite,
    validate_env_request,
)
from scout_bench.targets import (  # noqa: E402
    evaluate_specialization_observations,
    validate_target_binding,
)
from scout_bench.yaml_loader import load_data_file  # noqa: E402


class _StructuredParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:  # type: ignore[override]
        raise BenchError(
            "invalid_arguments",
            "cli",
            message,
            "Run `bin/lfd bench --help` for valid subcommands and options.",
            exit_code=EXIT_INVALID,
        )


def _default_state_dir(hub_root: str) -> str:
    env_dir = os.environ.get("SCOUT_BENCH_STATE_DIR", "").strip()
    if env_dir:
        return env_dir
    return os.path.join(os.path.abspath(hub_root), ".scout-bench-state")


def _emit(
    *,
    as_json: bool,
    command: str,
    target: str | None,
    status: str,
    stage: str | None,
    artifacts: Any,
    errors: list[Any] | None = None,
    next_actions: list[str] | None = None,
    human_text: str = "",
) -> None:
    if as_json:
        doc = lfd_interface.envelope(
            command=command,
            target=target,
            status=status,
            stage=stage,
            artifacts=artifacts if isinstance(artifacts, list) else [artifacts],
            errors=errors or [],
            next_actions=next_actions or [],
        )
        print(json.dumps(doc, indent=2, sort_keys=True))
    else:
        if human_text:
            print(human_text)
        for err in errors or ():
            msg = err.get("message", str(err)) if isinstance(err, dict) else str(err)
            print(f"error: {msg}", file=sys.stderr)


def build_parser() -> argparse.ArgumentParser:
    parser = _StructuredParser(
        prog="lfd bench",
        description="Scout M1 reusable local evaluation pipeline.",
    )
    parser.add_argument("--hub-root", default=os.path.join(TOOLS_DIR, ".."))
    sub = parser.add_subparsers(dest="verb", required=True)

    p_doc = sub.add_parser("doctor", help="Discover host capabilities and isolation status")
    p_doc.add_argument("--profile", default="local", choices=["local", "protected"])
    p_doc.add_argument("--state-dir", default=None)
    p_doc.add_argument("--json", action="store_true", dest="as_json")

    p_sch = sub.add_parser("schemas", help="List or export versioned M1 JSON schemas")
    p_sch.add_argument("--out", default=None, help="Directory to write schema files")
    p_sch.add_argument("--json", action="store_true", dest="as_json")

    p_init = sub.add_parser("init", help="Scaffold a minimal conformant external suite")
    p_init.add_argument("dest", help="Destination directory for new suite")
    p_init.add_argument("--name", default=None, help="Suite identifier (defaults to directory basename)")
    p_init.add_argument("--json", action="store_true", dest="as_json")

    p_val = sub.add_parser("validate", help="Safely discover and validate a suite without running package code")
    p_val.add_argument("suite_dir", help="Path to suite directory")
    p_val.add_argument("--json", action="store_true", dest="as_json")

    p_gen = sub.add_parser("generate", help="Generate seeded immutable participant cases and sealed private refs")
    p_gen.add_argument("suite_dir", help="Path to suite directory")
    p_gen.add_argument("--seed", type=int, required=True)
    p_gen.add_argument("--clock", default=None)
    p_gen.add_argument("--split", default="dev")
    p_gen.add_argument("--out", default=None)
    p_gen.add_argument("--json", action="store_true", dest="as_json")

    p_cal = sub.add_parser("calibrate", help="Run executable calibration checks on a suite")
    p_cal.add_argument("suite_dir", help="Path to suite directory")
    p_cal.add_argument("--seed", type=int, default=None)
    p_cal.add_argument("--clock", default=None)
    p_cal.add_argument("--json", action="store_true", dest="as_json")

    p_plan = sub.add_parser("plan", help="Plan a neutral environment request against a provider")
    p_plan.add_argument("--request", required=True, help="Path to scout.env-request/v1 JSON/YAML file")
    p_plan.add_argument("--provider", default="local", choices=["local", "plan-only-graph"])
    p_plan.add_argument("--out", default=None, help="Optional output file for the generated plan JSON")
    p_plan.add_argument("--json", action="store_true", dest="as_json")

    p_bun = sub.add_parser("bundle", help="Pack a self-contained relocatable development bundle (ENV-01)")
    p_bun.add_argument("suite_dir", help="Path to suite directory")
    p_bun.add_argument("--out", required=True, help="Output bundle directory")
    p_bun.add_argument("--experiment", default=None, help="Optional experiment comparison config to include")
    p_bun.add_argument("--candidate-ref", default=None)
    p_bun.add_argument("--json", action="store_true", dest="as_json")

    p_vb = sub.add_parser("verify-bundle", help="Verify a relocatable development bundle's digests and paths")
    p_vb.add_argument("bundle_dir", help="Path to bundle directory")
    p_vb.add_argument("--expected-digest", default=None)
    p_vb.add_argument("--json", action="store_true", dest="as_json")

    p_run = sub.add_parser("run", help="Run an experiment comparison config")
    p_run.add_argument("--experiment", required=True, help="Path to scout.experiment/v1 JSON/YAML file")
    p_run.add_argument("--state-dir", default=None)
    p_run.add_argument("--dry-run", action="store_true")
    p_run.add_argument("--json", action="store_true", dest="as_json")

    p_rep = sub.add_parser("report", help="Render structured and human-readable report for a run")
    p_rep.add_argument("--last", action="store_true")
    p_rep.add_argument("--run-id", default=None)
    p_rep.add_argument("--state-dir", default=None)
    p_rep.add_argument("--format", default="text", choices=["text", "json", "csv"])
    p_rep.add_argument("--json", action="store_true", dest="as_json")

    p_ins = sub.add_parser("inspect", help="Read-only inspection of provenance, trajectories, and token attribution")
    p_ins.add_argument("--last", action="store_true")
    p_ins.add_argument("--run-id", default=None)
    p_ins.add_argument("--attempt", default=None, dest="attempt_id", help="Optional single attempt_id to inspect")
    p_ins.add_argument("--state-dir", default=None)
    p_ins.add_argument("--json", action="store_true", dest="as_json")

    p_rpl = sub.add_parser("replay", help="Strictly read-only offline replay of existing Scout run directories")
    p_rpl.add_argument("--source-run-dir", action="append", required=True, dest="source_run_dirs", help="Existing run directory to replay (repeatable)")
    p_rpl.add_argument("--out", required=True, help="New disjoint output directory for derived trajectories and summary")
    p_rpl.add_argument("--transcript-mode", default="metadata_only", choices=["metadata_only", "sanitized_local"])
    p_rpl.add_argument("--evidence-manifest", default=None, dest="evidence_manifest_path", help="Optional read-only external JSON manifest classifying historical grader cost provenance")
    p_rpl.add_argument("--json", action="store_true", dest="as_json")

    p_res = sub.add_parser("resume", help="Resume an interrupted run (missing slots only)")
    p_res.add_argument("--last", action="store_true")
    p_res.add_argument("--run-id", default=None)
    p_res.add_argument("--state-dir", default=None)
    p_res.add_argument("--json", action="store_true", dest="as_json")

    p_cln = sub.add_parser("clean", help="Preview or clean owned ephemeral run resources while preserving evidence")
    p_cln.add_argument("--last", action="store_true")
    p_cln.add_argument("--run-id", default=None)
    p_cln.add_argument("--state-dir", default=None)
    p_cln.add_argument("--dry-run", action="store_true")
    p_cln.add_argument("--json", action="store_true", dest="as_json")

    p_conf = sub.add_parser("conform", help="Run offline suite conformance verification")
    p_conf.add_argument("suite_dir", help="Path to suite directory")
    p_conf.add_argument("--json", action="store_true", dest="as_json")

    p_smk = sub.add_parser("smoke-harness", help="Opt-in real-host agent CLI readiness check (reports BLOCKED if missing)")
    p_smk.add_argument("--harness", required=True, help="Harness name (e.g. codex, claude, gemini)")
    p_smk.add_argument("--binary", default=None, help="Explicit executable path for harness")
    p_smk.add_argument("--codex-home", default=None, help="Scoped CODEX_HOME directory to check for auth.json")
    p_smk.add_argument("--budget-usd", type=float, default=None, help="Approved spend ceiling in USD")
    p_smk.add_argument("--subscription-authorized", action="store_true", help="Assert authorized subscription access")
    p_smk.add_argument("--json", action="store_true", dest="as_json")

    p_ap = sub.add_parser("author-plan", help="Inertly discover a source and produce a traceable authoring plan (R1)")
    p_ap.add_argument("source_path", help="Path to skill directory, requirements document, or declarative contract")
    p_ap.add_argument("--seed", type=int, default=42)
    p_ap.add_argument("--sensitivity", default="synthetic", choices=["public", "synthetic", "internal", "protected"])
    p_ap.add_argument("--out", default=None, help="Optional output file for authoring plan JSON")
    p_ap.add_argument("--json", action="store_true", dest="as_json")

    p_ag = sub.add_parser("author-generate", help="Compile a declarative requirements spec into a standalone Scout suite (R2 Route 1)")
    p_ag.add_argument("spec_path", help="Path to scout.declarative-spec/v1 YAML/JSON file")
    p_ag.add_argument("--out", required=True, help="Output directory for generated scout.suite/v1")
    p_ag.add_argument("--seed", type=int, default=42)
    p_ag.add_argument("--clock", default="2026-01-01T00:00:00Z")
    p_ag.add_argument("--json", action="store_true", dest="as_json")

    p_ih = sub.add_parser("import-harbor", help="Quarantine and import an offline Harbor package without executing it (R2 Route 2)")
    p_ih.add_argument("harbor_dir", help="Path to Harbor task package directory")
    p_ih.add_argument("--out", required=True, help="Quarantine output directory")
    p_ih.add_argument("--suite-id", default=None)
    p_ih.add_argument("--reviewer", default=None)
    p_ih.add_argument("--review-notes", default=None)
    p_ih.add_argument("--approve", action="store_true", dest="approve_quarantined_verifier")
    p_ih.add_argument("--json", action="store_true", dest="as_json")

    p_s2e = sub.add_parser("author-skill2env", help="Invoke out-of-process pinned Skill2Env provider with external ceilings (R2 Route 3)")
    p_s2e.add_argument("skill_dir", help="Path to unfamiliar skill directory")
    p_s2e.add_argument("--out", required=True, help="Output directory for raw + quarantined outputs")
    p_s2e.add_argument("--live-authorized", action="store_true")
    p_s2e.add_argument("--network-authorized", action="store_true")
    p_s2e.add_argument("--budget-usd", type=float, default=None)
    p_s2e.add_argument("--subscription-authorized", action="store_true")
    p_s2e.add_argument("--max-calls", type=int, default=None)
    p_s2e.add_argument("--max-wall-seconds", type=float, default=1800.0)
    p_s2e.add_argument("--max-tasks-per-skill", type=int, default=2)
    p_s2e.add_argument("--codex-max-attempts", type=int, default=1)
    p_s2e.add_argument("--model", default="gpt-5.6-sol")
    p_s2e.add_argument("--reasoning-effort", default="high")
    p_s2e.add_argument("--auth-json", default=None)
    p_s2e.add_argument("--skill2env-repo-dir", default=None)
    p_s2e.add_argument("--expected-executable-sha256", default=None)
    p_s2e.add_argument("--json", action="store_true", dest="as_json")

    p_acc = sub.add_parser("accept", help="Run direct software acceptance against a declarative requirements spec (Slice A)")
    p_acc.add_argument("--spec", required=True, help="Path to scout.declarative-spec/v1 YAML/JSON file")
    p_acc.add_argument("--candidate-id", required=True, help="Identifier for packaged software candidate")
    p_acc.add_argument("--seed", type=int, default=42)
    p_acc.add_argument("--clock", default="2026-01-01T00:00:00Z")
    p_acc.add_argument("--timeout", type=float, default=15.0)
    p_acc.add_argument("--simulate-broken-verifier", action="store_true")
    p_acc.add_argument("--candidate-cmd", nargs="+", required=True, help="Direct candidate executable argv")
    p_acc.add_argument("--json", action="store_true", dest="as_json")

    p_qp = sub.add_parser("qualify-protected", help="Mechanically qualify single-host protected isolation using synthetic surrogates (R6/G6)")
    p_qp.add_argument("--candidate-user", default=None, help="Distinct unprivileged OS username for candidate execution")
    p_qp.add_argument("--backend", default="auto", choices=["auto", "bwrap_distinct_uid", "docker_network_none"])
    p_qp.add_argument("--docker-image", default=None, help="Digest-pinned Docker image if using docker_network_none")
    p_qp.add_argument("--work-root", default=None)
    p_qp.add_argument("--json", action="store_true", dest="as_json")

    p_et = sub.add_parser("eval-target", help="Validate generic target binding and evaluate specialization observations (R7)")
    p_et.add_argument("--binding", required=True, help="Path to scout.target-binding/v1 JSON/YAML")
    p_et.add_argument("--observations", default=None, help="Optional JSON file with paired specialization observations")
    p_et.add_argument("--population-manifest", default=None, dest="population_manifest", help="Authoritative scout.evaluation-population/v1 JSON/YAML manifest frozen before execution")
    p_et.add_argument("--expected-population-digest", default=None, dest="expected_population_digest", help="Expected SHA-256 population_digest for the authoritative population manifest")
    p_et.add_argument("--exploratory-unqualified", action="store_true", dest="exploratory_unqualified", help="Explicitly run as exploratory/non-qualifying without an authoritative population manifest (never promotion-eligible)")
    p_et.add_argument("--dataset-class", default="development", choices=["development", "blind_validation", "sealed_confirmation"])
    p_et.add_argument("--json", action="store_true", dest="as_json")

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    as_json = "--json" in (argv if argv is not None else sys.argv[1:])
    verb = "bench"
    try:
        parser = build_parser()
        args = parser.parse_args(argv)
        verb = f"bench.{args.verb}"
        as_json = bool(getattr(args, "as_json", False))
        hub_root = os.path.abspath(args.hub_root)

        if args.verb == "doctor":
            state_dir = args.state_dir or _default_state_dir(hub_root)
            res = doctor_host(profile=args.profile, state_dir=state_dir)
            lines = [f"scout bench doctor [profile={res['profile']}, status={res['overall_status']}]"]
            for cap in res["capabilities"]:
                lines.append(f"  {cap['status']:>9}  {cap['name']}: {cap['detail']}")
            lines.append(f"  cred refs: {', '.join(res['credential_references']) or '(none)'}")
            code = EXIT_SUCCESS if res["overall_status"] != "blocked" else EXIT_INFRASTRUCTURE
            _emit(
                as_json=as_json,
                command=verb,
                target=res["profile"],
                status="ok" if code == 0 else "blocked",
                stage="doctor",
                artifacts=res,
                human_text="\n".join(lines),
            )
            return code

        if args.verb == "schemas":
            if args.out:
                written = export_schemas(args.out)
                payload = {"exported_dir": os.path.abspath(args.out), "files": written}
                _emit(as_json=as_json, command=verb, target=args.out, status="ok", stage="exported", artifacts=payload, human_text="\n".join(written))
            else:
                schemas = get_schemas()
                payload = {"schemas": sorted(schemas.keys()), "definitions": schemas}
                _emit(as_json=as_json, command=verb, target=None, status="ok", stage="listed", artifacts=payload, human_text="\n".join(sorted(schemas.keys())))
            return EXIT_SUCCESS

        if args.verb == "init":
            suite_id = args.name or os.path.basename(os.path.abspath(args.dest)).lower().replace("_", "-")
            manifest = scaffold_suite(args.dest, suite_id)
            _emit(
                as_json=as_json,
                command=verb,
                target=suite_id,
                status="ok",
                stage="scaffolded",
                artifacts={"dest": os.path.abspath(args.dest), "manifest": manifest},
                human_text=f"scaffolded suite {suite_id!r} at {os.path.abspath(args.dest)}",
            )
            return EXIT_SUCCESS

        if args.verb == "validate":
            info = validate_suite(args.suite_dir)
            _emit(
                as_json=as_json,
                command=verb,
                target=info["suite_id"],
                status="ok",
                stage="validated",
                artifacts=info,
                human_text=f"valid suite {info['suite_id']}@{info['version']} ({info['screened_files']} screened files, digest={info['suite_digest'][:16]})",
            )
            return EXIT_SUCCESS

        if args.verb == "generate":
            frozen = generate_cases(
                args.suite_dir,
                seed=args.seed,
                clock=args.clock,
                split=args.split,
                out_dir=args.out,
            )
            _emit(
                as_json=as_json,
                command=verb,
                target=frozen["suite_id"],
                status="ok",
                stage="generated",
                artifacts=frozen,
                human_text=f"generated {len(frozen['cases'])} case(s) for {frozen['suite_id']} (seed={frozen['seed']}, digest={frozen['logical_case_digest'][:16]}) at {frozen['out_dir']}",
            )
            return EXIT_SUCCESS

        if args.verb == "calibrate":
            cal = calibrate_suite(args.suite_dir, seed=args.seed, clock=args.clock)
            lines = [f"calibration [{cal['suite_id']}@{cal['suite_version']}]: {'PASS' if cal['passed'] else 'FAIL'}"]
            for c in cal["checks"]:
                lines.append(f"  {'PASS' if c['passed'] else 'FAIL'}  {c['check']}: {c['detail']}")
            _emit(
                as_json=as_json,
                command=verb,
                target=cal["suite_id"],
                status="ok" if cal["passed"] else "failed",
                stage="calibrated",
                artifacts=cal,
                human_text="\n".join(lines),
            )
            return EXIT_SUCCESS if cal["passed"] else EXIT_FAILURE

        if args.verb == "plan":
            req = validate_env_request(load_data_file(args.request))
            prov = get_provider(args.provider)
            plan = prov.plan(req)
            if args.out:
                with open(args.out, "w", encoding="utf-8") as stream:
                    json.dump(plan, stream, indent=2, sort_keys=True)
                    stream.write("\n")
            lines = [
                f"env plan [provider={plan['provider_id']}, mode={plan['mode']}, actual_infra={plan['actual_infrastructure']}]",
                f"  plan_fingerprint: {plan['plan_fingerprint']}",
                f"  resources:        {len(plan['planned_resources'])}",
                f"  unresolved:       {len(plan['unresolved_capabilities'])}",
            ]
            _emit(as_json=as_json, command=verb, target=req["request_id"], status="ok", stage="planned", artifacts=plan, human_text="\n".join(lines))
            return EXIT_SUCCESS

        if args.verb == "bundle":
            bm = pack_bundle(
                args.suite_dir,
                args.out,
                experiment_path=args.experiment,
                candidate_ref=args.candidate_ref,
            )
            _emit(
                as_json=as_json,
                command=verb,
                target=bm["bundle_id"],
                status="ok",
                stage="bundled",
                artifacts=bm,
                human_text=f"bundle {bm['bundle_id']} created at {os.path.abspath(args.out)} (digest={bm['bundle_digest']})",
            )
            return EXIT_SUCCESS

        if args.verb == "verify-bundle":
            res = verify_bundle(args.bundle_dir, expected_digest=args.expected_digest)
            _emit(
                as_json=as_json,
                command=verb,
                target=res["bundle_id"],
                status="ok",
                stage="verified",
                artifacts=res,
                human_text=f"verified bundle {res['bundle_id']} ({res['file_count']} files, digest={res['bundle_digest']})",
            )
            return EXIT_SUCCESS

        if args.verb == "run":
            state_dir = args.state_dir or _default_state_dir(hub_root)
            rep = run_experiment(args.experiment, state_dir=state_dir, dry_run=args.dry_run)
            if args.dry_run:
                _emit(
                    as_json=as_json,
                    command=verb,
                    target=rep["experiment_id"],
                    status="ok",
                    stage="dry_run",
                    artifacts=rep,
                    human_text=f"dry-run {rep['experiment_id']}: suite={rep['suite_id']} arms={rep['arms']} seed={rep['seed']} est_cost={rep['estimated_cost_usd_range']}",
                )
                return EXIT_SUCCESS
            code = EXIT_SUCCESS if rep["status"] == "completed" else EXIT_PENDING
            _emit(
                as_json=as_json,
                command=verb,
                target=rep["run_id"],
                status="ok" if code == 0 else rep["status"],
                stage=rep["status"],
                artifacts=rep,
                human_text=format_report_text(rep),
            )
            return code

        if args.verb == "report":
            state_dir = args.state_dir or _default_state_dir(hub_root)
            rep = report_run(state_dir, run_id=args.run_id)
            if args.format == "csv" and not as_json:
                print(rep["csv"], end="")
                return EXIT_SUCCESS
            if args.format == "json" or as_json:
                _emit(as_json=True, command=verb, target=rep["run_id"], status="ok", stage="reported", artifacts=rep)
                return EXIT_SUCCESS
            _emit(as_json=False, command=verb, target=rep["run_id"], status="ok", stage="reported", artifacts=rep, human_text=format_report_text(rep))
            return EXIT_SUCCESS

        if args.verb == "inspect":
            state_dir = args.state_dir or _default_state_dir(hub_root)
            doc = inspect_run(state_dir, run_id=args.run_id, attempt_id=args.attempt_id)
            _emit(
                as_json=as_json,
                command=verb,
                target=doc["run_id"],
                status="ok",
                stage="inspected",
                artifacts=doc,
                human_text=format_inspect_text(doc),
            )
            return EXIT_SUCCESS

        if args.verb == "replay":
            res = replay_runs(
                args.source_run_dirs,
                out_dir=args.out,
                transcript_mode=args.transcript_mode,
                evidence_manifest_path=args.evidence_manifest_path,
            )
            tots = res["totals"]
            text = (
                f"scout bench replay [{res['capture_mode']}]\n"
                f"  runs:         {res['source_runs_count']}\n"
                f"  invocations:  cli={tots['cli_invocations']} metered={tots['metered_invocations']} unmetered={tots['unmetered_invocations']}\n"
                f"  tokens:       in={tots['input_tokens']} cached={tots['cached_input']} uncached={tots['uncached_input']} out={tots['output_tokens']} known_total={tots['known_total_tokens']}\n"
                f"  tools:        exec_calls={tots['observable_exec_calls']} tool_calls={tots['observable_tool_calls']}\n"
                f"  output:       {res['replay_report_path']}"
            )
            _emit(
                as_json=as_json,
                command=verb,
                target=res["out_dir"],
                status="ok",
                stage="replayed",
                artifacts=res,
                human_text=text,
            )
            return EXIT_SUCCESS

        if args.verb == "resume":
            state_dir = args.state_dir or _default_state_dir(hub_root)
            rep = resume_run(state_dir, run_id=args.run_id)
            code = EXIT_SUCCESS if rep["status"] == "completed" else EXIT_PENDING
            _emit(as_json=as_json, command=verb, target=rep["run_id"], status="ok" if code == 0 else rep["status"], stage=rep["status"], artifacts=rep, human_text=format_report_text(rep))
            return code

        if args.verb == "clean":
            state_dir = args.state_dir or _default_state_dir(hub_root)
            res = clean_run(state_dir, run_id=args.run_id, dry_run=args.dry_run)
            if res["dry_run"]:
                text = f"clean dry-run [{res['run_id']}]: would remove {len(res['would_remove_paths'])} ephemeral path(s), preserve {len(res['would_preserve_evidence'])} evidence artifact(s)"
            else:
                text = f"clean [{res['run_id']}]: status={res['status']}, removed={len(res['removed_paths'])}, preserved={len(res['preserved_evidence'])}, residuals={len(res['residuals'])}"
            _emit(as_json=as_json, command=verb, target=res["run_id"], status="ok" if not res.get("residuals") else "error", stage=res["status"], artifacts=res, human_text=text)
            return EXIT_SUCCESS if not res.get("residuals") else EXIT_INFRASTRUCTURE

        if args.verb == "conform":
            res = conform_suite(args.suite_dir)
            lines = [f"conformance [{res['suite_id']}@{res['suite_version']}]: {'PASS' if res['conformant'] else 'FAIL'}"]
            for c in res["checks"]:
                lines.append(f"  {'PASS' if c['passed'] else 'FAIL'}  {c['check']}: {c['detail']}")
            _emit(as_json=as_json, command=verb, target=res["suite_id"], status="ok" if res["conformant"] else "failed", stage="conformance", artifacts=res, human_text="\n".join(lines))
            return EXIT_SUCCESS if res["conformant"] else EXIT_FAILURE

        if args.verb == "smoke-harness":
            res = smoke_check_harness(
                harness=args.harness,
                binary=args.binary,
                codex_home=args.codex_home,
                budget_usd=args.budget_usd,
                subscription_authorized=args.subscription_authorized,
            )
            lines = [f"smoke-harness [{res['harness']}]: {res['status'].upper()}"]
            for c in res["checks"]:
                lines.append(f"  {'PASS' if c['passed'] else 'BLOCKED'}  {c['check']}: {c['detail']}")
            for b in res["blockers"]:
                lines.append(f"  blocker: {b}")
            code = EXIT_SUCCESS if res["status"] == "ready" else EXIT_INFRASTRUCTURE
            _emit(
                as_json=as_json,
                command=verb,
                target=res["harness"],
                status=res["status"],
                stage="smoke_harness",
                artifacts=res,
                errors=[{"code": "harness_blocked", "message": b} for b in res["blockers"]],
                human_text="\n".join(lines),
            )
            return code

        if args.verb == "author-plan":
            plan = plan_from_source(args.source_path, seed=args.seed, sensitivity=args.sensitivity)
            if args.out:
                with open(args.out, "w", encoding="utf-8") as stream:
                    json.dump(plan, stream, indent=2, sort_keys=True)
                    stream.write("\n")
            cov = plan["coverage_summary"]
            text = (
                f"author-plan [{plan['source_discovery']['source_kind']}]: "
                f"clauses={cov['total_clauses']} supported={cov['supported']} "
                f"ambiguous={cov['ambiguous']} unsupported={cov['unsupported']} "
                f"manual_required={plan['manual_interpretation_required']}"
            )
            _emit(as_json=as_json, command=verb, target=plan["source_discovery"]["source_family_id"], status="ok", stage="planned", artifacts=plan, human_text=text)
            return EXIT_SUCCESS

        if args.verb == "author-generate":
            gen_res = compile_declarative_suite(args.spec_path, out_dir=args.out, seed=args.seed, clock=args.clock)
            text = (
                f"author-generate [{gen_res['suite_id']}]: evidence_id={gen_res['evidence_id']} "
                f"out={gen_res['suite_dir']} unsupported_clauses={len(gen_res['plan']['unsupported_clauses'])}"
            )
            _emit(as_json=as_json, command=verb, target=gen_res["suite_id"], status="ok", stage="generated", artifacts=gen_res, human_text=text)
            return EXIT_SUCCESS

        if args.verb == "import-harbor":
            imp = import_harbor_package(
                args.harbor_dir,
                quarantine_out_dir=args.out,
                suite_id=args.suite_id,
                reviewer=args.reviewer,
                review_notes=args.review_notes,
                approve_quarantined_verifier=args.approve_quarantined_verifier,
            )
            text = (
                f"import-harbor [{imp['suite_id']}]: evidence_id={imp['evidence_id']} "
                f"quarantine={imp['review']['quarantine_status']} dockerfile_ok={imp['dockerfile_audit']['passed']}"
            )
            _emit(as_json=as_json, command=verb, target=imp["suite_id"], status="ok", stage="quarantined", artifacts=imp, human_text=text)
            return EXIT_SUCCESS

        if args.verb == "author-skill2env":
            s2e = run_skill2env_provider(
                skill_dir=args.skill_dir,
                out_dir=args.out,
                live_authorized=args.live_authorized,
                budget_usd=args.budget_usd,
                subscription_authorized=args.subscription_authorized,
                max_calls=args.max_calls,
                max_wall_seconds=args.max_wall_seconds,
                max_tasks_per_skill=args.max_tasks_per_skill,
                codex_max_attempts=args.codex_max_attempts,
                model=args.model,
                reasoning_effort=args.reasoning_effort,
                network_authorized=args.network_authorized,
                auth_json_path=args.auth_json,
                skill2env_repo_dir=args.skill2env_repo_dir,
                expected_executable_sha256=args.expected_executable_sha256,
            )
            code = EXIT_SUCCESS if s2e["status"] == "completed" else EXIT_INFRASTRUCTURE
            text = f"author-skill2env: status={s2e['status']} evidence_id={s2e['evidence_id']}"
            _emit(
                as_json=as_json,
                command=verb,
                target=s2e["evidence_id"],
                status="ok" if code == 0 else s2e["status"],
                stage="author_skill2env",
                artifacts=s2e,
                errors=[{"code": "skill2env_blocked", "message": m} for m in s2e.get("missing_prerequisites") or ()],
                human_text=text,
            )
            return code

        if args.verb == "accept":
            spec = load_data_file(args.spec)
            resolved_cmd = [
                os.path.abspath(tok) if (not os.path.isabs(tok) and os.path.isfile(tok)) else tok
                for tok in args.candidate_cmd
            ]
            acc = run_direct_software_acceptance(
                declarative_spec=spec,
                candidate_command=resolved_cmd,
                candidate_id=args.candidate_id,
                seed=args.seed,
                clock=args.clock,
                timeout_seconds=args.timeout,
                simulate_broken_verifier=args.simulate_broken_verifier,
            )
            if acc["verdict_status"] == "pass":
                code = EXIT_SUCCESS
            elif acc["error_classification"] == "infrastructure_failure":
                code = EXIT_INFRASTRUCTURE
            else:
                code = EXIT_FAILURE
            text = (
                f"accept [{acc['spec_id']} / {acc['candidate_id']}]: verdict={acc['verdict_status']} "
                f"classification={acc['error_classification']} passed={acc['cases_passed']}/{acc['cases_total']} "
                f"cleanup={acc['cleanup_verified']}"
            )
            _emit(as_json=as_json, command=verb, target=acc["candidate_id"], status=acc["verdict_status"], stage="accepted", artifacts=acc, human_text=text)
            return code

        if args.verb == "qualify-protected":
            qp = qualify_and_run_protected_surrogate(
                work_root=args.work_root,
                candidate_user=args.candidate_user,
                isolation_backend=args.backend,
                docker_image=args.docker_image,
            )
            code = EXIT_SUCCESS if qp["status"] == "qualified_pass" else EXIT_INFRASTRUCTURE
            text = (
                f"qualify-protected [{qp['host_os']}]: status={qp['status']} "
                f"evaluator_uid={qp['evaluator_uid']} candidate_uid={qp['candidate_uid_observed']} "
                f"exposures={qp['exposures_spent']} cleanup={qp['cleanup_verified']}"
            )
            _emit(
                as_json=as_json,
                command=verb,
                target="protected",
                status="ok" if code == 0 else qp["status"],
                stage="qualify_protected",
                artifacts=qp,
                errors=[{"code": "protected_blocked", "message": b} for b in qp.get("blockers") or ()],
                human_text=text,
            )
            return code

        if args.verb == "eval-target":
            binding = validate_target_binding(load_data_file(args.binding))
            if args.observations:
                obs_doc = load_data_file(args.observations)
                obs_rows = obs_doc["observations"] if isinstance(obs_doc, dict) and "observations" in obs_doc else obs_doc
                pop_doc = load_data_file(args.population_manifest) if args.population_manifest else None
                if pop_doc is None and not args.exploratory_unqualified:
                    # Qualifying CLI evaluation REQUIRES an authoritative population manifest!
                    if not binding["spec"].get("expected_population_digest"):
                        binding = dict(binding)
                        binding["spec"] = dict(binding["spec"])
                        binding["spec"]["expected_population_digest"] = "authoritative_manifest_required_by_cli"
                res = evaluate_specialization_observations(
                    target_binding=binding,
                    observations=obs_rows,
                    dataset_class=args.dataset_class,
                    population_manifest=pop_doc,
                    expected_population_digest=args.expected_population_digest,
                    exploratory_unqualified=bool(args.exploratory_unqualified),
                )
                code = EXIT_SUCCESS if res["passed"] else (EXIT_INFRASTRUCTURE if res["verdict_status"] == "invalid_evidence" else EXIT_FAILURE)
                text = (
                    f"eval-target [{res['target_id']}]: verdict={res['verdict_status']} "
                    f"qualifying={res['qualifying']} promotion_eligible={res['promotion_eligible']}"
                )
                _emit(as_json=as_json, command=verb, target=res["target_id"], status=res["verdict_status"], stage="evaluated", artifacts=res, human_text=text)
                return code
            _emit(as_json=as_json, command=verb, target=binding["target_id"], status="ok", stage="validated", artifacts=binding, human_text=f"valid target binding {binding['target_id']} ({binding['target_kind']})")
            return EXIT_SUCCESS

        raise BenchError("unknown_verb", "verb", f"unknown bench subcommand {args.verb!r}", "Run `bin/lfd bench --help`.")

    except BenchError as exc:
        _emit(
            as_json=as_json,
            command=verb,
            target=None,
            status="error",
            stage="rejected",
            artifacts=[],
            errors=[exc.to_dict()],
            next_actions=[exc.correction],
        )
        return exc.exit_code
    except OSError as exc:
        _emit(
            as_json=as_json,
            command=verb,
            target=None,
            status="error",
            stage="infrastructure_error",
            artifacts=[],
            errors=[{"code": "infrastructure_failure", "field": "host", "reason": str(exc), "correction": "Check filesystem and process permissions.", "message": str(exc)}],
        )
        return EXIT_INFRASTRUCTURE


if __name__ == "__main__":
    sys.exit(main())

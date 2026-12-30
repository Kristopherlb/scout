"""Portable normalized trajectories (`scout.trajectory/v1`) and read-only offline replay.

Guarantees:
- Works identically across multiple adapters (`codex_jsonl`, `generic_jsonl`,
  `deterministic`/`none`) without Codex-specific assumptions in generic summaries.
- Bounded metadata by default (`transcript_mode="metadata_only"`); optional
  `sanitized_local` previews apply allowlist + secret/sentinel redaction + hard
  reasoning stripping BEFORE persistence.
- Counts malformed, truncated, unknown, duplicate, and out-of-order events
  explicitly and marks affected metrics incomplete.
- Supports strictly read-only offline derivation from existing Scout run
  directories into a new output directory, preserving source files byte-for-byte.
"""

from __future__ import annotations

import datetime
import hashlib
import json
import os
import re
from collections.abc import Mapping, Sequence
from typing import Any

from . import ACCOUNTING_MODEL_VERSION, TRAJECTORY_SCHEMA_VERSION
from .accounting import reclassify_legacy_grader_rows, summarize_study_accounting
from .isolation import sanitize_text_for_persistence

IMMUTABLE_REV_RE = re.compile(r"(?:-\d{4}-\d{2}-\d{2}|@[a-z0-9]{7,}|-v\d+\.\d+\.\d+|-rev[0-9]+)", re.IGNORECASE)
MAX_PREVIEW_CHARS = 200
KNOWN_STDIN_BLOCK_MARKER = "Reading additional input from stdin. Close stdin to start the turn."
SAFE_ID_RE = re.compile(r"^[A-Za-z0-9._-]+$")


def _safe_path_component(value: str, label: str) -> str:
    if not isinstance(value, str) or not value or value in (".", "..") or not SAFE_ID_RE.fullmatch(value):
        raise ValueError(f"unsafe {label} path component: {value!r}")
    return value


def _utc_now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def classify_model_revision_kind(model_name: str | None, revision: str | None) -> str:
    if revision and isinstance(revision, str) and revision.strip():
        return "immutable_revision"
    if not model_name:
        return "unknown"
    if IMMUTABLE_REV_RE.search(model_name):
        return "immutable_revision"
    return "alias"


def _bounded_preview(text: str, *, planted_markers: Sequence[str] = ()) -> str:
    san, _ = sanitize_text_for_persistence(text, planted_markers=planted_markers)
    clean = san.replace("\r\n", "\n").strip()
    if len(clean) > MAX_PREVIEW_CHARS:
        return clean[:MAX_PREVIEW_CHARS] + "..."
    return clean


def parse_adapter_stream(
    stdout_text: str,
    *,
    output_parser: str,
    run_id: str,
    attempt_id: str,
    sub_attempt_id: str,
    arm: str,
    case_id: str,
    pair_id: str | None = None,
    slot_index: int | None = None,
    is_rehearsal: bool = False,
    retry_idx: int = 0,
    elapsed_ms: float | None = None,
    transcript_mode: str = "metadata_only",
    planted_markers: Sequence[str] = (),
    capture_mode: str = "event_time",
) -> dict[str, Any]:
    """Normalize raw adapter stdout JSONL into portable `scout.trajectory/v1` events and summary."""
    events: list[dict[str, Any]] = []
    seq = 0
    dropped_events = 0
    malformed_lines = 0
    unknown_events = 0
    duplicate_events = 0
    out_of_order_events = 0
    reasoning_items_omitted = 0
    compactions_observed = 0

    turns_started = 0
    turns_completed = 0
    tool_calls_started = 0
    tool_calls_completed = 0
    exec_commands_completed = 0
    observable_provider_requests = 0
    tools_invoked: list[str] = []

    visible_response_chars = 0
    tool_input_chars = 0
    tool_output_chars = 0
    measured_tool_duration_ms: float | None = None
    first_useful_action_ms: float | None = None

    observed_models: list[dict[str, Any]] = []
    seen_event_ids: set[str] = set()
    last_ts_ms: float | None = None
    last_tool_seq_completed = True
    sequential_tool_rounds = 0

    def _emit(
        event_type: str,
        payload: dict[str, Any],
        *,
        source: str,
        evidence_quality: str = "measured",
        turn_id: str | None = None,
        request_id: str | None = None,
        tool_call_id: str | None = None,
        parent_event_id: str | None = None,
        clock_ms: float | None = None,
        units: str | None = None,
    ) -> dict[str, Any]:
        nonlocal seq
        seq += 1
        ev = {
            "schema_version": TRAJECTORY_SCHEMA_VERSION,
            "event_id": f"{run_id}:{sub_attempt_id}:traj:{seq}",
            "attempt_key": f"{run_id}:{attempt_id}",
            "invocation_key": f"{run_id}:{sub_attempt_id}",
            "seq": seq,
            "run_id": run_id,
            "arm": arm,
            "case_id": case_id,
            "pair_id": pair_id,
            "slot_index": slot_index,
            "is_rehearsal": is_rehearsal,
            "attempt_id": attempt_id,
            "retry_idx": retry_idx,
            "invocation_id": sub_attempt_id,
            "turn_id": turn_id,
            "request_id": request_id,
            "tool_call_id": tool_call_id,
            "parent_event_id": parent_event_id,
            "event_type": event_type,
            "source": source,
            "clock": {
                "monotonic_ms": round(clock_ms, 3) if isinstance(clock_ms, (int, float)) else None,
                "capture_mode": capture_mode,
            },
            "units": units,
            "evidence_quality": evidence_quality,
            "payload": payload,
        }
        events.append(ev)
        return ev

    if output_parser in ("codex_jsonl", "generic_jsonl") and stdout_text:
        for line_no, raw_line in enumerate(stdout_text.splitlines(), 1):
            stripped = raw_line.strip()
            if not stripped:
                continue
            try:
                obj = json.loads(stripped)
            except json.JSONDecodeError:
                malformed_lines += 1
                dropped_events += 1
                _emit(
                    "parser.dropped_event",
                    {"reason": "malformed_json", "line_no": line_no, "raw_bytes": len(stripped.encode("utf-8"))},
                    source=output_parser,
                    evidence_quality="measured",
                )
                continue
            if not isinstance(obj, dict):
                malformed_lines += 1
                dropped_events += 1
                _emit(
                    "parser.dropped_event",
                    {"reason": "non_object_json", "line_no": line_no},
                    source=output_parser,
                    evidence_quality="measured",
                )
                continue

            ev_key = obj.get("event_id")
            if isinstance(ev_key, str) and ev_key:
                if ev_key in seen_event_ids:
                    duplicate_events += 1
                seen_event_ids.add(ev_key)

            ts_val = obj.get("ts_ms")
            if isinstance(ts_val, (int, float)) and not isinstance(ts_val, bool):
                f_ts = float(ts_val)
                if last_ts_ms is not None and f_ts < last_ts_ms:
                    out_of_order_events += 1
                last_ts_ms = f_ts
            else:
                f_ts = None

            et = str(obj.get("type") or "")

            if output_parser == "codex_jsonl":
                if et == "thread.started":
                    _emit("invocation.thread_started", {"thread_id_present": bool(obj.get("thread_id"))}, source="codex_jsonl", clock_ms=f_ts)
                elif et == "turn.started":
                    turns_started += 1
                    _emit("turn.started", {"turn_index": turns_started}, source="codex_jsonl", turn_id=f"turn-{turns_started}", clock_ms=f_ts)
                elif et == "turn.completed":
                    turns_completed += 1
                    raw_usage = obj.get("usage")
                    usage: dict[str, Any] = raw_usage if isinstance(raw_usage, dict) else {}
                    _emit(
                        "turn.completed",
                        {
                            "turn_index": turns_completed,
                            "usage_keys": sorted(usage.keys()),
                            "input_tokens": usage.get("input_tokens"),
                            "cached_input_tokens": usage.get("cached_input_tokens"),
                            "cache_write_input_tokens": usage.get("cache_write_input_tokens"),
                            "output_tokens": usage.get("output_tokens"),
                            "reasoning_output_tokens": usage.get("reasoning_output_tokens", usage.get("reasoning_tokens")),
                        },
                        source="codex_jsonl",
                        turn_id=f"turn-{turns_completed}",
                        clock_ms=f_ts,
                        units="tokens",
                    )
                elif et in ("item.started", "item.completed"):
                    raw_item = obj.get("item")
                    item: dict[str, Any] = raw_item if isinstance(raw_item, dict) else {}
                    itype = str(item.get("type") or "")
                    iid = str(item.get("id") or f"item-{line_no}")
                    if itype == "reasoning":
                        reasoning_items_omitted += 1
                        _emit(
                            "reasoning.omitted",
                            {"item_id": iid, "reason": "private_reasoning_excluded"},
                            source="codex_jsonl",
                            evidence_quality="unavailable",
                        )
                    elif itype == "tool_call":
                        tname = str(item.get("tool") or "unknown")
                        if tname not in tools_invoked:
                            tools_invoked.append(tname)
                        if et == "item.started":
                            tool_calls_started += 1
                            if last_tool_seq_completed:
                                sequential_tool_rounds += 1
                                last_tool_seq_completed = False
                            _emit("tool.started", {"tool": tname}, source="codex_jsonl", tool_call_id=iid, clock_ms=f_ts)
                        else:
                            tool_calls_completed += 1
                            last_tool_seq_completed = True
                            _emit("tool.completed", {"tool": tname}, source="codex_jsonl", tool_call_id=iid, clock_ms=f_ts)
                    elif itype == "command_execution":
                        cmd_str = str(item.get("command") or "")
                        out_str = str(item.get("aggregated_output") or "")
                        if et == "item.completed":
                            exec_commands_completed += 1
                            tool_input_chars += len(cmd_str)
                            tool_output_chars += len(out_str)
                            if "exec" not in tools_invoked:
                                tools_invoked.append("exec")
                            if f_ts is not None and first_useful_action_ms is None:
                                first_useful_action_ms = f_ts
                            pl: dict[str, Any] = {
                                "tool": "exec",
                                "exit_code": item.get("exit_code"),
                                "status": item.get("status"),
                                "command_chars": len(cmd_str),
                                "output_chars": len(out_str),
                            }
                            if transcript_mode == "sanitized_local":
                                pl["command_preview"] = _bounded_preview(cmd_str, planted_markers=planted_markers)
                                pl["output_preview"] = _bounded_preview(out_str, planted_markers=planted_markers)
                            _emit("tool.execution_completed", pl, source="codex_jsonl", tool_call_id=iid, clock_ms=f_ts)
                    elif itype == "agent_message" and et == "item.completed":
                        txt = str(item.get("text") or "")
                        visible_response_chars += len(txt)
                        pl_m: dict[str, Any] = {"text_chars": len(txt)}
                        if transcript_mode == "sanitized_local":
                            pl_m["text_preview"] = _bounded_preview(txt, planted_markers=planted_markers)
                        _emit("message.completed", pl_m, source="codex_jsonl", clock_ms=f_ts)
                    else:
                        unknown_events += 1
                        _emit("parser.unknown_item", {"event_type": et, "item_type": itype}, source="codex_jsonl")
                elif "compact" in et.lower():
                    compactions_observed += 1
                    _emit("compaction.observed", {"raw_type": et}, source="codex_jsonl", clock_ms=f_ts)
                else:
                    unknown_events += 1
                    _emit("parser.unknown_event", {"raw_type": et}, source="codex_jsonl")

            elif output_parser == "generic_jsonl":
                if et == "request.completed":
                    observable_provider_requests += 1
                    turns_completed += 1
                    req_id = str(obj.get("request_id") or obj.get("event_id") or f"{run_id}:{sub_attempt_id}:req:{observable_provider_requests}")
                    m_name = obj.get("model")
                    m_rev = obj.get("revision")
                    m_prov = obj.get("provider")
                    m_eff = obj.get("effort")
                    if m_name is not None or m_rev is not None or m_prov is not None:
                        observed_models.append({
                            "request_id": req_id,
                            "provider": str(m_prov) if m_prov is not None else None,
                            "model": str(m_name) if m_name is not None else None,
                            "revision": str(m_rev) if m_rev is not None else None,
                            "effort": str(m_eff) if m_eff is not None else None,
                            "granularity": "request",
                            "source": "generic_jsonl",
                        })
                    _emit(
                        "provider.request",
                        {
                            "provider": m_prov,
                            "model": m_name,
                            "revision": m_rev,
                            "effort": m_eff,
                            "start_ms": obj.get("start_ms"),
                            "end_ms": obj.get("end_ms"),
                            "has_usage": isinstance(obj.get("usage"), dict),
                        },
                        source="generic_jsonl",
                        request_id=req_id,
                        parent_event_id=obj.get("parent_span_id"),
                        clock_ms=obj.get("end_ms") if isinstance(obj.get("end_ms"), (int, float)) else f_ts,
                    )
                elif et == "tool.started":
                    tname = str(obj.get("tool") or "unknown")
                    if tname not in tools_invoked:
                        tools_invoked.append(tname)
                    tool_calls_started += 1
                    if last_tool_seq_completed:
                        sequential_tool_rounds += 1
                        last_tool_seq_completed = False
                    ic = int(obj.get("input_chars") or 0)
                    tool_input_chars += ic
                    if f_ts is not None and first_useful_action_ms is None:
                        first_useful_action_ms = f_ts
                    _emit(
                        "tool.started",
                        {"tool": tname, "input_chars": ic},
                        source="generic_jsonl",
                        tool_call_id=str(obj.get("tool_call_id") or f"tc-{line_no}"),
                        clock_ms=f_ts,
                    )
                elif et == "tool.completed":
                    tname = str(obj.get("tool") or "unknown")
                    if tname not in tools_invoked:
                        tools_invoked.append(tname)
                    tool_calls_completed += 1
                    last_tool_seq_completed = True
                    oc = int(obj.get("output_chars") or 0)
                    tool_output_chars += oc
                    dur = obj.get("duration_ms")
                    if isinstance(dur, (int, float)) and not isinstance(dur, bool) and dur >= 0:
                        measured_tool_duration_ms = round((measured_tool_duration_ms or 0.0) + float(dur), 3)
                    _emit(
                        "tool.completed",
                        {"tool": tname, "exit_code": obj.get("exit_code"), "output_chars": oc, "duration_ms": dur},
                        source="generic_jsonl",
                        tool_call_id=str(obj.get("tool_call_id") or f"tc-{line_no}"),
                        clock_ms=f_ts,
                        units="ms" if dur is not None else None,
                    )
                elif et == "message.completed":
                    txt = str(obj.get("text") or "")
                    visible_response_chars += len(txt)
                    pl_g: dict[str, Any] = {"text_chars": len(txt)}
                    if transcript_mode == "sanitized_local":
                        pl_g["text_preview"] = _bounded_preview(txt, planted_markers=planted_markers)
                    _emit("message.completed", pl_g, source="generic_jsonl", clock_ms=f_ts)
                elif et == "reasoning":
                    reasoning_items_omitted += 1
                    _emit("reasoning.omitted", {"reason": "private_reasoning_excluded"}, source="generic_jsonl", evidence_quality="unavailable")
                elif "compact" in et.lower():
                    compactions_observed += 1
                    _emit("compaction.observed", {"raw_type": et}, source="generic_jsonl", clock_ms=f_ts)
                else:
                    unknown_events += 1
                    _emit("parser.unknown_event", {"raw_type": et}, source="generic_jsonl")

    # Summarize observed model identity & detect mid-turn changes
    mid_turn_changes: list[dict[str, Any]] = []
    primary_observed: dict[str, Any] = {
        "provider": None,
        "model": None,
        "revision": None,
        "effort": None,
        "source": "none",
        "granularity": "none",
        "alias_vs_immutable": "unknown",
    }
    if observed_models:
        first = observed_models[0]
        primary_observed = {
            "provider": first["provider"],
            "model": first["model"],
            "revision": first["revision"],
            "effort": first["effort"],
            "source": first["source"],
            "granularity": first["granularity"],
            "alias_vs_immutable": classify_model_revision_kind(first["model"], first["revision"]),
        }
        prev = (first["provider"], first["model"], first["revision"], first["effort"])
        for obs in observed_models[1:]:
            cur = (obs["provider"], obs["model"], obs["revision"], obs["effort"])
            if cur != prev:
                mid_turn_changes.append({
                    "request_id": obs["request_id"],
                    "previous": {"provider": prev[0], "model": prev[1], "revision": prev[2], "effort": prev[3]},
                    "observed": {"provider": cur[0], "model": cur[1], "revision": cur[2], "effort": cur[3]},
                })
                prev = cur

    # Infer minimum provider requests ONLY as a clearly labeled estimate (never merged into measured counts!)
    # Note: 2 batched tool calls in one round only prove >= 2 requests, not 3!
    inferred_min_requests: int | None = None
    if observable_provider_requests > 0:
        inferred_min_requests = observable_provider_requests
    elif turns_completed > 0:
        inferred_min_requests = max(turns_completed, sequential_tool_rounds + 1)

    eff_tool_calls = max(tool_calls_completed, tool_calls_started, exec_commands_completed)

    counts = {
        "cli_invocations": {"value": 1, "units": "count", "scope": "attempt", "source": "executor", "status": "measured"},
        "completed_turns": {"value": turns_completed, "units": "count", "scope": "attempt", "source": output_parser, "status": "measured" if output_parser != "none" else "unavailable"},
        "observable_provider_requests": (
            {"value": observable_provider_requests, "units": "count", "scope": "attempt", "source": output_parser, "status": "measured"}
            if observable_provider_requests > 0
            else {"value": None, "units": "count", "scope": "attempt", "source": output_parser, "status": "unavailable", "note": "Adapter emits turn-level aggregates rather than per-request events."}
        ),
        "inferred_min_requests": (
            {
                "value": inferred_min_requests,
                "units": "count",
                "scope": "attempt",
                "source": "sequential_tool_round_reconstruction",
                "status": "estimated",
                "assumption": "At least one request per sequential tool round plus final response; batched parallel tool calls count as one round.",
            }
            if inferred_min_requests is not None and observable_provider_requests == 0
            else {"value": None, "units": "count", "scope": "attempt", "source": "none", "status": "unavailable"}
        ),
        "tool_calls": {"value": eff_tool_calls, "units": "count", "scope": "attempt", "source": output_parser, "status": "measured" if output_parser != "none" else "unavailable"},
        "exec_commands": {"value": exec_commands_completed, "units": "count", "scope": "attempt", "source": output_parser, "status": "measured" if output_parser == "codex_jsonl" else "unavailable"},
    }

    return {
        "events": events,
        "summary": {
            "capture_mode": capture_mode,
            "transcript_mode": transcript_mode,
            "event_count": len(events),
            "dropped_events": dropped_events,
            "malformed_lines": malformed_lines,
            "unknown_events": unknown_events,
            "duplicate_events": duplicate_events,
            "out_of_order_events": out_of_order_events,
            "metrics_incomplete": dropped_events > 0 or out_of_order_events > 0,
            "reasoning_items_omitted": reasoning_items_omitted,
            "compactions_observed": compactions_observed,
            "tools_invoked": sorted(tools_invoked),
            "visible_response_chars": visible_response_chars,
            "tool_input_chars": tool_input_chars,
            "tool_output_chars": tool_output_chars,
            "measured_tool_duration_ms": measured_tool_duration_ms,
            "first_useful_action_ms": first_useful_action_ms if capture_mode == "event_time" else None,
            "observed_model": primary_observed,
            "mid_turn_changes": mid_turn_changes,
            "counts": counts,
        },
    }


def write_trajectory_jsonl(path: str, events: Sequence[Mapping[str, Any]]) -> None:
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    with open(path, "w", encoding="utf-8") as stream:
        for ev in events:
            stream.write(json.dumps(ev, sort_keys=True, separators=(",", ":")) + "\n")
        stream.flush()
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def compute_workspace_input_bytes(participant_dir: str | None) -> int | None:
    if not participant_dir or not os.path.isdir(participant_dir):
        return None
    total = 0
    for root, _, files in os.walk(participant_dir):
        for fn in sorted(files):
            if fn.startswith("."):
                continue
            fp = os.path.join(root, fn)
            try:
                total += os.path.getsize(fp)
            except OSError:
                continue
    return total


def _snapshot_dir_hashes(root_dir: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for root, dirs, files in os.walk(root_dir):
        dirs.sort()
        for fn in sorted(files):
            fp = os.path.join(root, fn)
            rel = os.path.relpath(fp, root_dir).replace(os.sep, "/")
            h = hashlib.sha256()
            try:
                with open(fp, "rb") as stream:
                    for chunk in iter(lambda: stream.read(65536), b""):
                        h.update(chunk)
                out[rel] = h.hexdigest()
            except OSError:
                continue
    return out


def derive_offline_replay(
    source_run_dirs: Sequence[str],
    *,
    out_dir: str,
    transcript_mode: str = "metadata_only",
    evidence_manifest_path: str | None = None,
) -> dict[str, Any]:
    """Strictly read-only retrospective derivation from existing Scout run directories.

    Preserves all source files byte-for-byte, writes only into `out_dir`, never
    invokes any executor or resume, and documents differences between event-time
    capture and retrospective replay. Optional `evidence_manifest_path` supplies
    external provenance classifications without modifying source artifacts.
    """
    evidence_manifest_meta: dict[str, Any] | None = None
    manifest_overrides: list[dict[str, Any]] = []
    if evidence_manifest_path is not None:
        m_abs = os.path.realpath(evidence_manifest_path)
        if not os.path.isfile(m_abs):
            raise FileNotFoundError(f"evidence manifest not found: {evidence_manifest_path}")
        with open(m_abs, "rb") as m_bin:
            m_bytes = m_bin.read()
        m_sha = hashlib.sha256(m_bytes).hexdigest()
        m_doc = json.loads(m_bytes.decode("utf-8"))
        if not isinstance(m_doc, dict):
            raise ValueError("evidence manifest must be a JSON object")
        raw_ovs = m_doc.get("grader_cost_basis_overrides") or []
        if not isinstance(raw_ovs, list):
            raise ValueError("evidence manifest grader_cost_basis_overrides must be a list")
        manifest_overrides = [ov for ov in raw_ovs if isinstance(ov, dict)]
        evidence_manifest_meta = {
            "source_path": m_abs,
            "sha256": m_sha,
            "schema_version": m_doc.get("schema_version", "scout.evidence-manifest/v1"),
            "description": m_doc.get("description"),
            "overrides_count": len(manifest_overrides),
            "grader_cost_basis_overrides": manifest_overrides,
        }

    out_abs = os.path.abspath(out_dir)
    out_real = os.path.realpath(out_abs)
    seen_sources: set[str] = set()
    preloaded_runs: list[tuple[str, str, dict[str, Any], list[dict[str, Any]]]] = []
    seen_run_ids: dict[str, str] = {}

    for src in source_run_dirs:
        src_real = os.path.realpath(src)
        if out_real == src_real or out_real.startswith(src_real + os.sep):
            raise ValueError(f"replay out_dir {out_dir!r} must be disjoint from source run directory {src!r}")
        if src_real in seen_sources:
            raise ValueError(f"duplicate_source: source run directory passed more than once: {src!r}")
        seen_sources.add(src_real)

        rs_path = os.path.join(src_real, "run-state.json")
        ledger_path = os.path.join(src_real, "ledger.jsonl")
        if not os.path.isfile(rs_path) or not os.path.isfile(ledger_path):
            raise FileNotFoundError(f"missing run-state.json or ledger.jsonl in {src_real}")

        with open(rs_path, encoding="utf-8") as stream:
            run_state = json.load(stream)
        with open(ledger_path, encoding="utf-8") as l_stream:
            ledger_rows = [json.loads(line) for line in l_stream if line.strip()]
        run_id = _safe_path_component(str(run_state.get("run_id") or os.path.basename(src_real)), "run_id")
        if run_id in seen_run_ids:
            raise ValueError(
                f"run_id_conflict: multiple distinct source directories claim run_id {run_id!r}"
            )
        seen_run_ids[run_id] = src_real
        preloaded_runs.append((src_real, run_id, run_state, ledger_rows))

    os.makedirs(out_abs, mode=0o700, exist_ok=True)
    # Clean stale derived runs if replaying repeatedly into an existing replay directory
    existing_runs_root = os.path.join(out_abs, "runs")
    if os.path.isdir(existing_runs_root) and os.path.isfile(os.path.join(out_abs, "replay-report.json")):
        import shutil
        shutil.rmtree(existing_runs_root)

    source_order = [rid for _, rid, _, _ in preloaded_runs]
    replayed_runs: list[dict[str, Any]] = []
    attempts_index: dict[str, dict[str, Any]] = {}

    tot_cli = 0
    tot_metered = 0
    tot_unmetered = 0
    tot_input = 0
    tot_cached = 0
    tot_cache_write = 0
    tot_uncached = 0
    tot_output = 0
    tot_reasoning = 0
    tot_tokens = 0
    tot_exec_calls = 0
    tot_tool_calls = 0
    tot_rehearsal_tokens = 0
    tot_eligible_tokens = 0

    for src_real, run_id, run_state, ledger_rows in sorted(preloaded_runs, key=lambda item: item[1]):
        exp = run_state.get("experiment") or {}
        arms_by_name = {a["name"]: a for a in (exp.get("arms") or ()) if isinstance(a, dict) and "name" in a}
        run_out = os.path.join(out_abs, "runs", run_id)
        traj_out_dir = os.path.join(run_out, "trajectories")
        os.makedirs(traj_out_dir, mode=0o700, exist_ok=True)

        tel_dir = os.path.join(src_real, "telemetry")
        derived_attempts: list[dict[str, Any]] = []
        att_id_occ: dict[str, int] = {}

        for row in ledger_rows:
            att_id = _safe_path_component(str(row.get("attempt_id") or "unknown"), "attempt_id")
            occ = att_id_occ.get(att_id, 0) + 1
            att_id_occ[att_id] = occ
            traj_stem = att_id if occ == 1 else f"{att_id}__dup{occ}"
            record_key = f"{run_id}::{att_id}" if occ == 1 else f"{run_id}::{att_id}#{occ}"

            arm_name = str(row.get("arm") or "unknown")
            case_id = str(row.get("case_id") or "unknown")
            is_reh = bool(row.get("is_rehearsal", False))
            arm_cfg = arms_by_name.get(arm_name) or {}
            raw_ex_cfg = arm_cfg.get("executor")
            ex_cfg: dict[str, Any] = raw_ex_cfg if isinstance(raw_ex_cfg, dict) else {}
            parser = str(ex_cfg.get("output_parser") or "none")

            # Locate corresponding telemetry stdout/stderr logs across all tries (read-only)
            tries = [t for t in (row.get("tries") or ()) if isinstance(t, dict) and t.get("sub_attempt_id")]
            if tries:
                try_specs: list[tuple[int, str]] = [
                    (int(t.get("try_idx", idx)), str(t["sub_attempt_id"]))
                    for idx, t in enumerate(tries)
                ]
            else:
                default_sub = att_id if is_reh else f"{att_id}-t0"
                try_specs = [(int(row.get("retry_count", 0)), default_sub)]

            combined_events: list[dict[str, Any]] = []
            combined_stderr_parts: list[str] = []
            last_parsed: dict[str, Any] | None = None
            total_try_exec = 0
            total_try_tools = 0
            for try_idx, sub_id in try_specs:
                stdout_path = os.path.join(tel_dir, f"{sub_id}.stdout.log")
                stderr_path = os.path.join(tel_dir, f"{sub_id}.stderr.log")
                if not os.path.isfile(stdout_path):
                    alt = os.path.join(tel_dir, f"{att_id}.stdout.log")
                    if os.path.isfile(alt):
                        stdout_path = alt
                        stderr_path = os.path.join(tel_dir, f"{att_id}.stderr.log")

                stdout_txt = ""
                if os.path.isfile(stdout_path):
                    with open(stdout_path, encoding="utf-8", errors="replace") as s_out:
                        stdout_txt = s_out.read()
                stderr_txt = ""
                if os.path.isfile(stderr_path):
                    with open(stderr_path, encoding="utf-8", errors="replace") as s_err:
                        stderr_txt = s_err.read()
                combined_stderr_parts.append(stderr_txt)

                parsed_try = parse_adapter_stream(
                    stdout_txt,
                    output_parser=parser,
                    run_id=run_id,
                    attempt_id=att_id,
                    sub_attempt_id=sub_id,
                    arm=arm_name,
                    case_id=case_id,
                    pair_id=row.get("pair_id"),
                    slot_index=row.get("slot_index"),
                    is_rehearsal=is_reh,
                    retry_idx=try_idx,
                    elapsed_ms=row.get("elapsed_ms"),
                    transcript_mode=transcript_mode,
                    capture_mode="retrospective_replay",
                )
                combined_events.extend(parsed_try["events"])
                total_try_exec += int(parsed_try["summary"]["counts"]["exec_commands"]["value"] or 0)
                total_try_tools += int(parsed_try["summary"]["counts"]["tool_calls"]["value"] or 0)
                last_parsed = parsed_try

            assert last_parsed is not None
            parsed = last_parsed
            sub_id = try_specs[-1][1]
            stderr_txt = "\n".join(combined_stderr_parts)
            traj_relpath = os.path.join("runs", run_id, "trajectories", f"{traj_stem}.jsonl").replace(os.sep, "/")
            write_trajectory_jsonl(os.path.join(out_abs, traj_relpath), combined_events)

            # Check for known harness stdin hang in stderr while preserving original verdict!
            stdin_blocked = bool(
                row.get("status") == "timeout"
                and parsed["summary"]["counts"]["completed_turns"]["value"] == 0
                and KNOWN_STDIN_BLOCK_MARKER in stderr_txt
            )
            orig_verdict = (row.get("verdict") or {}).get("outcome_status")
            reclassified_infra = "infrastructure_failure:harness_stdin_blocked" if stdin_blocked else None

            rec = row.get("reconciled_usage") or {}
            toks = rec.get("tokens") or {}
            t_total = toks.get("total_tokens")
            t_in = toks.get("input_tokens")
            t_cached = toks.get("cache_read")
            t_cw = toks.get("cache_write")
            t_uncached = toks.get("uncached_input")
            t_out = toks.get("output_tokens")
            t_reas = toks.get("reasoning_output")

            tot_cli += 1
            if isinstance(t_total, int):
                tot_metered += 1
                tot_input += int(t_in or 0)
                tot_cached += int(t_cached or 0)
                tot_cache_write += int(t_cw or 0)
                tot_uncached += int(t_uncached or 0)
                tot_output += int(t_out or 0)
                tot_reasoning += int(t_reas or 0)
                tot_tokens += int(t_total)
                if is_reh:
                    tot_rehearsal_tokens += int(t_total)
                else:
                    tot_eligible_tokens += int(t_total)
            else:
                tot_unmetered += 1

            tot_exec_calls += total_try_exec
            tot_tool_calls += total_try_tools

            # Task payload bytes from participant-inputs or ephemeral generated participant dir
            part_bytes = None
            for cand_p in (
                os.path.join(src_real, "participant-inputs", "rehearsal" if is_reh else "main", case_id),
                os.path.join(src_real, "ephemeral", "rehearsal-gen" if is_reh else "generated", "participant", case_id),
            ):
                if os.path.isdir(cand_p):
                    part_bytes = compute_workspace_input_bytes(cand_p)
                    break

            att_summary = {
                "record_key": record_key,
                "run_id": run_id,
                "attempt_id": att_id,
                "sub_attempt_id": sub_id,
                "trajectory_relpath": traj_relpath,
                "trajectory_events_count": len(combined_events),
                "arm": arm_name,
                "case_id": case_id,
                "is_rehearsal": is_reh,
                "original_status": row.get("status"),
                "original_verdict": orig_verdict,
                "original_eligible": row.get("eligible"),
                "reclassified_infrastructure_fault": reclassified_infra,
                "elapsed_ms": row.get("elapsed_ms"),
                "task_payload_bytes": part_bytes,
                "tokens": {
                    "status": "measured" if isinstance(t_total, int) else "unavailable",
                    "input_tokens": t_in,
                    "cached_input": t_cached,
                    "cache_write": t_cw,
                    "uncached_input": t_uncached,
                    "output_tokens": t_out,
                    "reasoning_output": t_reas,
                    "total_tokens": t_total,
                },
                "model_identity": {
                    "observed": parsed["summary"]["observed_model"],
                    "note": "Model identity preserved as unknown unless directly emitted in execution stream.",
                },
                "trajectory_summary": parsed["summary"],
            }
            derived_attempts.append(att_summary)
            attempts_index[record_key] = {
                "run_id": run_id,
                "attempt_id": att_id,
                "sub_attempt_id": sub_id,
                "trajectory_relpath": traj_relpath,
                "trajectory_events_count": len(combined_events),
                "is_rehearsal": is_reh,
                "original_status": row.get("status"),
                "original_verdict": orig_verdict,
                "reclassified_infrastructure_fault": reclassified_infra,
                "tokens_total": t_total,
            }

        norm_ledger_rows = reclassify_legacy_grader_rows(
            ledger_rows,
            run_state=run_state,
            manifest_overrides=manifest_overrides,
        )
        run_accounting = summarize_study_accounting(
            norm_ledger_rows,
            baseline_arm=exp.get("baseline_arm"),
            pricing_snapshot=exp.get("pricing_snapshot"),
            setup_effort_seconds=exp.get("setup_effort_seconds"),
            setup_cost_usd=exp.get("setup_cost_usd"),
        )
        run_summary = {
            "run_id": run_id,
            "experiment_id": run_state.get("experiment_id"),
            "suite_id": run_state.get("suite_id"),
            "accounting_model_version": ACCOUNTING_MODEL_VERSION,
            "capture_mode": "retrospective_replay",
            "evidence_manifest_applied": bool(evidence_manifest_meta is not None),
            "attempts_count": len(derived_attempts),
            "study_accounting": run_accounting["study_totals"],
            "arms": run_accounting["arms"],
            "attempts": derived_attempts,
        }
        with open(os.path.join(run_out, "replay-summary.json"), "w", encoding="utf-8") as stream:
            json.dump(run_summary, stream, indent=2, sort_keys=True)
            stream.write("\n")
        replayed_runs.append(run_summary)

    aggregate = {
        "schema_version": "scout.replay/v1",
        "accounting_model_version": ACCOUNTING_MODEL_VERSION,
        "generated_at_utc": _utc_now(),
        "capture_mode": "retrospective_replay",
        "evidence_manifest": evidence_manifest_meta,
        "retrospective_vs_event_time_differences": [
            "Per-event monotonic timestamps and first-useful-action latency are unavailable from buffered post-exit stdout logs.",
            "Native harness rollout logs are not reconstructed when absent on disk (e.g. --ephemeral sessions).",
            "Provider request counts are reported as unavailable when adapter emits only turn-level aggregates; inferred minimum counts are labeled estimated.",
            "Model identity is never inferred from local models_cache.json priority ordering.",
            "Legacy unannotated grader charges remain unclassified_legacy unless explicitly classified via an external read-only --evidence-manifest.",
        ],
        "source_runs_count": len(replayed_runs),
        "source_order": source_order,
        "attempts_index": attempts_index,
        "totals": {
            "cli_invocations": tot_cli,
            "metered_invocations": tot_metered,
            "unmetered_invocations": tot_unmetered,
            "coverage_complete": tot_unmetered == 0 and tot_cli > 0,
            "input_tokens": tot_input,
            "cached_input": tot_cached,
            "cache_write": tot_cache_write,
            "uncached_input": tot_uncached,
            "output_tokens": tot_output,
            "reasoning_output": tot_reasoning,
            "known_total_tokens": tot_tokens,
            "known_rehearsal_tokens": tot_rehearsal_tokens,
            "known_eligible_tokens": tot_eligible_tokens,
            "observable_exec_calls": tot_exec_calls,
            "observable_tool_calls": tot_tool_calls,
        },
        "runs": replayed_runs,
    }
    agg_path = os.path.join(out_abs, "replay-report.json")
    with open(agg_path, "w", encoding="utf-8") as stream:
        json.dump(aggregate, stream, indent=2, sort_keys=True)
        stream.write("\n")
    aggregate["out_dir"] = out_abs
    aggregate["replay_report_path"] = agg_path
    return aggregate

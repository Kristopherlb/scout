#!/usr/bin/env python3
"""External target/adapter evaluation runner for Scout (`lfd eval`).

Evaluates an external skill, adapter, or model directory against a JSONL suite
or sealed `.tar.gz` evaluation bundle using either built-in declarative checks
or an external scorer executable, emitting strict `harmony.eval.scout` schema
JSON when `--json` is passed.
"""
import argparse
import hashlib
import json
import math
import os
import re
import subprocess
import sys
import tarfile
import tempfile

VALID_MODES = ("holdout", "calibration", "audit")
SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
WILSON_Z_95 = 1.959963984540054
MAX_BUNDLE_FILES = 10000
MAX_BUNDLE_BYTES = 256 * 1024 * 1024
DEFAULT_COMMAND_TIMEOUT_S = 30.0
DEFAULT_SCORER_TIMEOUT_S = 30.0


class EvalError(Exception):
    """Fail-closed configuration, input, or integrity error (exit code 2)."""

    def __init__(self, code, message):
        super().__init__(message)
        self.code = code
        self.message = message


class _JsonArgumentParser(argparse.ArgumentParser):
    """ArgumentParser that raises EvalError instead of printing plain text."""

    def error(self, message):
        raise EvalError("invalid_arguments", message)


def _sha256_file(path):
    digest = hashlib.sha256()
    try:
        with open(path, "rb") as stream:
            for chunk in iter(lambda: stream.read(65536), b""):
                digest.update(chunk)
    except OSError as exc:
        raise EvalError("io_error", f"cannot read file {path}: {exc}") from exc
    return digest.hexdigest()


def _detect_git_ref(target_dir):
    git_dir = target_dir if os.path.isdir(target_dir) else os.path.dirname(target_dir)
    if not git_dir:
        return "local"
    try:
        proc = subprocess.run(
            ["git", "-C", git_dir, "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            timeout=5.0,
            shell=False,
        )
    except (OSError, subprocess.SubprocessError):
        return "local"
    if proc.returncode == 0:
        ref = proc.stdout.strip()
        if ref:
            return ref
    return "local"


def _validate_unit_float(value, flag_name):
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise EvalError("invalid_arguments", f"{flag_name} must be a number in [0.0, 1.0]")
    parsed = float(value)
    if math.isnan(parsed) or math.isinf(parsed) or parsed < 0.0 or parsed > 1.0:
        raise EvalError("invalid_arguments", f"{flag_name} must be finite and in [0.0, 1.0]")
    return parsed


def _safe_extract_bundle(bundle_path, extract_dir):
    """Safely extract a `.tar.gz` bundle, rejecting traversal and special files."""
    extract_root = os.path.realpath(extract_dir)
    total_bytes = 0
    member_count = 0

    try:
        with tarfile.open(bundle_path, mode="r:gz") as archive:
            members = archive.getmembers()
            if not members:
                raise EvalError("invalid_bundle", "evaluation bundle archive is empty")
            for member in members:
                member_count += 1
                if member_count > MAX_BUNDLE_FILES:
                    raise EvalError("invalid_bundle", "evaluation bundle exceeds file count limit")
                if member.issym() or member.islnk():
                    raise EvalError(
                        "unsafe_bundle_member",
                        f"bundle rejects symlink/hardlink member: {member.name!r}",
                    )
                if not (member.isfile() or member.isdir()):
                    raise EvalError(
                        "unsafe_bundle_member",
                        f"bundle rejects non-regular member: {member.name!r}",
                    )
                raw_name = member.name
                if not raw_name or "\x00" in raw_name:
                    raise EvalError("unsafe_bundle_member", "bundle contains empty or NUL member name")
                if raw_name.startswith("/") or raw_name.startswith("\\"):
                    raise EvalError(
                        "unsafe_bundle_member",
                        f"bundle rejects absolute path member: {raw_name!r}",
                    )
                if re.match(r"^[A-Za-z]:", raw_name):
                    raise EvalError(
                        "unsafe_bundle_member",
                        f"bundle rejects drive-qualified member: {raw_name!r}",
                    )
                parts = re.split(r"[/\\]+", raw_name)
                if any(part == ".." for part in parts):
                    raise EvalError(
                        "unsafe_bundle_member",
                        f"bundle rejects path-traversal member: {raw_name!r}",
                    )
                clean_parts = [part for part in parts if part and part != "."]
                if not clean_parts:
                    continue
                dest_path = os.path.realpath(os.path.join(extract_root, *clean_parts))
                if dest_path != extract_root and not dest_path.startswith(extract_root + os.sep):
                    raise EvalError(
                        "unsafe_bundle_member",
                        f"bundle member escapes extraction root: {raw_name!r}",
                    )
                if member.isdir():
                    os.makedirs(dest_path, mode=0o700, exist_ok=True)
                    continue
                if member.size < 0 or (total_bytes + member.size) > MAX_BUNDLE_BYTES:
                    raise EvalError("invalid_bundle", "evaluation bundle exceeds uncompressed size limit")
                parent = os.path.dirname(dest_path)
                os.makedirs(parent, mode=0o700, exist_ok=True)
                extracted = archive.extractfile(member)
                if extracted is None:
                    raise EvalError("invalid_bundle", f"cannot read bundle member: {raw_name!r}")
                with extracted, open(dest_path, "wb") as out_stream:
                    written = 0
                    while True:
                        chunk = extracted.read(65536)
                        if not chunk:
                            break
                        written += len(chunk)
                        total_bytes += len(chunk)
                        if total_bytes > MAX_BUNDLE_BYTES:
                            raise EvalError("invalid_bundle", "evaluation bundle exceeds uncompressed size limit")
                        out_stream.write(chunk)
                file_mode = 0o700 if (member.mode & 0o111) else 0o600
                os.chmod(dest_path, file_mode)
    except EvalError:
        raise
    except (tarfile.TarError, OSError, EOFError) as exc:
        raise EvalError("invalid_bundle", f"failed to extract bundle {bundle_path}: {exc}") from exc


def _discover_bundle_file(extract_dir, candidates):
    for name in candidates:
        candidate = os.path.join(extract_dir, name)
        if os.path.isfile(candidate):
            return candidate
    # Support bundles wrapped in a single top-level directory.
    entries = sorted(os.listdir(extract_dir))
    if len(entries) == 1:
        sole = os.path.join(extract_dir, entries[0])
        if os.path.isdir(sole):
            for name in candidates:
                candidate = os.path.join(sole, name)
                if os.path.isfile(candidate):
                    return candidate
    return None


def _verify_scorer(path):
    if not os.path.isfile(path):
        raise EvalError("missing_scorer", f"scorer does not exist or is not a file: {path}")
    if not os.access(path, os.X_OK):
        raise EvalError("invalid_scorer", f"scorer is not executable: {path}")
    return os.path.abspath(path)


def _resolve_cases_file(explicit_cases, bundle_extract_dir, target_dir):
    if explicit_cases:
        if not os.path.isfile(explicit_cases):
            raise EvalError("missing_cases", f"cases file not found: {explicit_cases}")
        return os.path.abspath(explicit_cases)
    if bundle_extract_dir:
        bundled = _discover_bundle_file(bundle_extract_dir, ("cases.jsonl",))
        if bundled:
            return os.path.abspath(bundled)
    env_cases = os.environ.get("SCOUT_CASES_FILE", "").strip()
    if env_cases:
        if not os.path.isfile(env_cases):
            raise EvalError("missing_cases", f"SCOUT_CASES_FILE not found: {env_cases}")
        return os.path.abspath(env_cases)
    if os.path.isdir(target_dir):
        target_cases = os.path.join(target_dir, "eval-cases.jsonl")
        if os.path.isfile(target_cases):
            return os.path.abspath(target_cases)
    raise EvalError(
        "missing_cases",
        "no evaluation cases found (provide --cases-file, --bundle with cases.jsonl, "
        "SCOUT_CASES_FILE, or <target-dir>/eval-cases.jsonl)",
    )


def _resolve_scorer(explicit_scorer, bundle_extract_dir, target_dir):
    if explicit_scorer:
        return _verify_scorer(explicit_scorer)
    if bundle_extract_dir:
        bundled = _discover_bundle_file(
            bundle_extract_dir,
            ("scorer", "scorer.sh", "scorer.py", "eval-scorer.sh", "eval-scorer.py"),
        )
        if bundled:
            return _verify_scorer(bundled)
    env_scorer = os.environ.get("SCOUT_SCORER", "").strip()
    if env_scorer:
        return _verify_scorer(env_scorer)
    if os.path.isdir(target_dir):
        for candidate_name in ("eval-scorer.sh", "eval-scorer.py"):
            candidate = os.path.join(target_dir, candidate_name)
            if os.path.isfile(candidate):
                return _verify_scorer(candidate)
    return None


def _load_cases(cases_path):
    try:
        with open(cases_path, "rb") as stream:
            raw_bytes = stream.read()
    except OSError as exc:
        raise EvalError("io_error", f"cannot read cases file {cases_path}: {exc}") from exc
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise EvalError("invalid_cases", f"cases file is not valid UTF-8: {exc}") from exc

    cases = []
    for lineno, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        if not line:
            continue
        try:
            item = json.loads(line)
        except json.JSONDecodeError as exc:
            raise EvalError("invalid_cases", f"{cases_path}:{lineno}: invalid JSON: {exc}") from exc
        if not isinstance(item, dict):
            raise EvalError("invalid_cases", f"{cases_path}:{lineno}: case must be a JSON object")

        case_id = item.get("id")
        if not isinstance(case_id, str) or not case_id.strip():
            raise EvalError("invalid_cases", f"{cases_path}:{lineno}: case 'id' must be a non-empty string")

        slice_name = item.get("slice", "default")
        if not isinstance(slice_name, str) or not slice_name.strip():
            raise EvalError("invalid_cases", f"{cases_path}:{lineno}: case 'slice' must be a non-empty string")

        canary = item.get("canary", False)
        if not isinstance(canary, bool):
            raise EvalError("invalid_cases", f"{cases_path}:{lineno}: case 'canary' must be a boolean")

        weight_raw = item.get("weight", 1.0)
        if isinstance(weight_raw, bool) or not isinstance(weight_raw, (int, float)):
            raise EvalError("invalid_cases", f"{cases_path}:{lineno}: case 'weight' must be a positive number")
        weight = float(weight_raw)
        if math.isnan(weight) or math.isinf(weight) or weight <= 0.0:
            raise EvalError("invalid_cases", f"{cases_path}:{lineno}: case 'weight' must be finite and > 0")

        normalized = dict(item)
        normalized["id"] = case_id.strip()
        normalized["slice"] = slice_name.strip()
        normalized["canary"] = canary
        normalized["weight"] = weight
        cases.append(normalized)

    if not cases:
        raise EvalError("empty_cases", f"cases file contains zero evaluation cases: {cases_path}")
    return cases, raw_bytes


def _confine_path(target_dir, rel_path):
    """Resolve `rel_path` confined inside `target_dir`, rejecting traversal/symlink escapes."""
    if not isinstance(rel_path, str) or not rel_path.strip() or "\x00" in rel_path:
        return None
    if os.path.isabs(rel_path) or rel_path.startswith("\\"):
        return None
    parts = re.split(r"[/\\]+", rel_path)
    if any(part == ".." for part in parts):
        return None

    target_real = os.path.realpath(target_dir)
    if os.path.isfile(target_real):
        clean_parts = [part for part in parts if part and part != "."]
        if not clean_parts or (len(clean_parts) == 1 and clean_parts[0] == os.path.basename(target_real)):
            return target_real
        return None

    candidate = os.path.join(target_real, *parts)
    resolved = os.path.realpath(candidate)
    if resolved != target_real and not resolved.startswith(target_real + os.sep):
        return None
    return resolved


def _lookup_json_field(document, field):
    if isinstance(document, dict) and field in document:
        return True, document[field]
    current = document
    for part in field.split("."):
        if isinstance(current, dict) and part in current:
            current = current[part]
        elif isinstance(current, list):
            try:
                index = int(part)
            except ValueError:
                return False, None
            if index < 0 or index >= len(current):
                return False, None
            current = current[index]
        else:
            return False, None
    return True, current


def _strict_json_equals(actual, expected):
    if isinstance(actual, bool) or isinstance(expected, bool):
        return type(actual) is type(expected) and actual == expected
    return actual == expected


def _run_declarative_case(case, target_dir):
    check = case.get("check")
    if not isinstance(check, str) or not check.strip():
        raise EvalError(
            "invalid_cases",
            f"case {case['id']!r}: declarative mode requires a 'check' field when no --scorer is set",
        )

    if check == "file_exists":
        path_val = case.get("path")
        if not isinstance(path_val, str):
            raise EvalError("invalid_cases", f"case {case['id']!r}: file_exists requires string 'path'")
        resolved = _confine_path(target_dir, path_val)
        passed = resolved is not None and os.path.exists(resolved)
        return passed, (1.0 if passed else 0.0)

    if check in ("contains", "not_contains"):
        path_val = case.get("path")
        pattern = case.get("pattern")
        use_regex = case.get("regex", False)
        if not isinstance(path_val, str) or not isinstance(pattern, str):
            raise EvalError(
                "invalid_cases",
                f"case {case['id']!r}: {check} requires string 'path' and 'pattern'",
            )
        if not isinstance(use_regex, bool):
            raise EvalError("invalid_cases", f"case {case['id']!r}: 'regex' must be a boolean")
        resolved = _confine_path(target_dir, path_val)
        if resolved is None or not os.path.isfile(resolved):
            return False, 0.0
        try:
            with open(resolved, encoding="utf-8") as stream:
                content = stream.read()
        except (OSError, UnicodeDecodeError):
            return False, 0.0
        if use_regex:
            try:
                matched = re.search(pattern, content) is not None
            except re.error as exc:
                raise EvalError("invalid_cases", f"case {case['id']!r}: invalid regex: {exc}") from exc
        else:
            matched = pattern in content
        passed = matched if check == "contains" else (not matched)
        return passed, (1.0 if passed else 0.0)

    if check == "json_field":
        path_val = case.get("path")
        field = case.get("field")
        if not isinstance(path_val, str) or not isinstance(field, str) or "equals" not in case:
            raise EvalError(
                "invalid_cases",
                f"case {case['id']!r}: json_field requires 'path', 'field', and 'equals'",
            )
        resolved = _confine_path(target_dir, path_val)
        if resolved is None or not os.path.isfile(resolved):
            return False, 0.0
        try:
            with open(resolved, encoding="utf-8") as stream:
                document = json.load(stream)
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            return False, 0.0
        found, value = _lookup_json_field(document, field)
        passed = found and _strict_json_equals(value, case["equals"])
        return passed, (1.0 if passed else 0.0)

    if check == "command":
        argv = case.get("argv")
        if (not isinstance(argv, list) or not argv
                or not all(isinstance(arg, str) and arg != "" for arg in argv)):
            raise EvalError(
                "invalid_cases",
                f"case {case['id']!r}: command check requires non-empty string list 'argv'",
            )
        expected_code = case.get("exit_code", 0)
        if isinstance(expected_code, bool) or not isinstance(expected_code, int):
            raise EvalError("invalid_cases", f"case {case['id']!r}: 'exit_code' must be an integer")
        stdout_contains = case.get("stdout_contains")
        if stdout_contains is not None and not isinstance(stdout_contains, str):
            raise EvalError("invalid_cases", f"case {case['id']!r}: 'stdout_contains' must be a string")
        timeout = case.get("timeout", DEFAULT_COMMAND_TIMEOUT_S)
        if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or timeout <= 0:
            raise EvalError("invalid_cases", f"case {case['id']!r}: 'timeout' must be > 0")
        cwd = target_dir if os.path.isdir(target_dir) else os.path.dirname(target_dir)
        try:
            proc = subprocess.run(
                argv,
                cwd=cwd,
                shell=False,
                capture_output=True,
                text=True,
                timeout=float(timeout),
            )
        except (OSError, subprocess.TimeoutExpired):
            return False, 0.0
        passed = proc.returncode == expected_code
        if passed and stdout_contains is not None:
            passed = stdout_contains in proc.stdout
        return passed, (1.0 if passed else 0.0)

    raise EvalError("invalid_cases", f"case {case['id']!r}: unsupported declarative check {check!r}")


def _run_scorer_case(case, scorer_path, target_dir, ref, suite, mode):
    cwd = target_dir if os.path.isdir(target_dir) else os.path.dirname(target_dir)
    env = dict(os.environ)
    env["SCOUT_TARGET_DIR"] = os.path.abspath(target_dir)
    env["SCOUT_TARGET_REF"] = ref
    env["SCOUT_SUITE"] = suite
    env["SCOUT_MODE"] = mode
    payload = json.dumps(case, sort_keys=True, separators=(",", ":"))
    try:
        proc = subprocess.run(
            [scorer_path],
            input=payload,
            cwd=cwd,
            env=env,
            shell=False,
            capture_output=True,
            text=True,
            timeout=DEFAULT_SCORER_TIMEOUT_S,
        )
    except OSError as exc:
        raise EvalError("scorer_error", f"failed to invoke scorer {scorer_path}: {exc}") from exc
    except subprocess.TimeoutExpired:
        return False, 0.0

    raw_out = proc.stdout.strip()
    parsed = None
    if raw_out:
        try:
            candidate = json.loads(raw_out)
            if isinstance(candidate, dict):
                parsed = candidate
        except json.JSONDecodeError:
            parsed = None

    if parsed is None:
        if proc.returncode != 0:
            return False, 0.0
        raise EvalError(
            "scorer_error",
            f"scorer returned invalid JSON for case {case['id']!r}",
        )

    passed = parsed.get("passed")
    score_val = parsed.get("score")
    if not isinstance(passed, bool):
        raise EvalError(
            "scorer_error",
            f"scorer output for case {case['id']!r} must include boolean 'passed'",
        )
    if isinstance(score_val, bool) or not isinstance(score_val, (int, float)):
        raise EvalError(
            "scorer_error",
            f"scorer output for case {case['id']!r} must include numeric 'score' in [0.0, 1.0]",
        )
    score = float(score_val)
    if math.isnan(score) or math.isinf(score) or score < 0.0 or score > 1.0:
        raise EvalError(
            "scorer_error",
            f"scorer output for case {case['id']!r} has out-of-range 'score': {score_val!r}",
        )
    if proc.returncode != 0:
        passed = False
    return passed, score


def wilson_ci_95(p, n):
    """Exact Wilson 95% confidence interval for proportion `p` with effective size `n`."""
    p = max(0.0, min(1.0, float(p)))
    n = max(1e-9, float(n))
    z = WILSON_Z_95
    z2 = z * z
    denom = 1.0 + z2 / n
    center = (p + z2 / (2.0 * n)) / denom
    half = (z * math.sqrt((p * (1.0 - p) + z2 / (4.0 * n)) / n)) / denom
    lower = max(0.0, min(1.0, round(center - half, 6)))
    upper = max(0.0, min(1.0, round(center + half, 6)))
    p_rounded = max(0.0, min(1.0, round(p, 6)))
    lower = min(lower, p_rounded)
    upper = max(upper, p_rounded)
    return {"lower": lower, "upper": upper, "level": 0.95}


def _compute_bundle_digest(bundle_path, ref, suite, mode, cases_bytes):
    if bundle_path:
        return _sha256_file(bundle_path)
    digest = hashlib.sha256()
    header = json.dumps(
        {"targetRef": ref, "suite": suite, "mode": mode},
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    digest.update(header)
    digest.update(b"\0")
    digest.update(cases_bytes)
    return digest.hexdigest()


def _evaluate_results(results, mode, dev_score, divergence_threshold, bundle_sha256):
    non_canary = [row for row in results if not row["canary"]]
    scored_rows = non_canary if non_canary else results

    total_weight = sum(row["weight"] for row in scored_rows)
    raw_score = sum(row["weight"] * row["score"] for row in scored_rows) / total_weight
    raw_score = max(0.0, min(1.0, raw_score))
    score = round(raw_score, 6)

    sum_w_sq = sum(row["weight"] ** 2 for row in scored_rows)
    n_eff = (total_weight ** 2) / sum_w_sq if sum_w_sq > 0 else float(len(scored_rows))
    ci = wilson_ci_95(raw_score, n_eff)

    canaries = [row for row in results if row["canary"]]
    if any(not row["passed"] for row in canaries):
        probe_verdict = "fail"
    elif len(canaries) == 0:
        probe_verdict = "warn" if mode == "holdout" else "pass"
    else:
        probe_verdict = "pass"

    slices: dict[str, list[dict]] = {}
    for row in scored_rows:
        slices.setdefault(row["slice"], []).append(row)
    if len(slices) >= 2:
        rates = [
            sum(1.0 if row["passed"] else 0.0 for row in items) / len(items)
            for items in slices.values()
        ]
        spread = max(rates) - min(rates)
        if spread > 0.35:
            coverage_verdict = "fail"
        elif spread > 0.20:
            coverage_verdict = "warn"
        else:
            coverage_verdict = "pass"
    else:
        coverage_verdict = "pass"

    divergence_flag = bool(
        dev_score is not None and abs(raw_score - dev_score) > divergence_threshold
    )

    return {
        "score": score,
        "confidenceInterval": ci,
        "divergenceFlag": divergence_flag,
        "probeVerdict": probe_verdict,
        "coverageVarianceVerdict": coverage_verdict,
        "bundleSha256": bundle_sha256,
    }


def _gate_failures(report, min_score):
    reasons = []
    if report["score"] < min_score:
        reasons.append(f"score {report['score']:.6f} < min_score {min_score:.6f}")
    if report["divergenceFlag"]:
        reasons.append("Goodhart divergence detected between dev score and holdout score")
    if report["probeVerdict"] == "fail":
        reasons.append("canary probe verdict is fail")
    if report["coverageVarianceVerdict"] == "fail":
        reasons.append("coverage variance verdict is fail")
    return reasons


def _format_human_report(report, target_dir, ref, suite, mode, min_score, failures):
    ci = report["confidenceInterval"]
    verdict = "PASS" if not failures else "FAIL"
    lines = [
        f"scout eval [{verdict}]",
        f"  target:            {target_dir}",
        f"  ref:               {ref}",
        f"  suite:             {suite} ({mode})",
        f"  score:             {report['score']:.6f} [{ci['lower']:.6f}, {ci['upper']:.6f}] (min {min_score:.6f})",
        f"  probeVerdict:      {report['probeVerdict']}",
        f"  coverageVariance:  {report['coverageVarianceVerdict']}",
        f"  divergenceFlag:    {str(report['divergenceFlag']).lower()}",
        f"  bundleSha256:      {report['bundleSha256']}",
    ]
    for reason in failures:
        lines.append(f"  gate failure:      {reason}")
    return "\n".join(lines)


def build_parser():
    parser = _JsonArgumentParser(prog="lfd eval", description="Evaluate an external target directory or bundle.")
    parser.add_argument("--target-dir", required=True, help="Target skill, model, or workspace directory/file")
    parser.add_argument("--ref", default=None, help="Commit SHA or tag (defaults to git HEAD or 'local')")
    parser.add_argument("--suite", default="holdout-core", help="Evaluation suite name")
    parser.add_argument(
        "--mode",
        default="holdout",
        help="Evaluation mode: holdout, calibration, or audit (walkthrough is refused fail-closed)",
    )
    parser.add_argument("--bundle", default=None, help="Sealed .tar.gz evaluation bundle")
    parser.add_argument("--expected-bundle-sha256", default=None, help="Expected 64-hex SHA-256 of --bundle")
    parser.add_argument("--cases-file", default=None, help="Path to JSONL evaluation cases")
    parser.add_argument("--scorer", default=None, help="Path to executable scorer/adapter")
    parser.add_argument("--dev-score", type=float, default=None, help="Reported dev/proxy score on [0, 1]")
    parser.add_argument("--divergence-threshold", type=float, default=0.15, help="Max |score - dev_score| tolerance")
    parser.add_argument("--min-score", type=float, default=0.70, help="Minimum passing score on [0, 1]")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Emit strict harmony.eval.scout JSON")
    return parser


def run_eval(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)

    mode = (args.mode or "").strip()
    if mode == "walkthrough":
        raise EvalError(
            "refused_mode",
            "mode 'walkthrough' is refused fail-closed by external evaluation runner",
        )
    if mode not in VALID_MODES:
        raise EvalError(
            "invalid_mode",
            f"mode must be one of {', '.join(VALID_MODES)} (got {mode!r})",
        )

    target_raw = (args.target_dir or "").strip()
    if not target_raw or not os.path.exists(target_raw):
        raise EvalError("missing_target", f"target path does not exist: {args.target_dir!r}")
    target_dir = os.path.abspath(target_raw)

    suite = (args.suite or "").strip()
    if not suite:
        raise EvalError("invalid_arguments", "--suite must be non-empty")

    ref = args.ref.strip() if isinstance(args.ref, str) and args.ref.strip() else _detect_git_ref(target_dir)

    dev_score = _validate_unit_float(args.dev_score, "--dev-score") if args.dev_score is not None else None
    divergence_threshold = _validate_unit_float(args.divergence_threshold, "--divergence-threshold")
    min_score = _validate_unit_float(args.min_score, "--min-score")

    bundle_path = args.bundle
    if not bundle_path:
        env_bundle = os.environ.get("SCOUT_BUNDLE_PATH", "").strip()
        if env_bundle:
            bundle_path = env_bundle

    expected_sha = args.expected_bundle_sha256
    if expected_sha is not None:
        expected_sha = expected_sha.strip().lower()
        if not SHA256_HEX_RE.fullmatch(expected_sha):
            raise EvalError(
                "invalid_arguments",
                "--expected-bundle-sha256 must be a 64-character hexadecimal SHA-256 digest",
            )
        if not bundle_path:
            raise EvalError(
                "missing_bundle",
                "--expected-bundle-sha256 requires --bundle or SCOUT_BUNDLE_PATH",
            )

    actual_bundle_sha = None
    if bundle_path:
        if not os.path.isfile(bundle_path):
            raise EvalError("missing_bundle", f"evaluation bundle does not exist: {bundle_path}")
        bundle_path = os.path.abspath(bundle_path)
        actual_bundle_sha = _sha256_file(bundle_path)
        if expected_sha is not None and actual_bundle_sha != expected_sha:
            raise EvalError(
                "bundle_digest_mismatch",
                f"bundle SHA-256 mismatch: expected {expected_sha}, got {actual_bundle_sha}",
            )

    with tempfile.TemporaryDirectory(prefix="scout-eval-") as extract_tmp:
        bundle_extract_dir = None
        if bundle_path:
            _safe_extract_bundle(bundle_path, extract_tmp)
            bundle_extract_dir = extract_tmp

        cases_path = _resolve_cases_file(args.cases_file, bundle_extract_dir, target_dir)
        scorer_path = _resolve_scorer(args.scorer, bundle_extract_dir, target_dir)
        cases, cases_bytes = _load_cases(cases_path)

        results = []
        for case in cases:
            if scorer_path:
                passed, score_val = _run_scorer_case(
                    case, scorer_path, target_dir, ref, suite, mode
                )
            else:
                passed, score_val = _run_declarative_case(case, target_dir)
            results.append({
                "id": case["id"],
                "slice": case["slice"],
                "canary": case["canary"],
                "weight": case["weight"],
                "passed": passed,
                "score": score_val,
            })

    bundle_sha256 = (
        actual_bundle_sha
        if actual_bundle_sha is not None
        else _compute_bundle_digest(None, ref, suite, mode, cases_bytes)
    )
    report = _evaluate_results(
        results=results,
        mode=mode,
        dev_score=dev_score,
        divergence_threshold=divergence_threshold,
        bundle_sha256=bundle_sha256,
    )
    failures = _gate_failures(report, min_score)

    if args.as_json:
        print(json.dumps(report, separators=(",", ":"), sort_keys=False))
    else:
        print(_format_human_report(report, target_dir, ref, suite, mode, min_score, failures))

    return 0 if not failures else 1


def main(argv=None):
    try:
        return run_eval(argv)
    except EvalError as exc:
        print(
            json.dumps({"error": exc.message, "code": exc.code}, separators=(",", ":")),
            file=sys.stderr,
        )
        return 2


if __name__ == "__main__":
    sys.exit(main())

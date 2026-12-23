#!/usr/bin/env python3
"""ci_checks — policy gates run in CI (and locally via `python3 tools/ci_checks.py`).

Checks:
  activation-gate   every STATUS="active" target has audit-report.json
  zero-deps         no dependency manifests appear without explicit override
  public-release    public source contains fixtures only, never real eval data
  append-only-log   no committed diff edits/deletes existing log.jsonl lines
  all               activation-gate plus zero-deps (append-only-log only when
                    a diff range is supplied; public-release is explicit)
"""
import argparse
import os
import re
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import lfd_common  # noqa: E402

# Blanket-flagged: their mere presence implies a dependency install step.
DEP_MANIFESTS = ("requirements.txt", "requirements-dev.txt",
                 "package.json", "Gemfile", "Cargo.toml", "go.mod")
PUBLIC_FORBIDDEN_ROOT_ARTIFACTS = (".coverage", ".compressibility-history.jsonl")
PRIVATE_EVAL_FILENAMES = {
    "activation.json", "audit-mechanical.json", "audit-report.json",
    "calibration-report.json", "canary-list.json",
    "config.env", "target.json", "log.jsonl",
}
TEXT_CHECK_MAX_BYTES = 2 * 1024 * 1024

# Bracketed character classes prevent self-matching when scanning 100% of files
# (including tools/ci_checks.py itself) with zero skip exemptions.
PUBLIC_FORBIDDEN_CONTENT_PATTERNS = (
    (re.compile(r"(?<![A-Za-z0-9_.-])/[U]sers/[A-Za-z0-9_.-]+", re.IGNORECASE),
     "personal macOS user path"),
    (re.compile(r"(?<![A-Za-z0-9_.-])/[h]ome/(?!nonroot\b)[a-z0-9_-]+", re.IGNORECASE),
     "personal Linux home path"),
    (re.compile(r"\b100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d{1,3}\.\d{1,3}\b"),
     "Tailscale/CGNAT IP address"),
    (re.compile(
        r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}"
        r"|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}"
        r"|192\.168\.\d{1,3}\.\d{1,3})\b"
    ), "RFC1918 private IP address"),
    (re.compile(r"\b[h]omelab-infra\b", re.IGNORECASE),
     "private infrastructure repository reference"),
    (re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE [K]EY-----"),
     "private key material"),
    (re.compile(
        r"\b(?:[g]hp|[g]ho|[g]hu|[g]hs|[g]hr)_[A-Za-z0-9]{20,}\b"
        r"|\b[g]ithub_pat_[A-Za-z0-9_]{20,}\b"
    ), "GitHub token"),
    (re.compile(r"\b[A]KIA[0-9A-Z]{16}\b"),
     "AWS access key ID"),
    (re.compile(r"\b[s]k-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}\b"),
     "API secret key"),
    (re.compile(r"[N]o license is currently granted", re.IGNORECASE),
     "proprietary license text"),
    (re.compile(r"\b[R]AC-[A-Z0-9]+\b"),
     "private requirement identifier"),
)


def _load_external_denylist():
    """Load optional operator-local regex patterns from SCOUT_PRIVATE_DENYLIST_FILE."""
    denylist_path = os.environ.get("SCOUT_PRIVATE_DENYLIST_FILE", "").strip()
    if not denylist_path or not os.path.isfile(denylist_path):
        return ()
    patterns = []
    with open(denylist_path, encoding="utf-8") as stream:
        for lineno, raw_line in enumerate(stream, start=1):
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            try:
                patterns.append((re.compile(line), f"external denylist line {lineno}"))
            except re.error as exc:
                raise ValueError(
                    f"{denylist_path}:{lineno}: invalid regex {line!r}: {exc}"
                ) from exc
    return tuple(patterns)


def _list_repo_files(hub_root):
    inside = subprocess.run(
        ["git", "-C", hub_root, "rev-parse", "--is-inside-work-tree"],
        capture_output=True, text=True)
    if inside.returncode == 0:
        ls = subprocess.run(
            ["git", "-C", hub_root, "ls-files", "-co", "--exclude-standard"],
            capture_output=True, text=True)
        if ls.returncode == 0:
            return sorted({line for line in ls.stdout.splitlines() if line})
    found = []
    for root, dirs, files in os.walk(hub_root):
        dirs[:] = [d for d in dirs if d not in (".git", "__pycache__")]
        for filename in files:
            rel = os.path.relpath(os.path.join(root, filename), hub_root)
            found.append(rel.replace(os.sep, "/"))
    return sorted(found)


def _is_tracked(hub_root, relative_path):
    inside = subprocess.run(
        ["git", "-C", hub_root, "rev-parse", "--is-inside-work-tree"],
        capture_output=True, text=True)
    if inside.returncode != 0:
        return os.path.exists(os.path.join(hub_root, relative_path))
    tracked = subprocess.run(
        ["git", "-C", hub_root, "ls-files", "--error-unmatch", "--", relative_path],
        capture_output=True, text=True)
    return tracked.returncode == 0


def _pyproject_declares_runtime_deps(path):
    """pyproject.toml is fine for dev-tool config ([tool.*]); it only breaks
    the zero-runtime-dependency policy if it declares actual deps. Text scan
    (not tomllib) to stay Python-version-agnostic."""
    with open(path) as f:
        text = f.read()
    if re.search(r"(?m)^\s*\[tool\.poetry\.dependencies\]", text):
        return True
    # [project] ... dependencies = [ ... with a non-empty list
    proj = re.search(r"(?ms)^\[project\].*?(?=^\[|\Z)", text)
    if proj:
        m = re.search(r"(?ms)^\s*dependencies\s*=\s*\[(.*?)\]", proj.group(0))
        if m and m.group(1).strip():
            return True
    return False


def check_activation_gate(hub_root):
    """An active target must clear current gates and its activation receipt."""
    failures = []
    for name, config, target_dir in lfd_common.iter_targets(hub_root):
        for blocker in lfd_common.activation_blockers(config, target_dir):
            failures.append(f"targets/{name}: STATUS=\"active\" but {blocker}")
    return failures


def check_zero_deps(hub_root):
    if os.path.isfile(os.path.join(hub_root, ".allow-deps")):
        return []
    failures = []
    for root, dirs, files in os.walk(hub_root):
        dirs[:] = [d for d in dirs if d not in (".git", "node_modules", "runs")]
        for f in files:
            path = os.path.join(root, f)
            rel = os.path.relpath(path, hub_root)
            hit = (f in DEP_MANIFESTS or
                   (f == "pyproject.toml" and _pyproject_declares_runtime_deps(path)))
            if hit:
                failures.append(
                    f"{rel}: runtime dependency manifest found — this hub is "
                    "stdlib-only by policy. If intentional, commit an .allow-deps "
                    "file at the repo root explaining why.")
    return failures


def check_public_release(hub_root):
    """Reject data that belongs only in a private operational deployment.

    Public source may ship only the exact synthetic ``targets/_example``
    fixture. Real target data or eval-shaped files elsewhere would disclose
    evaluation material and invalidate the repository's security boundary.
    """
    failures = []
    targets_dir = os.path.join(hub_root, "targets")
    if os.path.isdir(targets_dir):
        for name in sorted(os.listdir(targets_dir)):
            path = os.path.join(targets_dir, name)
            if os.path.isdir(path) and name != "_example":
                failures.append(
                    f"targets/{name}: real evaluation campaign found in public source — "
                    "move it to a private operational repository")
    for root, dirs, files in os.walk(hub_root):
        dirs[:] = [d for d in dirs if d not in (".git", "__pycache__")]
        rel_root = os.path.relpath(root, hub_root)
        example_root = os.path.join("targets", "_example")
        if rel_root == "targets":
            dirs[:] = [d for d in dirs if d == "_example"]
            continue
        if rel_root == example_root or rel_root.startswith(example_root + os.sep):
            dirs[:] = []
            continue
        parts = set(rel_root.split(os.sep))
        for filename in files:
            rel = os.path.relpath(os.path.join(root, filename), hub_root)
            if filename in PRIVATE_EVAL_FILENAMES or parts.intersection({"eval", "holdout"}):
                failures.append(
                    f"{rel}: private-eval-shaped file found outside targets/_example")
    for name in PUBLIC_FORBIDDEN_ROOT_ARTIFACTS:
        if _is_tracked(hub_root, name):
            failures.append(
                f"{name}: generated local artifact found in public source — remove it")
    patterns = PUBLIC_FORBIDDEN_CONTENT_PATTERNS + _load_external_denylist()
    for rel in _list_repo_files(hub_root):
        for pattern, label in patterns:
            if pattern.search(rel):
                failures.append(f"{rel}: forbidden path ({label})")
        full_path = os.path.join(hub_root, rel)
        if not os.path.isfile(full_path):
            continue
        try:
            if os.path.getsize(full_path) > TEXT_CHECK_MAX_BYTES:
                continue
            with open(full_path, "rb") as stream:
                raw = stream.read()
            if b"\x00" in raw:
                continue
            text = raw.decode("utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        for lineno, line in enumerate(text.splitlines(), start=1):
            for pattern, label in patterns:
                if pattern.search(line):
                    failures.append(f"{rel}:{lineno}: forbidden content ({label})")
    return sorted(set(failures))


def check_append_only_log(hub_root, diff_range):
    """Any removed line in a targets/*/log.jsonl diff is a history rewrite."""
    out = subprocess.run(
        ["git", "-C", hub_root, "diff", diff_range, "--", "targets/*/log.jsonl"],
        capture_output=True, text=True)
    if out.returncode != 0:
        return [f"append-only-log: git diff failed for range {diff_range!r}: "
                f"{out.stderr.strip()}"]
    failures = []
    current = None
    exempt = False
    for line in out.stdout.splitlines():
        if line.startswith("--- a/"):
            current = line[6:]
            # underscore-prefixed targets (e.g. _example) are fixtures,
            # regenerated by design — the provenance rule is for real evals.
            exempt = "/targets/_" in ("/" + current)
        elif not exempt and line.startswith("-") and not line.startswith("---"):
            failures.append(
                f"{current}: existing log line edited or deleted — log.jsonl is "
                "append-only (provenance). Revert the rewrite; corrections get "
                "a new row, never an edit.")
    return sorted(set(failures))


def main():
    p = argparse.ArgumentParser()
    p.add_argument("check", choices=["activation-gate", "zero-deps", "public-release",
                                     "append-only-log", "all"], nargs="?",
                   default="all")
    p.add_argument("--hub-root", default=os.path.join(
        os.path.dirname(os.path.abspath(__file__)), ".."))
    p.add_argument("--diff-range", default=None,
                   help="e.g. origin/main...HEAD (required for append-only-log)")
    args = p.parse_args()
    hub_root = os.path.abspath(args.hub_root)

    failures = []
    if args.check in ("activation-gate", "all"):
        failures += check_activation_gate(hub_root)
    if args.check in ("zero-deps", "all"):
        failures += check_zero_deps(hub_root)
    if args.check == "public-release":
        failures += check_public_release(hub_root)
    if args.check == "append-only-log" or (args.check == "all" and args.diff_range):
        if not args.diff_range:
            sys.exit("append-only-log needs --diff-range")
        failures += check_append_only_log(hub_root, args.diff_range)

    for f in failures:
        print(f"FAIL: {f}")
    if failures:
        sys.exit(1)
    print(f"ci_checks [{args.check}]: OK")


if __name__ == "__main__":
    main()

"""ENV-01: Self-contained, versioned, relocatable development bundle.

Bundles a validated suite, schemas, fixtures, and optional experiment config
using strictly relative paths and per-file SHA-256 digests plus a separate
trusted digest receipt (`bundle.sha256`). Moving the bundle to another local
directory verifies and executes without the builder's worktrees; tampering any
artifact is rejected fail-closed; rebuilding after a change gets a new identity.
"""

from __future__ import annotations

import datetime
import hashlib
import json
import os
import shutil
from typing import Any, Dict, List, Optional, Tuple

from . import BUNDLE_SCHEMA_VERSION
from .errors import BenchError
from .isolation import screen_sources
from .schemas import export_schemas, validate_experiment_config, validate_suite_manifest
from .yaml_loader import load_data_file


def _sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as stream:
        for chunk in iter(lambda: stream.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _canonical_sha256(doc: Any) -> str:
    encoded = json.dumps(doc, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _load_suite_manifest_file(suite_dir: str) -> Tuple[str, Dict[str, Any]]:
    for name in ("suite.json", "suite.yaml", "suite.yml"):
        candidate = os.path.join(suite_dir, name)
        if os.path.isfile(candidate):
            doc = load_data_file(candidate)
            return name, validate_suite_manifest(doc, suite_dir=suite_dir)
    raise BenchError(
        "missing_suite_manifest",
        suite_dir,
        "no suite.json or suite.yaml found in suite directory",
        "Create suite.json or suite.yaml matching scout.suite/v1.",
    )


def pack_bundle(
    suite_dir: str,
    out_dir: str,
    *,
    experiment_path: Optional[str] = None,
    candidate_ref: Optional[str] = None,
    created_at: Optional[str] = None,
) -> Dict[str, Any]:
    """Build a self-contained, relocatable development bundle at `out_dir`."""
    suite_real = os.path.realpath(suite_dir)
    manifest_name, manifest = _load_suite_manifest_file(suite_real)

    # ENV-06 source screening before packaging
    screen = screen_sources(suite_real, allowlist=manifest.get("asset_allowlist"))
    if not screen["passed"]:
        first = screen["violations"][0]
        raise BenchError(
            "source_screening_failed",
            first["path"],
            first["reason"],
            "Remove private/hidden artifacts or update asset_allowlist before bundling.",
            details={"violations": screen["violations"]},
        )

    out_real = os.path.abspath(out_dir)
    if os.path.exists(out_real):
        shutil.rmtree(out_real)
    os.makedirs(out_real, mode=0o755, exist_ok=True)

    # Copy screened suite files preserving relative layout
    suite_dest = os.path.join(out_real, "suite")
    os.makedirs(suite_dest, exist_ok=True)
    for rel_file in screen["allowed_files"]:
        src = os.path.join(suite_real, rel_file)
        dst = os.path.join(suite_dest, rel_file)
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        shutil.copy2(src, dst)

    # Export schemas into bundle
    export_schemas(os.path.join(out_real, "schemas"))

    # Copy and normalize experiment config with relative suite_path="suite"
    exp_rel_path: Optional[str] = None
    if experiment_path:
        exp_doc = validate_experiment_config(load_data_file(experiment_path))
        normalized_exp = dict(exp_doc)
        normalized_exp["suite_path"] = "suite"
        exp_rel_path = "experiment.json"
        with open(os.path.join(out_real, exp_rel_path), "w", encoding="utf-8") as stream:
            json.dump(normalized_exp, stream, indent=2, sort_keys=True)
            stream.write("\n")

    # Compute sorted relative file inventory & SHA-256 digests
    file_entries: List[Dict[str, Any]] = []
    for root, dirs, files in os.walk(out_real):
        dirs.sort()
        for fname in sorted(files):
            if fname in ("bundle-manifest.json", "bundle.sha256"):
                continue
            fpath = os.path.join(root, fname)
            rel = os.path.relpath(fpath, out_real).replace(os.sep, "/")
            file_entries.append({
                "path": rel,
                "sha256": _sha256_file(fpath),
                "bytes": os.path.getsize(fpath),
            })

    identity_material = {
        "suite_id": manifest["suite_id"],
        "suite_version": manifest["version"],
        "candidate_ref": candidate_ref or "local-synthetic",
        "files": file_entries,
    }
    bundle_digest = _canonical_sha256(identity_material)
    bundle_id = f"{manifest['suite_id']}-{manifest['version']}-{bundle_digest[:12]}"

    bundle_manifest: Dict[str, Any] = {
        "schema_version": BUNDLE_SCHEMA_VERSION,
        "bundle_id": bundle_id,
        "suite_id": manifest["suite_id"],
        "suite_version": manifest["version"],
        "suite_manifest_relpath": f"suite/{manifest_name}",
        "experiment_relpath": exp_rel_path,
        "candidate_ref": candidate_ref or "local-synthetic",
        "runtime_prerequisites": {
            "python_min": "3.9",
            "zero_runtime_deps": True,
            "required_features": list(manifest["required_features"]),
        },
        "created_at": created_at or datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "files": file_entries,
        "bundle_digest": bundle_digest,
    }

    manifest_path = os.path.join(out_real, "bundle-manifest.json")
    with open(manifest_path, "w", encoding="utf-8") as stream:
        json.dump(bundle_manifest, stream, indent=2, sort_keys=True)
        stream.write("\n")

    digest_path = os.path.join(out_real, "bundle.sha256")
    with open(digest_path, "w", encoding="utf-8") as stream:
        stream.write(f"{bundle_digest}  bundle-manifest.json\n")

    return bundle_manifest


def verify_bundle(bundle_dir: str, *, expected_digest: Optional[str] = None) -> Dict[str, Any]:
    """Verify a relocatable bundle's manifest, relative paths, and per-file SHA-256 digests."""
    bundle_real = os.path.realpath(bundle_dir)
    manifest_path = os.path.join(bundle_real, "bundle-manifest.json")
    if not os.path.isfile(manifest_path):
        raise BenchError(
            "missing_bundle_manifest",
            "bundle-manifest.json",
            f"bundle manifest not found in {bundle_dir}",
            "Build the bundle with `bin/lfd bench bundle`.",
        )

    try:
        with open(manifest_path, encoding="utf-8") as stream:
            doc = json.load(stream)
    except (OSError, json.JSONDecodeError) as exc:
        raise BenchError("invalid_bundle_manifest", "bundle-manifest.json", str(exc), "Rebuild the bundle.") from exc

    if not isinstance(doc, dict) or doc.get("schema_version") != BUNDLE_SCHEMA_VERSION:
        raise BenchError(
            "unsupported_version",
            "bundle-manifest.json.schema_version",
            f"expected {BUNDLE_SCHEMA_VERSION!r}",
            "Rebuild the bundle with a compatible Scout version.",
        )

    files = doc.get("files")
    if not isinstance(files, list) or not files:
        raise BenchError("invalid_bundle_manifest", "files", "bundle file list is empty", "Rebuild the bundle.")

    declared_paths = set()
    for i, entry in enumerate(files):
        rel = entry.get("path")
        expected_sha = entry.get("sha256")
        if not isinstance(rel, str) or os.path.isabs(rel) or ".." in rel.split("/"):
            raise BenchError("unsafe_bundle_path", f"files[{i}].path", f"unsafe relative path {rel!r}", "Rebuild bundle with relative paths only.")
        full = os.path.join(bundle_real, rel)
        if os.path.islink(full):
            raise BenchError("unsafe_bundle_path", rel, "symlinks are forbidden in bundles", "Remove symlinks from bundle.")
        resolved = os.path.realpath(full)
        if not resolved.startswith(bundle_real + os.sep):
            raise BenchError("unsafe_bundle_path", rel, "path escapes bundle directory", "Keep all files inside bundle root.")
        if not os.path.isfile(full):
            raise BenchError("missing_bundle_file", rel, f"bundled file is missing: {rel}", "Restore the missing file or rebuild bundle.")
        actual_sha = _sha256_file(full)
        if actual_sha != expected_sha:
            raise BenchError(
                "bundle_tampered",
                rel,
                f"SHA-256 mismatch for {rel}: expected {expected_sha}, got {actual_sha}",
                "Do not modify bundled files; rebuild the bundle to obtain a new identity.",
            )
        declared_paths.add(rel)

    # Detect unexpected extra files inserted after packaging
    actual_paths = set()
    for root, dirs, fnames in os.walk(bundle_real):
        dirs.sort()
        for fn in fnames:
            if fn in ("bundle-manifest.json", "bundle.sha256"):
                continue
            rel = os.path.relpath(os.path.join(root, fn), bundle_real).replace(os.sep, "/")
            actual_paths.add(rel)
    extras = sorted(actual_paths - declared_paths)
    if extras:
        raise BenchError(
            "bundle_tampered",
            extras[0],
            f"unexpected undeclared file(s) in bundle: {', '.join(extras)}",
            "Remove undeclared files or rebuild the bundle.",
        )

    recomputed = _canonical_sha256({
        "suite_id": doc["suite_id"],
        "suite_version": doc["suite_version"],
        "candidate_ref": doc.get("candidate_ref", "local-synthetic"),
        "files": files,
    })
    if recomputed != doc.get("bundle_digest"):
        raise BenchError(
            "bundle_digest_mismatch",
            "bundle_digest",
            f"manifest bundle_digest {doc.get('bundle_digest')} does not match computed {recomputed}",
            "Rebuild the bundle.",
        )

    if expected_digest is not None:
        exp = expected_digest.strip().lower()
        if recomputed != exp:
            raise BenchError(
                "bundle_digest_mismatch",
                "expected_digest",
                f"expected trusted digest {exp}, got {recomputed}",
                "Verify you are using the intended bundle revision.",
            )

    # Also verify embedded suite manifest validates cleanly at the relocated path
    suite_root = os.path.join(bundle_real, "suite")
    _load_suite_manifest_file(suite_root)

    return {
        "verified": True,
        "bundle_id": doc["bundle_id"],
        "bundle_digest": recomputed,
        "suite_id": doc["suite_id"],
        "suite_version": doc["suite_version"],
        "suite_dir": suite_root,
        "experiment_path": os.path.join(bundle_real, doc["experiment_relpath"]) if doc.get("experiment_relpath") else None,
        "file_count": len(files),
    }

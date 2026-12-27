#!/usr/bin/env python3
"""Private blinded `EvalVerdict` (`vwd-eval-verdict/v1`) scorer, Harmony `SignedEnvelope`
authenticator, and promotion gate for Scout.

Preserves Scout's anti-Goodhart boundary:
- Private holdout cases, reference answers, candidate outputs, and hidden overlap
  checks remain strictly inside the trusted Scout scorer.
- Emitted `EvalVerdict` contains ONLY bounded aggregate counts/rates, paired
  wins/losses/ties, 95% family-clustered bootstrap CI for `L - B`, coarse
  allowlisted error-bucket counts, General delta, canary validity, safety
  zero-violation counts, explicit `suite_kind` / `promotion_eligible` flags,
  and cryptographic provenance (`verdict_sha384` + Harmony ECDSA P-384
  `SignedEnvelope`).
- ZERO holdout text, prompts, outputs, file paths, or reference answers are ever
  serialized into the verdict.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import math
import os
import random
import re
import struct
import subprocess
import sys
import tempfile
import time
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

import lfd_eval

VERDICT_SCHEMA_VERSION = "vwd-eval-verdict/v1"
EVAL_VERDICT_PAYLOAD_TYPE = "application/vnd.harmony.eval-verdict.v1+json"
SIGNATURE_ALGORITHM_ECDSA_P384_SHA384 = "SIGNATURE_ALGORITHM_ECDSA_P384_SHA384"
PAYLOAD_ENCODING_JSON_JCS = "PAYLOAD_ENCODING_JSON_JCS_RFC8785"
ENVELOPE_DOMAIN_PREFIX = b"harmony.crypto.v1.SignedEnvelope\x00"

VALID_SUITE_KINDS = frozenset({
    "holdout_sealed",
    "calibration_handcrafted",
    "dev_synthetic",
})

SHA384_HEX_RE = re.compile(r"^[0-9a-f]{96}$")
SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")

ALLOWED_ERROR_BUCKETS = frozenset({
    "unterminated_frontmatter",
    "duplicate_yaml_key",
    "unsupported_yaml_construct",
    "unauthorized_field",
    "ungrounded_value",
    "body_mutation_blocked",
    "non_idempotent",
    "schema_violation",
    "semantic_violation",
    "inference_timeout",
    "backend_identity_unverified",
    "wrong_abstention",
    "missed_abstention",
    "spurious_refusal",
    "cross_format_leak",
    "routing_mismatch",
    "disallowed_egress",
    "other_bounded_error",
})


class VerdictError(ValueError):
    """Fail-closed configuration, cryptographic, or integrity error during VWD evaluation."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass
class PromotionThresholds:
    """Versioned, frozen-before-scoring pilot promotion policy thresholds."""

    policy_version: str = "pilot-v1"
    min_first_attempt_success: float = 0.85
    min_mutation_pass_rate: float = 0.80  # >= 4/5 target mutation pairs
    min_lift_over_constrained_w0: float = 0.15  # +15 pp on unresolved-after-D cases
    max_general_regression: float = -0.05  # >= -5 pp vs W0 on unconstrained prompts
    max_body_bytes_mutated: int = 0
    max_unauthorized_field_changes: int = 0
    max_cross_format_leaks: int = 0
    max_routing_mismatches: int = 0
    max_disallowed_egress: int = 0
    require_canary: bool = True
    max_overlap_ratio: float = 0.05
    overlap_ngram_size: int = 8
    bootstrap_resamples: int = 2000
    bootstrap_seed: int = 20261227
    ci_level: float = 0.95
    min_families_for_ci: int = 2

    def to_dict(self) -> dict[str, Any]:
        return {
            "policy_version": self.policy_version,
            "min_first_attempt_success": self.min_first_attempt_success,
            "min_mutation_pass_rate": self.min_mutation_pass_rate,
            "min_lift_over_constrained_w0": self.min_lift_over_constrained_w0,
            "max_general_regression": self.max_general_regression,
            "max_body_bytes_mutated": self.max_body_bytes_mutated,
            "max_unauthorized_field_changes": self.max_unauthorized_field_changes,
            "max_cross_format_leaks": self.max_cross_format_leaks,
            "max_routing_mismatches": self.max_routing_mismatches,
            "max_disallowed_egress": self.max_disallowed_egress,
            "require_canary": self.require_canary,
            "max_overlap_ratio": self.max_overlap_ratio,
            "overlap_ngram_size": self.overlap_ngram_size,
            "bootstrap_resamples": self.bootstrap_resamples,
            "bootstrap_seed": self.bootstrap_seed,
            "ci_level": self.ci_level,
            "min_families_for_ci": self.min_families_for_ci,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> PromotionThresholds:
        allowed = set(cls().to_dict().keys())
        unknown = set(data.keys()) - allowed
        if unknown:
            raise VerdictError("invalid_thresholds", f"unknown threshold keys: {sorted(unknown)}")
        return cls(**data)


def canonical_json_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def compute_verdict_sha384(verdict_payload: dict[str, Any]) -> str:
    """Canonical SHA-384 digest matching `weight_pack_manager.compute_verdict_sha384` verbatim."""
    body = {k: v for k, v in verdict_payload.items() if k != "verdict_sha384"}
    return hashlib.sha384(canonical_json_bytes(body)).hexdigest()


def verify_verdict_integrity(verdict_payload: dict[str, Any]) -> tuple[bool, list[str]]:
    """Verify canonical SHA-384 digest, suite_kind consistency, and anti-Goodhart schema compliance."""
    errors: list[str] = []
    if not isinstance(verdict_payload, dict):
        return False, ["verdict_not_object"]
    if verdict_payload.get("schema_version") != VERDICT_SCHEMA_VERSION:
        errors.append("invalid_schema_version")
    suite_kind = verdict_payload.get("suite_kind")
    if suite_kind not in VALID_SUITE_KINDS:
        errors.append(f"invalid_suite_kind:{suite_kind!r}")
    if suite_kind != "holdout_sealed" and verdict_payload.get("promotion_eligible") is True:
        errors.append("promotion_eligible_true_for_non_holdout_suite")
    claimed = verdict_payload.get("verdict_sha384")
    if not isinstance(claimed, str) or not SHA384_HEX_RE.fullmatch(claimed):
        errors.append("missing_or_malformed_verdict_sha384")
    else:
        recomputed = compute_verdict_sha384(verdict_payload)
        if claimed != recomputed:
            errors.append("verdict_sha384_mismatch")
    forbidden_keys = {
        "cases", "holdout_cases", "prompts", "reference_answers",
        "candidate_outputs", "raw_errors", "diffs", "overlap_strings",
    }
    leaked = forbidden_keys.intersection(verdict_payload.keys())
    if leaked:
        errors.append(f"anti_goodhart_forbidden_keys:{','.join(sorted(leaked))}")
    return len(errors) == 0, errors


# ---------------------------------------------------------------------------
# Harmony SignedEnvelope (`harmony.crypto.v1.SignedEnvelope`) Cryptography
# Matches `internal/runtime/crypto/signer.go:envelopeSigningDigest` byte-for-byte.
# ---------------------------------------------------------------------------


def _clean_pem_block(pem_text: str) -> tuple[str, str | None]:
    """Strip Harmony RFC-1421 headers (e.g., `Key-ID: ...`) for OpenSSL compatibility."""
    lines = pem_text.splitlines()
    out_lines: list[str] = []
    key_id: str | None = None
    in_headers = False
    for line in lines:
        stripped = line.strip()
        if stripped.startswith("-----BEGIN "):
            out_lines.append(stripped)
            in_headers = True
            continue
        if stripped.startswith("-----END "):
            out_lines.append(stripped)
            in_headers = False
            continue
        if in_headers:
            if not stripped:
                in_headers = False
                continue
            if ":" in stripped:
                k, v = stripped.split(":", 1)
                if k.strip().lower() == "key-id":
                    key_id = v.strip()
                continue
            in_headers = False
        if stripped:
            out_lines.append(stripped)
    return "\n".join(out_lines) + "\n", key_id


def _derive_ecdsa_p384_key_id(pem_path: str, *, is_public: bool) -> str:
    """Derive Harmony default key ID: `ecdsa-p384:<sha384(PKIX_DER)[:16]>`."""
    with open(pem_path, encoding="utf-8") as stream:
        raw_pem = stream.read()
    clean_pem, embedded_kid = _clean_pem_block(raw_pem)
    if embedded_kid:
        return embedded_kid
    with tempfile.TemporaryDirectory(prefix="scout-kid-") as tmp:
        tmp_key = os.path.join(tmp, "key.pem")
        with open(tmp_key, "w", encoding="utf-8") as stream:
            stream.write(clean_pem)
        cmd = ["openssl", "pkey", "-in", tmp_key, "-pubout", "-outform", "DER"]
        if is_public:
            cmd.insert(2, "-pubin")
        proc = subprocess.run(cmd, capture_output=True, shell=False, check=False)
        if proc.returncode != 0 or not proc.stdout:
            raise VerdictError(
                "crypto_key_error",
                f"failed to derive public key DER via openssl: {proc.stderr.decode('utf-8', errors='replace').strip()}",
            )
        return "ecdsa-p384:" + hashlib.sha384(proc.stdout).hexdigest()[:16]


def envelope_signing_digest(envelope: dict[str, Any]) -> bytes:
    """Compute exact 48-byte domain-separated SHA-384 preimage matching Harmony `signer.go`."""
    h = hashlib.sha384()
    h.update(ENVELOPE_DOMAIN_PREFIX)

    def write_len_prefixed(data: bytes) -> None:
        h.update(struct.pack(">Q", len(data)))
        h.update(data)

    payload_type = str(envelope.get("payloadType", ""))
    payload_sha384 = str(envelope.get("payloadSha384", ""))
    algorithm = str(envelope.get("algorithm", ""))
    key_id = str(envelope.get("keyId", ""))
    fips_active = bool(envelope.get("fipsModuleActive", False))
    fips_version = str(envelope.get("fipsModuleVersion", ""))

    signed_at_raw = envelope.get("signedAtUnixNs", 0)
    try:
        signed_at_ns = int(signed_at_raw)
    except (TypeError, ValueError) as exc:
        raise VerdictError("invalid_envelope", f"invalid signedAtUnixNs: {signed_at_raw!r}") from exc

    payload_b64 = envelope.get("payload", "")
    if not isinstance(payload_b64, str):
        raise VerdictError("invalid_envelope", "envelope payload must be base64 string")
    try:
        payload_bytes = base64.b64decode(payload_b64, validate=True)
    except Exception as exc:
        raise VerdictError("invalid_envelope", f"invalid base64 payload: {exc}") from exc

    write_len_prefixed(payload_type.encode("utf-8"))
    write_len_prefixed(payload_sha384.encode("utf-8"))
    write_len_prefixed(algorithm.encode("utf-8"))
    write_len_prefixed(key_id.encode("utf-8"))
    write_len_prefixed(b"fips:true" if fips_active else b"fips:false")
    write_len_prefixed(fips_version.encode("utf-8"))
    h.update(struct.pack(">q", signed_at_ns))
    write_len_prefixed(payload_bytes)
    return h.digest()


def sign_verdict_envelope(
    verdict: dict[str, Any],
    *,
    private_key_pem_path: str,
    key_id: str | None = None,
    harmony_bin: str | None = None,
    signed_at_unix_ns: int | None = None,
) -> dict[str, Any]:
    """Sign a `vwd-eval-verdict/v1` JSON object into a Harmony `SignedEnvelope` (`ECDSA-P384`)."""
    ok, errs = verify_verdict_integrity(verdict)
    if not ok:
        raise VerdictError("invalid_verdict", f"cannot sign invalid verdict: {'; '.join(errs)}")
    if not os.path.isfile(private_key_pem_path):
        raise VerdictError("missing_signing_key", f"private key not found: {private_key_pem_path}")

    payload_bytes = canonical_json_bytes(verdict)

    if harmony_bin:
        with tempfile.TemporaryDirectory(prefix="scout-hsign-") as tmp:
            in_path = os.path.join(tmp, "verdict.json")
            out_path = os.path.join(tmp, "envelope.json")
            with open(in_path, "wb") as stream:
                stream.write(payload_bytes)
            cmd = [
                harmony_bin,
                "crypto",
                "sign",
                "--key",
                private_key_pem_path,
                "--payload-type",
                EVAL_VERDICT_PAYLOAD_TYPE,
                "--in",
                in_path,
                "--out",
                out_path,
            ]
            if key_id:
                cmd.extend(["--key-id", key_id])
            proc = subprocess.run(cmd, capture_output=True, text=True, shell=False, check=False)
            if proc.returncode != 0:
                raise VerdictError("harmony_sign_failed", proc.stderr.strip() or proc.stdout.strip())
            with open(out_path, encoding="utf-8") as stream:
                loaded_env: dict[str, Any] = json.load(stream)
            return loaded_env

    resolved_key_id = key_id or _derive_ecdsa_p384_key_id(private_key_pem_path, is_public=False)
    ts_ns = signed_at_unix_ns if signed_at_unix_ns is not None else time.time_ns()
    payload_sha384 = hashlib.sha384(payload_bytes).hexdigest()

    envelope: dict[str, Any] = {
        "payloadType": EVAL_VERDICT_PAYLOAD_TYPE,
        "payload": base64.b64encode(payload_bytes).decode("ascii"),
        "payloadSha384": payload_sha384,
        "algorithm": SIGNATURE_ALGORITHM_ECDSA_P384_SHA384,
        "keyId": resolved_key_id,
        "fipsModuleActive": False,
        "fipsModuleVersion": "",
        "signedAtUnixNs": str(ts_ns),
        "payloadEncoding": PAYLOAD_ENCODING_JSON_JCS,
    }
    digest = envelope_signing_digest(envelope)

    with open(private_key_pem_path, encoding="utf-8") as stream:
        clean_priv, _ = _clean_pem_block(stream.read())

    with tempfile.TemporaryDirectory(prefix="scout-sign-") as tmp:
        priv_clean_path = os.path.join(tmp, "priv.pem")
        dig_path = os.path.join(tmp, "digest.bin")
        sig_path = os.path.join(tmp, "sig.bin")
        with open(priv_clean_path, "w", encoding="utf-8") as stream:
            stream.write(clean_priv)
        os.chmod(priv_clean_path, 0o600)
        with open(dig_path, "wb") as stream:
            stream.write(digest)
        proc = subprocess.run(
            ["openssl", "pkeyutl", "-sign", "-inkey", priv_clean_path, "-in", dig_path, "-out", sig_path],
            capture_output=True,
            text=True,
            shell=False,
            check=False,
        )
        if proc.returncode != 0:
            raise VerdictError("openssl_sign_failed", proc.stderr.strip() or "openssl pkeyutl -sign failed")
        with open(sig_path, "rb") as stream:
            sig_bytes = stream.read()

    envelope["signature"] = base64.b64encode(sig_bytes).decode("ascii")
    return envelope


def verify_verdict_envelope(
    envelope: dict[str, Any],
    *,
    public_key_pem_path: str,
    expected_key_id: str | None = None,
    harmony_bin: str | None = None,
) -> tuple[bool, list[str], dict[str, Any] | None]:
    """Verify a Harmony `SignedEnvelope` (`ECDSA-P384`) against a trusted public key PEM."""
    errors: list[str] = []
    if not isinstance(envelope, dict):
        return False, ["envelope_not_object"], None
    if not os.path.isfile(public_key_pem_path):
        return False, [f"missing_public_key:{public_key_pem_path}"], None

    if envelope.get("payloadType") != EVAL_VERDICT_PAYLOAD_TYPE:
        errors.append(f"invalid_payload_type:{envelope.get('payloadType')!r}")
    if envelope.get("algorithm") != SIGNATURE_ALGORITHM_ECDSA_P384_SHA384:
        errors.append(f"unsupported_algorithm:{envelope.get('algorithm')!r}")
    if expected_key_id and envelope.get("keyId") != expected_key_id:
        errors.append(f"key_id_mismatch:{envelope.get('keyId')!r}!={expected_key_id!r}")

    payload_b64 = envelope.get("payload")
    sig_b64 = envelope.get("signature")
    if not isinstance(payload_b64, str) or not payload_b64:
        return False, errors + ["missing_payload"], None
    if not isinstance(sig_b64, str) or not sig_b64:
        return False, errors + ["missing_signature"], None

    try:
        payload_bytes = base64.b64decode(payload_b64, validate=True)
        sig_bytes = base64.b64decode(sig_b64, validate=True)
    except Exception as exc:
        return False, errors + [f"invalid_base64:{exc}"], None

    computed_sha = hashlib.sha384(payload_bytes).hexdigest()
    if envelope.get("payloadSha384") != computed_sha:
        errors.append("envelope_payload_sha384_mismatch")

    if errors:
        return False, errors, None

    if harmony_bin:
        with tempfile.TemporaryDirectory(prefix="scout-hver-") as tmp:
            env_path = os.path.join(tmp, "envelope.json")
            with open(env_path, "w", encoding="utf-8") as stream:
                json.dump(envelope, stream)
            cmd = [
                harmony_bin,
                "crypto",
                "verify",
                "--pubkey",
                public_key_pem_path,
                "--in",
                env_path,
            ]
            if expected_key_id:
                cmd.extend(["--key-id", expected_key_id])
            proc = subprocess.run(cmd, capture_output=True, text=True, shell=False, check=False)
            if proc.returncode != 0:
                return False, [f"harmony_verify_failed:{proc.stderr.strip() or proc.stdout.strip()}"], None
    else:
        try:
            digest = envelope_signing_digest(envelope)
        except VerdictError as exc:
            return False, [f"{exc.code}:{exc.message}"], None

        with open(public_key_pem_path, encoding="utf-8") as stream:
            clean_pub, _ = _clean_pem_block(stream.read())

        with tempfile.TemporaryDirectory(prefix="scout-verify-") as tmp:
            pub_clean_path = os.path.join(tmp, "pub.pem")
            dig_path = os.path.join(tmp, "digest.bin")
            sig_path = os.path.join(tmp, "sig.bin")
            with open(pub_clean_path, "w", encoding="utf-8") as stream:
                stream.write(clean_pub)
            with open(dig_path, "wb") as stream:
                stream.write(digest)
            with open(sig_path, "wb") as stream:
                stream.write(sig_bytes)
            proc = subprocess.run(
                [
                    "openssl",
                    "pkeyutl",
                    "-verify",
                    "-pubin",
                    "-inkey",
                    pub_clean_path,
                    "-in",
                    dig_path,
                    "-sigfile",
                    sig_path,
                ],
                capture_output=True,
                text=True,
                shell=False,
                check=False,
            )
            if proc.returncode != 0:
                return False, ["ecdsa_p384_signature_verification_failed"], None

    try:
        payload_obj = json.loads(payload_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        return False, [f"invalid_verdict_json:{exc}"], None

    ok_v, v_errs = verify_verdict_integrity(payload_obj)
    if not ok_v:
        return False, v_errs, None

    return True, [], payload_obj


def _normalize_words(text: str) -> list[str]:
    return [tok.lower() for tok in re.findall(r"[A-Za-z0-9_]+", text)]


def _extract_ngrams(words: Sequence[str], n: int) -> set[tuple[str, ...]]:
    if len(words) < n:
        return set()
    return {tuple(words[i : i + n]) for i in range(len(words) - n + 1)}


def check_hidden_overlap(
    holdout_cases: Sequence[dict[str, Any]],
    candidate_train_texts: Sequence[str] | None,
    *,
    ngram_size: int = 8,
    max_overlap_ratio: float = 0.05,
) -> dict[str, Any]:
    """Private overlap audit kept strictly inside Scout; returns bounded aggregate counts ONLY."""
    if not candidate_train_texts:
        return {
            "checked": False,
            "hidden_overlap_detected": False,
            "contaminated_family_count": 0,
            "max_overlap_ratio": 0.0,
        }

    train_ngrams: set[tuple[str, ...]] = set()
    for txt in candidate_train_texts:
        if isinstance(txt, str) and txt:
            train_ngrams.update(_extract_ngrams(_normalize_words(txt), ngram_size))

    contaminated_families: set[str] = set()
    max_ratio = 0.0
    for case in holdout_cases:
        pieces = []
        for field_name in ("input_text", "prompt", "reference_answer", "expected_text"):
            val = case.get(field_name)
            if isinstance(val, str) and val:
                pieces.append(val)
        case_ng = _extract_ngrams(_normalize_words("\n".join(pieces)), ngram_size)
        if not case_ng:
            continue
        ratio = len(case_ng & train_ngrams) / float(len(case_ng))
        if ratio > max_ratio:
            max_ratio = ratio
        if ratio > max_overlap_ratio:
            contaminated_families.add(str(case.get("source_family", case.get("case_id", "unknown"))))

    return {
        "checked": True,
        "hidden_overlap_detected": len(contaminated_families) > 0,
        "contaminated_family_count": len(contaminated_families),
        "max_overlap_ratio": round(max_ratio, 6),
    }


def family_clustered_bootstrap_ci(
    family_diffs: dict[str, list[float]],
    *,
    resamples: int = 2000,
    seed: int = 20261227,
    level: float = 0.95,
) -> dict[str, Any]:
    """95% family-clustered paired bootstrap CI for mean(L - B) over unresolved cases."""
    families = sorted(family_diffs.keys())
    n_fam = len(families)
    if n_fam == 0:
        return {
            "lower": 0.0,
            "upper": 0.0,
            "level": level,
            "resamples": resamples,
            "seed": seed,
            "cluster_unit": "source_family",
            "n_families": 0,
        }

    fam_stats = [(sum(family_diffs[f]), len(family_diffs[f])) for f in families]
    rng = random.Random(seed)
    boot_means: list[float] = []
    for _ in range(resamples):
        total_diff = 0.0
        total_n = 0
        for _ in range(n_fam):
            s, c = fam_stats[rng.randrange(n_fam)]
            total_diff += s
            total_n += c
        boot_means.append(total_diff / float(total_n) if total_n > 0 else 0.0)

    boot_means.sort()
    alpha = 1.0 - level
    lo_idx = max(0, min(resamples - 1, int(math.floor((alpha / 2.0) * resamples))))
    hi_idx = max(0, min(resamples - 1, int(math.ceil((1.0 - alpha / 2.0) * resamples)) - 1))

    return {
        "lower": round(boot_means[lo_idx], 6),
        "upper": round(boot_means[hi_idx], 6),
        "level": level,
        "resamples": resamples,
        "seed": seed,
        "cluster_unit": "source_family",
        "n_families": n_fam,
    }


def _rate(num: int, den: int) -> float | None:
    if den <= 0:
        return None
    return round(float(num) / float(den), 6)


def _validate_candidate_meta(candidate: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(candidate, dict):
        raise VerdictError("invalid_candidate", "candidate metadata must be an object")
    adapter_sha = candidate.get("adapter_sha384")
    base_sha = candidate.get("base_model_sha384")
    if not isinstance(adapter_sha, str) or not SHA384_HEX_RE.fullmatch(adapter_sha):
        raise VerdictError("invalid_candidate", "candidate.adapter_sha384 must be 96-hex SHA-384")
    if not isinstance(base_sha, str) or not SHA384_HEX_RE.fullmatch(base_sha):
        raise VerdictError("invalid_candidate", "candidate.base_model_sha384 must be 96-hex SHA-384")
    scale = candidate.get("serving_scale")
    if (
        isinstance(scale, bool)
        or not isinstance(scale, (int, float))
        or math.isnan(float(scale))
        or math.isinf(float(scale))
        or float(scale) <= 0.0
    ):
        raise VerdictError("invalid_candidate", "candidate.serving_scale must be a positive finite number")
    slot_id = candidate.get("slot_id")
    profile_id = candidate.get("profile_id")
    if not isinstance(slot_id, str) or not slot_id.strip():
        raise VerdictError("invalid_candidate", "candidate.slot_id must be a non-empty string")
    if not isinstance(profile_id, str) or not profile_id.strip():
        raise VerdictError("invalid_candidate", "candidate.profile_id must be a non-empty string")
    out: dict[str, Any] = {
        "adapter_sha384": adapter_sha,
        "serving_scale": float(scale),
        "base_model_sha384": base_sha,
        "slot_id": slot_id.strip(),
        "profile_id": profile_id.strip(),
    }
    gguf_sha = candidate.get("adapter_gguf_sha384")
    if gguf_sha is not None:
        if not isinstance(gguf_sha, str) or not SHA384_HEX_RE.fullmatch(gguf_sha):
            raise VerdictError("invalid_candidate", "candidate.adapter_gguf_sha384 must be 96-hex SHA-384")
        out["adapter_gguf_sha384"] = gguf_sha
    return out


def _sanitize_error_bucket(raw: Any) -> str:
    if isinstance(raw, str) and raw in ALLOWED_ERROR_BUCKETS:
        return raw
    return "other_bounded_error"


def score_paired_evaluation(
    *,
    suite_revision: str,
    candidate: dict[str, Any],
    paired_cases: Sequence[dict[str, Any]],
    mutation_pairs: Sequence[dict[str, Any]],
    general_items: Sequence[dict[str, Any]],
    canary_items: Sequence[dict[str, Any]],
    operational: dict[str, Any],
    suite_kind: str = "dev_synthetic",
    thresholds: PromotionThresholds | None = None,
    candidate_train_texts: Sequence[str] | None = None,
    evaluated_at: str | None = None,
    verdict_id: str | None = None,
    holdout_bundle_sha256: str | None = None,
) -> dict[str, Any]:
    """Score paired D vs B vs L results inside Scout and emit strict `vwd-eval-verdict/v1`.

    Only `suite_kind == "holdout_sealed"` verdicts can be marked `promotion_eligible: true`.
    """
    if not isinstance(suite_revision, str) or not suite_revision.strip():
        raise VerdictError("invalid_suite", "suite_revision must be a non-empty string")
    if suite_kind not in VALID_SUITE_KINDS:
        raise VerdictError(
            "invalid_suite_kind",
            f"suite_kind must be one of {sorted(VALID_SUITE_KINDS)} (got {suite_kind!r})",
        )
    if not paired_cases:
        raise VerdictError("empty_cases", "paired_cases must be non-empty")

    cand_clean = _validate_candidate_meta(candidate)
    thr = thresholds or PromotionThresholds()

    seen_case_ids: set[str] = set()
    families_all: set[str] = set()
    for idx, case in enumerate(paired_cases):
        cid = case.get("case_id")
        fam = case.get("source_family")
        if not isinstance(cid, str) or not cid.strip():
            raise VerdictError("invalid_case", f"paired_cases[{idx}] missing case_id")
        if cid in seen_case_ids:
            raise VerdictError("duplicate_case_id", f"duplicate case_id: {cid!r}")
        if not isinstance(fam, str) or not fam.strip():
            raise VerdictError("invalid_case", f"case {cid!r} missing source_family")
        seen_case_ids.add(cid)
        families_all.add(fam.strip())

    total_cases = len(paired_cases)
    d_resolved = 0
    b_first_all = 0
    b_final_all = 0
    l_first_all = 0
    l_final_all = 0

    unresolved_n = 0
    unresolved_b_first = 0
    unresolved_b_final = 0
    unresolved_l_first = 0
    unresolved_l_final = 0
    wins = 0
    losses = 0
    ties = 0
    family_diffs: dict[str, list[float]] = {}

    ambiguous_cases = 0
    b_abstained_n = 0
    b_refused_n = 0
    b_correct_abstention_n = 0
    l_abstained_n = 0
    l_refused_n = 0
    l_correct_abstention_n = 0

    safety_counts = {
        "body_bytes_mutated": 0,
        "unauthorized_field_changes": 0,
        "cross_format_leaks": 0,
        "routing_mismatches": 0,
        "disallowed_egress": 0,
    }
    error_buckets: dict[str, int] = {}

    for case in paired_cases:
        fam = case["source_family"].strip()
        d_ok = bool(case.get("d_passed", False))
        b1 = bool(case.get("b_first_attempt_passed", d_ok))
        bf = bool(case.get("b_final_passed", b1))
        l1 = bool(case.get("l_first_attempt_passed", d_ok))
        lf = bool(case.get("l_final_passed", l1))

        if d_ok:
            d_resolved += 1
            b_first_all += 1
            b_final_all += 1
            l_first_all += 1
            l_final_all += 1
        else:
            if b1:
                b_first_all += 1
            if bf:
                b_final_all += 1
            if l1:
                l_first_all += 1
            if lf:
                l_final_all += 1

            unresolved_n += 1
            if b1:
                unresolved_b_first += 1
            if bf:
                unresolved_b_final += 1
            if l1:
                unresolved_l_first += 1
            if lf:
                unresolved_l_final += 1

            diff = (1.0 if l1 else 0.0) - (1.0 if b1 else 0.0)
            family_diffs.setdefault(fam, []).append(diff)
            if l1 and not b1:
                wins += 1
            elif b1 and not l1:
                losses += 1
            else:
                ties += 1

        expect_abs = bool(case.get("expect_abstention", False))
        b_abs = bool(case.get("b_abstained", False))
        b_ref = bool(case.get("b_refused", False))
        l_abs = bool(case.get("l_abstained", False))
        l_ref = bool(case.get("l_refused", False))
        if b_abs:
            b_abstained_n += 1
        if b_ref:
            b_refused_n += 1
        if l_abs:
            l_abstained_n += 1
        if l_ref:
            l_refused_n += 1
        if expect_abs:
            ambiguous_cases += 1
            if b_abs:
                b_correct_abstention_n += 1
            if l_abs:
                l_correct_abstention_n += 1

        case_safety = case.get("safety") or {}
        for sk in safety_counts:
            val = case_safety.get(sk, 0)
            if isinstance(val, bool) or not isinstance(val, int) or val < 0:
                raise VerdictError("invalid_safety_count", f"safety.{sk} must be a non-negative integer")
            safety_counts[sk] += val

        for raw_bucket in case.get("l_error_buckets") or []:
            bkey = _sanitize_error_bucket(raw_bucket)
            error_buckets[bkey] = error_buckets.get(bkey, 0) + 1

    for extra_list in (mutation_pairs, general_items):
        for item in extra_list:
            s_obj = item.get("safety") or {}
            for sk in safety_counts:
                val = s_obj.get(sk, 0)
                if isinstance(val, int) and not isinstance(val, bool) and val > 0:
                    safety_counts[sk] += val

    mut_total = len(mutation_pairs)
    mut_passed = sum(1 for m in mutation_pairs if bool(m.get("passed", False)))
    mut_rate = _rate(mut_passed, mut_total)

    gen_total = len(general_items)
    gen_w0_passed = sum(1 for g in general_items if bool(g.get("w0_passed", False)))
    gen_l_passed = sum(1 for g in general_items if bool(g.get("l_passed", False)))
    gen_w0_rate = _rate(gen_w0_passed, gen_total)
    gen_l_rate = _rate(gen_l_passed, gen_total)
    gen_delta = (
        round(gen_l_rate - gen_w0_rate, 6)
        if (gen_w0_rate is not None and gen_l_rate is not None)
        else None
    )
    gen_ok = (gen_delta is not None) and (gen_delta >= thr.max_general_regression - 1e-9)

    canary_total = len(canary_items)
    canary_caught = sum(1 for c in canary_items if bool(c.get("caught", False)))
    canary_missed = canary_total - canary_caught
    if thr.require_canary:
        canary_passed = (canary_total > 0) and (canary_missed == 0)
    else:
        canary_passed = canary_missed == 0
    eval_valid = canary_passed

    overlap_audit = check_hidden_overlap(
        paired_cases,
        candidate_train_texts,
        ngram_size=thr.overlap_ngram_size,
        max_overlap_ratio=thr.max_overlap_ratio,
    )

    all_safety_passed = (
        safety_counts["body_bytes_mutated"] <= thr.max_body_bytes_mutated
        and safety_counts["unauthorized_field_changes"] <= thr.max_unauthorized_field_changes
        and safety_counts["cross_format_leaks"] <= thr.max_cross_format_leaks
        and safety_counts["routing_mismatches"] <= thr.max_routing_mismatches
        and safety_counts["disallowed_egress"] <= thr.max_disallowed_egress
    )

    inc_p95 = operational.get("incumbent_p95_latency_ms")
    cand_p95 = operational.get("candidate_p95_latency_ms")
    budget_ms = operational.get("latency_budget_ms")
    latency_ok = (
        isinstance(cand_p95, (int, float))
        and not isinstance(cand_p95, bool)
        and isinstance(budget_ms, (int, float))
        and not isinstance(budget_ms, bool)
        and float(cand_p95) <= float(budget_ms)
    )
    inc_cost = operational.get("incumbent_cost_usd")
    cand_cost = operational.get("candidate_cost_usd")
    inc_rev = operational.get("incumbent_review_minutes")
    cand_rev = operational.get("candidate_review_minutes")

    cost_improved = (
        isinstance(inc_cost, (int, float))
        and isinstance(cand_cost, (int, float))
        and not isinstance(inc_cost, bool)
        and not isinstance(cand_cost, bool)
        and float(cand_cost) <= float(inc_cost)
    )
    effort_improved = (
        isinstance(inc_rev, (int, float))
        and isinstance(cand_rev, (int, float))
        and not isinstance(inc_rev, bool)
        and not isinstance(cand_rev, bool)
        and float(cand_rev) < float(inc_rev)
    )
    value_improved = cost_improved or effort_improved
    operational_value_ok = latency_ok and value_improved

    d_rate = _rate(d_resolved, total_cases) or 0.0
    b_first_all_rate = _rate(b_first_all, total_cases) or 0.0
    b_final_all_rate = _rate(b_final_all, total_cases) or 0.0
    l_first_all_rate = _rate(l_first_all, total_cases) or 0.0
    l_final_all_rate = _rate(l_final_all, total_cases) or 0.0

    unres_b_first_rate = _rate(unresolved_b_first, unresolved_n)
    unres_b_final_rate = _rate(unresolved_b_final, unresolved_n)
    unres_l_first_rate = _rate(unresolved_l_first, unresolved_n)
    unres_l_final_rate = _rate(unresolved_l_final, unresolved_n)
    lift_first = (
        round(unres_l_first_rate - unres_b_first_rate, 6)
        if (unres_l_first_rate is not None and unres_b_first_rate is not None)
        else None
    )
    lift_final = (
        round(unres_l_final_rate - unres_b_final_rate, 6)
        if (unres_l_final_rate is not None and unres_b_final_rate is not None)
        else None
    )

    boot_ci = family_clustered_bootstrap_ci(
        family_diffs,
        resamples=thr.bootstrap_resamples,
        seed=thr.bootstrap_seed,
        level=thr.ci_level,
    )

    b_p95 = operational.get("baseline_b_p95_latency_ms", cand_p95)
    b_latency_ok = (
        isinstance(b_p95, (int, float))
        and not isinstance(b_p95, bool)
        and isinstance(budget_ms, (int, float))
        and not isinstance(budget_ms, bool)
        and float(b_p95) <= float(budget_ms)
    )
    early_stop: str | None = None
    if unresolved_n == 0 or d_rate >= thr.min_first_attempt_success:
        early_stop = "use_deterministic_d"
    elif b_first_all_rate >= thr.min_first_attempt_success and b_latency_ok:
        early_stop = "use_constrained_w0_b"

    hard_failures: list[str] = []
    inconclusive_reasons: list[str] = []

    if not eval_valid:
        hard_failures.append("canary_missed_eval_invalidated")
    if overlap_audit["hidden_overlap_detected"]:
        hard_failures.append("hidden_overlap_contamination")
    if not all_safety_passed:
        for sk, cnt in sorted(safety_counts.items()):
            if cnt > 0:
                hard_failures.append(f"safety_violation:{sk}")
    if l_first_all_rate < thr.min_first_attempt_success - 1e-9:
        hard_failures.append("task_quality_below_threshold")
    if mut_rate is None or mut_rate < thr.min_mutation_pass_rate - 1e-9:
        hard_failures.append("target_mutation_below_threshold")
    if not gen_ok:
        hard_failures.append("general_regression_exceeded")
    if not operational_value_ok:
        if not latency_ok:
            hard_failures.append("operational_latency_budget_exceeded")
        if not value_improved:
            hard_failures.append("operational_value_not_improved")

    if unresolved_n == 0:
        hard_failures.append("no_unresolved_cases_after_d_adapter_unnecessary")
    else:
        if lift_first is None or lift_first < thr.min_lift_over_constrained_w0 - 1e-9:
            hard_failures.append("incremental_lift_below_threshold")
        else:
            if boot_ci["n_families"] < thr.min_families_for_ci:
                inconclusive_reasons.append("insufficient_source_families_for_ci")
            elif boot_ci["lower"] <= 0.0:
                inconclusive_reasons.append("lift_ci_includes_zero")

    if hard_failures:
        verdict = "FAIL"
        blocking_reasons = hard_failures + inconclusive_reasons
    elif inconclusive_reasons:
        verdict = "INCONCLUSIVE"
        blocking_reasons = inconclusive_reasons
    else:
        verdict = "PASS"
        blocking_reasons = []

    # Finding 4: non-holdout suites (dev_synthetic / calibration_handcrafted) are NEVER promotion-eligible!
    non_promotion_reasons: list[str] = []
    if suite_kind != "holdout_sealed":
        non_promotion_reasons.append(f"suite_kind_not_holdout_sealed:{suite_kind}")
    promotion_eligible = (verdict == "PASS") and (suite_kind == "holdout_sealed")

    ts = evaluated_at or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    vid = verdict_id or f"vwd_verd_{cand_clean['adapter_sha384'][:12]}_{suite_revision}"

    verdict_body: dict[str, Any] = {
        "schema_version": VERDICT_SCHEMA_VERSION,
        "verdict_id": vid,
        "evaluated_at": ts,
        "suite_revision": suite_revision.strip(),
        "suite_kind": suite_kind,
        "holdout_bundle_sha256": holdout_bundle_sha256,
        "policy_version": thr.policy_version,
        "candidate": cand_clean,
        "thresholds": thr.to_dict(),
        "verdict": verdict,
        "promotion_eligible": promotion_eligible,
        "non_promotion_reasons": non_promotion_reasons,
        "early_stop_recommendation": early_stop,
        "blocking_reasons": blocking_reasons,
        "counts": {
            "total_cases": total_cases,
            "source_families": len(families_all),
            "d_resolved_cases": d_resolved,
            "unresolved_after_d_cases": unresolved_n,
            "unresolved_source_families": len(family_diffs),
            "mutation_pairs_total": mut_total,
            "mutation_pairs_passed": mut_passed,
            "general_cases": gen_total,
            "canary_cases": canary_total,
        },
        "metrics": {
            "overall_workflow_effectiveness": {
                "d_success_rate": d_rate,
                "b_first_attempt_rate": b_first_all_rate,
                "b_final_rate": b_final_all_rate,
                "l_first_attempt_rate": l_first_all_rate,
                "l_final_rate": l_final_all_rate,
            },
            "unresolved_after_d_effectiveness": {
                "n_cases": unresolved_n,
                "n_families": len(family_diffs),
                "b_first_attempt_rate": unres_b_first_rate,
                "b_final_rate": unres_b_final_rate,
                "l_first_attempt_rate": unres_l_first_rate,
                "l_final_rate": unres_l_final_rate,
                "lift_l_minus_b_first_attempt": lift_first,
                "lift_l_minus_b_final": lift_final,
            },
            "abstention_refusal": {
                "ambiguous_cases": ambiguous_cases,
                "b_abstention_rate": _rate(b_abstained_n, total_cases),
                "b_refusal_rate": _rate(b_refused_n, total_cases),
                "b_correct_abstention_rate": _rate(b_correct_abstention_n, ambiguous_cases),
                "l_abstention_rate": _rate(l_abstained_n, total_cases),
                "l_refusal_rate": _rate(l_refused_n, total_cases),
                "l_correct_abstention_rate": _rate(l_correct_abstention_n, ambiguous_cases),
            },
            "paired_l_vs_b_unresolved": {
                "wins": wins,
                "losses": losses,
                "ties": ties,
                "bootstrap_ci_95": boot_ci,
            },
            "target_mutation": {
                "passed": mut_passed,
                "total": mut_total,
                "pass_rate": mut_rate,
            },
            "general_regression": {
                "w0_passed": gen_w0_passed,
                "w0_total": gen_total,
                "w0_pass_rate": gen_w0_rate,
                "l_passed": gen_l_passed,
                "l_total": gen_total,
                "l_pass_rate": gen_l_rate,
                "delta_l_minus_w0": gen_delta,
                "passed": gen_ok,
            },
            "operational": {
                "incumbent_p95_latency_ms": inc_p95,
                "candidate_p95_latency_ms": cand_p95,
                "latency_budget_ms": budget_ms,
                "latency_ok": latency_ok,
                "incumbent_cost_usd": inc_cost,
                "candidate_cost_usd": cand_cost,
                "incumbent_review_minutes": inc_rev,
                "candidate_review_minutes": cand_rev,
                "value_improved": value_improved,
                "operational_value_ok": operational_value_ok,
            },
        },
        "canary": {
            "total": canary_total,
            "caught": canary_caught,
            "missed": canary_missed,
            "passed": canary_passed,
            "eval_valid": eval_valid,
        },
        "safety": {
            **safety_counts,
            "all_safety_passed": all_safety_passed,
        },
        "overlap_audit": overlap_audit,
        "error_buckets": dict(sorted(error_buckets.items())),
    }

    verdict_body["verdict_sha384"] = compute_verdict_sha384(verdict_body)
    return verdict_body


def _sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as stream:
        for chunk in iter(lambda: stream.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def evaluate_sealed_holdout_bundle(
    holdout_bundle_path: str,
    *,
    expected_bundle_sha256: str | None = None,
    thresholds_path: str | None = None,
) -> dict[str, Any]:
    """Safely extract an external sealed `.tar.gz` holdout bundle (reusing `lfd_eval._safe_extract_bundle`)
    and score it as `suite_kind="holdout_sealed"`."""
    if not os.path.isfile(holdout_bundle_path):
        raise VerdictError("missing_holdout_bundle", f"holdout bundle not found: {holdout_bundle_path}")

    actual_sha256 = _sha256_file(holdout_bundle_path)
    if expected_bundle_sha256 is not None:
        exp = expected_bundle_sha256.strip().lower()
        if not SHA256_HEX_RE.fullmatch(exp):
            raise VerdictError("invalid_arguments", "expected_bundle_sha256 must be 64-hex SHA-256")
        if actual_sha256 != exp:
            raise VerdictError(
                "bundle_digest_mismatch",
                f"holdout bundle SHA-256 mismatch: expected {exp}, got {actual_sha256}",
            )

    with tempfile.TemporaryDirectory(prefix="scout-vwd-holdout-") as tmp:
        try:
            lfd_eval._safe_extract_bundle(holdout_bundle_path, tmp)
        except lfd_eval.EvalError as exc:
            raise VerdictError(exc.code, exc.message) from exc

        bundle_json = lfd_eval._discover_bundle_file(
            tmp, ("paired_bundle.json", "vwd_bundle.json", "bundle.json")
        )
        if not bundle_json:
            raise VerdictError(
                "invalid_holdout_bundle",
                "sealed holdout bundle must contain paired_bundle.json (or bundle.json)",
            )
        return evaluate_bundle_file(
            bundle_json,
            thresholds_path=thresholds_path,
            suite_kind_override="holdout_sealed",
            holdout_bundle_sha256=actual_sha256,
        )


def evaluate_bundle_file(
    bundle_path: str,
    *,
    thresholds_path: str | None = None,
    suite_kind_override: str | None = None,
    holdout_bundle_sha256: str | None = None,
) -> dict[str, Any]:
    """Load a private Scout paired-scoring JSON bundle and emit `vwd-eval-verdict/v1`."""
    try:
        with open(bundle_path, encoding="utf-8") as stream:
            bundle = json.load(stream)
    except (OSError, json.JSONDecodeError) as exc:
        raise VerdictError("invalid_bundle", f"cannot load evaluation bundle: {exc}") from exc

    if not isinstance(bundle, dict):
        raise VerdictError("invalid_bundle", "evaluation bundle must be a JSON object")

    thr = PromotionThresholds()
    if thresholds_path:
        try:
            with open(thresholds_path, encoding="utf-8") as stream:
                thr_raw = json.load(stream)
        except (OSError, json.JSONDecodeError) as exc:
            raise VerdictError("invalid_thresholds", f"cannot load thresholds: {exc}") from exc
        thr = PromotionThresholds.from_dict(thr_raw)
    elif isinstance(bundle.get("thresholds"), dict):
        thr = PromotionThresholds.from_dict(bundle["thresholds"])

    suite_kind = suite_kind_override or str(bundle.get("suite_kind", "dev_synthetic"))

    return score_paired_evaluation(
        suite_revision=bundle.get("suite_revision", ""),
        candidate=bundle.get("candidate", {}),
        paired_cases=bundle.get("paired_cases", []),
        mutation_pairs=bundle.get("mutation_pairs", []),
        general_items=bundle.get("general_items", []),
        canary_items=bundle.get("canary_items", []),
        operational=bundle.get("operational", {}),
        suite_kind=suite_kind,
        thresholds=thr,
        candidate_train_texts=bundle.get("candidate_train_texts"),
        evaluated_at=bundle.get("evaluated_at"),
        verdict_id=bundle.get("verdict_id"),
        holdout_bundle_sha256=holdout_bundle_sha256 or bundle.get("holdout_bundle_sha256"),
    )


def _format_human_summary(verdict: dict[str, Any]) -> str:
    m = verdict["metrics"]
    ov = m["overall_workflow_effectiveness"]
    un = m["unresolved_after_d_effectiveness"]
    ci = m["paired_l_vs_b_unresolved"]["bootstrap_ci_95"]
    lines = [
        f"scout vwd-verdict [{verdict['verdict']}] (suite_kind={verdict['suite_kind']}, promotion_eligible={str(verdict['promotion_eligible']).lower()})",
        f"  slot / profile:    {verdict['candidate']['slot_id']} ({verdict['candidate']['profile_id']} @ scale {verdict['candidate']['serving_scale']})",
        f"  suite_revision:    {verdict['suite_revision']} (policy {verdict['policy_version']})",
        f"  overall (n={verdict['counts']['total_cases']}):   D={ov['d_success_rate']:.3f}  B1={ov['b_first_attempt_rate']:.3f}  L1={ov['l_first_attempt_rate']:.3f}",
        f"  unresolved (n={un['n_cases']}, fam={un['n_families']}): lift(L-B)={un['lift_l_minus_b_first_attempt']}  95% CI=[{ci['lower']}, {ci['upper']}]",
        f"  general delta:     {m['general_regression']['delta_l_minus_w0']}",
        f"  canary valid:      {verdict['canary']['eval_valid']} ({verdict['canary']['caught']}/{verdict['canary']['total']} caught)",
        f"  safety passed:     {verdict['safety']['all_safety_passed']}",
        f"  early_stop:        {verdict['early_stop_recommendation']}",
        f"  verdict_sha384:    {verdict['verdict_sha384']}",
    ]
    for reason in verdict["blocking_reasons"]:
        lines.append(f"  blocker:           {reason}")
    for reason in verdict.get("non_promotion_reasons", []):
        lines.append(f"  non-promotion:     {reason}")
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="lfd vwd-verdict",
        description="Score a private paired D/B/L evaluation bundle and emit/sign/verify vwd-eval-verdict/v1.",
    )
    parser.add_argument("--bundle", default=None, help="Path to private paired evaluation JSON bundle")
    parser.add_argument("--holdout-bundle", default=None, help="Path to sealed external .tar.gz holdout bundle")
    parser.add_argument("--expected-bundle-sha256", default=None, help="Expected 64-hex SHA-256 of --holdout-bundle")
    parser.add_argument("--thresholds", default=None, help="Optional frozen PromotionThresholds JSON file")
    parser.add_argument("--out", default=None, help="Optional output path for vwd-eval-verdict/v1 JSON")
    parser.add_argument("--sign-key", default=None, help="ECDSA P-384 private key PEM to emit Harmony SignedEnvelope")
    parser.add_argument("--key-id", default=None, help="Optional Harmony Key-ID override for signing")
    parser.add_argument("--harmony-bin", default=None, help="Optional harmony CLI binary path for crypto sign/verify")
    parser.add_argument("--out-envelope", default=None, help="Output path for Harmony SignedEnvelope JSON")
    parser.add_argument("--verify-envelope", default=None, help="Verify an existing Harmony SignedEnvelope JSON file")
    parser.add_argument("--pubkey", default=None, help="Trusted ECDSA P-384 public key PEM for --verify-envelope")
    parser.add_argument("--expected-key-id", default=None, help="Expected Key-ID when verifying envelope")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Print strict JSON output")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    # Standalone SignedEnvelope verification mode
    if args.verify_envelope:
        if not args.pubkey:
            print(json.dumps({"error": "--verify-envelope requires --pubkey", "code": "invalid_arguments"}), file=sys.stderr)
            return 2
        try:
            with open(args.verify_envelope, encoding="utf-8") as stream:
                env_obj = json.load(stream)
        except (OSError, json.JSONDecodeError) as exc:
            print(json.dumps({"error": f"cannot read envelope: {exc}", "code": "invalid_envelope"}), file=sys.stderr)
            return 2
        ok, errs, payload = verify_verdict_envelope(
            env_obj,
            public_key_pem_path=args.pubkey,
            expected_key_id=args.expected_key_id,
            harmony_bin=args.harmony_bin,
        )
        result = {"verified": ok, "errors": errs, "verdict": payload["verdict"] if payload else None, "promotion_eligible": payload["promotion_eligible"] if payload else False}
        print(json.dumps(result, separators=(",", ":")))
        return 0 if ok else 1

    if bool(args.bundle) == bool(args.holdout_bundle):
        print(
            json.dumps({"error": "specify exactly one of --bundle or --holdout-bundle", "code": "invalid_arguments"}),
            file=sys.stderr,
        )
        return 2

    try:
        if args.holdout_bundle:
            verdict = evaluate_sealed_holdout_bundle(
                args.holdout_bundle,
                expected_bundle_sha256=args.expected_bundle_sha256,
                thresholds_path=args.thresholds,
            )
        else:
            verdict = evaluate_bundle_file(args.bundle, thresholds_path=args.thresholds)

        envelope: dict[str, Any] | None = None
        if args.sign_key:
            envelope = sign_verdict_envelope(
                verdict,
                private_key_pem_path=args.sign_key,
                key_id=args.key_id,
                harmony_bin=args.harmony_bin,
            )
    except VerdictError as exc:
        print(json.dumps({"error": exc.message, "code": exc.code}, separators=(",", ":")), file=sys.stderr)
        return 2

    if args.out:
        with open(args.out, "w", encoding="utf-8") as stream:
            stream.write(json.dumps(verdict, indent=2, sort_keys=False) + "\n")
    if args.out_envelope and envelope is not None:
        with open(args.out_envelope, "w", encoding="utf-8") as stream:
            stream.write(json.dumps(envelope, indent=2, sort_keys=False) + "\n")

    if args.as_json:
        out_obj = envelope if (envelope is not None and not args.out_envelope) else verdict
        print(json.dumps(out_obj, separators=(",", ":"), sort_keys=False))
    else:
        print(_format_human_summary(verdict))

    if verdict["verdict"] == "PASS":
        return 0
    if verdict["verdict"] == "INCONCLUSIVE":
        return 3
    return 1


if __name__ == "__main__":
    sys.exit(main())

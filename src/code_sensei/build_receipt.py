"""Versioned build receipt recording, recovery, and standalone verification (Code #100).

Produces closed ``sensei.code.build-receipt/1.0`` documents compatible with
``qa-sensei`` v2 and verifies artifact identity separately from source lineage:
``artifact_match`` compares the exact ``output_kind``, ``digest_algorithm``,
``digest_scope``, and digest; ``lineage_status`` is ``verified``, ``unverified``,
or ``mismatch``. Fixture and actual build provenance stay distinct.
"""
from __future__ import annotations

import functools
import hashlib
import json
import re
from datetime import datetime, timezone
from importlib import resources
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator

from . import __version__
from .errors import CodeSenseiError
from .validation import canonical_bytes, digest, loads
from .workspace import git

RECEIPT_SCHEMA = "sensei.code.build-receipt/1.0"
VERIFICATION_SCHEMA = "sensei.code.build-verification/1.0"
_VALID_SCOPES = frozenset({"story", "integrated_feature", "release"})
_VALID_STAGES = frozenset({"baseline", "pre_merge", "landed"})
_HEX40 = re.compile(r"^[0-9a-f]{40}$")
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_OP_KEY = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
_SETTING_OP_PREFIX = "build-receipt-op:"
_SETTING_ID_PREFIX = "build-receipt-id:"
_ATTESTATION_BOUND_FIELDS = (
    "operation_id",
    "stage",
    "scope",
    "base_commit",
    "commit",
    "tree",
    "diff_sha256",
    "recipe_sha256",
    "materials_sha256",
    "builder_id",
    "builder_profile",
    "platform",
    "output_kind",
    "digest_algorithm",
    "digest_scope",
    "output_sha256",
)
_EXPECTED_FIELDS = (
    "plan_sha256",
    "revision",
    "scope",
    "stage",
    "repository",
    "base_commit",
    "commit",
    "tree",
    "diff_sha256",
    "recipe_sha256",
    "materials_sha256",
    "builder_id",
    "builder_profile",
    "platform",
    "output_kind",
    "digest_algorithm",
    "digest_scope",
    "output_sha256",
)
_REQUEST_REQUIRED = frozenset({
    "operation_id",
    "plan_sha256",
    "revision",
    "scope",
    "stage",
    "repository",
    "base_commit",
    "commit",
    "recipe_sha256",
    "materials_sha256",
    "builder_id",
    "builder_profile",
    "platform",
    "output_kind",
    "digest_algorithm",
    "digest_scope",
    "output_sha256",
})
_REQUEST_OPTIONAL = frozenset({
    "producer",
    "attestation",
    "created_at",
    "evidence_mode",
})


def _refuse(code: str, message: str, exit_code: int = 3) -> None:
    raise CodeSenseiError(code, message, exit_code=exit_code)


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _sha256_bytes(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _nonempty_str(value: Any, field: str) -> str:
    if type(value) is not str or not value.strip():
        _refuse("build_receipt_invalid", f"{field} must be a non-empty string.", exit_code=2)
    return value


def _hex(value: Any, pattern: re.Pattern[str], field: str) -> str:
    if type(value) is not str or not pattern.fullmatch(value):
        _refuse("build_receipt_invalid", f"{field} has an invalid digest format.", exit_code=2)
    return value


@functools.lru_cache(maxsize=None)
def _load_schema(name: str) -> dict[str, Any]:
    raw = resources.files("code_sensei.resources").joinpath("schemas", "v2.12", f"{name}.schema.json").read_text(encoding="utf-8")
    doc = json.loads(raw)
    Draft202012Validator.check_schema(doc)
    return doc


def validate_build_receipt(receipt: Any) -> dict[str, Any]:
    """Validate a build receipt document against the closed v2.12 schema."""
    if type(receipt) is not dict:
        _refuse("build_receipt_invalid", "Build receipt must be a JSON object.", exit_code=2)
    validator = Draft202012Validator(_load_schema("build-receipt"))
    errors = sorted(validator.iter_errors(receipt), key=lambda err: list(err.path))
    if errors:
        _refuse("build_receipt_invalid", f"Invalid build receipt: {errors[0].message}", exit_code=2)
    return dict(receipt)


def _verify_git_source(repository: str, base_commit: str, commit: str) -> tuple[str, str, str]:
    repo_path = Path(repository)
    if not repo_path.is_absolute() or not repo_path.is_dir():
        _refuse("build_source_mismatch", "repository must be an existing absolute directory.")
    resolved = str(repo_path.resolve(strict=True))
    resolved_base = git(repo_path, "rev-parse", f"{base_commit}^{{commit}}", failure_code="build_source_mismatch")
    resolved_head = git(repo_path, "rev-parse", f"{commit}^{{commit}}", failure_code="build_source_mismatch")
    if resolved_base != base_commit or resolved_head != commit:
        _refuse("build_source_mismatch", "Commit SHA did not resolve to the exact requested commit.")
    merge_base = git(repo_path, "merge-base", base_commit, commit, failure_code="build_source_mismatch")
    if merge_base != base_commit:
        _refuse("build_source_mismatch", "base_commit is not an ancestor of commit.")
    tree_sha = git(repo_path, "rev-parse", f"{commit}^{{tree}}", failure_code="build_source_mismatch")
    if not _HEX40.fullmatch(tree_sha):
        _refuse("build_source_mismatch", "Invalid Git tree digest.")
    diff_bytes = git(
        repo_path,
        "diff",
        "--no-ext-diff",
        "--no-textconv",
        "--binary",
        base_commit,
        commit,
        "--",
        binary=True,
        failure_code="build_source_mismatch",
    )
    return resolved, tree_sha, _sha256_bytes(diff_bytes)


def _attestation_matches(attestation: Any, bound: dict[str, Any]) -> tuple[bool, list[str]]:
    if type(attestation) is not dict:
        return False, ["attestation_missing"]
    reasons: list[str] = []
    if type(attestation.get("producer")) is not str or not attestation["producer"].strip():
        reasons.append("attestation_producer_missing")
    for field in _ATTESTATION_BOUND_FIELDS:
        if field not in attestation:
            reasons.append(f"attestation_missing:{field}")
        elif attestation[field] != bound[field]:
            reasons.append(f"attestation_mismatch:{field}")
    return not reasons, reasons


def _receipt_id(
    *,
    operation_id: str,
    stage: str,
    scope: str,
    commit: str,
    tree: str,
    output_sha256: str,
) -> str:
    seed = {
        "schema": RECEIPT_SCHEMA,
        "operation_id": operation_id,
        "stage": stage,
        "scope": scope,
        "commit": commit,
        "tree": tree,
        "output_sha256": output_sha256,
    }
    return "br-" + digest(seed)[:16]


def record_build_receipt(store: Any, request: dict[str, Any]) -> dict[str, Any]:
    """Verify source, persist an immutable build receipt + attestation, and replay idempotently."""
    if type(request) is not dict:
        _refuse("build_receipt_invalid", "Build receipt request must be a JSON object.", exit_code=2)
    extra = set(request) - (_REQUEST_REQUIRED | _REQUEST_OPTIONAL)
    missing = _REQUEST_REQUIRED - set(request)
    if missing or extra:
        _refuse(
            "build_receipt_invalid",
            f"Invalid request keys (missing={sorted(missing)}, unexpected={sorted(extra)}).",
            exit_code=2,
        )
    # Never accept a caller-supplied bare authenticated flag.
    operation_id = _nonempty_str(request["operation_id"], "operation_id")
    if not _OP_KEY.fullmatch(operation_id):
        _refuse("build_receipt_invalid", "operation_id has invalid characters or length.", exit_code=2)
    scope = request["scope"]
    stage = request["stage"]
    if scope not in _VALID_SCOPES or stage not in _VALID_STAGES:
        _refuse("build_receipt_invalid", "Unsupported scope or stage.", exit_code=2)

    plan_sha256 = _hex(request["plan_sha256"], _HEX64, "plan_sha256")
    revision = _nonempty_str(request["revision"], "revision")
    repository = _nonempty_str(request["repository"], "repository")
    base_commit = _hex(request["base_commit"], _HEX40, "base_commit")
    commit = _hex(request["commit"], _HEX40, "commit")
    recipe_sha256 = _hex(request["recipe_sha256"], _HEX64, "recipe_sha256")
    materials_sha256 = _hex(request["materials_sha256"], _HEX64, "materials_sha256")
    builder_id = _nonempty_str(request["builder_id"], "builder_id")
    builder_profile = _nonempty_str(request["builder_profile"], "builder_profile")
    platform = _nonempty_str(request["platform"], "platform")
    output_kind = _nonempty_str(request["output_kind"], "output_kind")
    digest_algorithm = _nonempty_str(request["digest_algorithm"], "digest_algorithm")
    digest_scope = _nonempty_str(request["digest_scope"], "digest_scope")
    output_sha256 = _hex(request["output_sha256"], _HEX64, "output_sha256")
    producer = _nonempty_str(request.get("producer", f"code-sensei/{__version__}"), "producer")
    attestation = request.get("attestation")
    evidence_mode = request.get("evidence_mode", "fixture")
    if evidence_mode not in ("fixture", "actual"):
        _refuse("build_receipt_invalid", "evidence_mode must be 'fixture' or 'actual'.", exit_code=2)

    # Idempotency check before touching Git or writing blobs; re-checked atomically
    # inside the commit transaction. `created_at` is excluded so retries that omit
    # timestamps recover the original persisted receipt and its original timestamp.
    request_digest = digest({k: v for k, v in request.items() if k != "created_at"})
    op_setting_key = _SETTING_OP_PREFIX + operation_id
    existing = store.setting(op_setting_key)
    if existing is not None:
        if existing.get("request_digest") != request_digest:
            _refuse("build_operation_conflict", f"operation_id {operation_id!r} already bound to different inputs.")
        saved = loads(store.get_blob(existing["receipt_blob_sha256"]))
        saved_att = loads(store.get_blob(existing["attestation_blob_sha256"])) if existing.get("attestation_blob_sha256") else None
        return {
            "receipt": saved,
            "attestation": saved_att,
            "evidence_mode": existing.get("evidence_mode", "fixture"),
            "receipt_sha256": existing["receipt_blob_sha256"],
            "replayed": True,
        }

    resolved_repo, tree_sha, diff_sha256 = _verify_git_source(repository, base_commit, commit)
    created_at = _nonempty_str(request.get("created_at", _now_iso()), "created_at")
    receipt_id = _receipt_id(
        operation_id=operation_id,
        stage=stage,
        scope=scope,
        commit=commit,
        tree=tree_sha,
        output_sha256=output_sha256,
    )
    bound_fields = {
        "operation_id": operation_id,
        "stage": stage,
        "scope": scope,
        "base_commit": base_commit,
        "commit": commit,
        "tree": tree_sha,
        "diff_sha256": diff_sha256,
        "recipe_sha256": recipe_sha256,
        "materials_sha256": materials_sha256,
        "builder_id": builder_id,
        "builder_profile": builder_profile,
        "platform": platform,
        "output_kind": output_kind,
        "digest_algorithm": digest_algorithm,
        "digest_scope": digest_scope,
        "output_sha256": output_sha256,
    }
    authenticated = False
    att_blob_sha: str | None = None
    att_ref = f"code-state://attestation/missing/{receipt_id}"
    if attestation is not None:
        att_ok, att_reasons = _attestation_matches(attestation, bound_fields)
        if not att_ok:
            _refuse("build_attestation_mismatch", f"Builder attestation failed verification: {', '.join(att_reasons)}.")
        att_blob = store.put_blob(canonical_bytes(attestation), media_type="application/json")
        att_blob_sha = att_blob["sha256"]
        att_ref = f"code-state://attestation/{att_blob_sha}"
        authenticated = True

    receipt: dict[str, Any] = {
        "schema": RECEIPT_SCHEMA,
        "producer": producer,
        "operation_id": operation_id,
        "receipt_id": receipt_id,
        "plan_sha256": plan_sha256,
        "revision": revision,
        "scope": scope,
        "stage": stage,
        "repository": resolved_repo,
        "base_commit": base_commit,
        "commit": commit,
        "tree": tree_sha,
        "diff_sha256": diff_sha256,
        "recipe_sha256": recipe_sha256,
        "materials_sha256": materials_sha256,
        "builder_id": builder_id,
        "builder_profile": builder_profile,
        "platform": platform,
        "output_kind": output_kind,
        "digest_algorithm": digest_algorithm,
        "digest_scope": digest_scope,
        "output_sha256": output_sha256,
        "authenticated": authenticated,
        "attestation_ref": att_ref,
        "created_at": created_at,
    }
    validate_build_receipt(receipt)
    rcpt_blob = store.put_blob(canonical_bytes(receipt), media_type="application/json")
    index_record = {
        "operation_id": operation_id,
        "receipt_id": receipt_id,
        "request_digest": request_digest,
        "receipt_blob_sha256": rcpt_blob["sha256"],
        "attestation_blob_sha256": att_blob_sha,
        "evidence_mode": evidence_mode,
    }
    with store.transaction() as db:
        prior = db.execute("SELECT document FROM settings WHERE name=?", (op_setting_key,)).fetchone()
        if prior is not None:
            prior_doc = loads(prior[0])
            if prior_doc.get("request_digest") != request_digest:
                _refuse("build_operation_conflict", f"operation_id {operation_id!r} already bound to different inputs.")
            saved = loads(store.get_blob(prior_doc["receipt_blob_sha256"]))
            saved_att = loads(store.get_blob(prior_doc["attestation_blob_sha256"])) if prior_doc.get("attestation_blob_sha256") else None
            return {
                "receipt": saved,
                "attestation": saved_att,
                "evidence_mode": prior_doc.get("evidence_mode", "fixture"),
                "receipt_sha256": prior_doc["receipt_blob_sha256"],
                "replayed": True,
            }
        db.execute("INSERT INTO settings VALUES (?,?)", (op_setting_key, canonical_bytes(index_record).decode()))
        db.execute("INSERT INTO settings VALUES (?,?)", (_SETTING_ID_PREFIX + receipt_id, canonical_bytes(index_record).decode()))
    return {
        "receipt": receipt,
        "attestation": attestation,
        "evidence_mode": evidence_mode,
        "receipt_sha256": rcpt_blob["sha256"],
        "replayed": False,
    }


def read_build_receipt(store: Any, *, operation_id: str | None = None, receipt_id: str | None = None) -> dict[str, Any]:
    """Recover a previously recorded build receipt and attestation without rebuilding."""
    if bool(operation_id) == bool(receipt_id):
        _refuse("build_receipt_invalid", "Specify exactly one of operation_id or receipt_id.", exit_code=2)
    key = (_SETTING_OP_PREFIX + operation_id) if operation_id else (_SETTING_ID_PREFIX + str(receipt_id))
    record = store.setting(key)
    if record is None:
        _refuse("build_receipt_not_found", f"No retained build receipt found for {operation_id or receipt_id!r}.")
    receipt = loads(store.get_blob(record["receipt_blob_sha256"]))
    validate_build_receipt(receipt)
    att = loads(store.get_blob(record["attestation_blob_sha256"])) if record.get("attestation_blob_sha256") else None
    return {
        "receipt": receipt,
        "attestation": att,
        "evidence_mode": record.get("evidence_mode", "fixture"),
        "receipt_sha256": record["receipt_blob_sha256"],
        "replayed": True,
    }


def verify_build_receipt(
    receipt: dict[str, Any],
    observation: dict[str, Any],
    *,
    expected: dict[str, Any] | None = None,
    attestation: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Verify a build receipt against QA's observed artifact without State or private imports."""
    validated = validate_build_receipt(receipt)
    if type(observation) is not dict:
        _refuse("build_receipt_invalid", "observation must be a JSON object.", exit_code=2)
    if expected is not None and type(expected) is not dict:
        _refuse("build_receipt_invalid", "expected must be a JSON object.", exit_code=2)
    if expected is not None:
        unknown_expected = sorted(set(expected) - set(_EXPECTED_FIELDS))
        if unknown_expected:
            _refuse("build_receipt_invalid", f"Unknown expected field(s): {unknown_expected}.", exit_code=2)

    reasons: list[str] = []
    obs_sha = observation.get("observed_artifact_sha256")
    obs_kind = observation.get("output_kind")
    obs_alg = observation.get("digest_algorithm")
    obs_scope = observation.get("digest_scope")
    if obs_sha is not None and (type(obs_sha) is not str or not _HEX64.fullmatch(obs_sha)):
        _refuse("build_receipt_invalid", "observation.observed_artifact_sha256 must be a 64-hex SHA-256 or null.", exit_code=2)

    comparable = (
        obs_sha is not None
        and obs_kind == validated["output_kind"]
        and obs_alg == validated["digest_algorithm"]
        and obs_scope == validated["digest_scope"]
    )
    if not comparable:
        artifact_match: bool | None = None
        if obs_sha is None:
            reasons.append("observed_artifact_missing")
        else:
            if obs_kind != validated["output_kind"]:
                reasons.append("output_kind_uncomparable")
            if obs_alg != validated["digest_algorithm"]:
                reasons.append("digest_algorithm_uncomparable")
            if obs_scope != validated["digest_scope"]:
                reasons.append("digest_scope_uncomparable")
    else:
        artifact_match = obs_sha == validated["output_sha256"]
        if not artifact_match:
            reasons.append("artifact_digest_mismatch")

    mismatch = artifact_match is False
    if expected:
        for field in _EXPECTED_FIELDS:
            if field in expected and expected[field] != validated[field]:
                mismatch = True
                reasons.append(f"expected_mismatch:{field}")

    att_verified = False
    if attestation is not None:
        att_ok, att_reasons = _attestation_matches(attestation, validated)
        if not att_ok:
            mismatch = True
            reasons.extend(att_reasons)
        else:
            expected_ref = f"code-state://attestation/{_sha256_bytes(canonical_bytes(attestation))}"
            if validated["attestation_ref"] != expected_ref:
                mismatch = True
                reasons.append("attestation_ref_mismatch")
            else:
                att_verified = True

    if mismatch:
        lineage_status = "mismatch"
    elif artifact_match is None:
        lineage_status = "unverified"
    elif validated["authenticated"] is not True:
        reasons.append("receipt_unauthenticated")
        lineage_status = "unverified"
    elif not att_verified:
        reasons.append("attestation_not_provided")
        lineage_status = "unverified"
    else:
        lineage_status = "verified"

    result = {
        "schema": VERIFICATION_SCHEMA,
        "receipt_id": validated["receipt_id"],
        "operation_id": validated["operation_id"],
        "stage": validated["stage"],
        "scope": validated["scope"],
        "commit": validated["commit"],
        "tree": validated["tree"],
        "output_sha256": validated["output_sha256"],
        "observed_artifact_sha256": obs_sha,
        "artifact_match": artifact_match,
        "lineage_status": lineage_status,
        "source_qualified": lineage_status == "verified",
        "reasons": reasons,
    }
    Draft202012Validator(_load_schema("build-verification")).validate(result)
    return result

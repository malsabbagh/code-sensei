"""Qualified offline import for ReviewSensei #772 envelopes and 0.9.5 receipts.

Zero inference, zero subprocess calls, zero review reruns. Validates artifact
identity, inventory capability, canonical physical diff inventory, raw byte
digests, exact candidate/policy/route binding, coverage completeness, finding
dispositions, obligations, effect certainty, and recovery state.
"""
from __future__ import annotations

import functools
import hashlib
import json
import re
from importlib import resources
from typing import Any

from jsonschema import Draft202012Validator
from referencing import Registry, Resource

from ..errors import CodeSenseiError
from ..paths import safe_relative
from ..validation import MAX_DOCUMENT_BYTES, canonical_bytes, digest, loads
from .review_install import PAYLOAD_SHA256, RELEASE, WHEEL_SHA256
from .reviewsensei import (
    PROVIDERS as REVIEW_PROVIDERS,
    _covers_physical_diff,
    _result_provider_matches,
    validate_review_documents,
)

REQUEST_ENVELOPE_SCHEMA = "sensei.review.request/1.0"
RESULT_ENVELOPE_SCHEMA = "sensei.review/1.0"
IMPORT_RECEIPT_SCHEMA = "code-sensei.review-envelope-import/1"
INVENTORY_CAPABILITY = "diff_inventory_v1"
_RESOLVED_FINDING_STATUSES = frozenset({"resolved", "overridden", "disproven"})
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_HEX40 = re.compile(r"^[0-9a-f]{40}$")
_IMPORT_KEY = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
_IMPORT_SETTING_PREFIX = "review-envelope-import-v1:"


def _refuse(code: str, message: str, *, exit_code: int = 3, effect_outcome: str = "not_sent") -> None:
    raise CodeSenseiError(code, message, exit_code=exit_code, effect_outcome=effect_outcome)


def _sha256_bytes(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _canonical_sha256(value: Any) -> str:
    raw = json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")
    return _sha256_bytes(raw)


@functools.lru_cache(maxsize=1)
def load_review_envelope_schemas() -> tuple[dict[str, dict[str, Any]], Registry]:
    """Load the closed Draft 2020-12 schemas embedded under resources/schemas/v2.13."""
    base = resources.files("code_sensei.resources").joinpath("schemas", "v2.13")
    loaded: dict[str, dict[str, Any]] = {}
    for key, filename in (
        ("diff-inventory", "diff-inventory.schema.json"),
        ("review-result", "review-result.schema.json"),
        ("run-outcome", "run-outcome.schema.json"),
        ("review-transaction", "review-transaction.schema.json"),
        ("review-verdict", "review-verdict.schema.json"),
        ("publication-selection", "publication-selection.schema.json"),
        ("coverage-manifest", "coverage-manifest.schema.json"),
        ("sensei-review-request", "sensei-review-request-1.0.schema.json"),
        ("sensei-review", "sensei-review-1.0.schema.json"),
    ):
        loaded[key] = json.loads(base.joinpath(filename).read_text(encoding="utf-8"))
    registry = Registry().with_resources(
        (doc["$id"], Resource.from_contents(doc)) for doc in loaded.values()
    )
    return loaded, registry


def verify_review_artifact_and_capability(
    capabilities: dict[str, Any],
    *,
    expected_version: str = RELEASE,
    expected_wheel_sha256: str = WHEEL_SHA256,
    expected_payload_sha256: str = PAYLOAD_SHA256,
    require_archive_identity: bool = True,
) -> dict[str, Any]:
    """Pre-check pinned ReviewSensei version, wheel/payload identity, and inventory capability.

    Refuses same-version wrong wheels and artifacts lacking diff_inventory_v1
    before reserving work or importing evidence (zero review calls).
    """
    if type(capabilities) is not dict:
        _refuse("review_inventory_unavailable", "Capabilities payload must be a JSON object.")
    version = capabilities.get("version")
    if type(version) is not str or version != expected_version:
        _refuse(
            "review_release_unsupported",
            "Installed ReviewSensei version does not match the pinned qualified release.",
        )
    items = capabilities.get("capabilities")
    if (
        type(items) is not list
        or any(type(item) is not str or not item.strip() for item in items)
        or INVENTORY_CAPABILITY not in items
    ):
        _refuse(
            "review_inventory_unavailable",
            "Installed ReviewSensei artifact lacks required diff_inventory_v1 capability.",
        )
    wheel = capabilities.get("wheel_sha256")
    payload = capabilities.get("payload_sha256")
    if require_archive_identity:
        if type(wheel) is not str or not _HEX64.fullmatch(wheel) or wheel != expected_wheel_sha256:
            _refuse(
                "review_artifact_mismatch",
                "Installed ReviewSensei wheel digest does not match the pinned qualified archive.",
            )
    elif wheel is not None:
        if type(wheel) is not str or not _HEX64.fullmatch(wheel) or wheel != expected_wheel_sha256:
            _refuse(
                "review_artifact_mismatch",
                "Installed ReviewSensei wheel digest does not match the pinned qualified archive.",
            )
    if payload is not None:
        if type(payload) is not str or not _HEX64.fullmatch(payload) or payload != expected_payload_sha256:
            _refuse(
                "review_artifact_mismatch",
                "Installed ReviewSensei payload digest does not match the pinned qualified archive.",
            )
    return {
        "ok": True,
        "version": version,
        "capability": INVENTORY_CAPABILITY,
        "wheel_sha256": wheel,
        "payload_sha256": payload,
    }


def validate_canonical_diff_inventory(
    diff_bytes: bytes,
    inventory: dict[str, Any],
    *,
    schemas: dict[str, dict[str, Any]] | None = None,
) -> None:
    """Validate a canonical diff inventory against raw UTF-8 diff bytes.

    Covers additions, modifications, whole-file text deletion, U+2028 in source,
    spaces, and Unicode filenames via physical Git diff header matching.
    """
    if type(diff_bytes) is not bytes or not diff_bytes:
        _refuse("review_inventory_invalid", "Raw diff bytes are required for inventory validation.")
    if schemas is None:
        schemas, _ = load_review_envelope_schemas()
    schema = schemas["diff-inventory"]
    if type(inventory) is not dict or not Draft202012Validator(schema).is_valid(inventory):
        _refuse("review_inventory_invalid", "The diff inventory failed its closed Draft 2020-12 schema.")
    paths = inventory["paths"]
    hunks = inventory["hunks"]
    path_set = set(paths)
    for path in paths:
        safe_relative(path)
    if inventory["diff_sha256"] != _sha256_bytes(diff_bytes):
        _refuse("review_inventory_invalid", "The inventory diff_sha256 differs from the retained raw diff.")
    for expected_index, hunk in enumerate(hunks, start=1):
        if type(hunk["index"]) is not int or hunk["index"] != expected_index or hunk["path"] not in path_set:
            _refuse("review_inventory_invalid", "Inventory hunks must be contiguous 1-based entries on known paths.")
    if not _covers_physical_diff(diff_bytes, paths, hunks):
        _refuse("review_inventory_invalid", "The inventory differs from the retained original text diff.")


def _effect_settled(effect_certainty: str, publication_status: str) -> bool:
    return (
        (publication_status == "not_requested" and effect_certainty == "none")
        or (publication_status in {"unpublished", "published"} and effect_certainty == "confirmed")
    )


def _check_expected_candidate(candidate: dict[str, Any], expected_candidate: dict[str, Any]) -> None:
    if type(expected_candidate) is not dict:
        _refuse("review_subject_mismatch", "Expected candidate binding must be an object.")
    # Accept either a sensei.review candidate object or a sensei.candidate/1.0 manifest.
    if expected_candidate.get("schema") == "sensei.candidate/1.0":
        expected = {
            "base_sha": expected_candidate.get("base_commit"),
            "merge_base_sha": expected_candidate.get("base_commit"),
            "head_sha": expected_candidate.get("commit"),
            "diff_sha256": expected_candidate.get("diff_sha256"),
        }
    else:
        expected = {
            "base_sha": expected_candidate.get("base_sha"),
            "merge_base_sha": expected_candidate.get("merge_base_sha"),
            "head_sha": expected_candidate.get("head_sha"),
            "diff_sha256": expected_candidate.get("diff_sha256"),
        }
    if any(type(v) is not str for v in expected.values()) or candidate != expected:
        _refuse("review_subject_mismatch", "The review envelope candidate does not match the frozen candidate.")


def _check_expected_route(route: dict[str, Any], expected_route: dict[str, Any]) -> None:
    if type(expected_route) is not dict:
        _refuse("review_provider_mismatch", "Expected route binding must be an object.")
    for key in ("provider", "model", "stage", "mode"):
        if key in expected_route and route.get(key) != expected_route[key]:
            _refuse("review_provider_mismatch", "The review route does not match the approved profile.")


def import_review_envelope(
    *,
    request_envelope: dict[str, Any],
    result_envelope: dict[str, Any],
    raw_diff: bytes,
    result_bytes: bytes,
    outcome_bytes: bytes,
    wheel_sha256: str,
    capabilities: dict[str, Any] | None = None,
    expected_candidate: dict[str, Any] | None = None,
    expected_policy_sha256: str | None = None,
    expected_route: dict[str, Any] | None = None,
    expected_wheel_sha256: str = WHEEL_SHA256,
    expected_payload_sha256: str = PAYLOAD_SHA256,
    allow_legacy_fixture: bool = False,
    review_schemas: dict[str, dict[str, Any]] | None = None,
    require_accepted: bool = True,
) -> dict[str, Any]:
    """Validate and project a #772 sensei.review/1.0 envelope with zero review reruns."""
    if type(wheel_sha256) is not str or not _HEX64.fullmatch(wheel_sha256) or wheel_sha256 != expected_wheel_sha256:
        _refuse(
            "review_artifact_mismatch",
            "The review receipt wheel digest does not match the pinned qualified 0.9.5 wheel.",
        )
    if capabilities is not None:
        verify_review_artifact_and_capability(
            capabilities,
            expected_version=RELEASE,
            expected_wheel_sha256=expected_wheel_sha256,
            expected_payload_sha256=expected_payload_sha256,
            require_archive_identity=True,
        )
    if type(raw_diff) is not bytes or type(result_bytes) is not bytes or type(outcome_bytes) is not bytes:
        _refuse("review_evidence_invalid", "Raw diff, result, and outcome bytes are required.")

    schemas, registry = load_review_envelope_schemas()
    req_validator = Draft202012Validator(schemas["sensei-review-request"], registry=registry)
    res_validator = Draft202012Validator(schemas["sensei-review"], registry=registry)
    if type(request_envelope) is not dict or next(req_validator.iter_errors(request_envelope), None) is not None:
        _refuse("review_schema_invalid", "sensei.review.request/1.0 failed closed schema validation.")
    if type(result_envelope) is not dict or next(res_validator.iter_errors(result_envelope), None) is not None:
        _refuse("review_schema_invalid", "sensei.review/1.0 failed closed schema validation.")

    candidate = request_envelope["candidate"]
    inventory = request_envelope["inventory"]
    route = request_envelope["qualified_route"]
    if route["provider"] not in REVIEW_PROVIDERS:
        _refuse("review_provider_mismatch", "The review provider is not a supported ReviewSensei producer.")
    if not allow_legacy_fixture and (route["mode"] == "fixture" or route["provider"] == "fixture"):
        _refuse("fixture_in_production", "Fixture review cannot satisfy a non-fixture qualified import.")

    validate_canonical_diff_inventory(raw_diff, inventory, schemas=schemas)
    if inventory["diff_sha256"] != candidate["diff_sha256"]:
        _refuse("review_subject_mismatch", "Request inventory diff_sha256 does not match candidate.")

    req_sha = _canonical_sha256(request_envelope)
    inv_sha = _canonical_sha256(inventory)
    if result_envelope["request_sha256"] != req_sha:
        _refuse("review_request_mismatch", "Result request_sha256 does not match the request envelope.")
    if result_envelope["candidate"] != candidate:
        _refuse("review_subject_mismatch", "Result candidate does not match the request envelope.")
    if result_envelope["policy_sha256"] != request_envelope["policy_sha256"]:
        _refuse("review_policy_mismatch", "Result policy_sha256 does not match the request envelope.")
    if result_envelope["inventory_sha256"] != inv_sha:
        _refuse("review_inventory_invalid", "Result inventory_sha256 does not match the request inventory.")

    if expected_candidate is not None:
        _check_expected_candidate(candidate, expected_candidate)
    if expected_policy_sha256 is not None:
        if type(expected_policy_sha256) is not str or request_envelope["policy_sha256"] != expected_policy_sha256:
            _refuse("review_policy_mismatch", "The review policy digest differs from the approved policy.")
    if expected_route is not None:
        _check_expected_route(route, expected_route)

    actual_result_sha = _sha256_bytes(result_bytes)
    actual_outcome_sha = _sha256_bytes(outcome_bytes)
    if result_envelope["result_sha256"] != actual_result_sha:
        _refuse("review_evidence_mismatch", "result_bytes SHA-256 differs from result envelope.")
    if result_envelope["outcome_sha256"] != actual_outcome_sha:
        _refuse("review_evidence_mismatch", "outcome_bytes SHA-256 differs from result envelope.")

    result_doc = loads(result_bytes)
    outcome_doc = loads(outcome_bytes)
    if type(result_doc) is not dict or type(outcome_doc) is not dict:
        _refuse("review_schema_invalid", "Native result and outcome documents must be JSON objects.")
    if (
        outcome_doc.get("base_sha") != candidate["base_sha"]
        or outcome_doc.get("head_sha") != candidate["head_sha"]
    ):
        _refuse("review_subject_mismatch", "Native outcome commit subject differs from the candidate.")
    if not _result_provider_matches(result_doc.get("provider"), route["provider"]) or result_doc.get("model") != route["model"]:
        _refuse("review_provider_mismatch", "Native result provider or model differs from the request route.")
    if result_doc.get("review_status") != "complete" or result_doc.get("coverage_only_partial", False):
        _refuse("review_not_complete", "Native review status is not complete.")
    if outcome_doc.get("status") != "reviewed" or outcome_doc.get("diagnostic") is not None:
        _refuse("review_not_complete", "Native review outcome is not a clean reviewed result.")
    if result_doc.get("coverage_mode", "full") != "full":
        _refuse("review_not_complete", "Native review did not assess the full original diff.")
    if not outcome_doc.get("stage_summary") or any(v != "complete" for v in outcome_doc["stage_summary"].values()):
        _refuse("review_not_complete", "Every required review stage must be complete.")

    native_schemas = review_schemas if review_schemas is not None else {
        name: schemas[name]
        for name in (
            "diff-inventory",
            "review-result",
            "run-outcome",
            "review-transaction",
            "review-verdict",
            "publication-selection",
            "coverage-manifest",
        )
    }
    qualification = "synthetic" if route["mode"] == "fixture" else "production"
    # Always enforce full native 0.9.5 Draft 2020-12 result/outcome/coverage/verdict schemas.
    validate_review_documents(
        result_doc,
        outcome_doc,
        schemas=native_schemas,
        diff=raw_diff,
        inventory=inventory,
        subject={
            "base_commit": candidate["base_sha"],
            "candidate_commit": candidate["head_sha"],
            "diff_sha256": candidate["diff_sha256"],
        },
        exit_code=result_envelope["exit_code"],
        qualification=qualification,
        expected_provider=route["provider"],
    )

    # Check exact ordered path coverage and hunk count in the thin envelope.
    expected_paths = inventory["paths"]
    expected_hunks = len(inventory["hunks"])
    covered_paths = result_envelope["covered_paths"]
    covered_hunks = result_envelope["covered_hunks"]
    actual_complete = (
        covered_paths == expected_paths
        and covered_hunks == expected_hunks
    )
    if set(covered_paths) != set(expected_paths) and result_envelope["coverage_complete"] is True:
        _refuse("review_coverage_incomplete", "coverage_complete contradicts covered_paths.")
    if result_envelope["coverage_complete"] is not actual_complete:
        _refuse("review_coverage_incomplete", "coverage_complete does not match exact ordered paths and hunks.")

    findings = result_envelope["findings"]
    unresolved_blocking = sum(
        1
        for item in findings
        if item["blocking"] is True and item["status"] not in _RESOLVED_FINDING_STATUSES
    )
    if result_envelope["verification"]["unresolved_blocking"] != unresolved_blocking:
        _refuse("review_required_fixes", "verification.unresolved_blocking contradicts findings.")

    effect_certainty = result_envelope["effect_certainty"]
    publication_status = result_envelope["publication_status"]
    recovery_state = result_envelope["recovery_state"]
    if effect_certainty == "none" and publication_status == "published":
        _refuse("review_evidence_mismatch", "publication_status contradicts effect_certainty.")
    if effect_certainty == "confirmed" and publication_status == "not_requested":
        _refuse(
            "review_evidence_mismatch",
            "effect_certainty 'confirmed' contradicts publication_status 'not_requested'.",
        )

    obligations = list(result_envelope["obligations"])
    ver_status = result_envelope["verification"]["status"]
    verdict = result_envelope["verdict"]
    exit_code = result_envelope["exit_code"]

    if require_accepted:
        if recovery_state != "none":
            _refuse("review_not_complete", "Review recovery state is not settled (resumable, paused, or held).")
        if effect_certainty == "unknown":
            _refuse("review_effect_unconfirmed", "Unknown effect certainty cannot satisfy mandatory review.")
        if publication_status == "unknown":
            _refuse("review_effect_unconfirmed", "Unknown publication status cannot satisfy mandatory review.")
        if not _effect_settled(effect_certainty, publication_status):
            _refuse(
                "review_effect_unconfirmed",
                "Mandatory review import requires settled effect certainty matching publication_status.",
            )
        if not actual_complete:
            _refuse("review_coverage_incomplete", "Review did not cover every ordered path and hunk.")
        if exit_code != 0:
            code = "review_cancelled" if exit_code == 130 else "review_not_complete"
            _refuse(code, "Review exit code is non-zero.")
        if unresolved_blocking > 0 or verdict == "changes_requested":
            _refuse("review_required_fixes", "Independent review has unresolved blocking findings.")
        if ver_status != "verified" or verdict != "approved":
            _refuse("review_not_complete", "Only a verified, approved review can satisfy mandatory review.")
        if obligations:
            _refuse("review_not_complete", "Review retains outstanding obligations and cannot pass.")
        if "review_verdict" in result_doc:
            native_verdict = result_doc["review_verdict"]
            if (
                native_verdict.get("unselected_blocking_defect")
                or native_verdict.get("unselected_human_decision")
            ):
                _refuse("review_required_fixes", "Native review verdict retains unselected blockers or decisions.")

    receipt: dict[str, Any] = {
        "schema": IMPORT_RECEIPT_SCHEMA,
        "accepted": (
            recovery_state == "none"
            and _effect_settled(effect_certainty, publication_status)
            and actual_complete
            and exit_code == 0
            and unresolved_blocking == 0
            and ver_status == "verified"
            and verdict == "approved"
            and not obligations
        ),
        "request_sha256": req_sha,
        "result_envelope_sha256": _canonical_sha256(result_envelope),
        "inventory_sha256": inv_sha,
        "result_sha256": actual_result_sha,
        "outcome_sha256": actual_outcome_sha,
        "diff_sha256": inventory["diff_sha256"],
        "candidate": dict(candidate),
        "policy_sha256": result_envelope["policy_sha256"],
        "qualified_route": dict(route),
        "wheel_sha256": wheel_sha256,
        "exit_code": exit_code,
        "coverage_complete": actual_complete,
        "covered_paths": list(covered_paths),
        "covered_hunks": covered_hunks,
        "findings": [dict(f) for f in findings],
        "verification": dict(result_envelope["verification"]),
        "verdict": verdict,
        "obligations": obligations,
        "publication_status": publication_status,
        "effect_certainty": effect_certainty,
        "recovery_state": recovery_state,
        "zero_inference": True,
        "reviews_started": 0,
    }
    receipt["review_import_sha256"] = digest(receipt)
    return receipt


_ORIGINAL_KEYS = {"request_envelope", "result_envelope", "result", "outcome", "diff"}


def _originals_match(originals, receipt):
    return (set(originals) == _ORIGINAL_KEYS and all(type(raw) is bytes for raw in originals.values())
            and len(originals["diff"]) <= 8 * MAX_DOCUMENT_BYTES
            and all(_sha256_bytes(originals[k]) == receipt[k + "_sha256"] for k in ("diff", "result", "outcome"))
            and _canonical_sha256(loads(originals["request_envelope"])) == receipt["request_sha256"]
            and _canonical_sha256(loads(originals["result_envelope"])) == receipt["result_envelope_sha256"])


def _retained_originals(store, refs, receipt):
    if type(refs) is not dict or set(refs) != _ORIGINAL_KEYS:
        _refuse("review_evidence_missing", "No complete original capture is available; do not reconstruct it.")
    try:
        # get_blob checks each content address and recorded size while reading.
        raw = {k: store.get_blob(refs[k]) for k in refs}
        if _originals_match(raw, receipt):
            return raw
    except (CodeSenseiError, OSError, TypeError):
        pass
    _refuse("review_evidence_missing", "An immutable original in this review import is unavailable or inconsistent.")


def persist_and_replay_review_import(store, *, import_key: str, receipt: dict[str, Any], originals: dict[str, bytes] | None = None) -> dict[str, Any]:
    """Persist an imported envelope idempotently in State; refuse conflicting keys."""
    if type(import_key) is not str or not _IMPORT_KEY.fullmatch(import_key):
        _refuse("invalid_request", "Supply a valid bounded import_key.")
    if type(receipt) is not dict or receipt.get("schema") != IMPORT_RECEIPT_SCHEMA:
        _refuse("review_evidence_invalid", "Supply a verified review envelope import receipt.")
    expected_digest = digest({k: v for k, v in receipt.items() if k != "review_import_sha256"})
    if receipt.get("review_import_sha256") != expected_digest:
        _refuse("review_evidence_invalid", "The review import receipt digest is invalid.")
    name = _IMPORT_SETTING_PREFIX + import_key
    receipt_bytes = canonical_bytes(receipt)
    ref = {"sha256": _sha256_bytes(receipt_bytes)}
    if originals is not None:
        if not _originals_match(originals, receipt):
            _refuse("review_evidence_mismatch", "Original bytes do not match the validated review.")
        ref["originals"] = {k: _sha256_bytes(raw) for k, raw in originals.items()}

    def replay(existing):
        stored = loads(store.get_blob(existing["sha256"]))
        if stored != receipt or ("originals" in ref and existing != ref):
            _refuse("review_import_conflict", "This key cannot record different or missing originals. Use a separate import key.",
                    exit_code=4, effect_outcome="uncertain")
        if "originals" in existing:
            _retained_originals(store, existing["originals"], stored)
        return stored

    existing = store.setting(name)
    if existing is not None:
        return replay(existing)
    # Commit one immutable pointer only after every referenced blob is durable.
    store.put_blob(receipt_bytes, media_type="application/json", redaction_version="private-v1")
    for k, raw in (originals or {}).items():
        store.put_blob(raw, media_type="text/x-diff" if k == "diff" else "application/json", redaction_version="private-v1")
    with store.transaction() as db:
        db.execute("INSERT OR IGNORE INTO settings VALUES(?,?)", (name, canonical_bytes(ref).decode()))
        row = db.execute("SELECT document FROM settings WHERE name=?", (name,)).fetchone()
        if row is None:
            _refuse("review_evidence_invalid", "Failed to persist review import receipt.", exit_code=4, effect_outcome="uncertain")
        return replay(loads(row[0]))


def _read_review_link(store, import_key: str) -> tuple[dict, dict]:
    """Load the validated receipt and its immutable link from one setting lookup."""
    if type(import_key) is not str or not _IMPORT_KEY.fullmatch(import_key):
        _refuse("invalid_request", "Supply a valid bounded import_key.")
    ref = store.setting(_IMPORT_SETTING_PREFIX + import_key)
    if ref is None:
        _refuse("review_import_unobserved", "No review import receipt is stored for this key.", exit_code=4)
    if type(ref) is not dict or type(ref.get("sha256")) is not str or not _HEX64.fullmatch(ref["sha256"]):
        _refuse("review_evidence_invalid", "The stored review import link is corrupted.", exit_code=4)
    stored = loads(store.get_blob(ref["sha256"]))
    if stored.get("review_import_sha256") != digest({k: v for k, v in stored.items() if k != "review_import_sha256"}):
        _refuse("review_evidence_invalid", "The stored review import receipt is corrupted.", exit_code=4)
    return stored, ref


def read_review_import(store, *, import_key: str) -> dict[str, Any]:
    """Read back a previously imported envelope receipt without rerunning Review."""
    receipt, _ = _read_review_link(store, import_key)
    return receipt


def read_review_originals(store, *, import_key: str) -> tuple[dict, dict[str, bytes]]:
    """Read the exact five inputs of a keyed import. Data validation does not authenticate an actor."""
    receipt, ref = _read_review_link(store, import_key)
    return receipt, _retained_originals(store, ref.get("originals"), receipt)

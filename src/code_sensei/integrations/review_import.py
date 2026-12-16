"""Offline, qualification-only consumer for Review's two v1 projections.

The caller supplies its pre-dispatch pins and separately captured observation.
Neither is inferred from the submitted bytes. This module has no state writer,
CLI, fallback review, authority issuer, or path to native Code acceptance.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
from importlib import resources
import json
import re

from jsonschema import Draft202012Validator
from referencing import Registry

from ..errors import CodeSenseiError
from ..validation import MAX_DOCUMENT_BYTES, canonical_bytes, loads
from .review_install import installed_review
from .reviewsensei import ReviewSenseiAdapter, validate_review_documents


@dataclass(frozen=True)
class ReviewAdmission:
    """Previously admitted request (including policy/budget) and native inventory."""
    admission_id: str
    operation_id: str
    invocation_id: str
    candidate_sha256: str
    request_sha256: str
    inventory_sha256: str
    snapshot_sha256: str | None


@dataclass(frozen=True)
class ReviewCapture:
    """Independent operation readback, never an attestation from the result itself."""
    operation_id: str
    invocation_id: str
    request_sha256: str
    review_sha256: str
    result_sha256: str | None
    outcome_sha256: str | None
    exit_code: int | None
    execution_effect: str
    publication: str


class ReviewImportHeld(CodeSenseiError):
    """Keep the captured disposition private and separate from the refusal."""

    def __init__(self, capture: ReviewCapture, receipt: dict, *, reason: str = "held"):
        super().__init__("review_import_" + reason, "The captured review requires reconciliation.",
                         effect_outcome="uncertain", exit_code=5)
        self.capture = capture
        self.recovery_state = receipt["recovery"]
        self.obligations = tuple(receipt["obligations"])


@dataclass(frozen=True)
class QualificationObservation:
    """A reproducible comparison, deliberately not a native ReviewReceipt."""
    candidate_sha256: str
    request_sha256: str
    review_sha256: str
    execution_effect: str
    publication: str
    purpose = "qualification"
    independently_accepted = False


_SCHEMAS = {
    "request": "a08bb743a190cc3a97d60ffdc72d7e963960b00e02371d6af621c946678dc8d4",
    "review": "8c14670d9b819220879444e0f7632ce804323ad23a61d3d5d9dc103c9d6ee424",
}
_FIXTURE = {"provider": "fixture", "resolved_provider": "fixture", "profile": "fixture",
            "model": "fixture-v1", "destination": "fixture"}


def _require(condition, reason):
    if not condition:
        # An invalid or lost capture never proves that the external operation
        # was not sent. Leave its original observations with the state owner.
        raise CodeSenseiError("review_import_" + reason, "The external review remains unqualified.",
                              effect_outcome="uncertain", exit_code=5)


def _raw(files, name, expected):
    raw = files.get(name)
    _require(type(raw) is bytes and 0 < len(raw) <= MAX_DOCUMENT_BYTES
             and hashlib.sha256(raw).hexdigest() == expected, "bytes")
    return raw


def _projection(value):
    # Only coverage and verdict are compact ASCII subobject projections.
    # Do not normalize any original document before checking its digest.
    return hashlib.sha256(json.dumps(value, ensure_ascii=True, sort_keys=True,
                                     separators=(",", ":"), allow_nan=False).encode()).hexdigest()


def _check_snapshot(snapshot, diff, paths):
    """Check Git post-images after the standalone inventory check matched file order."""
    records = diff.split(b"\ndiff --git ", len(paths))
    _require(len(records) == len(paths), "snapshot")
    expected = set()
    for path, record in zip(paths, records, strict=True):
        header = record.partition(b"\n@@ ")[0]
        if header.endswith(b"\n+++ /dev/null"):
            continue
        expected.add(path)
        text = snapshot.get(path)
        _require(type(text) is str and "\0" not in text, "snapshot")
        # An abbreviated Git ID only checks consistency. The independent
        # preflight SHA-256 pins the complete snapshot, inventory and patch.
        body = text.encode("utf-8")
        blob = b"blob %d\0" % len(body) + body
        oid = hashlib.sha1(blob, usedforsecurity=False).hexdigest().encode("ascii")
        indexes = re.findall(rb"^index [0-9a-f]{4,40}\.\.([0-9a-f]{4,40})(?: 100(?:644|755))?$",
                             header, re.MULTILINE)
        _require(len(indexes) == 1 and oid.startswith(indexes[0]), "snapshot")
    _require(snapshot.keys() == expected, "snapshot")


def _printable(value):
    if type(value) is str:
        return value.isprintable() and bool(value.strip()) and len(value.encode()) <= 4096
    if type(value) is list:
        return all(_printable(x) for x in value)
    if type(value) is dict:
        return all(_printable(x) for x in value.values())
    return True


def _wire(files, name, expected):
    schema = resources.files("code_sensei.resources").joinpath(
        "qualification", "v1", "review-protocol", name + ".schema.json").read_bytes()
    _require(hashlib.sha256(schema).hexdigest() == _SCHEMAS[name], "schema")
    data = loads(_raw(files, name + ".json", expected))
    _require(_printable(data) and Draft202012Validator(loads(schema), registry=Registry()).is_valid(data), "schema")
    return data


def inspect_qualification(files: dict[str, bytes], *, admission: ReviewAdmission, capture: ReviewCapture,
                          reviewer: ReviewSenseiAdapter) -> QualificationObservation:
    """Check independently pinned fixture bytes without invoking a provider or CLI.

    This narrow route refuses every unsupported disposition. Only the expected
    dispatch and capture records are inputs to trust; JSON is never authority.
    """
    try:
        return _inspect(files, admission, capture, reviewer)
    except CodeSenseiError as exc:
        if exc.code.startswith("review_import_"):
            raise
        # Parsing, wheel and standalone validation errors describe a local
        # refusal, not the effect of Manager's prior attempt.
        raise CodeSenseiError("review_import_invalid", "The external evidence could not be qualified.",
                              exit_code=5, effect_outcome="uncertain") from None
    except OSError:
        raise CodeSenseiError("review_import_unavailable", "The installed contract was unavailable.",
                              exit_code=5, effect_outcome="uncertain") from None


def _inspect(files, admission, capture, reviewer):
    _require(type(admission) is ReviewAdmission and type(capture) is ReviewCapture
             and type(reviewer) is ReviewSenseiAdapter and type(files) is dict, "missing")
    installation = installed_review(reviewer.executable, reviewer.python_executable, reviewer.executable_sha256)
    request = _wire(files, "request", admission.request_sha256)
    receipt = _wire(files, "review", capture.review_sha256)
    _require(request["purpose"] == "qualification" and request["route"] == _FIXTURE
             and reviewer.expected_provider == "fixture" and request["producer"]["wheel_sha256"] == installation.wheel_sha256,
             "route")
    _require(len({request["admission_id"], request["operation_id"], request["invocation_id"]}) == 3
             and request["admission_id"] == admission.admission_id
             and request["operation_id"] == admission.operation_id == capture.operation_id
             and request["invocation_id"] == admission.invocation_id == capture.invocation_id == receipt["invocation_id"]
             and admission.request_sha256 == capture.request_sha256 == receipt["request_sha256"]
             and receipt["result_sha256"] == capture.result_sha256
             and receipt["outcome_sha256"] == capture.outcome_sha256
             and (capture.exit_code is None or type(capture.exit_code) is int)
             and receipt["exit_code"] == capture.exit_code
             and receipt["execution_effect"] == capture.execution_effect
             and receipt["publication"] == capture.publication, "binding")
    if (capture.exit_code != 0 or capture.execution_effect != "confirmed" or capture.publication != "not_requested"
            or receipt["recovery"] != "none" or receipt["obligations"] or receipt["findings"]):
        raise ReviewImportHeld(capture, receipt)

    expected = {"request.json", "review.json", "candidate.json", "candidate.patch", "inventory.json",
                "config.yml", "context.json", "result.json", "outcome.json"}
    # The admitting caller owns the preflight inventory and validated
    # candidate snapshot. Never authorize replacements using projection
    # hashes alone, or rebuild either by re-running Review.
    _require(request["snapshot_sha256"] == admission.snapshot_sha256, "snapshot")
    if admission.snapshot_sha256 is not None:
        expected.add("snapshot.json")
    _require(files.keys() == expected, "bytes")
    _raw(files, "config.yml", request["config_sha256"])
    # No supplemental context has been qualified on this route.
    _require(_raw(files, "context.json", request["context_sha256"]) == b"[]", "context")
    candidate = loads(_raw(files, "candidate.json", admission.candidate_sha256))
    inventory = loads(_raw(files, "inventory.json", admission.inventory_sha256))
    _require(request["candidate_sha256"] == admission.candidate_sha256
             and canonical_bytes(candidate) == canonical_bytes(request["candidate"])
             and request["inventory_sha256"] == admission.inventory_sha256
             and canonical_bytes(inventory) == canonical_bytes(request["inventory"])
             and request["base_sha"] == request["merge_base_sha"] == candidate["base_commit"]
             and candidate["commit"] != candidate["base_commit"]
             and "0" * 40 not in (candidate["commit"], candidate["base_commit"], candidate["tree"])
             and (request["repository"] is None) == (request["pull_request_number"] is None)
             and (request["repository"] is None or request["repository"].split("/")[-1] not in {".", ".."}),
             "subject")
    diff = _raw(files, "candidate.patch", candidate["diff_sha256"])
    result = loads(_raw(files, "result.json", capture.result_sha256))
    outcome = loads(_raw(files, "outcome.json", capture.outcome_sha256))
    subject = {"base_commit": candidate["base_commit"], "candidate_commit": candidate["commit"],
               "candidate_tree": candidate["tree"], "diff_sha256": candidate["diff_sha256"]}
    validate_review_documents(result, outcome, schemas=installation.schemas, diff=diff, inventory=inventory,
                              subject=subject, exit_code=capture.exit_code, qualification="synthetic",
                              expected_provider=request["route"]["resolved_provider"])
    if admission.snapshot_sha256 is not None:
        snapshot = loads(_raw(files, "snapshot.json", admission.snapshot_sha256))
        _check_snapshot(snapshot, diff, inventory["paths"])
    # The closed schema still permits legacy omissions. 0.9.4's
    # RunOutcome.to_dict emits every field, including explicit null subjects;
    # 0.9.4 validates stage names and bounds ReviewResult.summary in UTF-8 bytes.
    _require(outcome.keys() == installation.schemas["run-outcome"]["properties"].keys()
             and all(key.isprintable() for key in outcome["stage_summary"])
             and len(result["summary"].encode("utf-8")) <= 32768
             and outcome["repository"] == request["repository"]
             and outcome["pull_request_number"] == request["pull_request_number"]
             and result.get("model") == request["route"]["model"], "native")
    budget = request["budget"]
    _require(budget["request_deadline_seconds"] <= budget["deadline_seconds"]
             and outcome["elapsed_ms"] <= 1000 * budget["deadline_seconds"]
             and outcome["provider_calls"] <= budget["max_provider_calls"]
             and outcome["prompt_bytes"] <= budget["max_input_bytes"], "budget")
    verdict = result.get("review_verdict")
    _require(verdict is not None and verdict["policy_digest"] == request["policy_sha256"]
             and receipt["coverage_sha256"] == _projection(result["coverage"])
             and receipt["verdict_sha256"] == _projection(verdict)
             and request["evidence_policy"] == result["evidence_policy"] == receipt["evidence_policy"], "policy")
    _require(not result["comments"] and not result.get("finding_lifecycles")
             and not result.get("learning_proposals") and "source_context" not in result, "held")
    if receipt["evidence_policy"] != "confirmed":
        raise ReviewImportHeld(capture, receipt, reason="assurance")
    return QualificationObservation(admission.candidate_sha256, admission.request_sha256, capture.review_sha256,
                                    capture.execution_effect, capture.publication)

"""Frozen operator checks. No import, shell, interpreter or test from the PR."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re
import sys

from .artifact_io import read_regular
from .errors import CodeSenseiError
from .provider_evidence import refuse
from .validation import canonical_bytes, digest, loads

# Exact independently qualified, historical-only report. The corrected source
# exceeded the approved finding scope. It is not an authorized candidate.
_HISTORICAL = "98615b7060f56f6109857add598fb9b581b236e46b9fc01eb7fb39d17f9210fc"
_CONTROL = "RS-D4B29F"
_DEFECT = "RS-AE245B"
_LIMIT = 65536
_BEFORE_KEY = re.compile(r"[ \r\t\n,]*")
_BEFORE_VALUE = re.compile(r"[ \r\t\n:]*")
_PROTECTED = re.compile(r"(^|[./_-])(polic(?:ies|y)|workflows?|codeowners)([./_-]|$)", re.IGNORECASE)


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _validate_fields(oracle, request):
    if (set(oracle) != {"schema", "kind", "checks"} or type(oracle["checks"]) is not list
            or not 2 <= len(oracle["checks"]) <= 32):
        refuse("autofix_invalid_oracle")
    seen = set()
    allowed = {item["path"]: item["access"] for item in request["files"]}
    # This check can verify exactly one changed scalar. Both consumers require
    # every declared write to change, so other inputs must be read-only.
    if sum(access == "write" for access in allowed.values()) != 1:
        refuse("autofix_invalid_oracle")
    for index, check in enumerate(oracle["checks"]):
        if (type(check) is not dict or set(check) != {"path", "field", "before", "expected"}
                or type(check["path"]) is not str or check["path"] not in allowed
                or not check["path"].endswith(".json") or type(check["field"]) is not str
                or not 1 <= len(check["field"]) <= 256 or not check["field"].isprintable()
                or (check["path"], check["field"]) in seen
                or any(type(check[key]) not in (str, int, bool, type(None)) for key in ("before", "expected"))
                or (canonical_bytes(check["before"]) == canonical_bytes(check["expected"])) != (index > 0)
                or index == 0 and (allowed[check["path"]] != "write" or _PROTECTED.search(check["path"]))):
            refuse("autofix_invalid_oracle")
        seen.add((check["path"], check["field"]))


def _historical_case(oracle, request):
    # The pinned file is canonical JSON with one final LF. Recheck the
    # parsed snapshot too, including both original reasons and the control.
    if request["oracle_sha256"] != _HISTORICAL or _sha(canonical_bytes(oracle) + b"\n") != _HISTORICAL:
        refuse("autofix_fixture_mismatch")
    original = oracle["subjects"]["original"]
    if (request["repository"] != "malsabbagh/review-sensei"
            or any(request[k] != oracle[k] for k in ("repository_id", "pull_request", "review_id"))
            or request["head_sha"] != original["commit"] or request["tree_sha"] != original["tree"]
            or [item["path"] for item in request["files"] if item["access"] == "write"]
            != oracle["reference_scope"]["allowed_paths"]):
        refuse("autofix_fixture_mismatch")
    for row in original["findings"]:
        if row["instance"] == request["finding_id"]:
            return row
    refuse("autofix_fixture_mismatch")


def frozen_oracle(path, request, repository):
    source = Path(path)
    if not source.is_absolute() or source.resolve().is_relative_to(Path(repository).resolve()):
        refuse("autofix_unsafe_oracle")
    raw = read_regular(source.parent, source.name, max_bytes=_LIMIT, expected_sha256=request["oracle_sha256"])
    oracle = loads(raw, max_bytes=_LIMIT)
    if oracle.get("schema") == "sensei.autofix-oracle/1" and oracle.get("kind") == "json-fields":
        _validate_fields(oracle, request)
    elif oracle.get("schema") == "autofix-offline-controls/1" and _sha(raw) == _HISTORICAL:
        _historical_case(oracle, request)
    else:
        # An execution request is never degraded to a weaker content check.
        refuse("autofix_sandbox_unavailable")
    return oracle, raw


def environment(oracle, git_version):
    # Bind implementation and dependencies without emitting local usernames,
    # checkout paths, selected environment variables or installed package paths.
    return {
        "format": "autofix-data-only/1", "python": list(sys.version_info[:3]),
        "implementation": sys.implementation.name, "git": git_version,
        "files": {name: _sha(Path(__file__).with_name(name).read_bytes()) for name in
                  ("autofix_verify.py", "autofix_oracle.py", "autofix_tree.py", "validation.py")},
        "historical": oracle.get("environment"),
    }


def _expected_bytes(data, field, expected, *, before):
    """Locate one scalar in a complete, strictly parsed object and preserve all other bytes."""
    document = loads(data)
    if field not in document or type(document[field]) not in (str, int, bool, type(None)):
        refuse("autofix_observation_mismatch")
    text = data.decode("utf-8")
    decoder = json.JSONDecoder()
    # loads rejects duplicates, invalid separators and trailing content. Follow
    # its top-level keys in source order, skipping each complete value token.
    index = text.index("{") + 1
    for name in document:
        index = _BEFORE_KEY.match(text, index).end()
        key, index = decoder.raw_decode(text, index)
        if key != name:
            refuse("autofix_observation_mismatch")
        index = _BEFORE_VALUE.match(text, index).end()
        value, end = decoder.raw_decode(text, index)
        if key == field:
            # JSON object names were decoded before duplicate detection. Use
            # canonical bytes here so true and 1 cannot share a preimage.
            if canonical_bytes(value) != canonical_bytes(before):
                refuse("autofix_observation_mismatch")
            return text[:index].encode() + canonical_bytes(expected) + text[end:].encode()
        index = end
    refuse("autofix_observation_mismatch")


def observe(oracle, request, original, candidate):
    """Run the independently selected procedure once. The reader never calls this."""
    subject = candidate or original
    if oracle["schema"] == "autofix-offline-controls/1":
        # The pinned report is evidence only for its authentic original. The
        # correction exceeded scope and no new tree has been qualified here.
        if candidate is not None:
            return {"historical": None}
        if original is None or original.tree != request["tree_sha"]:
            refuse("autofix_fixture_mismatch")
        return {"historical": _historical_case(oracle, request)}
    try:
        parsed = {path: loads(subject.files[path]) for path in {row["path"] for row in oracle["checks"]}}
    except CodeSenseiError:
        return {"invalid_input": True}
    values = []
    for check in oracle["checks"]:
        obj = parsed[check["path"]]
        field = check["field"]
        values.append(digest({"value": obj[field]}) if field in obj else None)
    scope = True
    if candidate is not None:
        first = oracle["checks"][0]
        path = first["path"]
        expected = _expected_bytes(original.files[path], first["field"], first["expected"], before=first["before"])
        scope = candidate.files == original.files | {path: expected}
    return {"values": values, "scope": scope}


def classify(oracle, request, observed, *, candidate):
    """Validate a private observation and derive the only permitted public verdict."""
    if type(observed) is not dict:
        refuse("autofix_observation_mismatch")
    if oracle["schema"] == "autofix-offline-controls/1":
        row = _historical_case(oracle, request)
        if observed != {"historical": None if candidate else row}:
            refuse("autofix_observation_mismatch")
        if candidate:
            return "inconclusive", "unqualified_subject"
        if row["case"] == _DEFECT and row["verdict"] == "defect":
            return "failure", "expected_failure"
        if row["case"] == _CONTROL and row["verdict"] == "pass":
            return "pass", "expected_behavior"
        refuse("autofix_fixture_mismatch")
    if set(observed) == {"invalid_input"} and observed["invalid_input"] is True:
        return "inconclusive", "invalid_input"
    checks = oracle["checks"]
    if (set(observed) != {"values", "scope"} or type(observed["scope"]) is not bool
            or not candidate and not observed["scope"]
            or type(observed["values"]) is not list or len(observed["values"]) != len(checks)
            or any(v is not None and (type(v) is not str or not re.fullmatch("[a-f0-9]{64}", v))
                   for v in observed["values"])):
        refuse("autofix_observation_mismatch")
    target, *regressions = observed["values"]
    if regressions != [digest({"value": row["expected"]}) for row in checks[1:]]:
        return ("failure", "regression") if candidate else ("inconclusive", "unrelated_failure")
    if target == digest({"value": checks[0]["before"]}):
        return "failure", "expected_failure"
    if target != digest({"value": checks[0]["expected"]}):
        return ("failure", "regression") if candidate else ("inconclusive", "unrelated_failure")
    if not observed["scope"]:
        return "failure", "regression"
    return "pass", "expected_behavior"

"""Normalize verified candidate failures and select bounded repair evidence."""
from __future__ import annotations

import ast
import hashlib
import re
import warnings
from collections import defaultdict, deque
from collections.abc import Callable, Mapping, Sequence
from dataclasses import asdict, dataclass
from pathlib import PurePosixPath
from typing import Any

from .errors import CodeSenseiError
from .validation import (
    MAX_DOCUMENT_BYTES,
    loads,
    loads_stage_wire,
    safe_relative,
    stage_wire_bytes,
)

_SHA = re.compile(r"[a-f0-9]{64}")
_OID = re.compile(r"(?:[a-f0-9]{40}|[a-f0-9]{64})")
_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}")
_SYMBOL = re.compile(r"[A-Za-z_][A-Za-z0-9_.]{0,127}")
_ASSERTION = "sensei.code.assertion-failure/1.0"
_MAX_FAILURES = 32
_MAX_REPAIR_PATHS = 12
_MAX_LINKS = 512
_MAX_AST_BYTES = 128 * 1024
_MAX_AST_NODES = 8192
_MAX_AST_FILES = 128
_LINKS = {"test": 0, "caller": 1, "contract": 2}


def _hash(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _digest(value: Any) -> str:
    return _hash(stage_wire_bytes(value))


def _same_json(left: Any, right: Any) -> bool:
    return stage_wire_bytes(left) == stage_wire_bytes(right)


def _match(pattern: re.Pattern, value: object) -> bool:
    return type(value) is str and pattern.fullmatch(value) is not None


def _path(value: object) -> str | None:
    if type(value) is not str or not value or len(value) > 1024:
        return None
    try:
        return value if safe_relative(value) == value else None
    except CodeSenseiError:
        return None


def _refuse(code: str) -> None:
    raise CodeSenseiError(code, "Verified repair evidence is unavailable.", exit_code=3)


@dataclass(frozen=True)
class FailureSubject:
    run_id: str
    repository: str
    candidate_commit: str
    candidate_tree: str

    def __post_init__(self) -> None:
        if (not _match(_OID, self.candidate_commit) or not _match(_OID, self.candidate_tree)
                or len(self.candidate_commit) != len(self.candidate_tree)
                or not _match(_ID, self.run_id) or type(self.repository) is not str
                or not self.repository or len(self.repository) > 256):
            _refuse("repair_subject_invalid")


@dataclass(frozen=True)
class Failure:
    subject: FailureSubject
    producer: str
    identifier: str
    path: str | None
    line: int | None
    symbol: str | None
    expected_digest: str
    observed_digest: str
    evidence_digest: str
    trust: str
    assertion_fingerprint: str | None = None
    finding_fingerprint: str | None = None


@dataclass(frozen=True)
class EvidenceLink:
    source: str
    target: str
    kind: str


@dataclass(frozen=True)
class PeerReference:
    """Explicit operator reference to an existing locally verified observation."""

    observation_key: str
    observation_digest: str
    producer: str
    identifier: str


@dataclass(frozen=True)
class RepairDecision:
    status: str
    reason: str | None = None
    priority_paths: tuple[str, ...] = ()
    anchor_paths: tuple[str, ...] = ()
    signature: str | None = None
    evidence_identity: str | None = None
    retained: int = 0
    newly_prioritized: int = 0
    required: int = 0

    def redacted(self) -> dict:
        return {"status": self.status, "reason": self.reason, "required": self.required,
                "retained": self.retained, "newly_prioritized": self.newly_prioritized}

    def diagnostic(self) -> dict[str, str]:
        if self.status != "ready" or self.evidence_identity is None:
            _refuse("repair_decision_not_ready")
        return {"diagnostic_id": "repair:" + self.evidence_identity,
                "summary": "Address candidate-bound failure evidence while preserving the original task and scope."}


def _read(read_blob: Callable[[str], bytes], digest: object) -> bytes:
    if not _match(_SHA, digest):
        _refuse("repair_receipt_missing")
    try:
        raw = read_blob(digest)
    except (KeyError, OSError, CodeSenseiError):
        _refuse("repair_receipt_missing")
    if type(raw) is not bytes or not 0 < len(raw) <= MAX_DOCUMENT_BYTES or _hash(raw) != digest:
        _refuse("repair_receipt_invalid")
    return raw


def _location(value: object) -> tuple[str | None, int | None, str | None]:
    if type(value) is not dict:
        return None, None, None
    path, line, symbol = _path(value.get("path")), value.get("line"), value.get("symbol")
    return path, line if type(line) is int and 0 < line <= 10_000_000 else None, (
        symbol if _match(_SYMBOL, symbol) else None
    )


def _failure(subject, producer, identifier, location, expected, observed, evidence, trust, *,
             assertion_fingerprint=None, finding_fingerprint=None):
    if not _match(_ID, identifier) or not _match(_SHA, evidence):
        _refuse("repair_failure_invalid")
    path, line, symbol = _location(location)
    return Failure(subject, producer, identifier, path, line, symbol, _digest(expected), _digest(observed),
                   evidence, trust, assertion_fingerprint, finding_fingerprint)


def _assertion_fingerprint(
    outcomes, location, expected, observed, *,
    mismatch_reason="repair_failure_invalid", repair_path_is_anchor=False,
):
    """Identify the comparison independently of the full, retained assertion report."""
    compared = observed
    if type(observed) is dict:
        expected_fields = expected if type(expected) is dict else {}
        compared = observed.copy()
        # Metadata participates in the comparison only when the expectation includes it.
        for field in ("diagnostics", "log", "location"):
            if field not in expected_fields:
                compared.pop(field, None)
        if repair_path_is_anchor and "repair_path" not in expected_fields:
            compared.pop("repair_path", None)
        observed_location = observed.get("location")
        asserted_location = expected_fields.get("location")
        if type(observed_location) is dict and type(asserted_location) is dict:
            compared["location"] = {
                key: value for key, value in observed_location.items() if key in asserted_location
            }

    if _same_json(compared, expected):
        _refuse(mismatch_reason)
    assertion_id = location.get("assertion_id")
    if _match(_ID, assertion_id):
        site = ["assertion_id", assertion_id]
    else:
        # Legacy reports identify the site through the check, outcomes, and
        # available path and symbol. Multiple assertions there need distinct IDs.
        site = ["symbol", _location(location)[2]]
    return _digest([outcomes, site, compared])


def native_failure(
    subject: FailureSubject, observation: dict, *, diagnostic_sha256: str,
    diagnostic_kind: str, read_blob: Callable[[str], bytes], fallback_path: str | None = None,
) -> Failure:
    """Use the runner's retained assertion receipt. Do not interpret console prose as instructions."""
    from .delivery_integrity import _normalize_checks

    try:
        check, = _normalize_checks([observation])
    except CodeSenseiError:
        _refuse("repair_failure_invalid")
    if (check["commit"], check["tree"]) != (subject.candidate_commit, subject.candidate_tree):
        _refuse("repair_candidate_stale")
    if (check["observed_by"], check["phase"], check["status"], check["exit_code"]) != (
        "code-sensei-runner", "candidate", "failed", 1,
    ):
        _refuse("repair_native_failure_unverified")
    raw = _read(read_blob, diagnostic_sha256)
    location = {"path": fallback_path}
    expected, observed = "pass", "assertion_failure"
    assertion_fingerprint = None
    if diagnostic_kind == "assertion_report":
        try:
            report = loads_stage_wire(raw, max_bytes=MAX_DOCUMENT_BYTES)
        except CodeSenseiError:
            _refuse("repair_failure_invalid")
        if (type(report) is not dict or report.keys() != {"schema", "check_id", "outcome_ids", "expected", "observed"}
                or report["schema"] != _ASSERTION or report["check_id"] != check["check_id"]
                or type(report["outcome_ids"]) is not list
                or not all(type(item) is str for item in report["outcome_ids"])
                or sorted(set(report["outcome_ids"])) != check["outcome_ids"]):
            _refuse("repair_failure_invalid")
        expected, observed = report["expected"], report["observed"]
        anchor = observed.get("location") if type(observed) is dict else None
        if type(anchor) is dict:
            # An explicit path still has to pass normal path and scope checks.
            location.update(anchor)
        assertion_fingerprint = _assertion_fingerprint(check["outcome_ids"], location, expected, observed)
    elif diagnostic_kind == "unittest_assertion_failure":
        headers = sorted(set(re.findall(rb"^FAIL: ([^\r\n]+)", raw, re.MULTILINE)))
        if headers:
            assertion_fingerprint = _digest(
                [check["outcome_ids"], "unittest_assertion_failure", [h.decode("utf-8", "replace") for h in headers]]
            )
    else:
        _refuse("repair_failure_unsupported")
    return _failure(subject, "native", check["check_id"], location, expected, observed,
                    check["evidence_digest"], "local_verifier", assertion_fingerprint=assertion_fingerprint)


def _find(rows, key, value):
    if type(rows) is not list:
        _refuse("repair_receipt_invalid")
    matches = [row for row in rows if type(row) is dict and row.get(key) == value]
    if len(matches) != 1:
        _refuse("repair_finding_unavailable")
    return matches[0]


def _peer_pin(document, subject):
    repository = _find(document.get("snapshot"), "repo_id", subject.repository)
    if (repository.get("commit"), repository.get("tree")) != (subject.candidate_commit, subject.candidate_tree):
        _refuse("repair_candidate_stale")


def peer_failure(store: Any, subject: FailureSubject, reference: PeerReference) -> Failure:
    """Read a previously validated native observation from its exact local owner record."""
    from .architecture_repair import _name

    if (type(reference) is not PeerReference or reference.producer not in {"review", "qa"}
            or not _match(_SHA, reference.observation_digest) or not _match(_ID, reference.identifier)):
        _refuse("repair_peer_unsupported")
    digest = reference.observation_digest
    if store.setting(_name(reference.observation_key) + ":observation:" + digest) != {"sha256": digest}:
        _refuse("repair_receipt_missing")
    try:
        receipt = loads(_read(store.get_blob, digest))
        if (receipt["schema"] != "sensei.code.architecture-observation/1.0"
                or receipt["delivery_authorized"] is not False or receipt["resolved"] is not False):
            _refuse("repair_peer_unsupported")
        pin = receipt["subject"]
        if (receipt["run_id"], pin["repo"], pin["candidate_commit"], pin["candidate_tree"]) != (
            subject.run_id, subject.repository, subject.candidate_commit, subject.candidate_tree,
        ):
            _refuse("repair_candidate_stale")
        observed = receipt["review"] if reference.producer == "review" else receipt["qa"]["after"]
        if observed["status"] != "failed" or not _match(_SHA, observed["verifier_sha256"]):
            _refuse("repair_peer_unavailable")
        report = loads(_read(store.get_blob, observed["retained_sha256"]))
        _peer_pin(report, subject)
        if reference.producer == "review":
            return _review_failure(subject, reference, observed, report)
        return _qa_failure(subject, reference, observed, report)
    except (KeyError, TypeError, AttributeError):
        _refuse("repair_receipt_invalid")


def _review_fingerprint(row):
    """Compare the current finding without diagnostic coordinates or prior-snapshot context."""
    compared = {key: value for key, value in row.items() if key != "comparison"}
    compared["evidence"] = [
        {key: value for key, value in item.items() if key not in {"line", "end_line"}}
        for item in row["evidence"]
    ]
    if "ordered_factors" in row:
        compared["ordered_factors"] = [
            {key: value for key, value in factor.items() if key != "line"}
            for factor in row["ordered_factors"]
        ]
    return _digest(compared)


def _review_failure(subject, reference, observed, report):
    if report["schema"] != "architecture-report/v1":
        _refuse("repair_peer_unsupported")
    if report["report_digest"] != observed["report_digest"] or reference.identifier not in observed["blocking_finding_ids"]:
        _refuse("repair_finding_unavailable")
    row = _find(report["findings"], "finding_id", reference.identifier)
    if row["disposition"] != "confirmed_drift" or row["repo_id"] != subject.repository:
        _refuse("repair_finding_unavailable")
    anchor = next((item for item in row["evidence"] if item["repo_id"] == subject.repository
                   and item["path"] == row["scope"]), None)
    if anchor is None:
        _refuse("repair_finding_unavailable")
    return _failure(subject, "review", reference.identifier, anchor, row["expected"], row,
                    reference.observation_digest, "native_peer_verifier",
                    finding_fingerprint=_review_fingerprint(row))


def _qa_failure(subject, reference, observed, report):
    if report["schema"] != "sensei.qa.architecture-evidence/1.0" or report["stage"] != "pre_merge":
        _refuse("repair_peer_unsupported")
    contract = observed["contract"]
    if reference.identifier not in contract["check_ids"] or report["frozen_sha256"] != contract["frozen_sha256"]:
        _refuse("repair_finding_unavailable")
    row = _find(report["rules"], "obligation_id", contract["obligation_id"])
    trusted_check = _find(observed["evidence"]["checks"], "check_id", reference.identifier)
    check = _find(row["evidence"]["checks"], "check_id", reference.identifier)
    if not _same_json(check, trusted_check) or check["status"] != "failed" or check["reason"] != "expected_mismatch":
        _refuse("repair_finding_unavailable")
    payload = check["observed"]
    if type(payload) is dict:
        location = {"path": payload.get("repair_path")}
        anchor = payload.get("location")
        if type(anchor) is dict:
            # An explicit path still has to pass normal path and scope checks.
            location.update(anchor)
    else:
        location = {}
    expected = check["expected"]
    fingerprint = _assertion_fingerprint(
        [contract["obligation_id"]], location, expected, payload,
        mismatch_reason="repair_finding_unavailable",
        repair_path_is_anchor=True,
    )
    return _failure(subject, "qa", reference.identifier, location, expected, payload,
                    reference.observation_digest, "native_peer_verifier", assertion_fingerprint=fingerprint)


def _walk_paths(seeds, links, allowed):
    graph = defaultdict(list)
    for link in links:
        if (type(link) is not EvidenceLink or link.source not in allowed or link.target not in allowed
                or link.kind not in _LINKS or link.source == link.target):
            continue
        graph[link.source].append((_LINKS[link.kind], link.target))
    priority = list(seeds)
    seen = set(seeds)
    queue = deque((path, 0) for path in seeds)
    while queue and len(priority) < _MAX_REPAIR_PATHS:
        path, depth = queue.popleft()
        if depth >= 2:
            continue
        for _, target in sorted(set(graph[path])):
            if target in seen:
                continue
            priority.append(target)
            seen.add(target)
            queue.append((target, depth + 1))
            if len(priority) == _MAX_REPAIR_PATHS:
                break
    return tuple(priority)


def plan_repair(
    subject: FailureSubject, *, failures: tuple[Failure, ...], base_tree: str, allowed: Mapping[str, str],
    required_paths: tuple[str, ...], prior_paths: tuple[str, ...], links: tuple[EvidenceLink, ...],
    repairs_remaining: int, calls_remaining: int, effect_certainty: str, previous_signature: str | None = None,
) -> RepairDecision:
    """Project authorized evidence without issuing a dispatch or changing the edit baseline."""
    if effect_certainty != "confirmed":
        return RepairDecision("hold", "repair_effect_unknown")
    if (type(repairs_remaining) is not int or repairs_remaining <= 0
            or type(calls_remaining) is not int or calls_remaining <= 0):
        return RepairDecision("hold", "repair_budget_exhausted")
    if (not _match(_OID, base_tree) or not 0 < len(failures) <= _MAX_FAILURES or len(links) > _MAX_LINKS
            or len(allowed) > 4096 or any(not _path(path) or not _match(_SHA, value) for path, value in allowed.items())):
        return RepairDecision("hold", "repair_evidence_unavailable")
    if any(type(f) is not Failure or f.subject != subject for f in failures):
        return RepairDecision("hold", "repair_candidate_stale")
    if any(f.trust not in {"local_verifier", "native_peer_verifier"} for f in failures):
        return RepairDecision("hold", "repair_failure_unverified")
    required, prior = set(required_paths), set(prior_paths)
    if not required <= prior <= allowed.keys():
        return RepairDecision("hold", "repair_original_evidence_unavailable")
    if any(f.path is not None and f.path not in allowed for f in failures):
        return RepairDecision("hold", "repair_scope_denied")
    seeds = tuple(sorted({f.path for f in failures if f.path}))
    if not seeds or len(seeds) > _MAX_REPAIR_PATHS:
        return RepairDecision("hold", "repair_source_location_required")
    priority = _walk_paths(seeds, links, allowed)
    equivalent = set()
    for failure in failures:
        fingerprint = failure.assertion_fingerprint or failure.finding_fingerprint
        equivalent.add((
            failure.producer, failure.identifier, failure.path or "",
            0 if fingerprint else (failure.line or 0),
            "" if fingerprint else (failure.symbol or ""),
            failure.expected_digest, fingerprint or failure.observed_digest,
        ))
    # Candidate/receipt IDs change even when a new attempt repeats the very same
    # failure. Equivalence binds what failed and which approved evidence can help.
    evidence = sorted((path, allowed[path]) for path in required | set(priority))
    signature = _digest([base_tree, [list(row) for row in sorted(equivalent)], [list(row) for row in evidence]])
    if signature == previous_signature:
        return RepairDecision("hold", "repair_evidence_unchanged", signature=signature)
    identity = _digest([asdict(subject), sorted(f.evidence_digest for f in failures), signature])
    current = set(priority)
    return RepairDecision("ready", priority_paths=priority, anchor_paths=seeds, signature=signature, evidence_identity=identity,
                          retained=len(prior & current), newly_prioritized=len(current - prior), required=len(required))


def _module_names(path):
    parts = PurePosixPath(path).with_suffix("").parts
    if parts[-1] == "__init__":
        parts = parts[:-1]
    if not parts or not all(piece.isidentifier() for piece in parts):
        return ()
    name = ".".join(parts)
    return (".".join(parts[1:]), name) if parts[0] == "src" and len(parts) > 1 else (name,)


def source_links(sources: Sequence[Mapping[str, str]]) -> tuple[EvidenceLink, ...]:
    """Bounded static import relationships within already-authorized base snippets."""
    python = {}
    for row in sources:
        path, text = row["path"], row["content"]
        if path.endswith(".py") and len(text.encode()) <= _MAX_AST_BYTES:
            names = _module_names(path)
            if names:
                python[path] = (names, text)
    modules = defaultdict(list)
    for path, (names, _) in python.items():
        for name in names:
            modules[name].append(path)
    links = set()
    for path, (names, text) in sorted(python.items())[:_MAX_AST_FILES]:
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", SyntaxWarning)
                warnings.simplefilter("ignore", DeprecationWarning)
                syntax = ast.parse(text)
        except (SyntaxError, ValueError, RecursionError):
            continue
        packages = [name.split(".") for name in names]
        if not path.endswith("/__init__.py"):
            packages = [parts[:-1] for parts in packages]
        use = []
        for index, node in enumerate(ast.walk(syntax)):
            if index >= _MAX_AST_NODES:
                use = []
                break
            if isinstance(node, ast.Import):
                use.extend((alias.name,) for alias in node.names)
            elif isinstance(node, ast.ImportFrom):
                if node.level:
                    bases = tuple(
                        ".".join(filter(None, (*parts[:len(parts) - node.level + 1], node.module)))
                        for parts in packages if node.level <= len(parts)
                    )
                else:
                    bases = (node.module,)
                if bases:
                    use.extend(tuple(f"{base}.{alias.name}" for base in bases)
                               for alias in node.names if alias.name != "*")
                    use.append(bases)
        for alternatives in use:
            # Aliases are alternative interpretations of one import. Only a
            # unique authorized path can support a link.
            matches = [modules[name] for name in alternatives if name in modules]
            if not matches or any(len(paths) != 1 for paths in matches):
                continue
            targets = {paths[0] for paths in matches}
            if len(targets) == 1 and path not in targets:
                target, = targets
                kind = "test" if path.split("/")[-1].startswith("test_") else "caller"
                additions = {EvidenceLink(path, target, kind), EvidenceLink(target, path, "caller")} - links
                remaining = _MAX_LINKS - len(links)
                # Reserve space for the whole pair, counting any link already present once.
                if len(additions) <= remaining:
                    links.update(additions)
                if len(additions) >= remaining:
                    return tuple(sorted(links, key=lambda item: (item.source, item.target, item.kind)))
    return tuple(sorted(links, key=lambda item: (item.source, item.target, item.kind)))

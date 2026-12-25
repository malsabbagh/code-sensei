"""Independent, replayable verification of a retained localized proposal.

A missing result after intent is uncertain. A replay reopens the actual owner
artifacts and re-derives the tested Git subject and receipt without inference or
another observation. No receipt is a review, publication grant or disposition.
"""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from . import autofix_oracle as checks
from .autofix_contract import request_digest, require_fresh, validate_request
from .autofix_source import repository_path, source
from .autofix_tree import Subject, materialize
from .provider_evidence import refuse
from .store import Store, encode
from .validation import canonical_bytes, digest, loads
from .workspace import isolated_git


@dataclass(frozen=True)
class _Check:
    store: Store
    request: dict
    repository: str
    oracle_path: Path
    oracle: dict
    raw: bytes
    environment: dict
    original: Subject


def baseline(store, request, *, repository, oracle, read_only=False):
    return _verify(store, request, repository, oracle, read_only, proposed=False)


def verify(store, request, *, repository, oracle, read_only=False):
    return _verify(store, request, repository, oracle, read_only, proposed=True)


def _verify(store, request, repository, oracle, read_only, *, proposed):
    validate_request(request)
    if type(read_only) is not bool or Path(oracle).resolve().is_relative_to(store.root.resolve()):
        refuse("autofix_unsafe_verification")
    if not read_only:
        require_fresh(request)
    root = repository_path(repository)
    frozen, raw = checks.frozen_oracle(oracle, request, root)
    with isolated_git():
        source(store, request, root)
        retained = None
        if proposed:
            from .autofix import retained as read_originals
            retained = read_originals(store, request)
        original, candidate = materialize(request, repository=root, retained=retained)
    environment = checks.environment(frozen, original.git_version)
    check = _Check(store, request, root, Path(oracle), frozen, raw, environment, original)
    previous = _phase(check, read_only=proposed or read_only)
    if not proposed:
        return previous
    if previous["status"] != "reproduced" or candidate is None:
        refuse("autofix_baseline_unproven")
    return _phase(check, candidate=candidate, previous=previous, read_only=read_only)


def _receipt(request, subject, previous, proof, oracle):
    candidate = previous is not None
    verdict, reason = checks.classify(oracle, request, proof["observation"], candidate=candidate)
    observation = {
        "expected": "pass" if candidate else "failure", "verdict": verdict, "reason": reason,
        "observation_sha256": digest(proof),
    }
    if verdict == "inconclusive":
        status = "inconclusive"
    elif candidate:
        status = "verified" if verdict == "pass" else "failed"
    else:
        status = "reproduced" if verdict == "failure" else "disputed"
    receipt = {
        "schema": "sensei.autofix-verification/1", "operation_key": request["operation_key"],
        "request_sha256": request_digest(request), "oracle_sha256": request["oracle_sha256"],
        "environment_sha256": digest(proof["subject"]["environment"]), "head_sha": request["head_sha"],
        **subject.identity, "candidate_files": subject.candidate_files(request),
        "baseline": previous["baseline"] if candidate else observation,
        "candidate": observation if candidate else None, "status": status,
        "evidence": "incomplete" if status == "inconclusive" else "matched",
        "publication": None, "independently_accepted": False,
    }
    return receipt | {"digest": digest(receipt)}


def _key(request, phase):
    return "autofix-verification:" + request["operation_key"] + ":" + phase


def _precondition(store, request, *, baseline, previous):
    require_fresh(request)
    if baseline:
        if any(store.setting(prefix + request["operation_key"]) is not None
               for prefix in ("configured-provider-operation:", "autofix-subject:")):
            refuse("autofix_late_baseline")
        return
    # Bind both candidate writes to the exact baseline re-derived by _verify.
    # Reopen just the registered baseline proof at each write. Its address
    # is fixed by the re-derived receipt. No new observation or Git work.
    current = store.setting(_key(request, "baseline") + ":result")
    if (current is None or current.get("status") != "reproduced"
            or canonical_bytes(current) != canonical_bytes(previous)):
        refuse("autofix_verification_mismatch", uncertain=True)
    proof = loads(store.get_blob(previous["baseline"]["observation_sha256"]))
    _require_intent(store.setting(_key(request, "baseline")), proof["subject"])


def _require_intent(saved, intent):
    if canonical_bytes(saved) != canonical_bytes(intent):
        refuse("autofix_verification_mismatch", uncertain=True)


def _proof(store, intent, receipt, raw, subject):
    """Treat the original private State as authority, never an imported receipt."""
    if type(receipt) is not dict:
        refuse("autofix_verification_mismatch", uncertain=True)
    row = receipt.get("candidate") if subject.run_id else receipt.get("baseline")
    if type(row) is not dict or type(row.get("observation_sha256")) is not str:
        refuse("autofix_verification_mismatch", uncertain=True)
    proof = loads(store.get_blob(row["observation_sha256"]))
    if (set(proof) != {"subject", "observation"} or canonical_bytes(proof["subject"]) != canonical_bytes(intent)
            or store.get_blob(intent["oracle_sha256"]) != raw
            or subject.diff is not None and store.get_blob(subject.identity["diff_sha256"]) != subject.diff):
        refuse("autofix_verification_mismatch", uncertain=True)
    return proof


def _phase(check, *, read_only, candidate=None, previous=None):
    store, request, original = check.store, check.request, check.original
    subject = candidate or original
    phase = "candidate" if candidate else "baseline"
    key = _key(request, phase)
    result_key = key + ":result"
    intent = {
        "schema": "autofix-observation/1", "phase": phase, "store_uuid": store.store_uuid,
        "request_sha256": request_digest(request), "oracle_sha256": request["oracle_sha256"],
        "environment": check.environment, "repository_identity": original.repository,
        "checkout_sha256": digest({"path": check.repository}),
        "head_sha": request["head_sha"], "original_tree": original.tree, **subject.identity,
        "baseline_digest": previous["digest"] if previous else None, "proposal_digest": subject.proposal,
        "candidate_files": subject.candidate_files(request),
    }
    saved = store.setting(key)
    receipt = store.setting(result_key)
    if saved is not None or receipt is not None:
        _require_intent(saved, intent)
        if receipt is None:
            refuse("autofix_verification_unresolved", uncertain=True)
        proof = _proof(store, intent, receipt, check.raw, subject)
        expected = _receipt(request, subject, previous, proof, check.oracle)
        if canonical_bytes(receipt) != canonical_bytes(expected):
            refuse("autofix_verification_mismatch", uncertain=True)
        _require_intent(store.setting(key), intent)
        return expected
    if read_only:
        refuse("autofix_verification_missing", uncertain=True)
    with store.transaction() as db:
        _precondition(store, request, baseline=candidate is None, previous=previous)
        # The unique insert is the only right to observe. A crash leaves the
        # intent visible and ineligible for automatic replay or replacement.
        if store.setting(key) is not None or store.setting(result_key) is not None:
            refuse("autofix_verification_unresolved", uncertain=True)
        db.execute("INSERT INTO settings VALUES (?,?)", (key, encode(intent)))
    store.put_blob(check.raw, redaction_version="private-v1")
    if subject.diff is not None:
        store.put_blob(subject.diff, media_type="text/x-diff", redaction_version="private-v1")
    if check.oracle.get("schema") == "sensei.autofix-oracle/2":
        observed = checks.observe(check.oracle, request, original, candidate,
                                  exclude_roots=(store.root, check.repository))
    else:
        observed = checks.observe(check.oracle, request, original, candidate)
    proof = {"subject": intent, "observation": observed}
    store.put_blob(canonical_bytes(proof), redaction_version="private-v1")
    receipt = _receipt(request, subject, previous, proof, check.oracle)
    if checks.frozen_oracle(check.oracle_path, request, check.repository)[1] != check.raw:
        refuse("autofix_verification_mismatch", uncertain=True)
    with store.transaction() as db:
        # A proposal reservation that raced baseline collection invalidates
        # ordering. Never turn that ambiguous baseline into positive evidence.
        _precondition(store, request, baseline=candidate is None, previous=previous)
        _require_intent(store.setting(key), intent)
        db.execute("INSERT INTO settings VALUES (?,?)", (result_key, encode(receipt)))
    return receipt

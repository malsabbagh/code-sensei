"""Opt-in, local, synthetic transfer. Never run a provider, reviewer or product.

Manager owns its journal and authenticates the original admission and terminal
capture. Code owns the operation key, provider evidence, physical candidate and
independent import checks. Neither an arbitrary document nor an exit flag is an
input. The two installed packages and their private stores are trusted.
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
from pathlib import Path
import re
import sqlite3
import sys
import sysconfig
import uuid

from . import __version__
from .candidate_receipt import receipt
from .errors import CodeSenseiError
from .integrations.review_install import PAYLOAD_SHA256, RELEASE, WHEEL_SHA256, installed_typed_review
from .integrations.reviewsensei import validate_inventory, validate_review_documents
from .provider_evidence import refuse
from .validation import canonical_bytes, digest, loads
from .workspace import git


_PROPOSAL_FIELDS = frozenset({
    "workflow_id", "task_id", "attempt_id", "operation_id", "behavior_digest",
    "approval_sha256", "baseline_sha256", "admission_sha256", "journal_sha256",
})
_SCHEMA = "code-sensei.manager-handoff/1"
_POLICY = "2020dafacc81c79e02f134fc66d5b0f2c64a5e9c53cff1e5e66d364d3d7b3e9f"
_DOCS = ("result", "outcome", "typed")
_MANAGER = "sensei.manager.keyed-review/1"
_QUALIFICATION = "synthetic"
_CODE_PROVIDER, _CODE_MODEL, _SUBMISSIONS = "codex", "synthetic-model", 1
_REVIEW_PROVIDER, _REVIEW_MODEL = "fixture", "fixture-v1"
_INTERACTIONS = (1, 0, 0)
_REQUEST = "review-sensei.evidence-request/1"
_EVIDENCE = "review-sensei.evidence/1"
_STAGE = "typed-correctness-v1"
_CONFIG = hashlib.sha256(b"schema: 1\n").hexdigest()


def reader_policy(*, require_live=False):
    """Describe this reader without opening State, Manager, a checkout or a provider."""
    if require_live:
        raise CodeSenseiError("manager_live_handoff_unsupported",
                              "The keyed reader accepts only synthetic Code and typed fixture Review.",
                              exit_code=3)
    responses, retries, structural = _INTERACTIONS
    return {
        "schema": "code-sensei.manager-handoff-policy/1", "version": __version__,
        "scope": "reader_requirements", "qualification": _QUALIFICATION,
        "live_supported": False, "dispatch_authorized": False,
        "manager_schema": _MANAGER, "receipt_schema": _SCHEMA,
        "code": {"provider": _CODE_PROVIDER, "requested_model": _CODE_MODEL,
                 "controller_submissions": _SUBMISSIONS},
        "review": {"version": RELEASE, "wheel_sha256": WHEEL_SHA256, "payload_sha256": PAYLOAD_SHA256,
                   "provider": _REVIEW_PROVIDER, "model": _REVIEW_MODEL, "stage": _STAGE,
                   "policy_sha256": _POLICY, "config_sha256": _CONFIG, "request_schema": _REQUEST,
                   "evidence_schema": _EVIDENCE, "fixture_responses": responses,
                   "retries": retries, "structural_retries": structural},
    }


def _check(condition):
    if not condition:
        refuse("manager_handoff_mismatch")


def _sha(raw):
    return hashlib.sha256(raw).hexdigest()


def _wire_sha(value):
    return _sha(json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode())


def _manager(path, operation_id, *, settle):
    """Use only the co-installed public read API. No peer database access."""
    package = Path(sysconfig.get_path("purelib")) / "manager_sensei"
    found = importlib.util.find_spec("manager_sensei")
    if (sys.prefix == sys.base_prefix or found is None or found.origin != str(package / "__init__.py")
            or package.is_symlink() or (package / "review_exchange.py").is_symlink()):
        refuse("manager_exchange_unavailable")
    try:
        from manager_sensei.review_exchange import read_handoff_v1
    except ImportError:
        refuse("manager_exchange_unavailable")
    try:
        return read_handoff_v1(path, operation_id, require_review=settle)
    except Exception:
        # The installed peer's errors are private. Never treat an unavailable
        # or incompatible store as approval or a reason to retry delivery.
        refuse("manager_evidence_unavailable")


def _common(run_id, binding):
    return {"schema": _SCHEMA, "run_id": run_id, "binding": binding, "qualification": _QUALIFICATION,
            "native_app_approval": "not_observed", "publication": None}


def _subject_digest(binding):
    # These fields are fixed before launching Code. The later Git candidate
    # and dispatch digest are authenticated by the separate freeze checks.
    subject = {name: binding[name] for name in _PROPOSAL_FIELDS}
    return digest({"schema": "sensei.manager.proposal/1.0", "task_revision": 1, **subject})


def _check_proposal_owner(owner, operation_id):
    """Check the v1 declaration. Manager authenticates its installed identities."""
    fields = {"schema", "destination", "command_id", "handoff_operation_id", "identity_sha256",
              "launcher_sha256", "installation", "reader_policy_sha256", "max_controller_submissions"}
    _check(type(owner) is dict and set(owner) == fields
           and owner["schema"] == "sensei.manager.proposal-owner/1.0"
           and owner["destination"] == "trusted_local_synthetic"
           and owner["handoff_operation_id"] == operation_id and owner["command_id"] != operation_id
           and type(owner["max_controller_submissions"]) is int
           and owner["max_controller_submissions"] == _SUBMISSIONS)
    for handle in (owner["command_id"], operation_id):
        _check(type(handle) is str and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", handle)
               and not handle.lower().startswith(("capture.", "receipt.")))
    install = owner["installation"]
    _check(type(install) is dict and set(install) == {"version", "wheel_sha256", "payload_sha256"}
           and install["version"] == __version__)
    for value in (owner["identity_sha256"], owner["launcher_sha256"], owner["reader_policy_sha256"],
                  install["wheel_sha256"], install["payload_sha256"]):
        _check(type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value))


def _verify_owner(store, run_id, packet):
    settings, binding = packet["settings"], packet["binding"]
    pin, c = settings["admission"], settings["candidate"]
    _check(binding["candidate_sha256"] == digest(c) and binding["admission_sha256"] == digest(pin)
           and _sha(packet["patch"]) == c["diff_sha256"])
    _check(set(binding) == _PROPOSAL_FIELDS | {"dispatch_sha256", "candidate_sha256"}
           and binding["workflow_id"] and binding["task_id"]
           and binding["attempt_id"] == binding["task_id"] + ".1"
           and all(re.fullmatch(r"[0-9a-f]{64}", binding[k]) for k in (
               "behavior_digest", "approval_sha256", "baseline_sha256", "dispatch_sha256", "journal_sha256")))
    key = pin["command_id"]
    reserved = store.setting("configured-provider-operation:" + key)
    fields = {"operation_key", "payload_digest", "run_id", "configuration_digest",
              "plan_digest", "deadline_ms", "digest"}
    _check(type(reserved) is dict and set(reserved) in (fields, fields | {"handoff_digest"}))
    if "proposal_owner" in pin:
        _check_proposal_owner(pin["proposal_owner"], binding["operation_id"])
        _check("handoff_digest" in reserved)
    # The original subject seals the full admission, including owner presence
    # and value. An operator digest for a different admission cannot match.
    _check(("handoff_digest" not in reserved or reserved["handoff_digest"] == _subject_digest(binding))
           and type(reserved["deadline_ms"]) is int and reserved["deadline_ms"] > 0
           and re.fullmatch(r"[0-9a-f]{64}", reserved["payload_digest"])
           and reserved["digest"] == digest(reserved) and reserved["operation_key"] == key
           and reserved["run_id"] == run_id and reserved["plan_digest"] == pin["request_digest"]
           and reserved["configuration_digest"] == pin["configuration_digest"])
    # Reopen the configured owner's original event, proposal and snapshot. Its
    # provider patch and the eventual Git diff are different representations.
    observed = receipt(store, repository=c["repository"], candidate=c, run_id=run_id)
    native = observed["implementation"]
    _check(observed["state"] == "candidate_observed" and observed["independently_accepted"] is False
           and native["run_id"] == run_id and native["provider"] == _CODE_PROVIDER
           and native["requested_model"] == _CODE_MODEL
           and type(native["controller_submissions"]) is int and native["controller_submissions"] == _SUBMISSIONS
           and native["configuration_digest"] == pin["configuration_digest"]
           and native["request_digest"] == pin["request_digest"])
    event_sha = native["native_event"]["sha256"]
    event = loads(store.get_blob(event_sha))
    files = event["proposal"]["files"]
    checks = pin["expectations"]
    # Only regular postimages have a verifier in this synthetic route.
    _check(files and len(checks) == len(files) == len({item["path"] for item in checks}) and all(type(f["after"]) is dict for f in files)
           and {row["path"]: row["sha256"] for row in checks} == {f["path"]: f["after"]["sha256"] for f in files})
    # Recompute the exact Review snapshot independently from the committed,
    # already matched and size-bounded regular-file postimages.
    snapshot = {}
    for file in files:
        blob = git(Path(c["repository"]), "cat-file", "blob", c["commit"] + ":" + file["path"], binary=True,
                   failure_code="candidate_source_mismatch")
        _check(_sha(blob) == file["after"]["sha256"])
        snapshot[file["path"]] = blob.decode("utf-8")
    _check(_wire_sha(snapshot) == packet["snapshot_sha256"] and set(snapshot) == set(packet["inventory"]["paths"]))
    impl = {k: native[k] for k in ("request_digest", "configuration_digest", "provider",
                                   "controller_submissions", "proposal_digest", "patch_sha256")}
    impl.update(command_id=key, reservation_sha256=reserved["digest"], native_event_sha256=event_sha)
    return {**_common(run_id, binding), "state": "candidate_observed", "independently_accepted": False,
            "implementation": impl, "candidate": c, "snapshot_sha256": packet["snapshot_sha256"],
            "inventory_sha256": digest(packet["inventory"]),
            "developer_checks": {"kind": "approved_postimages", "passed": checks}}


def _review(packet, installed):
    info, docs = packet["review"], packet["documents"]
    capture, request = info["capture"], info["admission"]
    candidate = packet["settings"]["candidate"]
    fixture = packet["settings"]["admission"]["fixture_sha256"]
    _check(set(docs) == set(_DOCS) and set(capture) == {*_DOCS, "exit_code", "revision"}
           and type(capture["exit_code"]) is int and capture["exit_code"] == 0
           and type(capture["revision"]) is int and capture["revision"] > 0
           and all(_sha(docs[name]) == capture[name] for name in _DOCS)
           and info["wheel_sha256"] == WHEEL_SHA256)
    _check(info["launcher_sha256"] == packet["launcher_sha256"]
           and request["snapshot_sha256"] == packet["snapshot_sha256"])
    result, outcome, typed = (loads(docs[name]) for name in _DOCS)
    _check(set(request) == {"schema", "invocation_id", "base_sha", "head_sha", "diff_sha256",
                            "snapshot_sha256", "config_sha256", "fixture_sha256", "provider", "model"}
           and set(info) == {"operation_id", "task_id", "attempt_id", "admission", "capture",
                             "receipt_sha256", "wheel_sha256", "launcher_sha256"}
           and all(type(info[k]) is str and info[k] for k in ("operation_id", "task_id", "attempt_id"))
           and re.fullmatch(r"[0-9a-f]{64}", info["receipt_sha256"])
           and installed.wheel_sha256 == WHEEL_SHA256 and request == typed["admission"]
           and canonical_bytes(typed["inventory"]) == canonical_bytes(packet["inventory"])
           and request["schema"] == _REQUEST
           and re.fullmatch(r"[0-9a-f]{64}", request["invocation_id"])
           and request["base_sha"] == candidate["base_commit"] and request["head_sha"] == candidate["commit"]
           and request["diff_sha256"] == candidate["diff_sha256"]
           and request["config_sha256"] == _CONFIG
           and request["provider"] == result["provider"] == _REVIEW_PROVIDER
           and request["model"] == result["model"] == _REVIEW_MODEL
           and request["fixture_sha256"] == fixture and result["comments"] == [])
    subject = {"base_commit": candidate["base_commit"], "candidate_commit": candidate["commit"],
               "diff_sha256": candidate["diff_sha256"]}
    validate_review_documents(result, outcome, schemas=installed.schemas, diff=packet["patch"],
                              inventory=typed["inventory"], subject=subject, exit_code=capture["exit_code"],
                              qualification=_QUALIFICATION, expected_provider=_REVIEW_PROVIDER)
    stage = typed["stage_output"]
    _check(set(stage) == {"summary", "candidates"} and stage["candidates"] == []
           and type(stage["summary"]) is str and stage["summary"].strip() == result["summary"]
           and result["summary"] and result["learning_proposals"] == []
           and result["evidence_policy"] == "legacy" and outcome["stage_summary"] == {_STAGE: "complete"}
           and canonical_bytes([outcome["provider_calls"], outcome["retry_attempts"], outcome["structural_retries"]])
           == canonical_bytes(list(_INTERACTIONS)))
    verified = {"summary": result["summary"], "comments": [], "provider": _REVIEW_PROVIDER, "model": _REVIEW_MODEL,
                "review_status": "complete", "learning_proposals": [], "evidence_policy": "confirmed",
                "review_verdict": {"schema_version": "1.0", "policy_digest": _POLICY, "selected_admission": "",
                                   "selected_comments_sha256": _sha(b"[]"), "unselected_blocking_defect": False,
                                   "unselected_human_decision": False}}
    stage_sha = _wire_sha(stage)
    expected = {"schema": _EVIDENCE, "admission": request, "inventory": typed["inventory"],
                "coverage": result["coverage"], "stage": _STAGE, "stage_output": stage,
                "response_sha256": fixture, "stage_output_sha256": stage_sha,
                "result_sha256": capture["result"], "outcome_sha256": capture["outcome"],
                "exit_code": capture["exit_code"],
                "verification": {"decisions": [], "result": verified, "unpublished": 0, "policy_sha256": _POLICY}}
    _check(canonical_bytes(typed) == canonical_bytes(expected))


def _key(run_id, kind):
    return "manager-handoff-v1:" + run_id + ":" + kind


def _load(store, run_id, kind):
    ref = store.setting(_key(run_id, kind))
    if ref is None:
        return None
    data = loads(store.get_blob(ref["sha256"]))
    _check(ref == {"sha256": digest(data)} and data["schema"] == _SCHEMA and data["run_id"] == run_id
           and data["qualification"] == _QUALIFICATION and data["publication"] is None
           and data["native_app_approval"] == "not_observed")
    if kind == "freeze":
        _check(data["state"] == "candidate_observed" and data["independently_accepted"] is False
               and digest(data["candidate"]) == data["binding"]["candidate_sha256"])
        store.get_blob(data["implementation"]["native_event_sha256"])
        store.get_blob(data["candidate"]["diff_sha256"])
    else:
        _check(data["state"] == "accepted" and data["independently_accepted"] is True)
        for key in _DOCS:
            store.get_blob(data["review"]["capture"][key])
    return data


def _read(store, run_id):
    with store.transaction():
        frozen, settled = (_load(store, run_id, k) for k in ("freeze", "settle"))
    _check(frozen and (not settled or (settled["frozen_sha256"] == digest(frozen)
                                     and settled["binding"] == frozen["binding"])))
    return settled or frozen


def _retain(store, run_id, phase, message):
    ref = store.put_blob(canonical_bytes(message), redaction_version="private-v1")
    name = _key(run_id, phase)
    # Blobs alone never grant acceptance. Only an atomic, immutable reference
    # bound to the original freeze can commit settlement, including on retry.
    with store.transaction() as db:
        if phase == "settle":
            frozen = _load(store, run_id, "freeze")
            _check(frozen and digest(frozen) == message["frozen_sha256"])
        current = _load(store, run_id, phase)
        if current is None:
            if phase == "freeze":
                _check(store.setting(_key(run_id, "settle")) is None)
            db.execute("INSERT INTO settings VALUES(?,?)", (name, canonical_bytes({"sha256": ref["sha256"]}).decode()))
        else:
            _check(canonical_bytes(message) == canonical_bytes(current))
        return _load(store, run_id, phase)


def _check_location(path, identity):
    stat = path.stat()
    _check(path.is_dir() and path.resolve(strict=True) == path and [stat.st_dev, stat.st_ino] == identity
           and all(type(v) is int for v in identity))


def handoff(store, phase, *, run_id, journal, operation_id):
    try:
        _check(str(uuid.UUID(run_id)) == run_id)
        if phase == "read":
            _check(journal is None and operation_id is None)
            return _read(store, run_id)
        _check(phase in ("freeze", "settle") and journal and operation_id)
        settle = phase == "settle"
        packet = _manager(journal, operation_id, settle=settle)
        settings = packet["settings"]
        _check(packet["schema"] == _MANAGER and settings["run_id"] == run_id
               and packet["binding"]["operation_id"] == operation_id and str(store.root) == settings["state_dir"])
        _check_location(store.root, packet["state_identity"])
        repo = Path(settings["candidate"]["repository"])
        _check_location(repo, packet["checkout_identity"])
        installed = installed_typed_review(sys.executable, packet["launcher_sha256"])
        validate_inventory(packet["inventory"], diff=packet["patch"], schemas=installed.schemas)
        with store.guard(run_id, "verify"):
            if settle:
                frozen = _load(store, run_id, "freeze")
                _check(frozen and digest(frozen) == packet["frozen_sha256"])
                _review(packet, installed)
                prior = _load(store, run_id, phase)
                if prior is not None:
                    _check(canonical_bytes(prior["review"]) == canonical_bytes(packet["review"])
                           and prior["frozen_sha256"] == digest(frozen)
                           and prior["binding"] == frozen["binding"] == packet["binding"])
                    return prior
            observed = _verify_owner(store, run_id, packet)
            _check_location(repo, packet["checkout_identity"])
            _check_location(store.root, packet["state_identity"])
            if not settle:
                store.put_blob(packet["patch"], media_type="text/x-diff", redaction_version="private-v1")
                return _retain(store, run_id, phase, observed)
            _check(canonical_bytes(observed) == canonical_bytes(frozen))
            for raw in packet["documents"].values():
                store.put_blob(raw, redaction_version="private-v1")
            return _retain(store, run_id, phase, {**_common(run_id, packet["binding"]), "state": "accepted",
                           "independently_accepted": True, "frozen_sha256": digest(frozen), "review": packet["review"]})
    except CodeSenseiError:
        raise
    except (OSError, ValueError, TypeError, KeyError, AttributeError, ImportError, sqlite3.Error, RecursionError):
        refuse("manager_handoff_mismatch")

"""One authorized append. Every later delivery is a lookup, never another send."""
from __future__ import annotations

import http.client
from pathlib import Path
import sqlite3
import subprocess
import time

from .outbound_privacy import refuse_opaque_outbound
from .artifact_io import read_regular
from .autofix_publish_contract import (
    INTENT_DOMAIN, RECEIPT, RECEIPT_DOMAIN, authenticated, delegated, exact, identity, require, seal, subject,
)
from .autofix_publish_control import Controller
from .errors import CodeSenseiError
from .store import Store, encode
from .validation import MAX_DOCUMENT_BYTES, digest, loads

_FAILURES = (CodeSenseiError, OSError, sqlite3.Error, ValueError, TypeError, KeyError, AttributeError,
             IndexError, http.client.HTTPException, subprocess.SubprocessError)


class _Journal:
    def __init__(self, owner, operation):
        self.store = owner.store
        self.key = owner.keys.receipt
        self.prefix = "autofix-publish:" + operation + ":"

    def _document(self, name, payload):
        return seal({"store_uuid": self.store.store_uuid, "name": self.prefix + name, "payload": payload},
                    self.key, INTENT_DOMAIN)

    def get(self, name):
        row = self.store.setting(self.prefix + name)
        if row is None:
            return None
        body = authenticated(row, self.key, INTENT_DOMAIN)
        require(exact(row, self._document(name, body["payload"])), "autofix_journal_mismatch")
        return body["payload"]

    def insert(self, name, payload):
        with self.store.transaction() as db:
            row = self._document(name, payload)
            result = db.execute("INSERT OR IGNORE INTO settings VALUES (?,?)", (self.prefix + name, encode(row)))
            if result.rowcount == 1:
                return True
            require(self.get(name) is not None, "autofix_journal_mismatch")
            return False


def _result(auth, status, reason, *, head=None, receipt=None):
    return {"schema": "sensei.autofix-publish-result/1", "status": status, "reason": reason,
            "operation_key": auth["operation_key"], "proposal_digest": auth["proposal_digest"],
            "expected_head_sha": auth["expected_head_sha"], "observed_head_sha": head,
            "current": receipt is not None and head == receipt["body"]["commit_sha"], "receipt": receipt}


def _matches(intent, row):
    auth = intent["auth"]
    authors = [intent["publisher_id"]]
    if intent["coauthor_id"] is not None:
        authors.append(intent["coauthor_id"])
    return (identity(row["commit_sha"], 40) and row["parents"] == [auth["expected_head_sha"]]
            and row["tree_sha"] == auth["tree_sha"] and row["message"] == intent["message"]
            and exact(row["author_id"], intent["publisher_id"])
            and exact(row["committer_id"], intent["committer_id"]) and exact(row["authors"], authors)
            and (row["signature"] == "verified" or row["signature"] == "unsigned" and not intent["signature_required"]))


def _receipt(owner, intent, row):
    keys = ("operation_key", "proposal_digest", "request_sha256", "verification_digest", "repository",
            "repository_id", "pull_request", "head_ref", "expected_head_sha", "tree_sha", "policy_sha256",
            "actor_id", "source_kind", "source_id", "source_sha256", "route")
    body = {key: intent["auth"][key] for key in keys}
    body.update({key: intent[key] for key in ("authorization_sha256", "publisher_id", "qualification", "dco",
                                             "coauthor_id")})
    body.update({key: row[key] for key in ("author_id", "committer_id", "commit_sha", "signature")})
    body.update(schema=RECEIPT, code_role="implementation", recorded_at=int(time.time()))
    return seal(body, owner.keys.receipt, RECEIPT_DOMAIN) | {"receipt_digest": digest(body)}


def _head(branch, auth):
    try:
        return branch.head(auth)
    except _FAILURES:
        return None


def _reconcile(selected, owner, journal):
    """An immutable receipt may outlive the branch. Recheck currency separately."""
    auth = selected.auth
    refusal = journal.get("refusal")
    if refusal is not None:
        return _result(auth, "refused", refusal["reason"])
    intent = journal.get("intent")
    if intent is None or journal.get("send") is None:
        return _result(auth, "held", "autofix_intent_unresolved")
    require(intent["auth"]["proposal_digest"] == auth["proposal_digest"]
            and intent["auth"]["operation_key"] == auth["operation_key"], "autofix_journal_mismatch")
    require(journal.get("send") == {"intent_sha256": digest(intent)}
            and journal.get("claim") == {"authorization_sha256": intent["authorization_sha256"]},
            "autofix_journal_mismatch")
    discrepancy = journal.get("discrepancy")
    if discrepancy is not None:
        return _result(auth, "discrepant", "autofix_commit_mismatch", head=discrepancy["observed_head_sha"])
    result = journal.get("receipt")
    if result is not None:
        body = authenticated(result, owner.keys.receipt, RECEIPT_DOMAIN, label="receipt_digest")
        require(body["authorization_sha256"] == intent["authorization_sha256"]
                and body["proposal_digest"] == auth["proposal_digest"]
                and body["operation_key"] == auth["operation_key"], "autofix_journal_mismatch")
    try:
        profile = owner.profile(selected)
        require(intent["profile_sha256"] == digest(profile), "autofix_profile_changed")
        owner.fence(profile, auth["operation_key"], journal._document("intent", intent), create=False)
        branch = owner.branch(selected, profile)
    except _FAILURES:
        if result is not None:
            return _result(auth, "confirmed", "autofix_head_unavailable", receipt=result)
        return _result(auth, "held", "autofix_publisher_unavailable")
    current = _head(branch, intent["auth"])
    if result is not None:
        return _result(auth, "confirmed", None if current else "autofix_head_unavailable", head=current, receipt=result)
    ack = journal.get("ack")
    start = ack["commit_sha"] if ack else current
    if not identity(start, 40):
        return _result(auth, "held", "autofix_write_unresolved", head=current)
    rows = branch.lookup(intent, start)
    if ack:
        matches = [row for row in rows if row["commit_sha"] == start]
    else:
        marker = "CodeSensei-Operation: " + auth["operation_key"]
        matches = [row for row in rows if marker in row["message"].split("\n")]
    if len(matches) != 1:
        return _result(auth, "held", "autofix_write_unresolved", head=current)
    observed = matches[0]
    # A copied trailer in unrelated history is not evidence about our write.
    # Only the acknowledged OID can make a wrong parent a known discrepancy.
    if not ack and observed["parents"] != [intent["auth"]["expected_head_sha"]]:
        return _result(auth, "held", "autofix_write_unresolved", head=current)
    if not _matches(intent, observed):
        journal.insert("discrepancy", {"commit_sha": observed["commit_sha"], "observed_head_sha": current,
                                       "observation_sha256": digest(observed)})
        return _result(auth, "discrepant", "autofix_commit_mismatch", head=current)
    if not ack and auth["route"] == "local" and not branch.confirmed_update(intent, observed["commit_sha"]):
        return _result(auth, "held", "autofix_actor_unverified", head=current)
    if not ack and auth["route"] == "hosted" and observed["signature"] != "verified":
        return _result(auth, "held", "autofix_actor_unverified", head=current)
    receipt = _receipt(owner, intent, observed)
    if not journal.insert("receipt", receipt):
        receipt = journal.get("receipt")
        prior = authenticated(receipt, owner.keys.receipt, RECEIPT_DOMAIN, label="receipt_digest")
        require(prior["commit_sha"] == observed["commit_sha"], "autofix_journal_mismatch")
    return _result(auth, "confirmed", None, head=_head(branch, intent["auth"]), receipt=receipt)


def publish(owner, *, authorization, proposal, apply=False, push=False):
    """The caller supplies a trusted controller, never a transport in an input file."""
    require(type(apply) is bool and type(push) is bool and apply == push, "autofix_explicit_push_required")
    selected = subject(authorization, proposal, owner.keys,
                       delegation_key=owner.delegation_key() if delegated(authorization) else None)
    auth = selected.auth
    journal = _Journal(owner, auth["operation_key"])
    try:
        if journal.get("claim") is not None:
            return _reconcile(selected, owner, journal)
    except _FAILURES:
        return _result(auth, "held", "autofix_write_unresolved")
    if not apply:
        return _result(auth, "held", "autofix_publication_unobserved")
    refuse_opaque_outbound()
    try:
        if selected.invalid_confirmation():
            return _result(auth, "refused", "autofix_grant_revoked")
        if not journal.insert("claim", {"authorization_sha256": selected.authorization_sha256}):
            return _reconcile(selected, owner, journal)
        require(all(journal.get(key) is None for key in ("intent", "send", "ack", "receipt", "refusal", "discrepancy")),
                "autofix_journal_mismatch")
        try:
            profile, grant, intent, files = owner.prepare(selected)
            branch = owner.branch(selected, profile)
            require(journal.insert("intent", intent), "autofix_intent_unresolved")
            owner.fence(profile, auth["operation_key"], journal._document("intent", intent), create=True)
            branch.preflight(selected, profile, grant)
            # Check revocation, the exact admission, independent evidence and
            # expiry again after remote reads and immediately before sending.
            def recheck():
                _, _, current, fresh = owner.prepare(selected)
                require(exact(intent, current) and fresh == files, "autofix_grant_revoked")

            recheck()
            require(journal.insert("send", {"intent_sha256": digest(intent)}), "autofix_intent_unresolved")
        except CodeSenseiError as exc:
            if exc.effect_outcome == "uncertain" or exc.code == "artifact_file_invalid":
                return _result(auth, "held", "autofix_control_unavailable")
            journal.insert("refusal", {"reason": exc.code})
            return _result(auth, "refused", exc.code)
        try:
            oid = branch.send(intent, files, recheck=recheck)
            require(identity(oid, 40), "autofix_acknowledgement_missing")
            journal.insert("ack", {"commit_sha": oid})
        except _FAILURES:
            # The request may have committed. Only authenticated observation can
            # settle this, even for a timeout that looks like a pre-send error.
            pass
        return _reconcile(selected, owner, journal)
    except _FAILURES:
        return _result(auth, "held", "autofix_write_unresolved")


def command(args):
    """Existing private publisher State only. Never initialize, enroll or infer a writer."""
    require(args.state_dir and Path(args.state_dir).is_absolute() and args.json, "autofix_publisher_disabled")
    apply = args.action == "apply"
    require(not apply or args.push, "autofix_explicit_push_required")

    def private(path):
        selected = Path(path).absolute()
        return loads(read_regular(selected.parent, selected.name, private=True, max_bytes=MAX_DOCUMENT_BYTES))

    with Store(args.state_dir, _existing_only=True) as store:
        return publish(Controller(store), authorization=private(args.authorization),
                       proposal=private(args.proposal), apply=apply, push=apply)

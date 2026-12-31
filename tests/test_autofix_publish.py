"""Count synthetic requests and exercise a private, disposable bare Git receiver."""
from __future__ import annotations

import base64
from copy import deepcopy
import hashlib
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

from code_sensei.autofix_contract import operation_key
from code_sensei.autofix_publish import publish
from code_sensei.autofix_publish_contract import (
    AUTH, AUTH_DOMAIN, DELEGATED, DELEGATED_DOMAIN, DELEGATION_DOMAIN, EVIDENCE_DOMAIN, GRANT_DOMAIN,
    POLICY_DOMAIN, PROPOSAL_DOMAIN, RECEIPT_DOMAIN,
    Keys, authenticated, publication_key, seal, sha, subject,
)
from code_sensei.autofix_publish_control import Controller
from code_sensei.autofix_publish_git import BareGitBranch
from code_sensei.autofix_publish_github import GitHubBranch
from code_sensei.errors import CodeSenseiError
from code_sensei.store import Store
from code_sensei.validation import canonical_bytes, digest, loads

FIXTURE = Path(__file__).resolve().parent / "fixtures" / "autofix" / "publish-proposal.json"
KEYS = Keys(*(bytes([number]) * 32 for number in range(1, 6)))
AFTER = "def sell(stock):\n    return stock - 1\n"
PUBLISHER = 41
COMMITTER = 42
NEW = "7" * 40
MOVED = "8" * 40


def private(path, value):
    path.write_bytes(value if type(value) is bytes else canonical_bytes(value))
    path.chmod(0o600)


def blob(value):
    raw = value.encode()
    return hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()


class FakeAPI:
    """A synthetic GitHub API server. No transport or process credentials."""
    def __init__(self, request, tree):
        self.request = request
        self.tree = tree
        self.head = request["head_sha"]
        self.commits = []
        self.mutations = []
        self.reads = []
        self.permission = True
        self.protected = False
        self.base_ref, self.default_ref = "main", "stable"
        self.before = self.after = None

    def __call__(self, method, path, body=None):
        if method == "GET":
            self.reads.append(path)
            if path == "/user":
                return {"id": PUBLISHER, "login": "writer", "type": "User"}
            if "/collaborators/" in path:
                actor = PUBLISHER if "/writer/" in path else 99
                return {"user": {"id": actor, "type": "User"}, "permission": "write",
                        "role_name": "maintain" if self.permission else "read"}
            if "/pulls/" in path:
                return {"number": 42, "state": "open", "merged": False, "user": {"id": 600},
                        "head": {"repo": {"id": self.request["repository_id"]}, "ref": "fix/stock", "sha": self.head},
                        "base": {"repo": {"id": self.request["repository_id"]}, "ref": self.base_ref, "sha": self.request["base_sha"]}}
            if "/branches/" in path:
                return {"name": "fix/stock", "commit": {"sha": self.head}, "protected": self.protected}
            return {"id": self.request["repository_id"], "full_name": self.request["repository"], "default_branch": self.default_ref, "archived": False,
                    "disabled": False, "owner": {"id": 900, "type": "Organization"}, "permissions": {"push": True}}
        assert path == "/graphql" and method == "POST"
        if body["query"].startswith("query"):
            self.reads.append("history")
            rows = list(self.commits)
            start = body["variables"]["oid"]
            if not rows or rows[0]["oid"] != start:
                rows.insert(0, {"oid": start, "message": "Other", "tree": {"oid": "d" * 40},
                                "parents": {"nodes": []}, "signature": None, "author": None,
                                "committer": None, "authors": {"nodes": []}})
            return {"data": {"repository": {"databaseId": self.request["repository_id"], "object": {"history": {"nodes": rows}}}}}
        assert "createCommitOnBranch" in body["query"]
        data = body["variables"]["input"]
        self.mutations.append(data)
        if self.before:
            self.before()
        if self.head is None or data["expectedHeadOid"] != self.head:
            raise OSError("synthetic conditional update refused")
        actor = {"user": {"databaseId": PUBLISHER}}
        self.commits.append({"oid": NEW, "message": data["message"]["headline"] + "\n\n" + data["message"]["body"],
                             "tree": {"oid": self.tree}, "parents": {"nodes": [{"oid": self.head}]},
                             "author": actor, "committer": {"user": {"databaseId": COMMITTER}},
                             "authors": {"nodes": [actor]}, "signature": {"isValid": True, "wasSignedByGitHub": True}})
        self.head = NEW
        if self.after:
            self.after()
        return {"data": {"createCommitOnBranch": {"commit": {"oid": NEW}, "clientMutationId": data["clientMutationId"]}}}


@unittest.skipUnless(os.name == "posix", "Private State requires POSIX")
class PublisherTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.store = Store(self.root / "state")
        self.addCleanup(self.store.close)
        self.control = self.store.root / "autofix-publisher"
        self.control.mkdir(mode=0o700)
        for name, key in vars(KEYS).items():
            private(self.control / (name + ".key"), key)
        self.fence = self.root / "fence"
        self.fence.mkdir(mode=0o700)
        self.now = int(time.time())
        self.build()

    def build(self, *, receiver=None, changes=None):
        frame = loads(FIXTURE.read_bytes())["body"]
        result, proof = frame["result"], frame["verification"]
        request = frame["request"]
        request["expires_at"] = self.now + 3600
        if changes:
            changes(request, proof, result)
        request["operation_key"] = operation_key(request)
        proof["request_sha256"] = result["request_sha256"] = digest(request)
        proof["operation_key"] = result["operation_key"] = request["operation_key"]
        proof["head_sha"] = request["head_sha"]
        proof["candidate_files"][0]["blob_sha"] = blob(AFTER)
        proof["digest"] = digest(proof)
        self.proposal = seal(frame, KEYS.proposal, PROPOSAL_DOMAIN) | {"proposal_digest": digest(frame)}
        self.request = request
        self.auth = {key: request[key] for key in ("repository", "repository_id", "pull_request", "head_ref",
                                                   "policy_sha256", "actor_id", "source_kind", "source_id", "source_sha256")}
        self.auth.update(schema=AUTH, operation_key=publication_key(digest(frame)), proposal_digest=digest(frame),
                         request_sha256=digest(request), verification_digest=proof["digest"],
                         expected_head_sha=request["head_sha"], tree_sha=proof["tree_sha"],
                         changed_paths=["src/stock.py"], confirmed_at=self.now - 5, expires_at=self.now + 1800,
                         route="local" if receiver else "hosted", push=True)
        if request["source_kind"] == "cli":
            self.auth["source_sha256"] = sha(b"fresh manual confirmation")
        self.profile = {"schema": "sensei.autofix-publisher/1", "store_uuid": self.store.store_uuid,
                        "enabled": True, "qualification": "synthetic", "route": self.auth["route"],
                        "expires_at": self.now + 3000, "repository_id": request["repository_id"], "repository": request["repository"],
                        "policy_sha256": request["policy_sha256"], "publisher_id": PUBLISHER,
                        "committer_id": PUBLISHER if receiver else COMMITTER, "signature_required": not receiver,
                        "signature_qualified": not receiver, "dco_required": False, "coauthor": None,
                        "credential": None if receiver else {"kind": "fine-grained-pat", "actor_id": PUBLISHER,
                            "repositories": [request["repository_id"]], "permissions": {"contents": "write", "metadata": "read",
                            "pull_requests": "read"}, "expires_at": self.now + 3000, "sha256": "c" * 64,
                            "membership": "organization_member", "approved": True},
                        "receiver": receiver, "code_build_sha256": frame["code_build_sha256"],
                        "review_build_sha256": frame["review_build_sha256"], "fence": str(self.fence),
                        "approval_sha256": "b" * 64, "max_preflight_age_seconds": 60}
        self.files = {"schema": "sensei.autofix-postimages/1", "qualification": "local" if receiver else "synthetic",
                      "proposal_digest": digest(frame), "request_sha256": digest(request),
                      "result_sha256": digest(result), "verification_digest": proof["digest"],
                      "files": {"src/stock.py": AFTER}}
        self.grant = {"schema": "sensei.autofix-publish-grant/1", "previewed_at": self.now - 10,
                      "checked_at": self.now - 2, "expires_at": self.now + 1000, "actor_login": "reviewer",
                      "review_active": True, "source_unchanged": True, "permission_current": True,
                      "publisher_eligible": True, "policy_current": True, "open": True, "protected": False,
                      "base_ref": "main", "default_ref": "stable", "head_sha": request["head_sha"],
                      "base_sha": request["base_sha"], "head_repository_id": request["head_repository_id"],
                      "signoff": None, "coauthor_id": None}
        self.owner = Controller(self.store)
        self.api = FakeAPI(request, proof["tree_sha"])
        if receiver is None:
            self.owner.branch = lambda selected, profile: GitHubBranch(self.api)
        self.install()

    def install(self):
        self.authorization = seal(self.auth, KEYS.authorization, AUTH_DOMAIN)
        self.grant.update(authorization_sha256=digest(self.authorization), profile_sha256=digest(self.profile))
        private(self.control / "profile.json", self.profile)
        private(self.control / (digest(self.authorization) + ".grant"), seal(self.grant, KEYS.grant, GRANT_DOMAIN))
        private(self.control / (self.auth["proposal_digest"] + ".postimages"),
                seal(self.files, KEYS.evidence, EVIDENCE_DOMAIN))
        private(self.root / "auth.json", self.authorization)
        private(self.root / "proposal.json", self.proposal)

    def send(self, *, read=False):
        return publish(self.owner, authorization=self.authorization, proposal=self.proposal, apply=not read, push=not read)

    def delegate(self, comment=b"original comment"):
        def issued(request, proof, result):
            request.update(source_kind="issue_comment", source_id=71, source_sha256=sha(comment))

        self.build(changes=issued)
        self.delegation_key = b"d" * 32
        self.explicit = seal(self.auth | {"source_id": 72, "source_sha256": sha(b"second comment")},
                             KEYS.authorization, AUTH_DOMAIN)
        self.policy = {"schema": "sensei.autofix-delegation-policy/1", "enabled": True,
                       "profile_sha256": digest(self.profile), "actor_id": self.auth["actor_id"],
                       "owner_opt_in_sha256": sha(b"owner"), "accepted_design_sha256": sha(b"decision"),
                       "qualification_sha256": sha(b"fixture qualification"), "executable_sha256": sha(b"launcher"),
                       "expires_at": self.auth["expires_at"]}
        original = {k: self.profile[k] for k in ("review_build_sha256", "code_build_sha256", "qualification", "route",
                                                  "publisher_id", "committer_id", "signature_required", "dco_required")}
        original.update({k: self.policy[k] for k in ("qualification_sha256", "owner_opt_in_sha256",
                                                    "accepted_design_sha256", "executable_sha256", "expires_at")})
        original.update(schema="sensei.autofix-delegation/1", request=self.request,
                        confirmed_at=self.auth["confirmed_at"], effects=["propose", "publish"], coauthor_id=None)
        self.auth.update(schema=DELEGATED, source_kind="delegated_issue_comment",
                         qualification_sha256=self.policy["qualification_sha256"],
                         delegation_sha256=digest(seal(original, self.delegation_key, DELEGATION_DOMAIN)))
        self.grant["previewed_at"] = None
        self.install_delegation()

    def install_delegation(self):
        self.authorization = seal(self.auth, self.delegation_key, DELEGATED_DOMAIN)
        self.grant["authorization_sha256"] = digest(self.authorization)
        private(self.control / "delegation.key", self.delegation_key)
        private(self.control / "delegation.json", seal(self.policy, KEYS.grant, POLICY_DOMAIN))
        private(self.control / (digest(self.authorization) + ".grant"), seal(self.grant, KEYS.grant, GRANT_DOMAIN))
        private(self.root / "auth.json", self.authorization)

    def test_delegated_comment_recovers_once_across_mode_disable_and_explicit_confirmation(self):
        self.delegate()

        def lost():
            raise TimeoutError()

        self.api.after = lost
        result = self.send()
        self.assertEqual(result["status"], "confirmed", result)
        receipt = result["receipt"]["body"]
        self.assertEqual(receipt["source_kind"], "delegated_issue_comment")
        self.assertEqual(receipt["source_id"], 71)
        self.assertEqual(receipt["authorization_sha256"], digest(self.authorization))
        self.assertEqual(receipt["dco"], "absent")
        self.assertNotIn("Signed-off-by", self.api.mutations[0]["message"]["body"])
        self.policy["enabled"] = False
        self.install_delegation()
        self.assertEqual(result, self.send(read=True))
        self.authorization = self.explicit
        self.assertEqual(result, self.send())
        self.assertEqual(len(self.api.mutations), 1)

    def test_delegated_cannot_use_explicit_key_or_a_different_event(self):
        self.delegate()
        for key, domain, fields in [
            (KEYS.authorization, AUTH_DOMAIN, {}), (KEYS.authorization, DELEGATED_DOMAIN, {}),
            (self.delegation_key, AUTH_DOMAIN, {}), (self.delegation_key, DELEGATED_DOMAIN, {"actor_id": 98}),
            (self.delegation_key, DELEGATED_DOMAIN, {"source_sha256": "2" * 64}),
            (self.delegation_key, DELEGATED_DOMAIN, {"source_id": 99}),
            (self.delegation_key, DELEGATED_DOMAIN, {"route": "local"}),
        ]:
            self.authorization = seal(self.auth | fields, key, domain)
            with self.assertRaises(CodeSenseiError):
                self.send()
        self.authorization = seal(self.auth, self.delegation_key, DELEGATED_DOMAIN)
        private(self.control / "delegation.key", KEYS.authorization)
        with self.assertRaises(CodeSenseiError):
            self.send()
        self.assertEqual(self.api.mutations, [])

    def test_explicit_schema_is_required_even_with_valid_authorization_seal(self):
        for schema in ("sensei.autofix-publish/2", "", None, 1, DELEGATED):
            with self.subTest(schema=schema):
                self.authorization = seal(self.auth | {"schema": schema}, KEYS.authorization, AUTH_DOMAIN)
                with self.assertRaises(CodeSenseiError):
                    subject(self.authorization, self.proposal, KEYS, delegation_key=b"d" * 32)
                with self.assertRaises(CodeSenseiError):
                    self.send()
        self.assertEqual(self.api.mutations, [])
        self.assertIsNone(self.store.setting("autofix-publish:" + self.auth["operation_key"] + ":claim"))

    def test_delegation_key_must_differ_from_every_role_at_both_boundaries(self):
        self.delegate()
        for role in ("proposal", "authorization", "evidence", "grant", "receipt"):
            with self.subTest(role=role):
                role_key = getattr(KEYS, role)
                duplicate = bytes(bytearray(role_key))
                self.assertIsNot(duplicate, role_key)
                private(self.control / "delegation.key", duplicate)
                with self.assertRaises(CodeSenseiError) as controller:
                    self.owner.delegation_key()
                self.assertEqual(controller.exception.code, "autofix_hosted_mode_unqualified")
                envelope = seal(self.auth, duplicate, DELEGATED_DOMAIN)
                with self.assertRaises(CodeSenseiError) as contract:
                    subject(envelope, self.proposal, KEYS, delegation_key=duplicate)
                self.assertEqual(contract.exception.code, "autofix_hosted_mode_unqualified")
        self.assertEqual(self.api.mutations, [])

    def test_delegation_requires_both_the_authenticated_proposal_and_the_original_event(self):
        self.delegate()
        original = self.auth["delegation_sha256"]
        self.request["source_sha256"] = self.auth["source_sha256"] = sha(b"changed comment")
        self.install_delegation()
        with self.assertRaises(CodeSenseiError) as invalid:
            self.send()
        self.assertEqual(invalid.exception.code, "autofix_authentication_failed")
        self.delegate(comment=b"changed comment")
        self.assertNotEqual(original, self.auth["delegation_sha256"])
        self.auth["delegation_sha256"] = original
        self.install_delegation()
        self.assertEqual(self.send()["reason"], "autofix_hosted_mode_unqualified")
        self.assertEqual(self.api.mutations, [])

    def test_delegated_recovery_only_observes_the_original_validated_intent(self):
        self.delegate()
        result = self.send()
        self.assertEqual(result["status"], "confirmed")
        self.grant["previewed_at"] = self.now - 10
        self.install_delegation()
        with patch.object(self.owner, "read", wraps=self.owner.read) as read:
            self.assertEqual(self.send(read=True), result)
            self.assertEqual(self.send(), result)
        self.assertFalse(any(call.args[0].endswith(".grant") for call in read.call_args_list))
        self.assertEqual(len(self.api.mutations), 1)

    def test_withdrawn_delegation_stops_before_grant_read(self):
        self.delegate()
        self.policy["enabled"] = False
        self.install_delegation()
        with patch.object(self.owner, "read", wraps=self.owner.read) as read:
            self.assertEqual(self.send()["reason"], "autofix_hosted_mode_unqualified")
        self.assertFalse(any(call.args[0].endswith(".grant") for call in read.call_args_list))
        self.assertEqual(self.api.mutations, [])

    def test_delegation_rechecks_opt_in_before_sending(self):
        self.delegate()
        original = GitHubBranch.preflight

        def revoke(branch, *args):
            original(branch, *args)
            self.policy["enabled"] = False
            self.install_delegation()

        with patch.object(GitHubBranch, "preflight", new=revoke):
            self.assertEqual(self.send()["reason"], "autofix_hosted_mode_unqualified")
        self.policy["enabled"] = True
        self.install_delegation()
        self.assertEqual(self.send()["status"], "refused")
        self.assertEqual(self.api.mutations, [])

    def test_delegation_requires_the_original_owner_approval(self):
        self.delegate()
        self.policy["owner_opt_in_sha256"] = sha(b"different")
        self.install_delegation()
        self.assertEqual(self.send()["reason"], "autofix_hosted_mode_unqualified")
        self.assertEqual(self.api.mutations, [])

    def test_delegation_cannot_claim_inspection_or_qualify_through_existing_grants(self):
        self.delegate()
        self.grant["previewed_at"] = self.now - 10
        self.install_delegation()
        self.assertEqual(self.send()["reason"], "autofix_grant_revoked")
        self.assertEqual(self.api.mutations, [])

    def test_delegation_without_current_private_policy_is_ineligible(self):
        self.delegate()
        (self.control / "delegation.json").rename(self.root / "withdrawn.json")
        self.assertEqual(self.send()["status"], "held")
        self.assertEqual(self.api.mutations, [])

    def test_explicit_grant_still_requires_manual_preview(self):
        self.grant["previewed_at"] = None
        self.install()
        self.assertEqual(self.send()["reason"], "autofix_grant_revoked")
        self.assertEqual(self.api.mutations, [])

    def test_one_conditional_commit_and_separate_actors(self):
        result = self.send()
        self.assertEqual(result["status"], "confirmed", result)
        self.assertTrue(result["current"])
        receipt = authenticated(result["receipt"], KEYS.receipt, RECEIPT_DOMAIN, label="receipt_digest")
        self.assertEqual((receipt["actor_id"], receipt["publisher_id"], receipt["committer_id"]), (99, 41, 42))
        self.assertEqual(receipt["author_id"], PUBLISHER)
        self.assertEqual(receipt["code_role"], "implementation")
        self.assertEqual(receipt["dco"], "absent")
        self.assertIsNone(receipt["coauthor_id"])
        self.assertEqual(receipt["commit_sha"], NEW)
        self.assertEqual(self.send(read=True), result)
        self.assertEqual(self.send(), result)
        self.assertEqual(len(self.api.mutations), 1)
        mutation = self.api.mutations[0]
        self.assertEqual(mutation["expectedHeadOid"], self.request["head_sha"])
        self.assertEqual(mutation["branch"], {"repositoryNameWithOwner": "example/stock", "refName": "fix/stock"})
        self.assertEqual(mutation["fileChanges"], {"additions": [
            {"path": "src/stock.py", "contents": base64.b64encode(AFTER.encode()).decode()}]})
        self.assertNotIn("Signed-off-by", mutation["message"]["body"])
        self.assertNotIn("Co-authored-by", mutation["message"]["body"])
        self.assertNotIn(AFTER, str(result))

    def test_overlapping_confirmations_recover_original_even_if_source_changed(self):
        first = digest(self.authorization)
        other = seal(self.auth | {"source_kind": "issue_comment", "source_id": 71,
                                  "source_sha256": "f" * 64}, KEYS.authorization, AUTH_DOMAIN)
        observed = []

        def concurrent():
            with Store(self.store.root, _existing_only=True) as store:
                peer = Controller(store)
                peer.branch = self.owner.branch
                observed.append(publish(peer, authorization=other, proposal=self.proposal, apply=True, push=True))

        self.api.before = concurrent
        result = self.send()
        self.assertEqual(observed[0]["status"], "held")
        self.assertEqual(result["status"], "confirmed")
        self.authorization = other
        replay = self.send()
        self.assertEqual(replay, result)
        self.assertEqual(replay["receipt"]["body"]["authorization_sha256"], first)
        self.assertEqual(len(self.api.mutations), 1)

    def test_explicit_requires_an_independent_confirmation_before_claim(self):
        self.auth["source_sha256"] = self.request["source_sha256"]
        self.install()
        self.assertEqual(self.send()["status"], "refused")
        self.assertFalse(self.api.mutations)
        self.build(changes=lambda req, *_: req.update(
            source_kind="issue_comment", source_id=71, source_sha256=sha(b"preview event")))
        for event, fingerprint in ((71, sha(b"preview event")), (71, sha(b"edited")), (72, sha(b"preview event"))):
            self.auth.update(source_id=event, source_sha256=fingerprint)
            self.install()
            self.assertEqual(self.send()["status"], "refused")
            self.assertFalse(self.api.mutations)
        self.auth.update(source_id=72, source_sha256=sha(b"fresh confirmation"))
        self.install()
        self.assertEqual(self.send()["status"], "confirmed")
        self.assertEqual(len(self.api.mutations), 1)

    def test_base_retarget_at_same_commit_invalidates_grant(self):
        self.api.base_ref = "new-base"
        self.assertEqual(self.send()["reason"], "autofix_stale_target")
        self.assertFalse(self.api.mutations)

    def test_changed_default_branch_invalidates_grant(self):
        self.api.default_ref = "new-default"
        self.assertEqual(self.send()["reason"], "autofix_stale_target")
        self.assertFalse(self.api.mutations)

    def test_timeout_after_commit_and_later_advance_recover_one_receipt(self):
        def lost():
            self.api.head = MOVED
            raise TimeoutError()

        self.api.after = lost
        result = self.send()
        self.assertEqual(result["status"], "confirmed")
        self.assertEqual(result["receipt"]["body"]["commit_sha"], NEW)
        self.assertEqual(result["observed_head_sha"], MOVED)
        self.assertFalse(result["current"])
        self.assertEqual(result, self.send())
        self.assertEqual(len(self.api.mutations), 1)

    def test_lost_ack_reconciles_when_new_publication_is_refused(self):
        code = "outbound_privacy_unsupported"
        with patch("code_sensei.autofix_publish.refuse_opaque_outbound",
                   side_effect=CodeSenseiError(code, "Fixture refuses new publication.")):
            with self.assertRaises(CodeSenseiError) as blocked:
                self.send()
            self.assertEqual(blocked.exception.code, code)
        self.assertEqual(self.api.reads, [])
        self.assertEqual(self.api.mutations, [])

        def lost():
            self.api.head = None
            raise TimeoutError()

        self.api.after = lost
        pending = self.send()
        self.assertEqual((pending["status"], pending["reason"]), ("held", "autofix_write_unresolved"))
        self.assertIsNone(pending["receipt"])
        self.assertEqual(len(self.api.mutations), 1)
        self.api.head = NEW
        self.api.permission = False
        self.grant["source_unchanged"] = False
        self.install()
        self.api.reads.clear()

        with patch("code_sensei.autofix_publish.refuse_opaque_outbound",
                   side_effect=CodeSenseiError(code, "Fixture refuses new publication.")) as refusal:
            result = self.send()
            self.assertEqual(result["status"], "confirmed")
            receipt = result["receipt"]["body"]
            self.assertEqual(receipt["commit_sha"], NEW)
            self.assertEqual(receipt["authorization_sha256"], digest(self.authorization))
            self.assertEqual(self.send(), result)
            refusal.assert_not_called()
        self.assertEqual(self.api.reads.count("history"), 1)
        self.assertEqual(len(self.api.mutations), 1)

    def test_no_acknowledgement_before_write_never_retries(self):
        def lost():
            raise TimeoutError()

        self.api.before = lost
        self.assertEqual(self.send()["status"], "held")
        self.api.before = None
        self.assertEqual(self.send()["status"], "held")
        self.assertEqual(len(self.api.mutations), 1)
        self.assertFalse(self.api.commits)

    def test_revoked_permission_has_no_mutation_and_cannot_reopen(self):
        self.api.permission = False
        self.assertEqual(self.send()["reason"], "autofix_permission_revoked")
        self.api.permission = True
        self.assertEqual(self.send()["status"], "refused")
        self.assertEqual(len(self.api.mutations), 0)

    def test_preflight_rechecks_authorization_immediately_before_send(self):
        normal = self.owner.branch

        def branch(selected, profile):
            target = normal(selected, profile)
            check = target.preflight

            def revoke(*args):
                check(*args)
                self.grant["source_unchanged"] = False
                self.install()
            target.preflight = revoke
            return target

        self.owner.branch = branch
        self.assertEqual(self.send()["reason"], "autofix_grant_revoked")
        self.assertEqual(len(self.api.mutations), 0)

    def test_acknowledged_oid_with_rewritten_message_cannot_be_confirmed(self):
        self.api.after = lambda: self.api.commits[0].update(message="Changed remotely")
        result = self.send()
        self.assertEqual(result["status"], "discrepant")
        self.assertIsNone(result["receipt"])
        self.assertEqual(self.send()["status"], "discrepant")
        self.assertEqual(len(self.api.mutations), 1)

    def test_lost_ack_and_missing_marker_remain_unresolved_without_retry(self):
        def rewrite():
            self.api.commits[0]["message"] = "Changed remotely"
            raise TimeoutError()

        self.api.after = rewrite
        result = self.send()
        self.assertEqual(result["status"], "held")
        self.assertEqual(result["reason"], "autofix_write_unresolved")
        self.assertEqual(self.api.head, NEW)
        self.assertIsNone(result["receipt"])
        self.assertEqual(self.send(read=True), result)
        self.assertEqual(self.send(), result)
        self.assertEqual(len(self.api.mutations), 1)

    def test_operation_key_in_unrelated_prose_cannot_identify_an_unacknowledged_write(self):
        def rewrite():
            self.api.commits[0]["message"] = "Unrelated note " + self.auth["operation_key"]
            raise TimeoutError()

        self.api.after = rewrite
        self.assertEqual(self.send()["reason"], "autofix_write_unresolved")
        self.assertEqual(self.send(read=True)["reason"], "autofix_write_unresolved")
        self.assertEqual(len(self.api.mutations), 1)

    def test_preflight_binds_the_entire_grant_including_the_actor_login(self):
        preflight = GitHubBranch.preflight

        def rename(branch, *args):
            preflight(branch, *args)
            self.grant["actor_login"] = "changed-login"
            self.install()

        with patch.object(GitHubBranch, "preflight", new=rename):
            self.assertEqual(self.send()["reason"], "autofix_grant_revoked")
        self.assertEqual(self.api.mutations, [])

    def test_publisher_rechecks_isolation_after_preflight(self):
        preflight = GitHubBranch.preflight

        def change_state(branch, *args):
            preflight(branch, *args)
            self.store.set_setting("provider:synthetic", {"fixture": True})

        with patch.object(GitHubBranch, "preflight", new=change_state):
            self.assertEqual(self.send()["reason"], "autofix_publisher_disabled")
        self.assertEqual(self.api.mutations, [])

    def test_retained_configuration_is_incompatible_with_publisher_state(self):
        self.store.set_setting("provider-config:" + "f" * 64, {"fixture": True})
        with self.assertRaises(CodeSenseiError) as refusal:
            Controller(self.store)
        self.assertEqual(refusal.exception.code, "autofix_publisher_disabled")
        self.assertEqual(self.send()["reason"], "autofix_publisher_disabled")
        self.assertEqual(self.api.reads, [])
        self.assertEqual(self.api.mutations, [])

    def test_protected_target(self):
        self.api.protected = True
        self.assertEqual(self.send()["status"], "refused")
        self.assertFalse(self.api.mutations)

    def test_head_move_during_conditional_request(self):
        self.api.before = lambda: setattr(self.api, "head", MOVED)
        self.assertEqual(self.send()["status"], "held")
        self.assertEqual(self.api.head, MOVED)
        self.assertFalse(self.api.commits)
        self.assertEqual(self.send()["status"], "held")
        self.assertEqual(len(self.api.mutations), 1)

    def test_deleted_branch_is_never_created(self):
        self.api.before = lambda: setattr(self.api, "head", None)
        self.assertEqual(self.send()["status"], "held")
        self.assertIsNone(self.api.head)
        self.assertFalse(self.api.commits)

    def test_mismatched_observed_commit_is_a_post_write_discrepancy(self):
        self.api.after = lambda: self.api.commits[0].update(parents={"nodes": [{"oid": MOVED}]})
        result = self.send()
        self.assertEqual(result["status"], "discrepant")
        self.assertIsNone(result["receipt"])
        self.assertEqual(self.send()["status"], "discrepant")
        self.assertEqual(len(self.api.mutations), 1)

    def test_signed_off_and_linked_only_after_exact_independent_approval(self):
        self.profile["dco_required"] = True
        self.grant["signoff"] = {"actor_id": PUBLISHER, "authorization_sha256": digest(self.authorization),
                                 "certification_sha256": "f" * 64,
                                 "trailer": "Signed-off-by: Synthetic Fixture <operator@example.invalid>"}
        self.profile["coauthor"] = {"id": 205, "owner_verification_sha256": "e" * 64,
                                    "trailer": "Co-authored-by: Synthetic Assistant <test@example.invalid>"}
        self.grant["coauthor_id"] = 205
        self.install()
        self.api.after = lambda: self.api.commits[0]["authors"]["nodes"].append({"user": {"databaseId": 205}})
        result = self.send()
        self.assertEqual(result["status"], "confirmed", result)
        self.assertEqual(result["receipt"]["body"]["dco"], "authorized")
        self.assertEqual(result["receipt"]["body"]["coauthor_id"], 205)
        self.assertIn(self.grant["signoff"]["trailer"], self.api.mutations[0]["message"]["body"])

    def test_missing_dco_prevents_send(self):
        self.profile["dco_required"] = True
        self.install()
        self.assertEqual(self.send()["reason"], "autofix_dco_unavailable")
        self.assertFalse(self.api.mutations)

    def test_unsigned_discrepancy_does_not_rewrite_history(self):
        self.api.after = lambda: self.api.commits[0].update(signature=None)
        self.assertEqual(self.send()["status"], "discrepant")
        self.assertEqual(self.send(read=True)["status"], "discrepant")
        self.assertEqual(len(self.api.mutations), 1)

    def test_fork_and_swapped_bindings(self):
        for key, value in (("proposal_digest", self.proposal["body"]["result"]["patch_sha256"]),
                           ("head_ref", "main"), ("actor_id", True), ("source_kind", "edit"),
                           ("expected_head_sha", "9" * 40), ("repository_id", 303), ("push", False),
                           ("verification_digest", "3" * 64), ("policy_sha256", "f" * 64),
                           ("changed_paths", ["unrelated.py"]), ("unknown", "extra")):
            with self.subTest(key=key), self.assertRaises(CodeSenseiError):
                self.authorization = seal(self.auth | {key: value}, KEYS.authorization, AUTH_DOMAIN)
                self.send()
        self.build(changes=lambda req, proof, result: req.update(head_repository_id=888))
        with self.assertRaises(CodeSenseiError):
            self.send()
        self.assertFalse(self.api.mutations)

    def test_forged_postimages_and_changed_verification(self):
        self.files["files"]["src/stock.py"] = "unexpected edit\n"
        self.install()
        self.assertEqual(self.send()["reason"], "autofix_postimage_mismatch")
        self.assertFalse(self.api.mutations)
        self.build(changes=lambda req, proof, result: proof.update(status="failed"))
        with self.assertRaises(CodeSenseiError):
            self.send()

    def test_expired_grant_and_changed_policy_are_refused(self):
        self.grant["expires_at"] = self.now - 1
        self.install()
        self.assertEqual(self.send()["reason"], "autofix_grant_revoked")
        self.assertFalse(self.api.reads)

    def test_scope_and_qualification_fail_before_credential_use(self):
        for update in ({"kind": "app"}, {"repositories": [101, 102]}, {"approved": False},
                       {"actor_id": 1}, {"permissions": {"contents": "write", "checks": "write"}},
                       {"membership": "outside_collaborator"}, {"expires_at": self.now - 10}):
            with self.subTest(update=update):
                self.profile["credential"].update(update)
                self.install()
                from code_sensei.autofix_publish_contract import subject
                with self.assertRaises(CodeSenseiError):
                    self.owner.prepare(subject(self.authorization, self.proposal, KEYS))
                self.build()
        self.assertFalse(self.api.reads)

    def test_swapped_receipt_and_missing_journal_are_never_new_authority(self):
        self.assertEqual(self.send()["status"], "confirmed")
        prefix = "autofix-publish:" + self.auth["operation_key"] + ":"
        self.store.set_setting(prefix + "receipt", self.store.setting(prefix + "intent"))
        self.assertEqual(self.send()["status"], "held")
        # Model recovery of a rollback to the point before the SQLite claim.
        # The separate create-once fence must still refuse another send.
        with self.store.transaction() as db:
            db.execute("DELETE FROM settings WHERE name LIKE ?", (prefix + "%",))
        self.api.head = self.request["head_sha"]
        self.assertEqual(self.send()["status"], "held")
        self.assertEqual(len(self.api.mutations), 1)

    def git(self, *args, data=b""):
        return subprocess.run(["git", "-c", "core.hooksPath=/dev/null", "-c", "commit.gpgSign=false", *args],
            cwd=self.bare, env={"PATH": os.defpath, "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull},
            input=data, capture_output=True, check=True, timeout=10).stdout.decode().strip()

    def local(self):
        self.bare = self.root / "bare.git"
        self.bare.mkdir(mode=0o700)
        self.git("init", "--bare", "-b", "main", "--template=")
        self.git("config", "user.name", "Synthetic Receiver")
        self.git("config", "user.email", "fixture@example.invalid")

        def tree(content):
            oid = self.git("hash-object", "-w", "--stdin", data=content.encode())
            src = self.git("mktree", data=f"100644 blob {oid}\tstock.py\n".encode())
            return self.git("mktree", data=f"040000 tree {src}\tsrc\n".encode()), oid

        original, oid = tree("def sell(stock):\n    return stock - 2\n")
        self.old = self.git("commit-tree", original, data=b"Synthetic head\n")
        self.ref = "refs/heads/fix/stock"
        self.git("update-ref", self.ref, self.old)
        candidate, _ = tree(AFTER)

        def changes(request, proof, result):
            request.update(head_sha=self.old, tree_sha=original)
            request["files"][0]["blob_sha"] = oid
            proof["tree_sha"] = candidate

        identity = sha(b"Synthetic Receiver <fixture@example.invalid>")
        self.build(receiver={"path": str(self.bare), "identity_sha256": identity, "signer": None}, changes=changes)

    def test_local_single_parent_tree_and_current_head_after_advance(self):
        self.local()
        result = self.send()
        self.assertEqual(result["status"], "confirmed", result)
        current = self.git("rev-parse", self.ref)
        self.assertEqual(self.git("rev-parse", current + "^"), self.old)
        self.assertEqual(self.git("rev-parse", current + "^{tree}"), self.auth["tree_sha"])
        self.assertEqual(self.git("rev-list", "--count", self.ref), "2")
        self.assertEqual(result["receipt"]["body"]["signature"], "unsigned")
        moved = self.git("commit-tree", self.auth["tree_sha"], "-p", current, data=b"Follow-up\n")
        self.git("update-ref", self.ref, moved, current)
        reread = self.send(read=True)
        self.assertEqual(reread["receipt"], result["receipt"])
        self.assertEqual(reread["observed_head_sha"], moved)
        self.assertFalse(reread["current"])
        self.assertEqual(self.git("rev-list", "--count", self.ref), "3")

    def _race(self, *, delete):
        self.local()
        previous = BareGitBranch._git
        attempts = []

        def race(receiver, *args, **kwargs):
            if args[0] == "update-ref":
                attempts.append(args)
                if delete:
                    self.git("update-ref", "-d", self.ref, self.old)
                else:
                    moved = self.git("commit-tree", self.request["tree_sha"], "-p", self.old, data=b"Concurrent\n")
                    self.git("update-ref", self.ref, moved, self.old)
            return previous(receiver, *args, **kwargs)

        with patch.object(BareGitBranch, "_git", new=race):
            self.assertEqual(self.send()["status"], "held")
            self.assertEqual(self.send()["status"], "held")
        self.assertEqual(len(attempts), 1)
        self.assertEqual(attempts[0][-1], self.old)

    def test_local_compare_and_swap_rejects_deleted_ref(self):
        self._race(delete=True)
        self.assertEqual(self.git("for-each-ref", "--format=%(refname)", self.ref), "")

    def test_local_compare_and_swap_rejects_concurrent_update(self):
        self._race(delete=False)
        self.assertEqual(self.git("log", "-1", "--format=%s", self.ref), "Concurrent")

    def test_installed_cli_requires_explicit_push_and_uses_only_existing_privileged_state(self):
        self.local()
        executable = Path(sys.executable).parent / "code-sensei"
        self.assertTrue(executable.is_file(), "Run with installed wheel")

        def command(action, *flags, state=None):
            result = subprocess.run([str(executable), "--state-dir", str(state or self.store.root), "autofix-publish",
                action, "--authorization", str(self.root / "auth.json"), "--proposal", str(self.root / "proposal.json"),
                "--json", *flags], cwd=self.root, timeout=30, capture_output=True,
                env={"PATH": os.defpath, "HOME": str(self.root), "GITHUB_TOKEN": "synthetic-not-authority"})
            self.assertNotIn(b"synthetic-not-authority", result.stdout + result.stderr)
            self.assertNotIn(str(self.root).encode(), result.stdout)
            return loads(result.stdout)

        self.assertEqual(command("apply")["errors"][0]["code"], "autofix_explicit_push_required")
        missing = self.root / "missing"
        self.assertFalse(command("apply", "--push", state=missing)["ok"])
        self.assertFalse(missing.exists())
        self.assertEqual(command("read")["data"]["status"], "held")
        self.assertEqual(self.git("rev-parse", self.ref), self.old)
        result = command("apply", "--push")["data"]
        self.assertEqual(result["status"], "confirmed", result)
        self.assertEqual(command("read")["data"]["receipt"], result["receipt"])
        self.assertEqual(command("apply", "--push")["data"]["receipt"], result["receipt"])
        self.assertEqual(self.git("rev-list", "--count", self.ref), "2")

    def test_unacknowledged_marker_in_unrelated_history_is_not_terminal(self):
        self.local()
        normal = BareGitBranch.send
        updates = []

        def lost(branch, intent, files, *, recheck):
            written = normal(branch, intent, files, recheck=recheck)
            # A new root repeats the entire message and tree, without the
            # admitted parent. It cannot identify the unacknowledged write.
            unrelated = self.git("commit-tree", intent["auth"]["tree_sha"],
                                 data=(intent["message"] + "\n").encode())
            self.git("update-ref", self.ref, unrelated, written)
            updates.append((written, unrelated))
            raise TimeoutError()

        with patch.object(BareGitBranch, "send", new=lost):
            held = self.send()
            self.assertEqual(held["status"], "held")
            self.assertIsNone(held["receipt"])
            self.assertEqual(self.send(), held)
            (written, unrelated), = updates
            self.assertEqual(self.git("rev-list", "--parents", self.ref), unrelated)
            self.git("update-ref", self.ref, written, unrelated)
            recovered = self.send(read=True)
            self.assertEqual(recovered["status"], "confirmed")
            self.assertEqual(recovered["receipt"]["body"]["commit_sha"], written)
            self.assertEqual(self.send(), recovered)
            self.assertEqual(len(updates), 1)

    def test_unacknowledged_hosted_marker_needs_the_single_expected_parent(self):
        original = []

        def lost():
            original.append(self.api.commits.pop())
            self.api.head = MOVED
            self.api.commits.append(original[0] | {"oid": MOVED, "parents": {"nodes": [{"oid": "a" * 40}]}})
            raise TimeoutError()

        self.api.after = lost
        result = self.send()
        self.assertEqual(result["status"], "held")
        self.assertIsNone(result["receipt"])
        self.assertEqual(self.send(), result)
        self.api.commits[0]["parents"]["nodes"].append({"oid": self.auth["expected_head_sha"]})
        self.assertEqual(self.send(read=True), result)
        self.api.head = NEW
        self.api.commits[:] = original
        self.assertEqual(self.send(read=True)["receipt"]["body"]["commit_sha"], NEW)
        self.assertEqual(len(self.api.mutations), 1)

    def test_receiver_signer_change_holds_before_opening_a_new_receiver(self):
        self.local()
        normal = BareGitBranch.send

        def lost(branch, *args, **kwargs):
            normal(branch, *args, **kwargs)
            self.profile["receiver"]["signer"] = {"qualified": False}
            self.install()
            raise TimeoutError()

        with patch.object(BareGitBranch, "send", new=lost):
            result = self.send()
        self.assertEqual(result["status"], "held")
        self.assertEqual(result["reason"], "autofix_publisher_unavailable")
        with patch.object(self.owner, "branch") as open_receiver:
            self.assertEqual(self.send(read=True), result)
            open_receiver.assert_not_called()
        self.profile["receiver"]["signer"] = None
        self.install()
        self.assertEqual(self.send(read=True)["status"], "confirmed")
        self.assertEqual(self.git("rev-list", "--count", self.ref), "2")

    def test_local_lost_ack_requires_receiver_reflog(self):
        self.local()
        normal = BareGitBranch.send

        def lost(branch, *args, **kwargs):
            normal(branch, *args, **kwargs)
            raise TimeoutError()

        with patch.object(BareGitBranch, "send", new=lost):
            result = self.send()
        self.assertEqual(result["status"], "confirmed", result)
        commit = self.git("rev-parse", self.ref)
        self.assertEqual(result["receipt"]["body"]["commit_sha"], commit)
        self.assertEqual(self.git("reflog", "show", "--format=%H%x00%gs", "-n", "1", self.ref),
                         commit + "\0CodeSensei " + self.auth["operation_key"])
        self.assertEqual(self.send(), result)
        self.assertEqual(self.git("rev-list", "--count", self.ref), "2")

    def test_lost_local_ack_without_matching_reflog_does_not_authorize_a_retry(self):
        self.local()
        normal = BareGitBranch.send

        def lost(branch, *args, **kwargs):
            normal(branch, *args, **kwargs)
            raise TimeoutError()

        with patch.object(BareGitBranch, "send", new=lost), \
                patch.object(BareGitBranch, "confirmed_update", return_value=False) as check:
            held = self.send()
            check.assert_called_once()
            self.assertEqual(check.call_args.args[1], self.git("rev-parse", self.ref))
            self.assertEqual(held["reason"], "autofix_actor_unverified")
            self.assertIsNone(held["receipt"])
            self.assertEqual(self.send(), held)
        recovered = self.send(read=True)
        self.assertEqual(recovered["status"], "confirmed")
        self.assertEqual(self.git("rev-list", "--count", self.ref), "2")

    def test_local_signature_requirement_needs_qualified_signer(self):
        self.local()
        self.profile["signature_required"] = True
        self.install()
        self.assertEqual(self.send()["reason"], "autofix_signing_unqualified")
        self.assertEqual(self.git("rev-parse", self.ref), self.old)

    def test_changed_local_actor_is_not_substituted(self):
        self.local()
        self.git("config", "user.name", "Different Synthetic User")
        self.assertEqual(self.send()["reason"], "autofix_actor_unverified")
        self.assertEqual(self.git("rev-parse", self.ref), self.old)

    def test_stale_recheck_is_not_fresh_consent(self):
        self.profile["max_preflight_age_seconds"] = 1
        self.install()
        self.assertEqual(self.send()["reason"], "autofix_grant_revoked")
        self.assertFalse(self.api.mutations)

    def test_profile_with_no_separate_publisher_or_no_explicit_push(self):
        with self.assertRaises(CodeSenseiError):
            publish(self.owner, authorization=self.authorization, proposal=self.proposal, apply=True)
        self.store.set_setting("provider:codex", {"synthetic": True})
        with self.assertRaises(CodeSenseiError):
            Controller(self.store)
        self.assertFalse(self.api.reads)

    def test_lost_evidence_and_owner_approval_have_no_inferred_substitute(self):
        self.grant["coauthor_id"] = 207
        self.install()
        self.assertEqual(self.send()["reason"], "autofix_linkage_unqualified")
        self.assertFalse(self.api.mutations)

    def test_evidence_export_cannot_regenerate_a_missing_candidate_receipt(self):
        import test_autofix_verify as verifier
        from code_sensei.autofix_publish_evidence import export_verified

        source = verifier.VerificationTests()
        source.setUp()
        self.addCleanup(source.doCleanups)
        _, result = source.ready()
        proof = source.command("verify")
        frame = self.proposal["body"] | {"request": source.request, "result": result, "verification": proof}
        with source.store.transaction() as db:
            db.execute("DELETE FROM settings WHERE name = ?", (source.key("candidate"),))
        with patch("code_sensei.autofix_oracle.observe") as observe:
            with self.assertRaises(CodeSenseiError) as refusal:
                export_verified(source.store, frame, repository=source.repo, oracle=source.oracle,
                                evidence_key=KEYS.evidence)
            self.assertEqual(refusal.exception.code, "autofix_verification_unresolved")
            observe.assert_not_called()
        self.assertIsNone(source.store.setting(source.key("candidate")))
        self.assertEqual(source.dispatch.call_count, 1)

    def test_authenticated_evidence_export_reopens_original_native_artifacts(self):
        import test_autofix_verify as verifier
        from code_sensei.autofix_publish_evidence import export_verified

        source = verifier.VerificationTests()
        source.setUp()
        self.addCleanup(source.doCleanups)
        _, result = source.ready()
        proof = source.command("verify")
        frame = self.proposal["body"] | {"request": source.request, "result": result, "verification": proof}
        signed = export_verified(source.store, frame, repository=source.repo, oracle=source.oracle,
                                 evidence_key=KEYS.evidence)
        document = authenticated(signed, KEYS.evidence, EVIDENCE_DOMAIN)
        self.assertEqual(document["files"], {"rules.json": verifier.CORRECT})
        self.assertEqual(document["verification_digest"], proof["digest"])
        self.assertEqual(source.dispatch.call_count, 1)
        with self.assertRaises(CodeSenseiError):
            export_verified(source.store, frame | {"result": result | {"patch_sha256": "a" * 64}},
                            repository=source.repo, oracle=source.oracle, evidence_key=KEYS.evidence)
        self.assertEqual(source.dispatch.call_count, 1)
        from types import SimpleNamespace

        bad = SimpleNamespace(files={"rules.json": b"\xff"}, identity={"tree_sha": proof["tree_sha"]},
                              candidate_files=lambda _: proof["candidate_files"])
        with patch("code_sensei.autofix_publish_evidence.materialize", return_value=(None, bad)):
            with self.assertRaises(CodeSenseiError) as refusal:
                export_verified(source.store, frame, repository=source.repo, oracle=source.oracle,
                                evidence_key=KEYS.evidence)
            self.assertEqual(refusal.exception.code, "autofix_postimage_mismatch")
        self.assertEqual(source.dispatch.call_count, 1)

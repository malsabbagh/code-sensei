"""Closed, authenticated inputs to a one-change, existing-branch publication."""
from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import hmac
import re

from .autofix_contract import request_digest, validate_request
from .errors import CodeSenseiError
from .local_provider_tasks import MAX_FILE_BYTES, MAX_SNAPSHOT_BYTES
from .validation import canonical_bytes, digest, screen_sensitive

AUTH = "sensei.autofix-publish/1"
DELEGATED = "sensei.autofix-publish-delegated/1"
DELEGATED_DOMAIN = b"reviewsensei:autofix-publish-delegated:v1\x00"
DELEGATION_DOMAIN = b"reviewsensei:autofix-delegation:v1\x00"
POLICY_DOMAIN = b"codesensei:autofix-delegation-policy:v1\x00"
RECEIPT = "sensei.autofix-publication/1"
PROPOSAL_DOMAIN = b"reviewsensei:autofix-proposal:v1\x00"
AUTH_DOMAIN = b"reviewsensei:autofix-publish:v1\x00"
RECEIPT_DOMAIN = b"codesensei:autofix-publication:v1\x00"
EVIDENCE_DOMAIN = b"codesensei:autofix-postimages:v1\x00"
INTENT_DOMAIN = b"codesensei:autofix-publication-intent:v1\x00"
GRANT_DOMAIN = b"codesensei:autofix-publication-grant:v1\x00"
_AUTH_KEYS = {
    "schema", "operation_key", "proposal_digest", "request_sha256", "verification_digest",
    "repository", "repository_id", "pull_request", "head_ref", "expected_head_sha", "tree_sha",
    "changed_paths", "policy_sha256", "actor_id", "source_kind", "source_id", "source_sha256",
    "confirmed_at", "expires_at", "route", "push",
}
_PROTECTED = re.compile(r"(^|[./_-])(polic(?:ies|y)|workflows?|codeowners)([./_-]|$)", re.IGNORECASE)


def require(condition, code="autofix_publication_invalid"):
    if not condition:
        raise CodeSenseiError(code, "Preserve the original proposal and private publisher record. "
                              "Inspect the failed authorization or evidence before proceeding.", exit_code=3)


def positive(value):
    return type(value) is int and 0 < value < 2**53


def identity(value, size=64):
    return type(value) is str and re.fullmatch("[0-9a-f]{" + str(size) + "}", value) is not None


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def exact(first, second):
    return canonical_bytes(first) == canonical_bytes(second)


def seal(body, key, domain):
    require(type(key) is bytes and 32 <= len(key) <= 64, "autofix_publisher_key_unavailable")
    return {"body": body, "mac_sha256": hmac.digest(key, domain + canonical_bytes(body), "sha256").hex()}


def authenticated(document, key, domain, *, label=None):
    fields = {"body", "mac_sha256"} | ({label} if label else set())
    require(type(document) is dict and set(document) == fields and type(document["body"]) is dict
            and identity(document["mac_sha256"]), "autofix_authentication_failed")
    body = document["body"]
    require(hmac.compare_digest(seal(body, key, domain)["mac_sha256"], document["mac_sha256"])
            and (not label or document[label] == digest(body, exclude_digest=False)),
            "autofix_authentication_failed")
    return body


@dataclass(frozen=True, repr=False)
class Keys:
    proposal: bytes
    authorization: bytes
    evidence: bytes
    grant: bytes
    receipt: bytes

    def _role_keys(self):
        return self.proposal, self.authorization, self.evidence, self.grant, self.receipt

    def require_delegation_key(self, key):
        require(type(key) is bytes and 32 <= len(key) <= 64 and key not in self._role_keys(),
                "autofix_hosted_mode_unqualified")

    def __post_init__(self):
        values = self._role_keys()
        require(all(type(key) is bytes and 32 <= len(key) <= 64 for key in values)
                and len(set(values)) == len(values), "autofix_publisher_key_unavailable")


@dataclass(frozen=True)
class Subject:
    auth: dict
    authorization_sha256: str
    request: dict = field(repr=False)
    result: dict = field(repr=False)
    verification: dict = field(repr=False)
    builds: dict

    def invalid_confirmation(self):
        # Explicit apply requires an independent event. Recovery of an already
        # claimed operation is still permitted using its original evidence.
        if self.auth["schema"] != AUTH:
            return False
        return (self.auth["source_sha256"] == self.request["source_sha256"]
                or self.auth["source_kind"] == "issue_comment"
                and (self.auth["route"] != "hosted" or self.auth["source_id"] == self.request["source_id"]))


def publication_key(proposal_digest):
    """All confirmation events for this one reviewed proposal share one writer."""
    return digest({"schema": AUTH, "proposal_digest": proposal_digest})


def delegated(authorization):
    # Untrusted selector only. Each mode requires its own exact schema, role key and domain.
    return (type(authorization) is dict and type(authorization.get("body")) is dict
            and authorization["body"].get("schema") == DELEGATED)


def subject(authorization, proposal, keys, *, delegation_key=None):
    if delegated(authorization):
        keys.require_delegation_key(delegation_key)
        auth = authenticated(authorization, delegation_key, DELEGATED_DOMAIN)
        require(auth.get("schema") == DELEGATED)
        require(set(auth) == _AUTH_KEYS | {"delegation_sha256", "qualification_sha256"}
                and identity(auth["delegation_sha256"]) and identity(auth["qualification_sha256"])
                and auth["route"] == "hosted" and auth["source_kind"] == "delegated_issue_comment"
                and positive(auth["source_id"]))
    else:
        auth = authenticated(authorization, keys.authorization, AUTH_DOMAIN)
        require(set(auth) == _AUTH_KEYS and auth["schema"] == AUTH)
        require(auth["source_kind"] == "cli" and auth["source_id"] is None
                or auth["source_kind"] == "issue_comment" and positive(auth["source_id"]))
    body = authenticated(proposal, keys.proposal, PROPOSAL_DOMAIN, label="proposal_digest")
    require(auth["push"] is True
            and auth["route"] in ("local", "hosted") and positive(auth["actor_id"])
            and positive(auth["confirmed_at"]) and positive(auth["expires_at"])
            and auth["confirmed_at"] < auth["expires_at"] and identity(auth["source_sha256"]))
    require(set(body) == {"schema", "request", "result", "verification", "code_build_sha256", "review_build_sha256"}
            and body["schema"] == "sensei.autofix-proposal/1")
    request = validate_request(body["request"])
    if auth["schema"] == DELEGATED:
        require(request["source_kind"] == "issue_comment" and all(
            exact(request[k], auth[k]) for k in ("actor_id", "source_id", "source_sha256")),
            "autofix_authorization_mismatch")
    result, proof = body["result"], body["verification"]
    builds = {key: body[key] for key in ("code_build_sha256", "review_build_sha256")}
    require(all(identity(value) for value in builds.values()))
    _verified(request, result, proof)
    writes = [f for f in request["files"] if f["access"] == "write"]
    fields = ("repository", "repository_id", "pull_request", "head_ref", "policy_sha256")
    require(all(exact(auth[k], request[k]) for k in fields)
            and auth["proposal_digest"] == proposal["proposal_digest"]
            and auth["operation_key"] == publication_key(proposal["proposal_digest"])
            and auth["request_sha256"] == request_digest(request)
            and auth["verification_digest"] == proof["digest"]
            and auth["expected_head_sha"] == request["head_sha"] and auth["tree_sha"] == proof["tree_sha"]
            and auth["expires_at"] <= request["expires_at"]
            and auth["changed_paths"] == [item["path"] for item in writes], "autofix_authorization_mismatch")
    require(request["head_repository_id"] == request["repository_id"]
            and request["head_sha"] != "0" * 40 and not request["head_ref"].lower().startswith("refs/")
            and all(not _PROTECTED.search(item["path"]) for item in writes), "autofix_protected_target")
    screen_sensitive(auth)
    return Subject(auth, digest(authorization), request, result, proof, builds)


def _verified(request, result, proof):
    require(type(result) is dict and set(result) == {
        "schema", "state", "reason", "operation_key", "request_sha256", "configuration_sha256", "run_id",
        "plan_sha256", "patch_sha256", "proposal_sha256", "provenance"}
        and result["schema"] == "sensei.autofix-result/1" and result["state"] == "proposal_ready"
        and result["reason"] is None and result["configuration_sha256"] == request["configuration_sha256"]
        and type(result["run_id"]) is str
        and re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}", result["run_id"])
        and all(identity(result[key]) for key in ("patch_sha256", "proposal_sha256", "plan_sha256"))
        and type(result["provenance"]) is dict
        and result["provenance"].get("provider") == request["provider"]
        and result["provenance"].get("model") == request["model"]
        and exact(result["provenance"].get("controller_submissions"), 1), "autofix_native_result_invalid")
    provenance = result["provenance"]
    require(set(provenance) == {"provider", "model", "backend", "version", "effort", "reported_model",
                                 "effective_effort", "controller_submissions", "input_tokens", "output_tokens",
                                 "owned_descendant_cessation"}
            and provenance["owned_descendant_cessation"] in ("observed", "unknown")
            and provenance["backend"] in (None, "native-chatgpt", "existing-ollama-proxy", "anthropic",
                                           "ollama-local", "ollama-cloud")
            and type(provenance["version"]) is str and 1 <= len(provenance["version"]) <= 256
            and all(provenance[k] is None or type(provenance[k]) is int and provenance[k] >= 0
                    for k in ("input_tokens", "output_tokens"))
            and all(provenance[k] is None or type(provenance[k]) is str and 1 <= len(provenance[k]) <= 256
                    for k in ("effort", "reported_model", "effective_effort")), "autofix_native_result_invalid")
    require(type(proof) is dict and set(proof) == {
        "schema", "operation_key", "request_sha256", "oracle_sha256", "environment_sha256", "head_sha",
        "tree_sha", "run_id", "patch_sha256", "diff_sha256", "candidate_files", "baseline", "candidate",
        "status", "evidence", "publication", "independently_accepted", "digest"}
        and proof["schema"] == "sensei.autofix-verification/1" and proof["digest"] == digest(proof)
        and proof["publication"] is None and proof["independently_accepted"] is False
        and proof["status"] == "verified" and proof["evidence"] == "matched"
        and proof["operation_key"] == result["operation_key"] == request["operation_key"]
        and proof["request_sha256"] == result["request_sha256"] == request_digest(request)
        and proof["head_sha"] == request["head_sha"] and proof["oracle_sha256"] == request["oracle_sha256"]
        and proof["tree_sha"] != request["tree_sha"] and identity(proof["tree_sha"], 40)
        and proof["patch_sha256"] == result["patch_sha256"] and proof["run_id"] == result["run_id"]
        and identity(proof["diff_sha256"]) and identity(proof["environment_sha256"]), "autofix_check_failed")
    for key, verdict, reason in (("baseline", "failure", "expected_failure"), ("candidate", "pass", "expected_behavior")):
        row = proof[key]
        require(type(row) is dict and set(row) == {"expected", "verdict", "reason", "observation_sha256"}
                and row["verdict"] == row["expected"] == verdict and row["reason"] == reason
                and identity(row["observation_sha256"]), "autofix_check_failed")
    writes = [f for f in request["files"] if f["access"] == "write"]
    after = proof["candidate_files"]
    require(type(after) is list and len(after) == len(writes), "autofix_changed_scope")
    for old, new in zip(writes, after, strict=True):
        require(type(new) is dict and set(new) == {"path", "mode", "blob_sha"}
                and old["path"] == new["path"] and old["mode"] == new["mode"]
                and old["blob_sha"] != new["blob_sha"] and identity(new["blob_sha"], 40),
                "autofix_changed_scope")


def postimages(document, selected, key, qualification):
    """Only authenticated bytes from the independent reader reach a publisher."""
    body = authenticated(document, key, EVIDENCE_DOMAIN)
    require(set(body) == {"schema", "qualification", "proposal_digest", "request_sha256", "result_sha256",
                          "verification_digest", "files"}
            and body["schema"] == "sensei.autofix-postimages/1" and body["qualification"] == qualification
            and body["proposal_digest"] == selected.auth["proposal_digest"]
            and body["request_sha256"] == selected.auth["request_sha256"]
            and body["result_sha256"] == digest(selected.result)
            and body["verification_digest"] == selected.verification["digest"]
            and type(body["files"]) is dict and sorted(body["files"]) == selected.auth["changed_paths"],
            "autofix_postimage_mismatch")
    data = {}
    for row in selected.verification["candidate_files"]:
        value = body["files"][row["path"]]
        require(type(value) is str and all(c in "\t\n" or ord(c) >= 32 and ord(c) != 127 for c in value),
                "autofix_postimage_mismatch")
        raw = value.encode()
        require(len(raw) <= MAX_FILE_BYTES
                and hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest() == row["blob_sha"],
                "autofix_postimage_mismatch")
        data[row["path"]] = raw
    require(sum(map(len, data.values())) <= MAX_SNAPSHOT_BYTES, "autofix_postimage_mismatch")
    return data

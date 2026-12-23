"""Run in the evidence owner, without any publisher credential or branch writer."""
from __future__ import annotations

from . import autofix, autofix_verify
from .autofix_contract import request_digest, validate_request
from .autofix_publish_contract import EVIDENCE_DOMAIN, exact, require, seal
from .autofix_tree import materialize
from .errors import CodeSenseiError
from .validation import digest
from .workspace import isolated_git


def export_verified(store, proposal_body, *, repository, evidence_key, oracle=None, controller=None):
    """Reopen the native records and export only their exact changed postimages.

    This owner has the independent evidence key, never the publisher's receipt
    or authorization key. The current hosted pilot is synthetic only.
    """
    request = validate_request(proposal_body["request"])
    if controller is not None:
        from .autofix_host import verified_evidence
        evidence = verified_evidence(store, request, controller=controller, repository=repository)
        qualification = "synthetic"
    else:
        require(oracle is not None)
        args = dict(repository=repository, oracle=oracle, read_only=True)
        evidence = {"baseline": autofix_verify.baseline(store, request, **args),
                    "result": autofix.read(store, request, repository=repository),
                    "verification": autofix_verify.verify(store, request, **args)}
        qualification = "local"
    proof = evidence["verification"]
    require(evidence["baseline"]["status"] == "reproduced" and proof["status"] == "verified"
            and exact(evidence["baseline"]["baseline"], proof["baseline"])
            and exact(proof, proposal_body["verification"]) and exact(evidence["result"], proposal_body["result"]),
            "autofix_evidence_changed")
    with isolated_git():
        _, candidate = materialize(request, repository=repository, retained=autofix.retained(store, request))
    require(candidate is not None and candidate.candidate_files(request) == proof["candidate_files"]
            and all(candidate.identity[key] == proof[key] for key in candidate.identity), "autofix_evidence_changed")
    try:
        files = {row["path"]: candidate.files[row["path"]].decode("utf-8") for row in proof["candidate_files"]}
    except UnicodeDecodeError:
        raise CodeSenseiError("autofix_postimage_mismatch", "Publication requires UTF-8 text.", exit_code=3) from None
    body = {"schema": "sensei.autofix-postimages/1", "qualification": qualification,
            "proposal_digest": digest(proposal_body), "request_sha256": request_digest(request),
            "result_sha256": digest(evidence["result"]), "verification_digest": proof["digest"],
            "files": files}
    return seal(body, evidence_key, EVIDENCE_DOMAIN)

"""Bind a frozen sensei.candidate/1.0 to TaskAlong's native implementation evidence."""
import hashlib
import os
from pathlib import Path
import re

from .artifact_io import _file_state, _parent, _regular, _unchanged_directories
from .local_provider_tasks import _repository
from .provider_evidence import refuse, retained_proposal
from .validation import canonical_bytes
from .workspace import decode_git_path, git


def _working_blob(root, name, budget):
    # This is a hash-only inventory of Git tree entries, including tracked
    # instruction files. Their contents must never be added to a worker packet.
    path = Path(name)
    if path.is_absolute() or {"..", ".git"} & set(path.parts):
        refuse("candidate_inventory_unsupported")
    with _parent(root / path.parent, "inventory-entry", private=False) as (parent, _, links):
        fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(fd)
            _regular(info, max_bytes=min(budget, 8 * 1048576), private=False)
            sha = hashlib.sha1(b"blob " + str(info.st_size).encode() + b"\0")
            data = stream.read(info.st_size + 1)
            sha.update(data)
            if (len(data) != info.st_size or _file_state(info) != _file_state(os.fstat(fd))
                    or _file_state(info) != _file_state(os.stat(path.name, dir_fd=parent, follow_symlinks=False))):
                refuse("candidate_inventory_mismatch")
            _unchanged_directories(links)
            return sha.hexdigest().encode(), bool(info.st_mode & 0o111), info.st_size


def _source(repository, candidate):
    fields = {"schema", "repository", "base_commit", "commit", "tree", "diff_sha256",
              "dirty", "untracked_sha256", "fixture_sha256", "environment_sha256"}
    if (type(candidate) is not dict or set(candidate) != fields or candidate["schema"] != "sensei.candidate/1.0"
            or candidate["dirty"] is not False or candidate["untracked_sha256"] != hashlib.sha256(b"[]").hexdigest()
            or any(type(candidate[k]) is not str or not re.fullmatch("[0-9a-f]{40}", candidate[k])
                   for k in ("commit", "base_commit", "tree"))
            or any(type(candidate[k]) is not str or not re.fullmatch("[0-9a-f]{64}", candidate[k])
                   for k in ("diff_sha256", "fixture_sha256", "environment_sha256"))):
        refuse("candidate_manifest_invalid")
    root = Path(repository).absolute()
    observed = _repository(root)
    base, head = candidate["base_commit"], candidate["commit"]
    if (candidate["repository"] != observed["path"] or head != observed["head"]
            or candidate["tree"] != git(root, "rev-parse", head + "^{tree}", failure_code="candidate_source_mismatch")
            or git(root, "merge-base", base, head, failure_code="candidate_source_mismatch") != base
            or git(root, "ls-files", "--others", "--exclude-standard", "-z", binary=True)):
        refuse("candidate_source_mismatch")
    # Physical bytes also catch skip-worktree/assume-unchanged entries. Match
    # the shared clean regular-file contract, independently of Git's stat cache.
    entries = git(root, "ls-tree", "-rz", "--full-tree", head, binary=True,
                  failure_code="candidate_source_mismatch").split(b"\0")[:-1]
    index = git(root, "ls-files", "--stage", "-z", binary=True).split(b"\0")[:-1]
    if len(entries) != len(index) or len(entries) > 4096:
        refuse("candidate_inventory_unsupported")
    remaining = 64 * 1048576
    for entry, staged in zip(entries, index):
        header, name = entry.split(b"\t", 1)
        mode, kind, oid = header.split()
        if kind != b"blob" or mode not in (b"100644", b"100755") or staged != mode + b" " + oid + b" 0\t" + name:
            refuse("candidate_inventory_mismatch")
        actual, executable, size = _working_blob(root, decode_git_path(name), remaining)
        remaining -= size
        if actual != oid or executable != (mode == b"100755"):
            refuse("candidate_inventory_mismatch")
    diff = git(root, "diff", "--no-ext-diff", "--no-textconv", "--binary", base, head, "--", binary=True,
               failure_code="candidate_source_mismatch")
    if hashlib.sha256(diff).hexdigest() != candidate["diff_sha256"] or _repository(root) != observed:
        refuse("candidate_source_mismatch")
    return root


def _match_proposal(root, candidate, plan, proposal):
    from .local_provider_tasks import _snapshot

    base, head = candidate["base_commit"], candidate["commit"]
    if (_repository(root)["identity"] != plan["repository_identity"] or base != plan["base_commit"]
            or git(root, "rev-parse", base + "^{tree}", failure_code="candidate_base_mismatch") != plan["base_tree"]):
        refuse("candidate_base_mismatch")
    changed = git(root, "diff", "--name-only", "--no-renames", "-z", base, head, "--", binary=True,
                  failure_code="candidate_proposal_mismatch")
    if set(changed.split(b"\0")[:-1]) != {f["path"].encode("utf-8") for f in proposal["files"]}:
        refuse("candidate_proposal_mismatch")
    for file in proposal["files"]:
        snapshot = _snapshot(root, head, file["path"], writable=True)
        actual = None if snapshot is None else {"sha256": snapshot["sha256"], "bytes": snapshot["bytes"],
                                                "mode": snapshot["git_mode"]}
        if actual != file["after"]:
            refuse("candidate_proposal_mismatch")


def receipt(store, *, repository, candidate, run_id=None, local_review_digest=None):
    """An operator-reviewed manual application is checked without applying or running code."""
    root = _source(repository, candidate)
    native = None
    local_review = {"status": "not_observed"}
    if run_id:
        record, plan, _, native = retained_proposal(store, run_id)
        _match_proposal(root, candidate, plan, record["proposal"])
    if local_review_digest:
        from .admission import exact_document
        from .trial import TrialReviewerProfile, TrialReviewReceipt
        from .trial_control import inspect_local_assessment

        review = exact_document(store, local_review_digest, TrialReviewReceipt)
        observation = review.to_dict()
        subject = {"run_id": run_id, "spec_digest": native["request_digest"] if native else None,
                   "base_commit": candidate["base_commit"], "candidate_commit": candidate["commit"],
                   "candidate_tree": candidate["tree"], "diff_sha256": candidate["diff_sha256"]}
        if observation["subject"] != subject:
            refuse("candidate_review_mismatch")
        profile = exact_document(store, observation["selected_profile_digest"], TrialReviewerProfile)
        schemas = {name: store.get_blob(sha) for name, sha in profile.to_dict()["schema_digests"].items()}
        local_review = {"status": "observation_only", "receipt_digest": review.digest,
                        "observed": observation["observed"], "observation_complete": observation["observation_complete"],
                        "coverage": observation["coverage"], "finding_count": len(observation["findings"]),
                        "assessment": inspect_local_assessment(store, review, profile=profile, schemas=schemas)}
    result = {"candidate": candidate, "run_id": run_id, "implementation": native,
              "state": "candidate_observed" if native else "blocked",
              "reason_codes": [] if native else ["implementation_run_not_observed"],
              "local_review": local_review, "native_app_approval": "not_observed",
              "independently_accepted": False}
    # Preserve the original bytes for the Manager handoff. Re-reading produces
    # the same reference; neither branch publication nor review is scheduled.
    return {**result, "receipt": store.put_blob(canonical_bytes(result))}

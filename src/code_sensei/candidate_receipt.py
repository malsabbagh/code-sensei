"""Bind a frozen sensei.candidate/1.0 to Code Sensei's native implementation evidence."""
import hashlib
import os
from pathlib import Path
import re
import stat

from .artifact_io import _file_state, _parent, _regular, _unchanged_directories, read_regular, require_absent
from .errors import CodeSenseiError
from .local_provider_tasks import _repository
from .provider_evidence import refuse, retained_proposal
from .validation import canonical_bytes, digest, loads
from .workspace import decode_git_path, git


def _working_blob(root, name, budget, *, postimage=False):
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
            state = _file_state(info)
            if state != _file_state(os.stat(path.name, dir_fd=parent, follow_symlinks=False)):
                refuse("candidate_inventory_mismatch")
            sha = hashlib.sha1(b"blob " + str(info.st_size).encode() + b"\0")
            data = stream.read(info.st_size + 1)
            sha.update(data)
            if (len(data) != info.st_size or state != _file_state(os.fstat(fd))
                    or state != _file_state(os.stat(path.name, dir_fd=parent, follow_symlinks=False))):
                refuse("candidate_inventory_mismatch")
            _unchanged_directories(links)
            return sha.hexdigest().encode(), info, hashlib.sha256(data).hexdigest() if postimage else None


def _source(repository, candidate, *, include_changes):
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
            or git(root, "ls-files", "--others", "--exclude-standard", "-z", binary=True,
                   failure_code="candidate_source_mismatch")):
        refuse("candidate_source_mismatch")
    # Physical bytes also catch skip-worktree/assume-unchanged entries. Match
    # the shared clean regular-file contract, independently of Git's stat cache.
    entries = git(root, "ls-tree", "-rz", "--full-tree", head, binary=True,
                  failure_code="candidate_source_mismatch").split(b"\0")[:-1]
    index = git(root, "ls-files", "--stage", "-z", binary=True,
                failure_code="candidate_source_mismatch").split(b"\0")[:-1]
    if len(entries) != len(index) or len(entries) > 4096:
        refuse("candidate_inventory_unsupported")
    remaining = 64 * 1048576
    changes = {}
    if include_changes:
        changed = git(root, "diff", "--name-only", "--no-renames", "-z", base, head, "--", binary=True,
                      failure_code="candidate_proposal_mismatch")
        # Git names remain raw bytes for exact matching, including deleted entries.
        changes = dict.fromkeys(changed.split(b"\0")[:-1])
    for entry, staged in zip(entries, index):
        header, name = entry.split(b"\t", 1)
        mode, kind, oid = header.split()
        if kind != b"blob" or mode not in (b"100644", b"100755") or staged != mode + b" " + oid + b" 0\t" + name:
            refuse("candidate_inventory_mismatch")
        try:
            actual, info, sha256 = _working_blob(root, decode_git_path(name), remaining, postimage=name in changes)
        except OSError:
            refuse("candidate_inventory_mismatch")
        remaining -= info.st_size
        if actual != oid or bool(info.st_mode & 0o111) != (mode == b"100755"):
            refuse("candidate_inventory_mismatch")
        if sha256 is not None:
            if stat.S_IMODE(info.st_mode) != int(mode, 8) & 0o7777:
                refuse("candidate_proposal_mismatch")
            changes[name] = (oid.decode("ascii"), {"sha256": sha256, "bytes": info.st_size, "mode": mode.decode("ascii")})
    diff = git(root, "diff", "--no-ext-diff", "--no-textconv", "--binary", base, head, "--", binary=True,
               failure_code="candidate_source_mismatch")
    if hashlib.sha256(diff).hexdigest() != candidate["diff_sha256"] or _repository(root) != observed:
        refuse("candidate_source_mismatch")
    return root, changes


def _match_proposal(root, candidate, plan, proposal, changes):
    base, head = candidate["base_commit"], candidate["commit"]
    observed = _repository(root)
    if (observed["head"] != head or observed["identity"] != plan["repository_identity"] or base != plan["base_commit"]
            or git(root, "rev-parse", base + "^{tree}", failure_code="candidate_base_mismatch") != plan["base_tree"]):
        refuse("candidate_base_mismatch")
    if changes.keys() != {f["path"].encode("utf-8") for f in proposal["files"]}:
        refuse("candidate_proposal_mismatch")
    for file in proposal["files"]:
        postimage = changes[file["path"].encode("utf-8")]
        if postimage is None:
            if file["after"] is not None:
                refuse("candidate_proposal_mismatch")
            # An ignored leftover is invisible to the Git inventory.
            try:
                require_absent(root, file["path"])
            except CodeSenseiError:
                refuse("candidate_proposal_mismatch")
            continue
        oid, actual = postimage
        if actual != file["after"]:
            refuse("candidate_proposal_mismatch")
        # Compare the committed object independently to those same physical
        # bytes. An output is bounded by its validated proposal, not the
        # smaller limit for source files that may be sent to a provider.
        if git(root, "cat-file", "-s", oid, failure_code="candidate_proposal_mismatch") != str(actual["bytes"]):
            refuse("candidate_proposal_mismatch")
        data = git(root, "cat-file", "blob", oid, binary=True, failure_code="candidate_proposal_mismatch")
        if len(data) != actual["bytes"] or hashlib.sha256(data).hexdigest() != actual["sha256"]:
            refuse("candidate_proposal_mismatch")


def _muse_proposal(store, record, root, candidate, changes, run_id):
    """Match the experimental owner's original claim and exact Git postimages.

    Muse snapshots have a base object and selected text, not a repository
    registration. Do not report a registered repository or accepted task.
    """
    from . import supervised_pilot as pilot

    if (record.get("format") != "local-provider-run/1" or record.get("provider") != "muse"
            or record.get("run_id") != run_id or record.get("state") != "proposal_ready"
            or type(record.get("revision")) is not int or record["revision"] < 1
            or type(record.get("controller_submissions")) is not int or record["controller_submissions"] != 1
            or record.get("automatic_retry_allowed") is not False
            or record.get("patch_applied") is not False or record.get("acceptance_allowed") is not False
            or any(type(record.get(k)) is not str or not record[k]
                   for k in ("output", "bundle", "bundle_digest", "proposal_digest"))
            or type(record.get("execution")) is not dict
            or record.get("digest") != digest({k: v for k, v in record.items() if k != "digest"})):
        refuse("muse_candidate_run_incomplete", uncertain=True)

    try:
        output = pilot._root(record["output"])
        bundle, manifest = pilot._bundle(record["bundle"])
    except (CodeSenseiError, OSError):
        refuse("muse_candidate_claim_mismatch", uncertain=True)
    request = manifest["request"]
    claim = {"run_id": run_id, "bundle_digest": manifest["digest"], "output": str(output)}
    execution = record.get("execution")
    if (record.get("bundle_digest") != manifest["digest"] or request["provider"] != "muse"
            or store.setting("provider-claim:muse:" + manifest["digest"]) != claim
            or type(execution) is not dict or execution.get("reported_provider") != "meta"
            or execution.get("reported_model") != execution.get("requested_model")
            or execution.get("requested_model") != request["model"]):
        refuse("muse_candidate_claim_mismatch", uncertain=True)

    def private(folder, name, limit=1048576):
        return read_regular(folder, name, max_bytes=limit, private=True, expected_mode=0o400)

    try:
        terminal = private(output / "events", f"{record['revision']:04d}.json")
        submission = loads(private(bundle, "provider-submission.json"))
    except (CodeSenseiError, OSError, ValueError):
        refuse("muse_candidate_claim_mismatch", uncertain=True)
    if (terminal != canonical_bytes(record) or submission != {
            "provider": "muse", "run_id": run_id, "bundle_digest": manifest["digest"]}):
        refuse("muse_candidate_claim_mismatch", uncertain=True)
    target = pilot._root(str(output / "proposal"))
    if record.get("proposal_path") != str(target / "proposed.patch") or record.get("review_path") != str(target / "review.json"):
        refuse("muse_candidate_proposal_mismatch", uncertain=True)
    raw = private(output, "response.json")
    response = loads(raw)
    report = loads(private(target, "review.json"))
    if (type(report) is not dict or raw != canonical_bytes(response) or raw != private(target, "response.json")
            or report.get("digest") != record.get("proposal_digest")
            or report.get("digest") != digest({k: v for k, v in report.items() if k != "digest"})
            or report.get("base_commit") != request["base_commit"]):
        refuse("muse_candidate_proposal_mismatch", uncertain=True)
    response_claim = {"bundle_digest": manifest["digest"], "response_sha256": hashlib.sha256(raw).hexdigest(),
                      "output": str(target)}
    patch, observations = pilot._proposal(manifest, response, replacement_profile=report.get("replacement_profile"))
    patch_sha = hashlib.sha256(patch).hexdigest()
    if (loads(private(bundle, "response-claim.json")) != response_claim
            or any(report.get(k) != v for k, v in response_claim.items())
            or report.get("changes") != observations or report.get("proposed_patch_sha256") != patch_sha
            or private(target, "proposed.patch", 4 * 1048576) != patch):
        refuse("muse_candidate_proposal_mismatch", uncertain=True)

    base = candidate["base_commit"]
    if base != request["base_commit"] or set(changes) != {p.encode() for p in response["changes"]}:
        refuse("candidate_proposal_mismatch")
    modes = {}
    for path, text in request["files"].items():
        tree = git(root, "ls-tree", "-z", base, "--", ":(literal)" + path,
                   binary=True, failure_code="candidate_base_mismatch")
        if text is None:
            if tree:
                refuse("candidate_base_mismatch")
            # The Muse proposal protocol has no mode field. A new text
            # output is a regular non-executable file, not an implicit chmod.
            modes[path] = "100644"
            continue
        data = text.encode()
        oid = hashlib.sha1(b"blob " + str(len(data)).encode() + b"\0" + data).hexdigest().encode()
        mode = tree.split(b" ", 1)[0]
        if mode not in {b"100644", b"100755"} or tree != mode + b" blob " + oid + b"\t" + path.encode() + b"\0":
            refuse("candidate_base_mismatch")
        modes[path] = mode.decode()
    for path, text in response["changes"].items():
        after = changes[path.encode()]
        if text is None:
            if after is not None:
                refuse("candidate_proposal_mismatch")
            require_absent(root, path)
        else:
            data = text.encode()
            if request["files"][path] is None and after is not None and after[1]["mode"] == "100755":
                refuse("muse_executable_add_unsupported")
            if after is None or after[1] != {"bytes": len(data), "mode": modes[path],
                                              "sha256": hashlib.sha256(data).hexdigest()}:
                refuse("candidate_proposal_mismatch")

    return {"run_id": run_id, "provider": "muse", "qualification": "experimental_proposal",
            "binding": "base_snapshot_and_exact_postimages", "revision": record["revision"],
            "request_digest": manifest["digest"], "proposal_digest": report["digest"],
            "patch_sha256": patch_sha, "requested_model": execution["requested_model"],
            "reported_model": execution["reported_model"], "controller_submissions": 1,
            "remote_usage": "unknown", "native_internal_retries": "unknown",
            "native_event": store.put_blob(canonical_bytes(record), redaction_version="private-v1")}


def receipt(store, *, repository, candidate, run_id=None, local_review_digest=None):
    """An operator-reviewed manual application is checked without applying or running code."""
    if local_review_digest is not None and not run_id:
        refuse("candidate_review_mismatch")
    root, changes = _source(repository, candidate, include_changes=run_id is not None)
    native = None
    local_review = {"status": "not_observed"}
    if run_id is not None:
        muse = store.setting("provider-run:" + run_id)
        if isinstance(muse, dict) and muse.get("provider") == "muse":
            if local_review_digest is not None:
                refuse("muse_candidate_local_review_binding_unsupported")
            native = _muse_proposal(store, muse, root, candidate, changes, run_id)
        else:
            record, plan, _, native = retained_proposal(store, run_id)
            _match_proposal(root, candidate, plan, record["proposal"], changes)
    if local_review_digest is not None:
        from .admission import exact_document
        from .trial import TrialReviewerProfile, TrialReviewReceipt
        from .trial_control import inspect_local_assessment

        review = exact_document(store, local_review_digest, TrialReviewReceipt)
        observation = review.to_dict()
        subject = {"run_id": run_id, "spec_digest": native["request_digest"],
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

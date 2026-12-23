"""Materialize a proposal in a disposable Git index, without checking out code."""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import os
from pathlib import Path
import re
import select
import selectors
import subprocess
import tempfile
import time

from .artifact_io import read_regular
from .autofix_source import DIFF_ARGS, check_plan
from .local_provider_artifacts import validate_response
from .local_provider_tasks import MAX_FILE_BYTES, MAX_SNAPSHOT_BYTES
from .provider_evidence import refuse
from .validation import MAX_DOCUMENT_BYTES, canonical_bytes, digest

_GIT = "/usr/bin/git"
_ENV = {
    "PATH": "/usr/bin:/bin", "LC_ALL": "C", "HOME": "/dev/null",
    "GIT_TERMINAL_PROMPT": "0", "GIT_OPTIONAL_LOCKS": "0", "GIT_CONFIG_NOSYSTEM": "1",
    "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_ATTR_NOSYSTEM": "1", "GIT_ALLOW_PROTOCOL": "",
    "GIT_NO_REPLACE_OBJECTS": "1", "GIT_NO_LAZY_FETCH": "1",
}


def _capture(process, data, limit):
    # Drain while feeding the patch. A full input pipe must not block the
    # deadline or force us to buffer unbounded Git output in communicate().
    deadline = time.monotonic() + 15
    pending = memoryview(data)
    output = bytearray()
    with selectors.DefaultSelector() as ready:
        ready.register(process.stdout, selectors.EVENT_READ)
        if pending:
            ready.register(process.stdin, selectors.EVENT_WRITE)
        while ready.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise subprocess.TimeoutExpired(process.args, 15)
            for key, _ in ready.select(remaining):
                if key.fileobj is process.stdin:
                    count = os.write(key.fd, pending[:select.PIPE_BUF])
                    pending = pending[count:]
                    if not pending:
                        ready.unregister(process.stdin)
                        process.stdin.close()
                    continue
                chunk = os.read(key.fd, min(65536, limit - len(output) + 1))
                if len(output) + len(chunk) > limit:
                    refuse("autofix_materialization_failed")
                if not chunk:
                    ready.unregister(process.stdout)
                output.extend(chunk)
    if process.wait(timeout=max(0, deadline - time.monotonic())):
        refuse("autofix_materialization_failed")
    return bytes(output)


def _git(cwd, *args, objects=None, data=b"", limit=8 * 1024 * 1024):
    # The source is used only to resolve identities. Neither its config, hooks
    # nor attributes can supply a command to the temporary Git repository.
    env = _ENV.copy()
    if objects is not None:
        env["GIT_ALTERNATE_OBJECT_DIRECTORIES"] = str(objects)
    argv = [_GIT, "-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false",
            "-c", "core.autocrlf=false", "-c", "core.ignorecase=false", *args]
    try:
        with subprocess.Popen(argv, cwd=cwd, env=env, stdin=subprocess.PIPE if data else subprocess.DEVNULL,
                              stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, bufsize=0) as process:
            try:
                return _capture(process, data, limit)
            finally:
                if process.poll() is None:
                    process.kill()
    except (OSError, subprocess.TimeoutExpired):
        refuse("autofix_materialization_unavailable")


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _oid(data):
    if not re.fullmatch(rb"[a-f0-9]{40}\n", data):
        refuse("autofix_materialization_failed")
    return data[:-1].decode("ascii")


def _blob(data):
    return hashlib.sha1(b"blob " + str(len(data)).encode() + b"\0" + data).hexdigest()


@dataclass(frozen=True)
class Subject:
    tree: str
    files: dict[str, bytes]
    repository: str
    git_version: str
    run_id: str | None = None
    patch_sha256: str | None = None
    diff: bytes | None = None
    proposal: str | None = None

    def candidate_files(self, request):
        if self.run_id is None:
            return None
        return [{"path": item["path"], "mode": item["mode"], "blob_sha": _blob(self.files[item["path"]])}
                for item in request["files"] if item["access"] == "write"]

    @property
    def identity(self):
        return {
            "tree_sha": self.tree, "run_id": self.run_id, "patch_sha256": self.patch_sha256,
            "diff_sha256": _sha(self.diff) if self.diff is not None else None,
        }


def _source(repository, request):
    root = Path(repository).absolute()
    if not root.is_dir() or root.resolve() != root:
        refuse("autofix_stale_head")
    # Keep the pre-apply and final reads independent. Bind the common directory
    # to the same rev-parse output as the head and tree on each read.
    rows = _git(root, "rev-parse", "--show-toplevel", "--path-format=absolute",
                "--git-common-dir", "HEAD", "HEAD^{tree}").split(b"\n")
    if (len(rows) != 5 or rows[0] != bytes(root)
            or rows[2:] != [request["head_sha"].encode(), request["tree_sha"].encode(), b""]):
        refuse("autofix_stale_head")
    try:
        common = Path(rows[1].decode())
    except UnicodeDecodeError:
        refuse("autofix_unsafe_repository")
    if not common.is_absolute() or b"\0" in rows[1]:
        refuse("autofix_unsafe_repository")
    objects = common / "objects"
    if not objects.is_dir() or objects.resolve() != objects or ":" in str(objects):
        refuse("autofix_unsafe_repository")
    info = common.stat()
    identity = digest({"common_dir": str(common), "device": info.st_dev, "inode": info.st_ino})
    directory = objects.stat()
    return root, objects, identity, (directory.st_dev, directory.st_ino)


def _inspect_index(git, request, original=None, manifest=None):
    # icase makes aliases in the actual Git index observable even on Linux.
    paths = {item["path"]: item for item in request["files"]}
    rows = git("ls-files", "--stage", "-z", "--", *(":(icase,literal)" + path for path in paths))
    changes = {item["path"]: item for item in manifest["files"]} if manifest is not None else {}
    contents = {}
    remaining = MAX_SNAPSHOT_BYTES
    if original is not None:
        remaining -= sum(len(original.files[path]) for path in paths.keys() - changes.keys())
    for row in rows.split(b"\0")[:-1]:
        header, _, name = row.partition(b"\t")
        path = name.decode("utf-8", "replace")
        item = paths.get(path)
        if item is None or path in contents:
            refuse("autofix_ambiguous_path")
        mode, blob, stage = header.decode("ascii").split()
        if mode != item["mode"] or stage != "0":
            refuse("autofix_file_mode_changed")
        if path not in changes:
            if blob != item["blob_sha"]:
                refuse("autofix_stale_blob")
            if original is not None:
                contents[path] = original.files[path]
                continue
        # Twenty unsigned decimal digits plus LF cover a 64-bit object
        # size. Keep the metadata budget independent of the content budget.
        size_line = git("cat-file", "-s", blob, limit=21)
        if not re.fullmatch(rb"(?:0|[1-9][0-9]{0,19})\n", size_line):
            refuse("autofix_materialization_failed")
        size = int(size_line)
        if not 0 <= size <= MAX_FILE_BYTES:
            refuse("autofix_snapshot_limit")
        if size > remaining:
            refuse("autofix_snapshot_mismatch")
        remaining -= size
        data = git("cat-file", "blob", blob, limit=size)
        if (len(data) != size or _blob(data) != blob or not _supported_text(data)
                or path in changes and changes[path]["after"] !=
                {"bytes": len(data), "sha256": _sha(data), "mode": mode}):
            refuse("autofix_postimage_mismatch")
        contents[path] = data
    if paths.keys() != contents.keys() or sum(map(len, contents.values())) > MAX_SNAPSHOT_BYTES:
        refuse("autofix_snapshot_mismatch")
    return contents


def _supported_text(data):
    try:
        return all(c in "\n\t" or ord(c) >= 32 and ord(c) != 127 for c in data.decode())
    except UnicodeDecodeError:
        return False


def _proposal(request, original, retained):
    record, plan, response = retained
    check_plan(request, plan)
    proposal = validate_response(plan, response, max_proposal_bytes=MAX_DOCUMENT_BYTES,
                                 max_patch_bytes=4 * MAX_DOCUMENT_BYTES)
    manifest = proposal.to_dict()
    if (canonical_bytes(record["proposal"]) != proposal.manifest_json
            or plan["repository_identity"] != original.repository):
        refuse("autofix_proposal_mismatch")
    for path, snapshot in (plan["read_context"] | plan["writable_outputs"]).items():
        if snapshot["content"].encode() != original.files[path]:
            refuse("autofix_preimage_mismatch")
    for change in manifest["files"]:
        if (change["path"] not in plan["writable_outputs"] or not change["before"] or not change["after"]
                or change["before"]["mode"] != change["after"]["mode"]):
            refuse("autofix_scope_changed")
    return record["run_id"], manifest, proposal.patch_bytes


def materialize(request, *, repository, retained=None):
    """Observe the original and optionally reconstruct the candidate from native evidence.

    Only the private scratch index and object store receive writes. The source
    object database supplies unmodified trees and blobs through Git alternates.
    No checkout, clean/smudge filters, commit, user index refresh or ref update.
    """
    source = _source(repository, request)
    root, objects, identity, _ = source
    with tempfile.TemporaryDirectory(prefix="code-autofix-", dir="/tmp") as temporary:
        _git(temporary, "init", "--quiet", "--template=", "--object-format=sha1")

        def git(*args, **kwargs):
            return _git(temporary, *args, objects=objects, **kwargs)

        version = git("--version").decode("ascii").strip()
        tree = request["tree_sha"]
        git("read-tree", tree)
        if _oid(git("write-tree")) != tree:
            refuse("autofix_stale_tree")
        files = _inspect_index(git, request)
        for item in request["files"]:
            data = files[item["path"]]
            read_regular(root, item["path"], max_bytes=MAX_FILE_BYTES, expected_bytes=len(data),
                         expected_sha256=_sha(data), expected_mode=int(item["mode"], 8) & 0o7777)
        original = Subject(tree, files, identity, version)
        candidate = None
        if retained is not None:
            run_id, manifest, patch = _proposal(request, original, retained)
            if _source(root, request) != source:
                refuse("autofix_stale_head")
            git("apply", "--cached", "--whitespace=nowarn", "-", data=patch)
            after = _inspect_index(git, request, original, manifest)
            new_tree = _oid(git("write-tree"))
            changed = git("diff-tree", "--no-commit-id", "--name-only", "--no-renames", "-r", "-z",
                          tree, new_tree, "--")
            expected = sorted(change["path"].encode() for change in manifest["files"])
            if (not expected or tree == new_tree or sorted(changed.split(b"\0")[:-1]) != expected
                    or any(files[path.decode()] == after[path.decode()] for path in expected)):
                refuse("autofix_scope_changed")
            diff = git(*DIFF_ARGS, tree, new_tree, "--")
            if not diff:
                refuse("autofix_diff_unavailable")
            candidate = Subject(new_tree, after, identity, version, run_id, _sha(patch), diff, manifest["digest"])
    if _source(root, request) != source:
        refuse("autofix_stale_head")
    return original, candidate

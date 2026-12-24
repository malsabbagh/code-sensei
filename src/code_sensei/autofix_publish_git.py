"""Existing-ref compare-and-swap at an explicitly enrolled bare Git receiver.

The receiver is the destination. A local clone cannot prove a network push.
No checkout or hooks. Never fall back to ordinary push or replace a moved ref.
"""
from __future__ import annotations

import os
from pathlib import Path
import re
import subprocess
import tempfile

from .autofix_publish_contract import identity, require, sha


class BareGitBranch:
    def __init__(self, root, *, identity_sha256, signer=None):
        self.root = Path(root)
        self.identity_sha256 = identity_sha256
        self.signer = signer
        require(self.root.is_absolute() and self.root.resolve() == self.root and self.root.is_dir()
                and self.root.stat().st_uid == os.getuid() and not self.root.stat().st_mode & 0o022
                and identity(identity_sha256), "autofix_receiver_untrusted")
        self.env = {"PATH": os.defpath, "LC_ALL": "C", "HOME": "/dev/null", "GIT_TERMINAL_PROMPT": "0",
                    "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_NO_REPLACE_OBJECTS": "1",
                    "GIT_ALLOW_PROTOCOL": "", "GIT_NO_LAZY_FETCH": "1", "GIT_ATTR_NOSYSTEM": "1"}
        require(self._git("rev-parse", "--is-bare-repository") == "true"
                and self._git("rev-parse", "--show-object-format") == "sha1", "autofix_receiver_untrusted")
        for path in ("info/grafts", "objects/info/alternates"):
            require(not (self.root / path).exists() and not (self.root / path).is_symlink(),
                    "autofix_receiver_untrusted")
        if signer is not None:
            home = Path(signer["home"])
            require(home.is_absolute() and home == home.resolve() and home.is_dir()
                    and home.stat().st_uid == os.getuid() and not home.stat().st_mode & 0o077
                    and re.fullmatch("[A-F0-9]{40,64}", signer["fingerprint"])
                    and signer["qualified"] is True, "autofix_signing_unqualified")
            self.env["GNUPGHOME"] = str(home)

    def _git(self, *args, data=b"", index=None, missing=False):
        env = self.env if index is None else self.env | {"GIT_INDEX_FILE": str(index)}
        argv = ["git", "-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false",
                "-c", "user.useConfigOnly=true", "-c", "commit.gpgSign=false", "-c", "gpg.format=openpgp",
                "-c", "gpg.program=/usr/bin/gpg", "-c", "gpg.openpgp.program=/usr/bin/gpg", *args]
        result = subprocess.run(argv, env=env, cwd=self.root, input=data, stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL, timeout=20, check=False)
        if missing and result.returncode == 1:
            return None
        require(result.returncode == 0 and len(result.stdout) <= 1048576, "autofix_git_operation_failed")
        return result.stdout.decode("utf-8").removesuffix("\n")

    def _identity(self):
        name = self._git("config", "--local", "--no-includes", "--get", "user.name")
        email = self._git("config", "--local", "--no-includes", "--get", "user.email")
        actual = name + " <" + email + ">"
        require(name and email and actual.isprintable() and sha(actual.encode()) == self.identity_sha256,
                "autofix_actor_unverified")
        return actual

    def head(self, auth):
        ref = "refs/heads/" + auth["head_ref"]
        self._git("check-ref-format", ref)
        require(self._git("symbolic-ref", "-q", ref, missing=True) is None, "autofix_symbolic_target")
        oid = self._git("show-ref", "--verify", "--hash", ref)
        require(identity(oid, 40), "autofix_head_unavailable")
        return oid

    def preflight(self, selected, profile, grant):
        # The enrolled local controller owns fresh PR and permission reads.
        auth = selected.auth
        self._identity()
        require(self.head(auth) == auth["expected_head_sha"]
                and self._git("rev-parse", auth["expected_head_sha"] + "^{tree}") == selected.request["tree_sha"]
                and self._git("symbolic-ref", "HEAD") != "refs/heads/" + auth["head_ref"], "autofix_stale_target")
        require(profile["publisher_id"] == profile["committer_id"]
                and (not profile["signature_required"] or self.signer is not None), "autofix_signing_unqualified")
        require(profile["coauthor"] is None, "autofix_linkage_unqualified")

    def send(self, intent, files, *, recheck):
        auth = intent["auth"]
        old = auth["expected_head_sha"]
        with tempfile.TemporaryDirectory(prefix="autofix-git-", dir="/tmp") as tmp:
            index = Path(tmp) / "index"
            self._git("read-tree", old, index=index)
            for item in intent["candidate_files"]:
                path = item["path"]
                oid = self._git("hash-object", "-w", "--stdin", data=files[path])
                require(oid == item["blob_sha"], "autofix_postimage_mismatch")
                self._git("update-index", "--cacheinfo", item["mode"], oid, path, index=index)
            tree = self._git("write-tree", index=index)
        require(tree == auth["tree_sha"], "autofix_postimage_mismatch")
        signature = ["-S" + self.signer["fingerprint"]] if self.signer else []
        new = self._git("commit-tree", tree, "-p", old, *signature, data=(intent["message"] + "\n").encode())
        require(identity(new, 40), "autofix_commit_unavailable")
        observed = self._read(intent, new)
        require(observed["tree_sha"] == tree and observed["parents"] == [old]
                and observed["message"] == intent["message"]
                and observed["author_id"] == observed["committer_id"] == intent["publisher_id"]
                and (observed["signature"] == "verified" or
                     observed["signature"] == "unsigned" and not intent["signature_required"]),
                "autofix_signature_mismatch")
        require(self.head(auth) == old, "autofix_stale_target")
        recheck()
        # Nonzero old is mandatory. The receiver checks it under the ref lock.
        self._git("update-ref", "--no-deref", "--create-reflog", "-m", "CodeSensei " + auth["operation_key"],
                  "refs/heads/" + auth["head_ref"], new, old)
        return new

    def _read(self, intent, oid):
        fmt = "%H%x00%P%x00%T%x00%an <%ae>%x00%cn <%ce>%x00%B"
        commit, parents, tree, author, committer, message = self._git(
            "show", "--no-patch", "--no-show-signature", "--format=" + fmt, oid, "--").split("\0", 5)
        expected = self._identity()
        signature = "unsigned"
        if self.signer is not None:
            signed = self._git("show", "--no-patch", "--format=%G?%GF", oid, "--")
            signature = "verified" if signed == "G" + self.signer["fingerprint"] else "invalid"
        elif "gpgsig " in self._git("cat-file", "commit", oid).split("\n\n", 1)[0]:
            signature = "invalid"
        actor = intent["publisher_id"] if author == expected else None
        return {"commit_sha": commit, "parents": parents.split(), "tree_sha": tree,
                "message": message.removesuffix("\n"), "author_id": actor,
                "committer_id": intent["publisher_id"] if committer == expected else None,
                "authors": [actor], "signature": signature}

    def lookup(self, intent, start):
        # Only reachable history or the exact authenticated acknowledgement.
        # A dangling commit-tree object alone is never a successful ref write.
        history = self._git("rev-list", "--first-parent", "--max-count=64", start, "--").splitlines()
        require(history and history[0] == start and all(identity(oid, 40) for oid in history),
                "autofix_history_unavailable")
        rows = []
        for oid in history:
            if oid == intent["auth"]["expected_head_sha"]:
                break
            rows.append(self._read(intent, oid))
        return rows

    def confirmed_update(self, intent, oid):
        auth = intent["auth"]
        log = self._git("reflog", "show", "--format=%H%x00%gs", "-n", "64", "refs/heads/" + auth["head_ref"])
        subject = "CodeSensei " + auth["operation_key"]
        return any(line.partition("\0") == (oid, "\0", subject) for line in log.split("\n"))

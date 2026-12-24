"""Exercise materialization limits against a disposable index without commits."""
from __future__ import annotations

import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from code_sensei import autofix_tree as tree
from code_sensei.errors import CodeSenseiError


@unittest.skipUnless(os.name == "posix", "Private Git verification requires POSIX")
class TreeBoundsTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.blob_reads = []
        self.git("init", "--quiet", "--template=", "--object-format=sha1")

    def git(self, *args, **options):
        if args[:2] == ("cat-file", "blob"):
            self.blob_reads.append(options["limit"])
        return tree._git(self.root, *args, **options)

    def stage(self, name, data):
        oid = tree._oid(self.git("hash-object", "-w", "--stdin", data=data))
        self.git("update-index", "--add", "--cacheinfo", "100644", oid, name)
        return {"path": name, "mode": "100644", "blob_sha": oid}

    def test_source_requires_exactly_one_complete_checkout_identity(self):
        request = {"head_sha": "a" * 40, "tree_sha": "b" * 40}
        root, common = bytes(self.root), bytes(self.root / ".git")
        head, tree_id = b"a" * 40, b"b" * 40
        parts = [root, common, head, tree_id, b""]
        original = b"\n".join(parts)
        with patch.object(tree, "_git", return_value=original) as read:
            self.assertEqual(tree._source(self.root, request)[:2], (self.root, self.root / ".git/objects"))
            read.assert_called_once()
        for raw in (original[:-1], original + b"extra\n", original.replace(head + b"\n", b""),
                    original.replace(head, tree_id), original.replace(tree_id, head),
                    b"\n".join([root, common, tree_id, head, b""]), b"other" + original):
            with self.subTest(raw=raw), patch.object(tree, "_git", return_value=raw), \
                    self.assertRaises(CodeSenseiError) as result:
                tree._source(self.root, request)
            self.assertEqual(result.exception.code, "autofix_stale_head")
        for directory in (b"", b"relative", b"/bad\x00path", b"/bad\xff"):
            with self.subTest(directory=directory), patch.object(tree, "_git",
                    return_value=original.replace(common, directory)), self.assertRaises(CodeSenseiError) as result:
                tree._source(self.root, request)
            self.assertEqual(result.exception.code, "autofix_unsafe_repository")

    def test_oversized_blob_never_streamed(self):
        item = self.stage("rules.json", b"x" * (tree.MAX_FILE_BYTES + 1))
        with self.assertRaises(CodeSenseiError) as caught:
            tree._inspect_index(self.git, {"files": [item]})
        self.assertEqual(caught.exception.code, "autofix_snapshot_limit")
        self.assertEqual(self.blob_reads, [])

    def test_exact_file_and_snapshot_limits_then_next_blob_refused_before_read(self):
        data = b"x" * tree.MAX_FILE_BYTES
        items = [self.stage(name, data) for name in ("a.json", "b.json")]
        self.assertEqual(sum(map(len, tree._inspect_index(self.git, {"files": items}).values())),
                         tree.MAX_SNAPSHOT_BYTES)
        self.blob_reads.clear()
        items.append(self.stage("c.json", b"x"))
        with self.assertRaises(CodeSenseiError) as caught:
            tree._inspect_index(self.git, {"files": items})
        self.assertEqual(caught.exception.code, "autofix_snapshot_mismatch")
        self.assertEqual(self.blob_reads, [len(data), len(data)])

    def test_candidate_reserves_unchanged_bytes_even_when_they_sort_last(self):
        items = [self.stage("a.json", b"1"), self.stage("z.json", b"123")]
        request = {"files": items}
        original = tree.Subject("0" * 40, tree._inspect_index(self.git, request), "test", "git")
        self.assertEqual(self.blob_reads, [1, 3])
        self.blob_reads.clear()
        self.stage("a.json", b"22")
        manifest = {"files": [{"path": "a.json", "after": {
            "bytes": 2, "mode": "100644", "sha256": tree._sha(b"22")}}]}
        with patch.object(tree, "MAX_SNAPSHOT_BYTES", 4), self.assertRaises(CodeSenseiError) as caught:
            tree._inspect_index(self.git, request, original, manifest)
        self.assertEqual(caught.exception.code, "autofix_snapshot_mismatch")
        self.assertEqual(self.blob_reads, [])

    def test_size_probe_has_a_separate_bound_and_invalid_output_never_selects_a_blob(self):
        item = self.stage("rules.json", b"1")
        for output in (b"-1\n", b"1\n2\n", b" 1\n", b"nan\n", b"1", b"01\n"):
            def malformed(*args, **kwargs):
                if args[:2] == ("cat-file", "-s"):
                    self.assertEqual(kwargs, {"limit": 21})
                    return output
                return self.git(*args, **kwargs)

            with self.subTest(output=output):
                with self.assertRaises(CodeSenseiError) as error:
                    tree._inspect_index(malformed, {"files": [item]})
                self.assertEqual(error.exception.code, "autofix_materialization_failed")
        self.assertEqual(self.blob_reads, [])

    def test_overshooting_the_declared_size_by_multiple_chunks_stops_at_one_extra_byte(self):
        item = self.stage("rules.json", b"x" * 220000)
        count = []

        def read(fd, size):
            data = os.read(fd, size)
            count.append(len(data))
            return data

        with patch.object(tree, "os", wraps=os) as system:
            system.read.side_effect = read
            with self.assertRaises(CodeSenseiError) as caught:
                self.git("cat-file", "blob", item["blob_sha"], limit=65537)
            self.assertEqual(caught.exception.code, "autofix_materialization_failed")
            self.assertEqual(sum(count), 65538)

    def test_empty_blob_fits_zero_budget(self):
        item = self.stage("empty.json", b"")
        self.assertEqual(tree._inspect_index(self.git, {"files": [item]}), {"empty.json": b""})
        self.assertEqual(self.blob_reads, [0])

    def test_index_and_diff_capture_stop_at_the_first_excess_byte(self):
        before = tree._oid(self.git("mktree"))
        self.stage("a-long-filename-for-index-output.json", b"a" * 131072 + b"\n")
        after = tree._oid(self.git("write-tree"))
        diff = (*tree.DIFF_ARGS, before, after, "--")
        for args in (("ls-files", "--stage", "-z"), diff):
            observed = []

            def read(fd, size):
                chunk = os.read(fd, size)
                observed.append(len(chunk))
                return chunk

            with self.subTest(command=args[0]), patch.object(tree, "os", wraps=os) as system:
                system.read.side_effect = read
                with self.assertRaises(CodeSenseiError) as caught:
                    self.git(*args, limit=64)
                self.assertEqual(caught.exception.code, "autofix_materialization_failed")
                self.assertEqual(sum(observed), 65)

        # A full patch pipe must not stall the reader or truncate valid output.
        raw = self.git(*diff)
        self.assertGreater(len(raw), 65536)
        self.assertEqual(self.git(*diff, limit=len(raw)), raw)
        self.git("read-tree", "--empty")
        self.git("apply", "--cached", "--whitespace=nowarn", "-", data=raw)
        self.assertEqual(tree._oid(self.git("write-tree")), after)

    def test_deadline_refuses_and_reaps_the_child(self):
        children = []
        launch = subprocess.Popen

        def start(*args, **kwargs):
            child = launch(*args, **kwargs)
            children.append(child)
            return child

        with patch.object(tree.subprocess, "Popen", side_effect=start), patch.object(tree, "time") as clock:
            clock.monotonic.side_effect = (0, 16)
            with self.assertRaises(CodeSenseiError) as caught:
                self.git("--version")
        self.assertEqual(caught.exception.code, "autofix_materialization_unavailable")
        self.assertIsNotNone(children[0].returncode)
        self.assertTrue(children[0].stdout.closed)

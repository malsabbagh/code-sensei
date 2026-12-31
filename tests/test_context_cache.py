"""Offline conformance for status, private cache roots and explicit build."""
from contextlib import redirect_stdout
from copy import deepcopy
from hashlib import sha256
from io import StringIO
import json
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from code_sensei.api import context_index_maintenance, context_index_status
from code_sensei.cli import main
from code_sensei.context_index import BUILD, LOOKUP, IndexArtifact, IndexCache
from code_sensei.errors import CodeSenseiError


def _wire(record):
    return json.dumps(record, sort_keys=True, separators=(",", ":")).encode("ascii")


class Client:
    capabilities = frozenset({LOOKUP, BUILD})

    def __init__(self, artifact):
        self.artifact = artifact
        self.lookups = []
        self.builds = []
        self.damaged = False

    def lookup(self, query):
        self.lookups.append(query)
        return IndexArtifact(b"damaged") if self.damaged else self.artifact

    def build(self, query):
        self.builds.append(query)
        if query.cache is not None:
            (query.cache.parent / "derived").write_bytes(b"fixture derived entry")
        return self.artifact


class IndexStatusTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory(prefix="code-context-cache-")
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name).resolve()
        self.repo = self.base / "repo"
        self.repo.mkdir(mode=0o700)
        self.cache = self.base / "derived"
        self.cache.mkdir(mode=0o700)
        self.state = self.base / "native"
        self.state.mkdir(mode=0o700)
        self.checkpoint = self.state / "frozen-receipt.json"
        self.checkpoint.write_bytes(b'{"existing":"native-evidence"}')
        self.db = self.state / "state.sqlite3"
        self.db.write_bytes(b"synthetic-native-ledger")
        self.git("init", "--template=", "-b", "main")
        data = b"def read(): return 3\n"
        (self.repo / "source.py").write_bytes(data)
        self.git("add", "source.py")
        self.git("commit", "-m", "Synthetic pinned source")
        commit, tree = self.git("rev-parse", "HEAD", "HEAD^{tree}").splitlines()
        self.roots = {"sample": str(self.repo)}
        scope = {"sample": ["source.py"]}
        self.grant = {"producer": "fixture-index", "extractor": "python-ast.v1", "scope_digest": "a" * 64,
                      "policy_digest": "b" * 64, "repositories": [{"id": "sample", "commit": commit, "tree": tree}]}
        fact = {"repo": "sample", "path": "source.py", "blob": self.git("rev-parse", "HEAD:source.py"),
                "start": 1, "end": 1, "kind": "symbol", "subject": "read", "target": "",
                "origin": "observed", "confidence": "exact", "evidence_digest": sha256(data).hexdigest()}
        fact["id"] = sha256(_wire(fact)).hexdigest()
        snap = {**self.grant, "schema": "sensei.knowledge/1", "facts": [fact],
                "redaction": "passed", "coverage": "complete", "omissions": 0}
        snap["digest"] = sha256(_wire(snap)).hexdigest()
        self.grant.update(paths=scope, snapshot_digest=snap["digest"])
        self.artifact = IndexArtifact(_wire(snap), 1_000_000_000)
        self.options = {"grant": self.grant, "roots": self.roots, "cache": IndexCache(self.cache, "trusted-tenant"),
                        "protected_roots": (self.state,)}

    def git(self, *args):
        env = {key: value for key, value in os.environ.items() if not key.upper().startswith("GIT_")}
        env.update(GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1", GIT_ATTR_NOSYSTEM="1")
        return subprocess.check_output(["git", "-C", str(self.repo), "-c", "user.name=Fixture",
                                        "-c", "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false",
                                        "-c", "core.hooksPath=/dev/null", "-c", f"core.attributesFile={os.devnull}",
                                        "-c", f"core.excludesFile={os.devnull}",
                                        *args], env=env, text=True, stderr=subprocess.PIPE, timeout=10).strip()

    def test_fixture_git_ignores_ambient_git_paths_and_user_attributes(self):
        for filename in ("attributes", "exclude"):
            self.assertFalse((self.repo / ".git" / "info" / filename).exists())
        config = self.base / "xdg"
        attrs = config / "git" / "attributes"
        attrs.parent.mkdir(parents=True)
        attrs.write_text("source.py working-tree-encoding=UTF-16LE\n", encoding="utf-8")
        attrs.with_name("ignore").write_text("*.py\n", encoding="utf-8")
        (self.repo / "additional.py").write_bytes(b"value = 4\n")
        with patch.dict(os.environ, {
            "GIT_DIR": str(self.base / "foreign-git"),
            "GIT_WORK_TREE": str(self.state),
            "GIT_INDEX_FILE": str(self.base / "foreign-index"),
            "XDG_CONFIG_HOME": str(config),
        }):
            commit = self.git("rev-parse", "HEAD")
            encoding = self.git("check-attr", "working-tree-encoding", "--", "source.py")
            self.git("add", "additional.py")
            staged = self.git("show", ":additional.py")
        self.assertEqual(commit, self.grant["repositories"][0]["commit"])
        self.assertEqual(encoding, "source.py: working-tree-encoding: unspecified")
        self.assertEqual(staged, "value = 4")
        self.assertFalse((self.base / "foreign-index").exists())

    def test_standalone_and_supplied_snapshot_with_read_only_root(self):
        self.assertEqual(context_index_status(), {"status": "standalone", "mode": "full"})
        self.repo.chmod(0o500)
        try:
            with patch("code_sensei.context_index.time.time_ns", return_value=5_000_000_000):
                report = context_index_status(artifact=self.artifact, grant=self.grant, roots=self.roots, no_cache=True)
        finally:
            self.repo.chmod(0o700)
        self.assertEqual((report["status"], report["coverage"], report["age_seconds"]), ("verified", "complete", 4))
        self.assertEqual(report["scope"]["paths"], 1)
        self.assertNotIn("source.py", json.dumps(report))
        self.assertEqual(list(self.cache.iterdir()), [])

    def test_read_only_lookup_preview_and_one_explicit_build(self):
        client = Client(None)
        self.assertEqual(context_index_status(client=client, **self.options)["status"], "miss")
        self.assertEqual(context_index_maintenance("build", client=client, dry_run=True, **self.options)["effects"],
                         ["update_derived_index"])
        self.assertEqual((len(client.lookups), len(client.builds), list(self.cache.iterdir())), (1, 0, []))
        self.assertEqual(context_index_maintenance("build", client=client, **self.options)["status"], "built")
        self.assertEqual(len(client.builds), 1)
        self.assertEqual(client.builds[0].cache.trust_domain, "trusted-tenant")
        self.assertEqual(client.builds[0].grant, self.grant)
        client.artifact = self.artifact
        a = context_index_status(client=client, **self.options)
        b = context_index_status(client=client, **self.options)
        self.assertEqual(a["snapshot_digest"], b["snapshot_digest"])
        client.damaged = True
        with self.assertRaises(CodeSenseiError) as error:
            context_index_status(client=client, **self.options)
        self.assertEqual(error.exception.code, "context_index_invalid")
        self.assertEqual(len(client.builds), 1)

    def test_missing_adapter_foreign_roots_and_prune_preserve_native_files(self):
        def snapshot():
            return {p.name: p.read_bytes() for p in self.state.iterdir()}

        before = snapshot()
        client = Client(self.artifact)
        with self.assertRaises(CodeSenseiError) as error:
            context_index_status(**self.options)
        self.assertEqual(error.exception.code, "context_index_unavailable")
        with patch.object(client, "capabilities", frozenset()):
            with self.assertRaises(CodeSenseiError) as error:
                context_index_status(client=client, **self.options)
            self.assertEqual(error.exception.code, "context_index_incompatible")
        for location in (self.state, self.repo, self.base):
            with self.subTest(location=location), self.assertRaises(CodeSenseiError) as error:
                context_index_status(client=client, **{**self.options, "cache": IndexCache(location, "tenant")})
            self.assertEqual(error.exception.code, "context_index_unsafe_root")
            self.assertIn("The cache parent overlaps", error.exception.message)
        grant = deepcopy(self.grant)
        grant["repositories"][0]["commit"] = "f" * 40
        with self.assertRaises(CodeSenseiError) as error:
            context_index_status(client=client, **{**self.options, "grant": grant})
        self.assertEqual(error.exception.code, "context_index_stale")
        with self.assertRaises(CodeSenseiError) as error:
            context_index_maintenance("prune", client=client, **self.options)
        self.assertEqual(error.exception.recovery, [{"action": "use_core_maintenance", "command": "sensei-core knowledge prune"}])
        plan = context_index_maintenance("prune", dry_run=True, **self.options)
        self.assertEqual(plan["scope"], "derived_cache")
        self.assertEqual(before, snapshot())
        self.assertEqual((client.lookups, client.builds), ([], []))

    def test_prune_preview_rejects_cache_ancestor_of_supplied_checkout(self):
        # The parent itself has no Git marker. The checkout root is beneath it.
        cache = IndexCache(self.repo.parent, "tenant")
        self.assertFalse((self.repo.parent / ".git").exists())
        with self.assertRaises(CodeSenseiError) as error:
            context_index_maintenance("prune", dry_run=True, cache=cache, roots=self.roots)
        self.assertEqual(error.exception.code, "context_index_unsafe_root")
        self.assertTrue((self.repo / ".git").exists())

    def test_no_cache_build_does_not_touch_cache_option(self):
        nonexistent_cache = self.base / "missing"
        client = Client(self.artifact)
        result = context_index_maintenance("build", no_cache=True, client=client,
                                          **{**self.options, "cache": IndexCache(nonexistent_cache, "trusted-tenant")})
        self.assertEqual(result["mode"], "no_cache")
        self.assertIsNone(client.builds[0].cache)
        self.assertFalse(nonexistent_cache.exists())

    def test_cli_verified_snapshot_and_refuses_symlinks_without_creating_state(self):
        folder = self.base / "private"
        folder.mkdir(mode=0o700)
        for name, raw in {"grant": _wire(self.grant), "roots": _wire(self.roots), "snapshot": self.artifact.raw}.items():
            path = folder / name
            path.write_bytes(raw)
            path.chmod(0o600)
        (folder / "alias").symlink_to(folder / "snapshot")
        missing = self.base / "uncreated-native-state"

        def invoke(name):
            out = StringIO()
            with redirect_stdout(out):
                status = main(["--state-dir", str(missing), "context", "index", "status", "--json",
                               "--grant", str(folder / "grant"), "--roots", str(folder / "roots"),
                               "--snapshot", str(folder / name)])
            return status, json.loads(out.getvalue())

        status, report = invoke("snapshot")
        self.assertEqual((status, report["data"]["status"]), (0, "verified"))
        status, report = invoke("alias")
        self.assertEqual((status, report["errors"][0]["code"]), (3, "context_index_unsafe_input"))
        self.assertNotIn(str(self.base), json.dumps(report))
        self.assertFalse(missing.exists())

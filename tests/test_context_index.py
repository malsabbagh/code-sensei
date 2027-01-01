"""Original offline W1 vectors over a real synthetic pinned Git tree."""
from __future__ import annotations

import copy
import hashlib
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from code_sensei.api import context_index_maintenance, context_index_status
from code_sensei.context_contracts import ContextRequest, PinnedFile, SelectionManifest
from code_sensei.context_index import BUILD, LOOKUP, IndexCache, lookup_context_index_artifact
from code_sensei.core_snapshot import read_context_snapshot, verify_snapshot
from code_sensei.errors import CodeSenseiError
from code_sensei.staged_evidence import read_pinned_sources, source_inventory
from code_sensei.workspace import git as native_git

TEXT = {
    "gateway.py": "from service import fetch\n\ndef handle():\n    return fetch()\n",
    "service.py": "from client import fetch as upstream\n\ndef fetch():\n    return upstream()\n",
    "client.py": "def fetch():\n    return 'synthetic'\n",
    "test_gateway.py": "from gateway import handle\n\ndef test_handle():\n    assert handle() == 'synthetic'\n",
    "rules.txt": "Keep the gateway and client in separate files.\n",
    "unused.py": "def fetch():\n    return 'excluded'\n",
}


def wire(document):
    return json.dumps(document, ensure_ascii=True, sort_keys=True, separators=(",", ":")).encode("ascii")


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def seal(record, key):
    record[key] = sha(wire({name: value for name, value in record.items() if name != key}))
    return record


class ContextIndexTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="code-context-index-")
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.git("init", "-b", "main")
        for name, text in TEXT.items():
            (self.root / name).write_text(text, encoding="utf-8")
        (self.root / "alias.py").symlink_to("client.py")
        (self.root / "binary.py").write_bytes(b"\xff\x00")
        self.git("add", ".")
        self.git("commit", "-m", "Original synthetic sources")
        self.commit = self.git("rev-parse", "HEAD")
        self.tree = self.git("rev-parse", "HEAD^{tree}")
        self.rp = {"id": "app", "commit": self.commit, "tree": self.tree}
        self.fact_rows = [
            self.fact("gateway.py", "call", "handle", "service.fetch", start=4, end=4),
            self.fact("service.py", "symbol", "fetch", start=3, end=4),
            self.fact("client.py", "symbol", "fetch", start=1, end=2),
            self.fact("test_gateway.py", "test", "test_handle", "gateway.handle", start=3, end=4),
            self.fact("rules.txt", "rule", "gateway_rule", "gateway.handle"),
            self.fact("service.py", "hint", "upstream", "client.fetch"),
            self.fact("unused.py", "symbol", "fetch"),
        ]
        self.document = {
            "schema": "sensei.knowledge/1", "producer": "fixture-index", "extractor": "python-ast.v1",
            "scope_digest": "a" * 64, "policy_digest": "b" * 64, "repositories": [self.rp],
            "coverage": "complete", "redaction": "passed", "omissions": 0, "facts": self.fact_rows,
        }
        self.raw, self.grant = self.projection(self.document, paths=list(TEXT))
        self.paths = set(TEXT) - {"unused.py"}

    def git(self, *args):
        env = dict(os.environ, GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1")
        return subprocess.check_output(
            ["git", "-C", str(self.root), "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
             "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null", *args],
            env=env, stderr=subprocess.PIPE, timeout=10, text=True,
        ).strip()

    def fact(self, path, kind, subject, target="", *, start=1, end=1):
        return seal({
            "repo": "app", "path": path, "blob": self.git("rev-parse", "HEAD:" + path),
            "start": start, "end": end, "kind": kind, "subject": subject, "target": target,
            "origin": "declared" if kind == "rule" else "generated" if kind == "hint" else "observed",
            "confidence": "advisory" if kind == "hint" else "exact",
            "evidence_digest": sha((self.root / path).read_bytes()),
        }, "id")

    def projection(self, document, *, paths):
        product = copy.deepcopy(document)
        product["facts"].sort(key=lambda fact: fact["id"])
        seal(product, "digest")
        grant = {field: product[field] for field in ("producer", "extractor", "scope_digest", "policy_digest", "repositories")}
        return wire(product), {**grant, "snapshot_digest": product["digest"], "paths": {"app": paths}}

    def request(self, **changes):
        return ContextRequest.seal({
            "repo": "app", "base_commit": self.commit, "base_tree": self.tree, "stage": "Coder", "attempt": 1,
            "mode": "selected", "task_digest": "1" * 64, "acceptance_digest": "2" * 64,
            "policy": {"digest": self.grant["policy_digest"], "scope_digest": self.grant["scope_digest"]},
            "budget": {"max_source_bytes": 2048, "max_input_bytes": 4096, "max_evidence_items": 32},
            "algorithms": {"selection": "fixture.v1", "coverage": "code-coverage.v1"},
            "index": {"interface": "sensei.knowledge/1", "producer": self.grant["producer"],
                      "extractor": self.grant["extractor"], "snapshot_digest": self.grant["snapshot_digest"]},
            "read_scopes": list(TEXT), "write_scopes": ["service.py", "report.py"],
            "required_reads": ["gateway.py"], "candidates": list(TEXT),
            "edit_targets": [{"path": "service.py", "operation": "modify"},
                             {"path": "report.py", "operation": "create"}],
            "include_hints": [], "input_refs": [], "allow_partial": False,
            **changes,
        })

    def read(self, request=None, **changes):
        return read_context_snapshot(request or self.request(), **{
            "raw": self.raw, "root": self.root, "grant": self.grant, "selected_paths": self.paths, **changes,
        })

    def verify(self, *, status, raw=None, grant=None, roots=None):
        actual = verify_snapshot(raw if raw is not None else self.raw, grant=grant if grant is not None else self.grant,
                                 roots=roots if roots is not None else {"app": self.root})
        self.assertEqual(actual["status"], status, actual)
        self.assertNotIn(str(self.root), json.dumps(actual))
        self.assertNotIn("gateway.py", json.dumps(actual))
        return actual

    def test_malformed_advertised_index_methods_return_typed_errors(self):
        directory = self.enterContext(tempfile.TemporaryDirectory(prefix="code-context-index-cache-"))
        cache = IndexCache(Path(directory).resolve(), "fixture")
        options = {"grant": self.grant, "roots": {"app": self.root}, "cache": cache}

        def wrong_signature():
            self.fail("An incompatible signature must reject the query before entering the method.")

        for api, method, capability, args in (
            (context_index_status, "lookup", LOOKUP, ()),
            (lookup_context_index_artifact, "lookup", LOOKUP, ()),
            (context_index_maintenance, "build", BUILD, ("build",)),
        ):
            for malformed in (None, wrong_signature):
                with self.subTest(api=api.__name__, callable=callable(malformed)):
                    client = SimpleNamespace(capabilities=frozenset({capability}), **{method: malformed})
                    with self.assertRaises(CodeSenseiError) as error:
                        api(*args, client=client, **options)
                    self.assertEqual(error.exception.code, "context_index_unavailable")
        self.assertEqual(list(cache.parent.iterdir()), [])

    def test_pins_project_to_native_inventory_and_selection(self):
        self.assertEqual(self.verify(status="verified")["fact_count"], len(self.fact_rows))
        declared = next(row["id"] for row in self.fact_rows if row["kind"] == "rule")
        (self.root / "service.py").write_text("uncommitted and outside the pinned evidence\n")
        result = self.read(required_fact_ids=frozenset({declared}), approved_rule_ids=frozenset({declared}))
        native = read_pinned_sources(self.root, self.commit, sorted(self.paths))
        self.assertEqual(source_inventory(list(result.sources)), source_inventory(native))
        self.assertEqual(result.inventory.files["service.py"], PinnedFile(sha(TEXT["service.py"].encode()), len(TEXT["service.py"])))
        self.assertNotIn("report.py", result.inventory.files)
        self.assertIsNone(result.inventory.files["unused.py"])
        self.assertEqual({f["path"] for f in result.observed if f["subject"] == "fetch"}, {"service.py", "client.py"})
        self.assertEqual([row["kind"] for row in result.approved_rules], ["rule"])
        self.assertEqual([row["kind"] for row in result.advisory], ["hint"])
        selected = [{"path": row["path"], "disposition": "selected", "sha256": row["sha256"],
                     "bytes": len(row["content"].encode()),
                     "reason": {"gateway.py": "required_read", "service.py": "edit_baseline"}.get(row["path"], "selected_for_task"),
                     "origin": "observed", "provenance": "pinned_git", "reference_digest": None,
                     "confidence": "exact", "coverage": "complete"} for row in result.sources]
        selected.append({"path": "unused.py", "disposition": "excluded", "sha256": None, "bytes": 0,
                         "reason": "not_selected", "origin": "observed", "provenance": "pinned_git",
                         "reference_digest": None, "confidence": "exact", "coverage": "omitted"})
        manifest = SelectionManifest.seal(selected, request=self.request(), inventory=result.inventory)
        manifest.require_ready()
        self.assertEqual(manifest.redacted()["counts"], {"selected": 5, "excluded": 1, "missing": 0})

    def test_authority_or_shape_fail_before_any_git(self):
        with patch("code_sensei.core_snapshot.git") as git, patch("code_sensei.staged_evidence.git") as evidence_git:
            for grant, status in (
                ({**self.grant, "policy_digest": "c" * 64}, "denied"),
                ({**self.grant, "scope_digest": "d" * 64}, "denied"),
                ({**self.grant, "producer": "other-index"}, "incompatible"),
                ({**self.grant, "extractor": "python-ast.v2"}, "incompatible"),
                ({**self.grant, "repositories": [{**self.rp, "id": "other"}]}, "denied"),
                ({**self.grant, "repositories": [{**self.rp, "tree": "9" * 40}]}, "stale"),
                ({**self.grant, "paths": {"app": sorted(self.paths)}}, "denied"),
            ):
                with self.subTest(status=status):
                    self.verify(grant=grant, status=status)
            self.verify(raw=b'{"schema":"sensei.knowledge/1","schema":"sensei.knowledge/1"}', status="invalid")
            self.verify(raw=b"\xef\xbb\xbf" + self.raw, status="invalid")
            self.verify(raw=b" " * (1_048_576 + 1), status="invalid")
            self.verify(raw=self.raw.replace(b'"omissions":0', b'"omissions":0.0'), status="invalid")
            self.verify(raw=self.raw.replace(b'"omissions":0', b'"omissions":false'), status="invalid")
            self.verify(raw=self.raw.replace(b'"omissions":0', b'"omissions":1'), status="invalid")
            self.verify(raw=self.raw.replace(b'"sensei.knowledge/1"', b'"sensei.knowledge/0"'), status="incompatible")
            self.verify(raw=self.raw.replace(b'"complete"', b'"incomplete"'), status="invalid")
            git.assert_not_called()
            evidence_git.assert_not_called()

    def test_excluded_facts_never_open_source_and_mandatory_facts_hold(self):
        excluded = next(f for f in self.fact_rows if f["path"] == "unused.py")
        hint = next(f for f in self.fact_rows if f["kind"] == "hint")
        declaration = next(f for f in self.fact_rows if f["kind"] == "rule")
        with patch("code_sensei.staged_evidence.git", wraps=native_git) as observe:
            self.read()
            self.assertNotIn(excluded["blob"], [call.args[-1] for call in observe.call_args_list if "cat-file" in call.args])
        for identifier in (excluded["id"], hint["id"], declaration["id"], "9" * 64):
            with self.subTest(identifier=identifier), patch("code_sensei.core_snapshot.git") as git:
                with self.assertRaises(CodeSenseiError) as error:
                    self.read(required_fact_ids=frozenset({identifier}))
                self.assertEqual(error.exception.code, "context_index_required_fact")
                self.assertEqual(error.exception.effect_outcome, "not_sent")
                git.assert_not_called()
        forged = copy.deepcopy(self.document)
        stale = next(row for row in forged["facts"] if row["path"] == "gateway.py")
        stale["evidence_digest"] = "0" * 64
        seal(stale, "id")
        raw, grant = self.projection(forged, paths=list(TEXT))
        index = {**self.request().to_document()["index"], "snapshot_digest": grant["snapshot_digest"]}
        request = self.request(index=index)
        self.verify(raw=raw, grant=grant, status="stale")
        with self.assertRaises(CodeSenseiError) as error:
            self.read(request, raw=raw, grant=grant, required_fact_ids=frozenset({stale["id"]}))
        self.assertEqual(error.exception.code, "context_index_required_fact")

    def test_symlink_binary_span_and_untracked_or_renamed_source(self):
        for path in ("alias.py", "binary.py"):
            added = self.fact(path, "symbol", "wrong")
            raw, grant = self.projection({**self.document, "facts": [added]}, paths=[path])
            with self.subTest(path=path):
                self.verify(raw=raw, grant=grant, status="stale")
        stale = seal({**self.fact_rows[0], "end": 999}, "id")
        raw, grant = self.projection({**self.document, "facts": [stale]}, paths=["gateway.py"])
        self.verify(raw=raw, grant=grant, status="stale")
        self.git("mv", "service.py", "renamed.py")
        self.git("commit", "-m", "Rename synthetic module")
        self.verify(status="verified")
        renamed_pin = {"id": "app", "commit": self.git("rev-parse", "HEAD"), "tree": self.git("rev-parse", "HEAD^{tree}")}
        raw, grant = self.projection({**self.document, "repositories": [renamed_pin]}, paths=list(TEXT))
        self.verify(raw=raw, grant=grant, status="stale")
        (self.root / "rogue.py").write_text("def fetch(): return False\n")
        absent = seal({**self.fact_rows[0], "path": "rogue.py"}, "id")
        raw, grant = self.projection({**self.document, "facts": [absent]}, paths=["rogue.py"])
        self.verify(raw=raw, grant=grant, status="stale")

    def test_edit_boundaries_incomplete_and_absent_index(self):
        with self.assertRaises(CodeSenseiError) as error:
            self.read(selected_paths=self.paths - {"service.py"})
        self.assertEqual(error.exception.code, "context_index_required_source")
        with self.assertRaises(CodeSenseiError) as error:
            self.read(self.request(edit_targets=[{"path": "service.py", "operation": "create"},
                                                 {"path": "report.py", "operation": "create"}],
                                   candidates=sorted(set(TEXT) - {"service.py"})),
                      grant={**self.grant, "paths": {"app": sorted(set(TEXT) - {"service.py"})}},
                      selected_paths=self.paths - {"service.py"})
        # The sealed snapshot references the revoked file. Refuse before testing absence.
        self.assertEqual(error.exception.code, "context_index_denied")
        reduced = {**self.document, "facts": [f for f in self.fact_rows if f["path"] != "service.py"]}
        reduced_paths = set(TEXT) - {"service.py"}
        raw, grant = self.projection(reduced, paths=sorted(reduced_paths))
        index = {**self.request().to_document()["index"], "snapshot_digest": grant["snapshot_digest"]}
        false_new = self.request(index=index, candidates=sorted(reduced_paths),
                                 edit_targets=[{"path": path, "operation": "create"} for path in ("service.py", "report.py")])
        with self.assertRaises(CodeSenseiError) as error:
            self.read(false_new, raw=raw, grant=grant, selected_paths=self.paths - {"service.py"})
        self.assertEqual(error.exception.code, "context_index_false_new_file")
        incomplete, grant = self.projection({**self.document, "coverage": "incomplete", "omissions": 1}, paths=list(TEXT))
        self.assertEqual(self.verify(raw=incomplete, grant=grant, status="incomplete")["omissions"], 1)
        with self.assertRaises(CodeSenseiError) as error:
            self.read(raw=None, grant=None)
        self.assertEqual(error.exception.code, "context_index_unavailable")
        self.assertEqual(len(read_pinned_sources(self.root, self.commit, sorted(self.paths))), 5)

    def test_discovery_omits_unavailable_candidates_but_keeps_mandatory_and_exact_checks(self):
        too_large = "large.py"
        (self.root / too_large).write_bytes(b"x" * (1024 * 1024 + 1))
        self.git("add", too_large)
        self.git("commit", "-m", "Add oversized synthetic optional source")
        self.commit = self.git("rev-parse", "HEAD")
        self.tree = self.git("rev-parse", "HEAD^{tree}")
        repo = {"id": "app", "commit": self.commit, "tree": self.tree}
        unavailable = {"absent.py", "alias.py", "binary.py", too_large}
        candidates = set(TEXT) | unavailable
        binary_fact = self.fact("binary.py", "symbol", "synthetic_binary")
        large_fact = self.fact(too_large, "rule", "synthetic_large")
        self.raw, self.grant = self.projection({
            **self.document, "repositories": [repo], "facts": [*self.fact_rows, binary_fact, large_fact],
        }, paths=sorted(candidates))
        request = self.request(read_scopes=sorted(candidates), candidates=sorted(candidates))

        projected = self.read(request, selected_paths=None)
        available = {row["path"] for row in projected.sources}
        self.assertEqual(available, set(TEXT))
        self.assertTrue(all(projected.inventory.files.get(path) is None for path in unavailable))
        self.assertTrue(all(fact["path"] in available for fact in (
            projected.observed + projected.approved_rules + projected.advisory)))
        self.assertIn("unused.py", available)
        mandatory = {"gateway.py", "service.py"}
        for path in sorted(unavailable):
            with self.subTest(path=path), self.assertRaises(CodeSenseiError) as error:
                self.read(request, selected_paths=mandatory | {path})
            expected = "stage_input_capacity" if path == too_large else "context_index_stale"
            self.assertEqual(error.exception.code, expected)
        with self.assertRaises(CodeSenseiError) as error:
            self.read(request, selected_paths=None, required_fact_ids=frozenset({binary_fact["id"]}))
        self.assertEqual(error.exception.code, "context_index_required_fact")
        with self.assertRaises(CodeSenseiError) as error:
            self.read(request, selected_paths=None, approved_rule_ids=frozenset({large_fact["id"]}))
        self.assertEqual(error.exception.code, "stage_input_capacity")
        for path, reason in (("absent.py", "context_index_required_source"), ("alias.py", "context_index_stale"),
                             ("binary.py", "context_index_stale"), (too_large, "stage_input_capacity")):
            with self.subTest(mandatory=path), self.assertRaises(CodeSenseiError) as error:
                self.read(self.request(read_scopes=sorted(candidates), candidates=sorted(candidates),
                                       required_reads=["gateway.py", path]), selected_paths=None)
            self.assertEqual(error.exception.code, reason)

    def test_discovery_only_charges_retained_text_to_source_budget(self):
        invalid_utf8 = "invalid_utf8.py"
        (self.root / invalid_utf8).write_bytes(b"\xff" * 64)
        self.git("add", invalid_utf8)
        self.git("commit", "-m", "Add optional invalid UTF-8 fixture")
        self.commit = self.git("rev-parse", "HEAD")
        self.tree = self.git("rev-parse", "HEAD^{tree}")
        repo = {"id": "app", "commit": self.commit, "tree": self.tree}
        unsupported = {"binary.py", invalid_utf8}
        candidates = sorted(set(TEXT) | unsupported)
        self.raw, self.grant = self.projection({**self.document, "repositories": [repo]}, paths=candidates)
        request = self.request(read_scopes=candidates, candidates=candidates)
        retained_bytes = sum(len(text.encode("utf-8")) for text in TEXT.values())

        with patch("code_sensei.core_snapshot.MAX_RETAINED_SOURCE_BYTES", retained_bytes):
            projected = self.read(request, selected_paths=None)
        self.assertEqual({row["path"]: row["content"] for row in projected.sources}, TEXT)
        self.assertTrue(all(projected.inventory.files[path] is None for path in unsupported))

        with patch("code_sensei.core_snapshot.MAX_RETAINED_SOURCE_BYTES", retained_bytes - 1):
            projected = self.read(request, selected_paths=None)
        self.assertEqual({row["path"] for row in projected.sources}, set(TEXT) - {"unused.py"})
        self.assertIsNone(projected.inventory.files["unused.py"])
        self.assertNotIn("unused.py", {row["path"] for row in projected.observed})

        mandatory_bytes = sum(len(TEXT[path].encode()) for path in ("gateway.py", "service.py"))
        with (
            patch("code_sensei.core_snapshot.MAX_RETAINED_SOURCE_BYTES", mandatory_bytes - 1),
            self.assertRaises(CodeSenseiError) as error,
        ):
            self.read(request, selected_paths=None)
        self.assertEqual(error.exception.code, "stage_input_capacity")
        self.assertEqual(error.exception.recovery[0]["required_bytes"], mandatory_bytes)

    def test_discovery_preserves_verified_subset_at_the_optional_scan_limit(self):
        from code_sensei import core_snapshot

        candidates = sorted(set(TEXT) | {"binary.py"})
        raw, grant = self.projection(self.document, paths=candidates)
        request = self.request(read_scopes=candidates, candidates=candidates)
        binary_bytes = (self.root / "binary.py").stat().st_size
        client_bytes = len(TEXT["client.py"].encode())

        for limit, expected in (
            (client_bytes, ["binary.py"]),
            (client_bytes + binary_bytes, ["binary.py", "client.py"]),
        ):
            with (
                self.subTest(limit=limit),
                patch.object(core_snapshot, "_MAX_DISCOVERY_SCAN_BYTES", limit),
                patch.object(core_snapshot, "_read_source_blob", wraps=core_snapshot._read_source_blob) as read,
            ):
                projected = self.read(request, raw=raw, grant=grant, selected_paths=None)
                self.assertEqual([call.args[1] for call in read.call_args_list], expected)
                available = {"gateway.py", "service.py"} | (set(expected) - {"binary.py"})
                self.assertEqual({row["path"] for row in projected.sources}, available)
                self.assertEqual(set(projected.inventory.files), set(candidates))
                for path in set(candidates) - available:
                    self.assertIsNone(projected.inventory.files[path])
                self.assertTrue(all(row["path"] in available for row in projected.observed))

    def test_discovery_refuses_a_changed_optional_pin_outside_the_scan_budget(self):
        facts = [seal({**row, "blob": "0" * len(row["blob"])}, "id") if row["path"] == "client.py" else row
                 for row in self.fact_rows]
        raw, grant = self.projection({**self.document, "facts": facts}, paths=list(TEXT))
        index = {**self.request().to_document()["index"], "snapshot_digest": grant["snapshot_digest"]}
        with (
            patch("code_sensei.core_snapshot._MAX_DISCOVERY_SCAN_BYTES", 0),
            patch("code_sensei.core_snapshot._read_source_blob") as read_body,
            self.assertRaises(CodeSenseiError) as error,
        ):
            self.read(self.request(index=index), raw=raw, grant=grant, selected_paths=None)
        read_body.assert_not_called()
        self.assertEqual(error.exception.code, "context_index_stale")

    def test_discovery_does_not_start_optional_reads_after_the_deadline(self):
        with (
            patch("code_sensei.core_snapshot.monotonic", side_effect=(0, 31)),
            patch("code_sensei.core_snapshot._read_source_blob") as read_body,
        ):
            projected = self.read(selected_paths=None)
        read_body.assert_not_called()
        self.assertEqual({row["path"] for row in projected.sources}, {"gateway.py", "service.py"})

    def test_recursive_required_reads_and_nested_create(self):
        (self.root / "pkg").mkdir()
        for name in ("engine.py", "client.py"):
            (self.root / "pkg" / name).write_text("def load(): return 0\n")
        self.git("add", "pkg")
        self.git("commit", "-m", "Add synthetic package source")
        self.commit = self.git("rev-parse", "HEAD")
        self.tree = self.git("rev-parse", "HEAD^{tree}")
        self.rp = {"id": "app", "commit": self.commit, "tree": self.tree}
        paths = {"pkg/engine.py", "pkg/client.py"}
        self.raw, self.grant = self.projection({
            **self.document, "repositories": [self.rp],
            "facts": [self.fact(path, "symbol", "load") for path in paths],
        }, paths=sorted(paths))
        request = self.request(
            read_scopes=["pkg/"], write_scopes=["pkg/"], required_reads=["pkg/"], candidates=sorted(paths),
            edit_targets=[{"path": "pkg/sub/report.py", "operation": "create"}],
        )
        source = self.read(request, selected_paths=paths)
        self.assertEqual(set(source.inventory.files), paths)
        with self.assertRaises(CodeSenseiError) as error:
            self.read(request, selected_paths={"pkg/engine.py"})
        self.assertEqual(error.exception.code, "context_index_required_source")
        collision = self.request(
            read_scopes=["pkg/"], write_scopes=["pkg"], required_reads=["pkg/"], candidates=sorted(paths),
            edit_targets=[{"path": "pkg", "operation": "create"}],
        )
        with self.assertRaises(CodeSenseiError) as error:
            self.read(collision, selected_paths=paths)
        self.assertEqual(error.exception.code, "context_index_false_new_file")

    def test_invoke_preserves_adapter_effect_outcome_on_build_error(self):
        from tempfile import TemporaryDirectory

        class UnknownBuildClient:
            capabilities = frozenset({LOOKUP, BUILD})

            def lookup(self, query):
                return None

            def build(self, query):
                raise CodeSenseiError("disk_write_failed", "Failed mid-write.", effect_outcome="unknown")

        with TemporaryDirectory() as cache_dir:
            cache = IndexCache(Path(cache_dir).resolve(), "test-domain")
            with self.assertRaises(CodeSenseiError) as error:
                context_index_maintenance(
                    "build", grant=self.grant, roots={"app": self.root},
                    client=UnknownBuildClient(), cache=cache,
                )
        self.assertEqual(error.exception.code, "context_index_unavailable")
        self.assertEqual(error.exception.effect_outcome, "unknown")

    def test_build_reports_unknown_effect_outcome_on_post_start_failure_and_bad_artifact(self):
        from tempfile import TemporaryDirectory

        from code_sensei.context_index import IndexArtifact

        for exc_type in (OSError, AttributeError, TypeError, ValueError, RuntimeError):
            with self.subTest(exception=exc_type.__name__):
                class FailingBuildClient:
                    capabilities = frozenset({LOOKUP, BUILD})

                    def lookup(self, query):
                        return None

                    def build(self, query):
                        marker = query.cache.parent / "partial.tmp"
                        marker.write_bytes(b"written")
                        self.assert_marker = marker.exists()
                        raise exc_type("boom")

                with TemporaryDirectory() as cache_dir:
                    cache = IndexCache(Path(cache_dir).resolve(), "test-domain")
                    client = FailingBuildClient()
                    with self.assertRaises(CodeSenseiError) as error:
                        context_index_maintenance(
                            "build", grant=self.grant, roots={"app": self.root},
                            client=client, cache=cache,
                        )
                    self.assertTrue(getattr(client, "assert_marker", False))
                    self.assertTrue((cache.parent / "partial.tmp").exists())
                self.assertEqual(error.exception.code, "context_index_unavailable")
                self.assertEqual(error.exception.effect_outcome, "unknown")

        for bad_artifact in ("not-an-artifact", IndexArtifact(b"{}")):
            with self.subTest(bad_artifact=type(bad_artifact).__name__):
                class BadArtifactBuildClient:
                    capabilities = frozenset({LOOKUP, BUILD})

                    def lookup(self, query):
                        return None

                    def build(self, query):
                        return bad_artifact

                with TemporaryDirectory() as cache_dir:
                    cache = IndexCache(Path(cache_dir).resolve(), "test-domain")
                    with self.assertRaises(CodeSenseiError) as error:
                        context_index_maintenance(
                            "build", grant=self.grant, roots={"app": self.root},
                            client=BadArtifactBuildClient(), cache=cache,
                        )
                self.assertEqual(error.exception.effect_outcome, "unknown")

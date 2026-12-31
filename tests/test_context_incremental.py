"""Verify incremental selection against cold pinned plans with synthetic Git."""
from __future__ import annotations

import ast
from copy import deepcopy
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch

from code_sensei.api import ContextTask, context_plan, refresh_context_selection
from code_sensei.context_contracts import ContextRequest, SelectionManifest
from code_sensei.context_incremental import IMPACT, IndexImpact
from code_sensei.context_index import IndexCache
from code_sensei.core_snapshot import read_context_snapshot
from code_sensei.errors import CodeSenseiError
from test_context_selection import FixtureRanker

INITIAL = {
    "gateway.py": "from service import fetch\n\ndef handle():\n    return fetch()\n",
    "service.py": "from client import send\n\ndef fetch():\n    return send()\n",
    "client.py": "def send():\n    return 3\n",
    "test_gateway.py": "def test_gateway():\n    assert True\n",
    "adr.md": "The client owns retries.\n",
    "old_import.py": "def helper():\n    return 5\n",
}
PATHS = set(INITIAL) | {"renamed_client.py", "optional_peer.py"}


def _wire(item):
    return json.dumps(item, sort_keys=True, separators=(",", ":")).encode("ascii")


def _digest(item):
    return sha256(_wire(item)).hexdigest()


class FixtureImpact:
    capabilities = frozenset({IMPACT})

    def __init__(self, *, changed=(), affected=(), status="available", unresolved=(), hits=3, snapshots=(None, None)):
        self.changed = changed
        self.affected = affected
        self.status = status
        self.unresolved = unresolved
        self.hits = hits
        self.snapshots = snapshots
        self.calls = []

    def impact(self, query):
        self.calls.append(query)
        return IndexImpact(query.base, query.target, self.status, self.changed, self.affected,
                           unresolved_paths=self.unresolved, syntax_hits=self.hits,
                           base_snapshot_digest=self.snapshots[0], target_snapshot_digest=self.snapshots[1])


class ContextIncrementalTests(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory(prefix="code-context-incremental-")
        self.addCleanup(directory.cleanup)
        self.base = Path(directory.name).resolve()
        self.repo = self.base / "repo"
        self.repo.mkdir()
        self.git("init", "-b", "main")
        self.files = dict(INITIAL)
        for path, content in self.files.items():
            (self.repo / path).write_text(content)
        self.commit("Initial synthetic project")
        self.prior, self.raw, self.grant = self.projection()
        self.manifest = self.cold_manifest(self.prior, self.raw, self.grant)

    def git(self, *args):
        env = dict(os.environ, GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1")
        return subprocess.check_output(
            ["git", "-C", str(self.repo), "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
             "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null", *args],
            env=env, stderr=subprocess.PIPE, timeout=10, text=True,
        ).strip()

    def commit(self, message):
        self.git("add", "-A")
        self.git("commit", "-m", message)

    def impact_client(self, current_grant, **options):
        snapshots = (self.grant["snapshot_digest"], current_grant["snapshot_digest"])
        return FixtureImpact(snapshots=snapshots, **options)

    def apply(self, message, changes):
        for path, content in changes.items():
            if content is None:
                (self.repo / path).unlink()
                del self.files[path]
            else:
                (self.repo / path).write_text(content)
                self.files[path] = content
        self.commit(message)

    def projection(self, *, candidates=PATHS, policy="b" * 64, scope_digest=None,
                   max_bytes=4096, omissions=0, **changes):
        commit, tree = self.git("rev-parse", "HEAD", "HEAD^{tree}").splitlines()
        paths = {"app": sorted(candidates)}
        header = {"producer": "fixture-index", "extractor": "python-ast.v1", "scope_digest": scope_digest or _digest(paths),
                  "policy_digest": policy, "repositories": [{"id": "app", "commit": commit, "tree": tree}]}
        facts = []
        for path in sorted(candidates & self.files.keys()):
            is_rule = path.endswith(".md")
            fact = {"repo": "app", "path": path, "blob": self.git("rev-parse", "HEAD:" + path), "start": 1, "end": 1,
                    "kind": "rule" if is_rule else "symbol", "subject": Path(path).stem, "target": "",
                    "origin": "declared" if is_rule else "observed", "confidence": "exact",
                    "evidence_digest": sha256(self.files[path].encode()).hexdigest()}
            fact["id"] = _digest(fact)
            facts.append(fact)
        snap = {**header, "schema": "sensei.knowledge/1", "coverage": "incomplete" if omissions else "complete",
                "redaction": "passed", "omissions": omissions, "facts": sorted(facts, key=lambda fact: fact["id"])}
        snap["digest"] = _digest(snap)
        grant = {**header, "paths": paths, "snapshot_digest": snap["digest"]}
        request = ContextRequest.seal({
            "mode": "selected", "repo": "app", "base_commit": commit, "base_tree": tree, "stage": "Coder", "attempt": 1,
            "task_digest": "a" * 64, "acceptance_digest": "c" * 64,
            "policy": {"digest": policy, "scope_digest": header["scope_digest"]},
            "budget": {"max_source_bytes": max_bytes, "max_input_bytes": 8192, "max_evidence_items": 32},
            "algorithms": {"selection": "fixture.v1", "coverage": "code-coverage.v1"},
            "index": {key: header[key] for key in ("producer", "extractor")} |
                     {"interface": "sensei.knowledge/1", "snapshot_digest": snap["digest"]},
            "read_scopes": paths["app"], "write_scopes": ["service.py"], "required_reads": ["gateway.py"],
            "candidates": paths["app"], "edit_targets": [{"path": "service.py", "operation": "modify"}],
            "include_hints": [], "input_refs": [], "allow_partial": False,
            **changes,
        })
        return request, _wire(snap), grant

    def rows(self, request, *, impact=None, preferred=()):
        """One original deterministic chooser shared by the cold and incremental tests."""
        doc = request.to_document()
        mandatory = set(doc["required_reads"]) | {edit["path"] for edit in doc["edit_targets"]}
        existing = set(doc["candidates"]) & self.files.keys()
        chosen = set(mandatory)
        used = sum(len(self.files[path].encode()) for path in mandatory)
        for path in sorted(existing - mandatory, key=lambda path: (path not in preferred, path)):
            size = len(self.files[path].encode())
            if used + size <= doc["budget"]["max_source_bytes"]:
                chosen.add(path)
                used += size
        rows = []
        for path in doc["candidates"]:
            content = self.files[path].encode() if path in chosen else b""
            reason = "edit_baseline" if path == "service.py" else "required_read" if path in mandatory else "selected_for_task"
            rows.append({"path": path, "disposition": "selected" if path in chosen else "excluded",
                         "sha256": sha256(content).hexdigest() if path in chosen else None, "bytes": len(content),
                         "reason": reason if path in chosen else "not_selected", "origin": "observed",
                         "provenance": "pinned_git", "reference_digest": None, "confidence": "exact",
                         "coverage": "complete" if path in chosen else "omitted"})
        return rows

    def cold_manifest(self, request, raw, grant, *, preferred=()):
        rows = self.rows(request, preferred=preferred)
        projected = read_context_snapshot(request, raw, grant=grant, root=self.repo,
                                          selected_paths={row["path"] for row in rows if row["disposition"] == "selected"})
        return SelectionManifest.seal(rows, request=request, inventory=projected.inventory)

    def refresh(self, request=None, raw=None, grant=None, **extras):
        args = {"previous_request": self.prior, "previous_manifest": self.manifest,
                "previous_grant": self.grant,
                "raw": self.raw if raw is None else raw, "grant": self.grant if grant is None else grant,
                "root": self.repo, "no_cache": True}
        return refresh_context_selection(request or self.prior, **{**args, **extras})

    def test_identical_request_reuses_immutable_plan_without_client_or_selector(self):
        chooser = Mock(side_effect=AssertionError("identical request needs no selection"))
        client = FixtureImpact()
        cache = IndexCache(self.base / "evicted", "tenant")
        result = self.refresh(select=chooser, client=client, cache=cache, no_cache=False)
        self.assertEqual(result.status, "reused")
        self.assertEqual(result.manifest, self.manifest)
        self.assertTrue(result.redacted()["reused_plan"])
        self.assertEqual(client.calls, [])
        chooser.assert_not_called()

    def test_plan_requests_refresh_across_snapshots_and_replan_for_a_changed_goal(self):
        candidates = sorted(INITIAL)
        task = {
            "repository": "app", "goal": "Keep the gateway output stable.",
            "acceptance": ["The gateway returns the expected value."],
            "mode": "selected", "graph_identity": "e" * 64,
            "read_scopes": candidates, "candidates": candidates, "required_reads": ["gateway.py"],
            "edit_targets": [{"path": "service.py", "operation": "modify"}],
            "index": self.prior.to_document()["index"],
        }
        original = ContextTask(task)

        def plan(goal):
            fixture, raw, grant = self.projection(candidates=set(candidates), policy=original.policy_digest,
                                                  scope_digest=original.scope_digest)
            pins = fixture.to_document()
            current_task = ContextTask(task | {"goal": goal, "index": pins["index"]})
            result = context_plan(current_task, repo=self.repo, base=pins["base_commit"], stage="ImplementationPlanner",
                                  artifact=raw, grant=grant, ranker=FixtureRanker(), no_cache=True)
            self.assertEqual(result.redacted()["status"], "ready", result.redacted())
            return result.manifest.to_document(), raw, grant

        prior, raw, grant = plan(task["goal"])
        self.prior = ContextRequest(prior["request"])
        paths = {row["path"] for row in prior["selection"]["evidence"] if row["disposition"] == "selected"}
        inventory = read_context_snapshot(self.prior, raw, grant=grant, root=self.repo, selected_paths=paths).inventory
        self.manifest = SelectionManifest(prior["selection"], request=self.prior, inventory=inventory)
        self.grant = grant

        self.apply("Change the gateway input", {"client.py": "def send():\n    return 4\n"})
        current, raw, grant = plan(task["goal"])
        request = ContextRequest(current["request"])
        client = self.impact_client(grant, changed=("client.py",), affected=("client.py", "gateway.py", "service.py"))
        result = self.refresh(request, raw, grant, client=client)
        self.assertEqual(result.status, "recompute_required", result.redacted())
        self.assertEqual(result.reasons, ("authorized_impact",))
        self.assertEqual(len(client.calls), 1)
        self.assertEqual(prior["request"]["task_digest"], current["request"]["task_digest"])
        self.assertNotEqual(prior["request"]["digest"], current["request"]["digest"])
        self.assertNotEqual(prior["request"]["index"]["snapshot_digest"], current["request"]["index"]["snapshot_digest"])

        changed, raw, grant = plan("Expose the client response directly.")
        changed_client = FixtureImpact()
        result = self.refresh(ContextRequest(changed["request"]), raw, grant, client=changed_client)
        self.assertEqual(result.status, "cold_required")
        self.assertEqual(result.reasons, ("task_inputs_changed",))
        self.assertEqual(changed_client.calls, [])

    def test_moves_deletes_callers_imports_policy_and_missing_peers_match_cold(self):
        edits = (
            ("Move client and correct the caller",
             {"client.py": None, "renamed_client.py": INITIAL["client.py"],
              "service.py": "from renamed_client import send\n\ndef fetch():\n    return send()\n"},
             ("client.py", "gateway.py", "renamed_client.py", "service.py")),
            ("Drop old import", {"old_import.py": None}, ("old_import.py",)),
            ("Change caller", {"gateway.py": "from service import fetch\n\ndef handle():\n    return fetch() + 1\n"},
             ("gateway.py", "test_gateway.py")),
            ("Change import and realize optional peer",
             {"optional_peer.py": "def send(): return 7\n",
              "service.py": "from optional_peer import send\n\ndef fetch():\n    return send()\n"},
             ("gateway.py", "optional_peer.py", "service.py", "test_gateway.py")),
            ("Change ADR", {"adr.md": "Only the caller owns retries.\n"}, ("adr.md", "gateway.py")),
        )
        for name, changes, affected in edits:
            with self.subTest(name=name):
                self.apply(name, changes)
                request, raw, grant = self.projection()
                chooser = Mock(side_effect=self.rows)
                client = self.impact_client(grant, changed=tuple(changes), affected=affected)
                old = self.manifest.to_document()
                result = self.refresh(request, raw, grant, select=chooser, client=client)
                self.assertEqual(result.status, "refreshed", result.redacted())
                self.assertEqual(result.manifest, self.cold_manifest(request, raw, grant))
                self.assertEqual(chooser.call_args.kwargs["impact"].affected_paths, affected)
                self.assertEqual(set(client.calls[0].access.grant["paths"]["app"]), PATHS)
                self.assertEqual(client.calls[0].base_grant, self.grant)
                self.assertEqual(self.manifest.to_document(), old)
                if "gateway.py" in changes:
                    self.assertEqual(result.changed_required_reads, ("gateway.py",))
                self.prior, self.raw, self.grant, self.manifest = request, raw, grant, result.manifest

    def test_validated_impact_changes_the_budgeted_selection_and_matches_cold_dependency_scan(self):
        mandatory = {"gateway.py", "service.py"}
        contract, related_test = "adr.md", "test_gateway.py"
        candidates = mandatory | {contract, related_test}
        test_source = "from gateway import handle\n\ndef test_gateway():\n    assert handle() == 3\n"
        available = len(test_source.encode())
        budget = sum(len(INITIAL[path].encode()) for path in mandatory) + available
        self.assertLess(len(INITIAL[contract].encode()), available)

        self.prior, self.raw, self.grant = self.projection(candidates=candidates, max_bytes=budget)
        self.manifest = self.cold_manifest(self.prior, self.raw, self.grant)
        self.apply("Link the test to the gateway", {related_test: test_source})
        request, raw, grant = self.projection(candidates=candidates, max_bytes=budget)

        def choose(current, *, impact=None):
            return self.rows(current, preferred=impact.affected_paths if impact else ())

        client = self.impact_client(grant, changed=(related_test,), affected=(related_test,))
        result = self.refresh(request, raw, grant, client=client, select=choose)
        self.assertEqual(result.status, "refreshed", result.redacted())
        self.assertEqual(result.reasons, ("authorized_impact",))
        commit = request.to_document()["base_commit"]
        cold_related = {
            path for path in candidates - mandatory if path.endswith(".py")
            and any(isinstance(node, ast.ImportFrom) and node.module == "gateway"
                    for node in ast.walk(ast.parse(self.git("show", f"{commit}:{path}"))))
        }
        self.assertEqual(cold_related, {related_test})
        cold = self.cold_manifest(request, raw, grant, preferred=cold_related)
        self.assertEqual(result.manifest, cold)
        self.assertEqual({row["path"] for row in cold.to_document()["evidence"] if row["disposition"] == "selected"},
                         mandatory | {related_test})
        without_impact = choose(request)
        self.assertEqual({row["path"] for row in without_impact if row["disposition"] == "selected"},
                         mandatory | {contract})

    def test_changed_budget_and_policy_force_cold_and_hit_counts_stay_outside_identity(self):
        client = FixtureImpact()
        for options, reason in (({"max_bytes": 160}, "budget_changed"), ({"policy": "2" * 64}, "policy_or_scope_changed")):
            request, raw, grant = self.projection(**options)
            result = self.refresh(request, raw, grant, select=self.rows, client=client)
            self.assertEqual(result.status, "cold_selected")
            self.assertIn(reason, result.reasons)
            self.assertEqual(result.manifest, self.cold_manifest(request, raw, grant))
        self.assertEqual(client.calls, [])
        self.apply("Edit gateway", {"gateway.py": INITIAL["gateway.py"] + "# note\n"})
        request, raw, grant = self.projection()
        for hits in (0, 21):
            client = self.impact_client(grant, changed=("gateway.py",), affected=("gateway.py",), hits=hits)
            result = self.refresh(request, raw, grant, client=client, select=self.rows)
            self.assertEqual(result.syntax_hits, hits)
            self.assertEqual(result.manifest, self.cold_manifest(request, raw, grant))

    def test_narrowed_grant_does_not_request_or_expose_previous_paths(self):
        removed = "old_import.py"
        request, raw, grant = self.projection(candidates=PATHS - {removed},
                                              required_reads=["gateway.py", "test_gateway.py"])
        client = FixtureImpact(changed=(removed,), affected=(removed,))
        chooser = Mock(side_effect=self.rows)
        result = self.refresh(request, raw, grant, client=client, select=chooser)
        self.assertEqual(result.status, "cold_selected")
        self.assertEqual(result.changed_required_reads, ("test_gateway.py",))
        self.assertNotIn(removed, json.dumps(result.manifest.to_document()))
        self.assertNotIn(removed, json.dumps(result.redacted()))
        self.assertIsNone(chooser.call_args.kwargs["impact"])
        self.assertEqual(client.calls, [])

    def test_incomplete_forged_unavailable_and_incompatible_impact_hold(self):
        self.apply("Revise gateway", {"gateway.py": INITIAL["gateway.py"] + "# new behavior\n"})
        request, raw, grant = self.projection()
        old = self.manifest.to_document()
        controls = (
            (FixtureImpact(status="incomplete"), "impact_incomplete"),
            (self.impact_client(grant, changed=("unsupported-private.py",)), "impact_outside_grant"),
            (self.impact_client(grant), "inventory_disagrees"),
            (self.impact_client(grant, changed=("gateway.py",), affected=("gateway.py",), unresolved=("gateway.py",)),
             "unresolved_links"),
            (None, "index_client_unavailable"),
            (object(), "index_client_incompatible"),
        )
        for client, reason in controls:
            with self.subTest(reason=reason):
                result = self.refresh(request, raw, grant, client=client)
                self.assertEqual(result.status, "cold_required")
                self.assertEqual(result.reasons, (reason,))
                self.assertEqual(result.changed_required_reads, ("gateway.py",))
                self.assertEqual(result.redacted()["changed_required_reads"], 1)
                self.assertIsNone(result.manifest)
                self.assertEqual(self.manifest.to_document(), old)
        partial_request, partial_raw, partial_grant = self.projection(omissions=1)
        client = FixtureImpact()
        result = self.refresh(partial_request, partial_raw, partial_grant, client=client, select=self.rows)
        self.assertEqual((result.status, result.reasons), ("cold_required", ("snapshot_incomplete",)))
        self.assertEqual(client.calls, [])
        self.assertEqual(self.manifest.to_document(), old)

    def test_malformed_impact_callable_falls_back_to_verified_cold_selection(self):
        self.apply("Revise gateway", {"gateway.py": INITIAL["gateway.py"] + "# new behavior\n"})
        request, raw, grant = self.projection()
        cold = self.cold_manifest(request, raw, grant)

        def wrong_signature():
            self.fail("incompatible adapter should not enter its body")

        for method in (None, wrong_signature):
            with self.subTest(method=method):
                client = FixtureImpact()
                client.impact = method
                chooser = Mock(side_effect=self.rows)
                result = self.refresh(request, raw, grant, client=client, select=chooser)
                chooser.assert_called_once_with(request, impact=None)
                self.assertEqual((result.status, result.reasons), ("cold_selected", ("impact_unavailable",)))
                self.assertEqual(result.manifest, cold)
                self.assertEqual(result.changed_required_reads, ("gateway.py",))

    def test_refresh_requires_historical_grant_before_reading_prior_tree(self):
        self.apply("Revise gateway", {"gateway.py": INITIAL["gateway.py"] + "# new behavior\n"})
        request, raw, grant = self.projection()
        cold = self.cold_manifest(request, raw, grant)
        for condition, historical, reason in (
            ("missing", None, "base_grant_unavailable"),
            ("current_revision", grant, "base_grant_invalid"),
            ("broader_paths", {**self.grant, "paths": {"app": sorted(PATHS | {"private.py"})}}, "base_grant_invalid"),
        ):
            with self.subTest(condition=condition):
                client = FixtureImpact(changed=("gateway.py",), affected=("gateway.py",))
                chooser = Mock(side_effect=self.rows)
                with (
                    patch("code_sensei.context_incremental._root") as historical_root,
                    patch("code_sensei.context_incremental.pinned_context_objects") as inventory,
                ):
                    result = self.refresh(request, raw, grant, previous_grant=historical, client=client, select=chooser)
                historical_root.assert_not_called()
                inventory.assert_not_called()
                self.assertEqual(client.calls, [])
                chooser.assert_called_once_with(request, impact=None)
                self.assertEqual((result.status, result.reasons), ("cold_selected", (reason,)))
                self.assertEqual(result.manifest, cold)

    def test_same_revision_snapshot_change_requires_exact_grant_and_report_pins(self):
        snapshot = json.loads(self.raw)
        fact = snapshot["facts"][0]
        fact["subject"] = "renamed_fact"
        fact["id"] = _digest({key: value for key, value in fact.items() if key != "id"})
        snapshot["facts"].sort(key=lambda row: row["id"])
        snapshot["digest"] = _digest({key: value for key, value in snapshot.items() if key != "digest"})
        grant = {**self.grant, "snapshot_digest": snapshot["digest"]}
        prior = self.prior.to_document()
        del prior["digest"]
        current = ContextRequest.seal({
            **prior, "index": {**prior["index"], "snapshot_digest": snapshot["digest"]},
        })
        raw = _wire(snapshot)
        cold = self.cold_manifest(current, raw, grant)
        for historical, reason in ((None, "base_grant_unavailable"), (grant, "base_grant_invalid")):
            with self.subTest(reason=reason):
                client = FixtureImpact()
                chooser = Mock(side_effect=self.rows)
                result = self.refresh(current, raw, grant, previous_grant=historical, client=client, select=chooser)
                self.assertEqual((result.status, result.reasons), ("cold_selected", (reason,)))
                self.assertEqual(client.calls, [])
                chooser.assert_called_once_with(current, impact=None)
                self.assertEqual(result.manifest, cold)

        base_digest = self.grant["snapshot_digest"]
        target_digest = grant["snapshot_digest"]
        self.assertNotEqual(base_digest, target_digest)
        old_manifest = self.manifest.to_document()
        for label, snapshots in (
            ("stale_target", (base_digest, base_digest)),
            ("wrong_base", (target_digest, target_digest)),
            ("missing_provenance", (None, None)),
        ):
            with self.subTest(label=label):
                client = FixtureImpact(affected=(fact["path"],), snapshots=snapshots)
                chooser = Mock(side_effect=self.rows)
                result = self.refresh(current, raw, grant, client=client, select=chooser)
                self.assertEqual((result.status, result.reasons), ("cold_selected", ("impact_snapshot_mismatch",)))
                chooser.assert_called_once_with(current, impact=None)
                self.assertEqual(result.manifest, cold)
                self.assertEqual(result.syntax_hits, 0)
                self.assertEqual(self.manifest.to_document(), old_manifest)

        client = self.impact_client(grant, affected=(fact["path"],))
        chooser = Mock(side_effect=self.rows)
        result = self.refresh(current, raw, grant, previous_grant=self.grant, client=client, select=chooser)
        self.assertEqual((result.status, result.reasons), ("refreshed", ("authorized_impact",)))
        (query,) = client.calls
        self.assertEqual(query.base, query.target)
        self.assertEqual(query.base_grant, self.grant)
        self.assertEqual(query.access.grant, grant)
        self.assertEqual(chooser.call_args.kwargs["impact"].affected_paths, (fact["path"],))
        self.assertEqual(result.manifest, cold)

    def test_identity_changes_or_forged_fresh_evidence_cannot_replace_a_plan(self):
        request, raw, grant = self.projection(stage="ImplementationPlanner", write_scopes=[], edit_targets=[])
        chooser = Mock(return_value=[{"path": "other.py", "disposition": "selected"}])
        with self.assertRaises(CodeSenseiError) as error:
            self.refresh(request, raw, grant, select=chooser)
        self.assertEqual(error.exception.code, "context_index_denied")
        old = deepcopy(self.manifest.to_document())
        result = self.refresh(request, raw, grant)
        self.assertIn("stage_or_attempt_changed", result.reasons)
        self.assertIn("edit_scope_changed", result.reasons)
        self.assertEqual(self.manifest.to_document(), old)

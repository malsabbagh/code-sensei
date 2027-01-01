"""Scope and capacity regressions for offline pinned-source planning."""
from __future__ import annotations

import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch

from code_sensei import workspace
from code_sensei.api import ContextTask, context_plan, context_validate
from code_sensei.context_contracts import ContextRequest
from code_sensei.core_snapshot import read_context_snapshot
from code_sensei.errors import CodeSenseiError
from code_sensei.staged_evidence import pinned_context_entries
from context_cli_fixture import make_fixture
from test_context_selection import CALLER, CONTENT, POLICY, FixtureRanker


class SnapshotPlanningRegressions(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        scratch = cls.enterClassContext(TemporaryDirectory(prefix="code-snapshot-review-"))
        cls.root = Path(scratch).resolve()
        cls.repo, cls.base = make_fixture(cls.root)

    def task_document(self, mode):
        return json.loads((self.root / f"{mode}.json").read_bytes())

    def test_full_nested_create_permits_existing_tree_but_rejects_file_parent(self):
        full = self.task_document("full")
        for target, conflict in (("src/generated.py", False), (CALLER + "/generated.py", True),
                                 ("src", True)):
            with self.subTest(target=target):
                task = ContextTask(full | {"edit_targets": [{"path": target, "operation": "create"}]})
                if conflict:
                    with self.assertRaises(CodeSenseiError) as error:
                        context_plan(task, repo=self.repo, base=self.base, stage="ImplementationPlanner")
                    self.assertEqual(error.exception.code, "context_false_new_file")
                    continue
                result = context_plan(task, repo=self.repo, base=self.base, stage="ImplementationPlanner")
                self.assertEqual(result.redacted()["status"], "ready")
                selection = result.manifest.to_document()["selection"]
                self.assertNotIn("src", {row["path"] for row in selection["evidence"]})
                self.assertTrue(context_validate(result.manifest, task, repo=self.repo, base=self.base)["validated"])
                self.assertFalse((self.repo / target).exists())

    def test_native_tree_process_is_reaped_when_a_required_entry_is_outside_scope(self):
        grant = json.loads((self.root / "grant.json").read_bytes())
        tree = grant["repositories"][0]["tree"]
        processes = []
        native_popen = workspace.subprocess.Popen

        def launch(*args, **kwargs):
            process = native_popen(*args, **kwargs)
            processes.append(process)
            return process

        with patch("code_sensei.workspace.subprocess.Popen", side_effect=launch):
            with workspace.isolated_git():
                with self.assertRaises(CodeSenseiError) as error:
                    pinned_context_entries(self.repo, tree, paths=set(), required_dirs={"src/"},
                                           approved_paths={CALLER})
        self.assertEqual(error.exception.code, "stage_required_source_missing")
        self.assertEqual(len(processes), 1)
        self.assertIsNotNone(processes[0].returncode)
        self.assertTrue(processes[0].stdout.closed)

    def test_candidate_pool_can_exceed_the_selected_source_budget(self):
        data = self.task_document("selected")
        required = {CALLER, POLICY}
        budget = sum(len(CONTENT[path].encode("utf-8")) for path in required)
        self.assertGreater(sum(len(CONTENT[path].encode()) for path in data["candidates"]), budget)
        task = ContextTask(data | {"budget": {"max_source_bytes": budget}})
        raw = (self.root / "snapshot.json").read_bytes()
        grant = json.loads((self.root / "grant.json").read_bytes())
        ranker = FixtureRanker()
        result = context_plan(task, repo=self.repo, base=self.base, stage="ImplementationPlanner",
                              artifact=raw, grant=grant, ranker=ranker)
        report = result.redacted()
        self.assertEqual(report["status"], "ready")
        self.assertEqual(report["sizing"]["source_bytes"], budget)
        self.assertEqual({row["path"] for row in result.manifest.to_document()["selection"]["evidence"]
                          if row["disposition"] == "selected"}, required)
        self.assertEqual(len(ranker.seen), 1)
        self.assertTrue(context_validate(result.manifest, task, repo=self.repo, base=self.base,
                                         artifact=raw, grant=grant)["validated"])
        request = ContextRequest(result.manifest.to_document()["request"])
        with self.assertRaises(CodeSenseiError) as error:
            read_context_snapshot(request, raw, grant=grant, root=self.repo, selected_paths=set(data["candidates"]))
        self.assertEqual(error.exception.code, "stage_input_capacity")

    def test_pinned_native_entries_separates_ancestor_bound_and_counts_items_plus_creates(self):
        from code_sensei.context_operations import _pinned_native_entries

        full = self.task_document("full")
        grant = json.loads((self.root / "grant.json").read_bytes())
        tree = grant["repositories"][0]["tree"]
        # Ancestor depth (3 dirs) exceeds max_evidence_items (2), yet retained (1) + create (1) fits.
        subject = {
            "base_tree": tree,
            "edit_targets": [{"path": "new/nested/deep/file.py", "operation": "create"}],
            "budget": {"max_evidence_items": 2},
        }
        with workspace.isolated_git():
            entries = _pinned_native_entries(
                self.repo, subject, paths={CALLER}, required_dirs=set(),
            )
        self.assertEqual(entries, {CALLER: b"blob"})

        # Retained (2) + create (1) exceeds max_evidence_items (2) and fails closed.
        over = {
            "base_tree": tree,
            "edit_targets": [{"path": "new/nested/file.py", "operation": "create"}],
            "budget": {"max_evidence_items": 2},
        }
        with workspace.isolated_git():
            with self.assertRaises(CodeSenseiError) as error:
                _pinned_native_entries(
                    self.repo, over, paths={CALLER, POLICY}, required_dirs=set(),
                )
        self.assertEqual(error.exception.code, "stage_input_capacity")
        self.assertEqual(error.exception.effect_outcome, "not_sent")

        # Existing file ancestor still reports context_false_new_file even under tight budget.
        conflict = {
            "base_tree": tree,
            "edit_targets": [{"path": f"{CALLER}/child.py", "operation": "create"}],
            "budget": {"max_evidence_items": 1},
        }
        with workspace.isolated_git():
            with self.assertRaises(CodeSenseiError) as error:
                _pinned_native_entries(
                    self.repo, conflict, paths=set(), required_dirs=set(),
                )
        self.assertEqual(error.exception.code, "context_false_new_file")
        self.assertTrue(full)


class RequiredDirectoryStreamingTests(unittest.TestCase):
    def test_required_directory_stops_on_first_forbidden_or_over_limit_entry(self):
        def record(name):
            return b"100644 blob " + b"a" * 40 + b"\tsrc/" + name + b"\0"

        first, second = record(b"first.py"), record(b"second.py")
        for approved, limit, code in (
            ({"src/first.py"}, 32, "stage_required_source_missing"),
            (None, 1, "stage_input_capacity"),
        ):
            with self.subTest(code=code):
                stream = Mock()
                stream.read.side_effect = [first[:28], first[28:] + second,
                                           AssertionError("Should stop before requesting more metadata")]

                def listing(_root, *args, stream_reader, **_kwargs):
                    self.assertIn("-r", args)
                    stream_reader(None, stream)

                with patch("code_sensei.staged_evidence._git", side_effect=listing):
                    with self.assertRaises(CodeSenseiError) as error:
                        pinned_context_entries(Path("."), "a" * 40, paths=set(), required_dirs={"src/"},
                                               approved_paths=approved, max_entries=limit)
                self.assertEqual(error.exception.code, code)
                self.assertEqual(stream.read.call_count, 2)
                self.assertNotIn("second.py", str(error.exception.to_dict()))

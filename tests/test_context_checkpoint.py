"""Offline tests for the product-native immutable context receipt."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
import uuid
from dataclasses import replace
from hashlib import sha256
from pathlib import Path
from unittest.mock import Mock, patch

from test_checkpoint_workspace import _config, _init_repo, _make_executor, _task

from code_sensei.context_checkpoint import (
    ContextAdmission,
    ContextAuthority,
    ContextCheckpoint,
    _inventory,
    _within_native_scope,
    verify_history,
)
from code_sensei.context_contracts import (
    ContextRequest,
    PinnedFile,
    PinnedInventory,
    SelectionManifest,
)
from code_sensei.context_index import LOOKUP, IndexArtifact, IndexCache, lookup_context_index_artifact
from code_sensei.context_preflight import (
    StagePacket,
    finalize_context,
    preflight_context,
)
from code_sensei.context_profiles import SelectionPlan
from code_sensei.core_snapshot import read_context_snapshot
from code_sensei.errors import CodeSenseiError
from code_sensei.sanitization import SanitizationSession
from code_sensei.staged_evidence import StageInputBudget, read_exact_pinned_sources
from code_sensei.staged_runner import (
    _ckpt_key,
    reconcile_staged_workflow,
    replay_staged_workflow,
    run_staged_workflow,
)
from code_sensei.store import Store
from code_sensei.validation import canonical_bytes, digest, loads
from code_sensei.workspace import git
from code_sensei.workspace_checkpoint import (
    export_code_run_to_workspace,
    init_code_run_workspace,
    init_workspace_root,
)

AUTHORITY = ContextAuthority("a" * 64, "b" * 64, "c" * 64)
REF = "context_binding_sha256"


class Crash(Exception):
    pass


def _fixture_plan(request, paths):
    return SelectionPlan(request.to_document()["digest"], "selected", None, None, None,
                         tuple(paths), (), (), (), ())


def stage_admission(repo, native, *, overlay_digest=None, cached_index=None):
    subject = native.envelope["subject"]
    planner_or_coder = native.stage in ("ImplementationPlanner", "Coder")
    paths = ["app.py"] if planner_or_coder else []
    index = {"interface": "sensei.knowledge/1", "producer": "fixture", "extractor": "fixture",
             "snapshot_digest": "e" * 64}
    if cached_index is not None:
        artifact, grant = cached_index
        index.update({key: grant[key] for key in ("producer", "extractor", "snapshot_digest")})
    req = ContextRequest.seal({
        "mode": "selected", "repo": subject["repo"], "base_commit": subject["base"],
        "base_tree": native.base_tree, "task_digest": native.task_digest,
        "acceptance_digest": "d" * 64, "stage": native.stage, "attempt": native.attempt,
        "policy": {"digest": AUTHORITY.policy_digest, "scope_digest": AUTHORITY.scope_digest},
        "budget": {"max_source_bytes": 65536, "max_input_bytes": 65536, "max_evidence_items": 10},
        "algorithms": {"selection": "offline-fixture.v1", "coverage": "code-coverage.v1"},
        "index": index,
        "read_scopes": paths, "required_reads": paths, "write_scopes": paths, "candidates": paths,
        "edit_targets": [{"path": path, "operation": "modify"} for path in paths],
        "include_hints": [], "allow_partial": False,
        "input_refs": [{"port": "advisory.overlay", "digest": overlay_digest}] if overlay_digest else [],
    })
    if cached_index is None:
        sources = read_exact_pinned_sources(repo, native.base_tree, set(paths), max_source_bytes=65536,
                                            expected_blobs={})
        inv = PinnedInventory(subject["repo"], subject["base"], native.base_tree, {
            row["path"]: PinnedFile(row["sha256"], len(row["content"].encode())) for row in sources
        })
    else:
        snapshot = read_context_snapshot(req, artifact.raw, grant=grant, root=repo, selected_paths=set(paths))
        sources, inv = snapshot.sources, snapshot.inventory
    plan = _fixture_plan(req, paths)
    provider = _config()["stage_overrides"][native.stage]["provider"]
    packet = StagePacket(native.route, StageInputBudget(65536), lambda *_: native.envelope,
                         lambda _: native.wire, wire_provider=provider)
    session = SanitizationSession(task_scope="context-checkpoint-fixture")
    preview = preflight_context(req, inv, plan, packet=packet, sources=sources, sanitizer=session)
    final = finalize_context(req, inv, preview, packet=packet, sources=sources, sanitizer=session)
    return ContextAdmission(req, preview, final)


def recover_in_child(repo, state, base, run_id, marker):
    calls, admitted = [], []

    def admit(native):
        admitted.append(native.stage)
        if native.stage == "ImplementationPlanner":
            raise AssertionError("an admitted planner must never run the selection callback again")
        return stage_admission(repo, native)

    with Store(state) as store:
        result = reconcile_staged_workflow(
            store, repository=repo, base_commit=base, config=_config(), task=_task(check_marker=marker),
            run_id=run_id, operation_key="fixture-op", max_repairs=0, stage_executor=_make_executor(calls),
            context_checkpoint=ContextCheckpoint(AUTHORITY, admit),
        )
        refs = store.setting(_ckpt_key(run_id))["stages"]
        return {"status": result["status"], "calls": len(calls), "admitted": admitted,
                "plan_ref": refs["plan"][REF], "plan_fp": refs["plan"]["input_fingerprint"]}


class ContextCheckpointTests(unittest.TestCase):
    def setUp(self):
        name = self.enterContext(tempfile.TemporaryDirectory(prefix="ce09-checkpoint-"))
        self.root = Path(name).resolve()
        self.repo, self.base = _init_repo(self.root)
        self.store = self.enterContext(Store(self.root / "state"))
        self.run_id = str(uuid.uuid4())
        self.marker = self.root / "check-count"
        self.calls = []
        self.admit = Mock(side_effect=lambda native: stage_admission(self.repo, native))
        self.args = {
            "repository": self.repo, "base_commit": self.base, "config": _config(),
            "task": _task(check_marker=self.marker), "run_id": self.run_id,
            "operation_key": "fixture-op", "max_repairs": 0,
            "stage_executor": _make_executor(self.calls),
            "context_checkpoint": ContextCheckpoint(AUTHORITY, self.admit),
        }

    def crash(self, event):
        def stop(actual, _entry):
            if actual == event:
                raise Crash(event)

        with self.assertRaises(Crash):
            run_staged_workflow(self.store, _checkpoint_hook=stop, **self.args)

    def admission_with_exact_wire_ceiling(self, native, difference):
        admission = stage_admission(self.repo, native)
        document = admission.request.to_document()
        del document["digest"]
        document["budget"]["max_input_bytes"] = len(native.wire) + difference
        request = ContextRequest.seal(document)
        evidence = admission.preview.manifest.to_document()["evidence"]
        inventory = PinnedInventory(document["repo"], document["base_commit"], document["base_tree"], {
            row["path"]: PinnedFile(row["sha256"], row["bytes"]) for row in evidence
        })
        manifest = SelectionManifest.seal(
            [{key: value for key, value in row.items() if key != "id"} for row in evidence],
            request=request, inventory=inventory,
        )
        plan = _fixture_plan(request, admission.preview.selected)
        preview = replace(admission.preview, manifest=manifest, request_digest=plan.request_digest,
                          selection_digest=manifest.to_document()["digest"], selector_digest=plan.identity)
        return ContextAdmission(request, preview, admission.final)

    def test_native_scope_distinguishes_literal_files_from_directories(self):
        self.assertTrue(_within_native_scope(("pkg",), ("pkg",)))
        for scope in ("pkg/", "pkg/child.py"):
            with self.subTest(scope=scope):
                self.assertFalse(_within_native_scope((scope,), ("pkg",)))
                self.assertTrue(_within_native_scope((scope,), ("pkg/",)))
        self.assertFalse(_within_native_scope(("pkg",), ("pkg/",)))
        self.assertFalse(_within_native_scope(("pkg-other/child.py",), ("pkg/",)))

    def test_checkpoint_directory_scan_stops_at_unadmitted_file(self):
        known, created = "src/pkg/known.py", "src/pkg/new.py"
        (self.repo / known).parent.mkdir(parents=True)
        (self.repo / known).write_text("# fixture\n", encoding="utf-8")
        git(self.repo, "add", known)
        git(self.repo, "-c", "commit.gpgsign=false", "commit", "-m", "Pin nested checkpoint source")
        commit = git(self.repo, "rev-parse", "HEAD")
        tree = git(self.repo, "rev-parse", "HEAD^{tree}")
        manifest = {"evidence": [{"path": known, "disposition": "selected"}]}
        for mode, candidates in (("selected", [known]), ("full", [])):
            with self.subTest(mode=mode):
                subject = {
                    "mode": mode, "repo": "fixture", "base_commit": commit, "base_tree": tree,
                    "required_reads": ["src/pkg/"], "read_scopes": ["src/"], "write_scopes": [created],
                    "candidates": candidates, "edit_targets": [{"path": created, "operation": "create"}],
                    "budget": {"max_evidence_items": 2, "max_source_bytes": 1024},
                }
                inventory, sources = _inventory(self.repo, subject, manifest)
                self.assertEqual(set(inventory.files), {known})
                self.assertEqual([row["path"] for row in sources], [known])
                self.assertFalse((self.repo / created).exists())

                row = b"100644 blob " + b"a" * 40 + b"\tsrc/pkg/unadmitted.py\0"
                stream = Mock()
                stream.read.side_effect = [row, AssertionError("Read past an unadmitted file")]

                def listing(_root, *args, stream_reader, **_kwargs):
                    self.assertIn("-r", args)
                    stream_reader(None, stream)

                with (
                    patch("code_sensei.staged_evidence._git", side_effect=listing),
                    patch("code_sensei.context_checkpoint.read_exact_pinned_sources") as read,
                    self.assertRaises(CodeSenseiError) as caught,
                ):
                    _inventory(self.repo, subject, manifest)
                self.assertEqual(caught.exception.code, "context_source_changed")
                stream.read.assert_called_once()
                read.assert_not_called()

    def test_exact_context_wire_ceiling_can_bind_native_intent(self):
        self.admit.side_effect = lambda native: self.admission_with_exact_wire_ceiling(native, 0)
        self.crash("before_launch:ImplementationPlanner")
        entry = self.store.setting(_ckpt_key(self.run_id))["stages"]["plan"]
        record = loads(self.store.get_blob(entry[REF]))
        self.assertEqual(record["request"]["budget"]["max_input_bytes"], record["input"]["wire_bytes"])
        self.assertEqual(record["selection_digest"], record["manifest"]["digest"])
        self.assertEqual(record["selector_digest"], _fixture_plan(ContextRequest(record["request"]), ["app.py"]).identity)
        self.assertEqual(self.calls, [])

    def test_unrelated_preview_selection_digest_refuses_before_intent(self):
        def admit(native):
            admission = stage_admission(self.repo, native)
            return replace(admission, preview=replace(admission.preview, selection_digest="9" * 64))

        self.admit.side_effect = admit
        with self.assertRaises(CodeSenseiError) as error:
            run_staged_workflow(self.store, **self.args)
        self.assertEqual(error.exception.code, "context_input_changed")
        self.assertNotIn("plan", self.store.setting(_ckpt_key(self.run_id))["stages"])
        self.assertEqual(self.calls, [])

    def test_matching_oversized_wire_refuses_before_binding_or_dispatch(self):
        self.admit.side_effect = lambda native: self.admission_with_exact_wire_ceiling(native, -1)
        with self.assertRaises(CodeSenseiError) as error:
            run_staged_workflow(self.store, **self.args)
        self.assertEqual(error.exception.code, "stage_input_capacity")
        stage_input = self.admit.call_args.args[0]
        self.assertEqual(error.exception.recovery[0]["required_bytes"], len(stage_input.wire))
        self.assertEqual(error.exception.recovery[0]["allowed_bytes"], len(stage_input.wire) - 1)
        self.assertNotIn("plan", self.store.setting(_ckpt_key(self.run_id))["stages"])
        self.assertEqual(self.calls, [])

    def test_cache_eviction_fresh_process_and_receipt_only_terminal_replay(self):
        cache_root = self.root / "derived"
        cache_root.mkdir(mode=0o700)
        cache_entry = cache_root / "snapshot.json"
        name = self.repo.name
        tree = git(self.repo, "rev-parse", self.base + "^{tree}")
        fact = {
            "repo": name, "path": "app.py", "blob": git(self.repo, "rev-parse", self.base + ":app.py"),
            "start": 1, "end": 2, "kind": "symbol", "subject": "greet", "target": "",
            "origin": "observed", "confidence": "exact",
            "evidence_digest": sha256((self.repo / "app.py").read_bytes()).hexdigest(),
        }
        binding = {
            "producer": "fixture", "extractor": "python-ast.v1", "scope_digest": AUTHORITY.scope_digest,
            "policy_digest": AUTHORITY.policy_digest, "repositories": [{"id": name, "commit": self.base, "tree": tree}],
        }
        snapshot = {**binding, "schema": "sensei.knowledge/1", "facts": [{**fact, "id": digest(fact)}],
                    "coverage": "complete", "redaction": "passed", "omissions": 0}
        snapshot_digest = digest(snapshot)
        cache_entry.write_bytes(canonical_bytes({**snapshot, "digest": snapshot_digest}))
        grant = {**binding, "snapshot_digest": snapshot_digest, "paths": {name: ["app.py"]}}

        def lookup(query):
            entry = query.cache.parent / cache_entry.name
            return IndexArtifact(entry.read_bytes()) if entry.is_file() else None

        client = Mock(capabilities=frozenset({LOOKUP}))
        client.lookup.side_effect = lookup

        def lookup_index():
            return lookup_context_index_artifact(
                grant=grant, roots={name: self.repo}, client=client, cache=IndexCache(cache_root, "fixture"),
            )

        def admit(native):
            artifact = lookup_index()
            self.assertIsInstance(artifact, IndexArtifact)
            return stage_admission(self.repo, native, cached_index=(artifact, grant))

        self.admit.side_effect = admit
        self.crash("before_launch:ImplementationPlanner")
        self.assertEqual(self.calls, [])
        client.lookup.assert_called_once()
        before = self.store.setting(_ckpt_key(self.run_id))["stages"]["plan"]
        record = loads(self.store.get_blob(before[REF]))
        self.assertEqual(record["input"]["wire_digest"],
                         sha256(self.admit.call_args.args[0].wire).hexdigest())
        self.assertNotIn(b"def greet", self.store.get_blob(before[REF]))
        self.assertEqual(record["request"]["index"]["snapshot_digest"], snapshot_digest)
        cache_entry.unlink()
        self.assertIsNone(lookup_index())

        child = (
            "import json, sys; from pathlib import Path; "
            "from test_context_checkpoint import recover_in_child; "
            "print(json.dumps(recover_in_child(Path(sys.argv[1]), Path(sys.argv[2]), "
            "sys.argv[3], sys.argv[4], Path(sys.argv[5]))))"
        )
        env = os.environ.copy()
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        env["PYTHONPATH"] = os.pathsep.join(str(item) for item in (
            Path(__file__).resolve().parent, Path(__file__).resolve().parents[1] / "src",
        ))
        completed = subprocess.run(
            [sys.executable, "-B", "-c", child, str(self.repo), str(self.store.root),
             self.base, self.run_id, str(self.marker)],
            env=env, capture_output=True, text=True, check=True, timeout=60,
        )
        observed = json.loads(completed.stdout)
        self.assertEqual(observed, {"status": "verified_pass", "calls": 3,
                                    "admitted": ["Coder", "SelfReviewer"],
                                    "plan_ref": before[REF], "plan_fp": before["input_fingerprint"]})
        with patch("code_sensei.staged_runner._invoke_stage", side_effect=AssertionError), \
                patch("code_sensei.staged_runner._commit_candidate", side_effect=AssertionError), \
                patch("code_sensei.staged_runner._execute_and_record_candidate_build", side_effect=AssertionError), \
                patch("code_sensei.staged_runner._run_independent_checks", side_effect=AssertionError), \
                patch("code_sensei.staged_runner.build_candidate_handoff", side_effect=AssertionError):
            result = replay_staged_workflow(self.store, run_id=self.run_id)
            self.assertEqual(result["context_checkpoints"]["stages"]["plan"], before[REF])
            self.assertEqual(result["new_model_calls"], 0)
        self.assertEqual(self.marker.read_text(), "1")

    def test_corruption_changed_authority_and_missing_binding_hold_before_probe(self):
        self.crash("after_launch_intent:ImplementationPlanner")
        journal = self.store.setting(_ckpt_key(self.run_id))
        before = journal["stages"]["plan"].copy()
        original_probe = Mock(side_effect=AssertionError)
        changed = replace(self.args["context_checkpoint"], authority=replace(AUTHORITY, scope_digest="f" * 64))
        for checkpoint in (changed, None):
            result = reconcile_staged_workflow(
                self.store, original_status_probe=original_probe, **(self.args | {"context_checkpoint": checkpoint}),
            )
            self.assertEqual((result["state"], result["reason"]), ("held", "context_authority_changed"))

        del journal["stages"]["plan"][REF]
        self.store.set_setting(_ckpt_key(self.run_id), journal)
        result = reconcile_staged_workflow(self.store, original_status_probe=original_probe, **self.args)
        self.assertEqual(result["reason"], "context_checkpoint_missing")

        journal["stages"]["plan"] = before
        self.store.set_setting(_ckpt_key(self.run_id), journal)
        (self.store.blob_root / before[REF]).write_bytes(b"{}")
        result = reconcile_staged_workflow(self.store, original_status_probe=original_probe, **self.args)
        self.assertEqual(result["reason"], "context_checkpoint_invalid")
        original_probe.assert_not_called()
        self.assertEqual(self.calls, [])

    def test_non_object_checkpoint_holds_before_recovery_probe(self):
        self.crash("after_launch_intent:ImplementationPlanner")
        journal = self.store.setting(_ckpt_key(self.run_id))
        address = self.store.put_blob(b"[]")["sha256"]
        journal["stages"]["plan"][REF] = journal["context_stage_refs"]["plan"] = address
        self.store.set_setting(_ckpt_key(self.run_id), journal)

        probe = Mock(side_effect=AssertionError)
        result = reconcile_staged_workflow(self.store, original_status_probe=probe, **self.args)
        self.assertEqual((result["state"], result["reason"]), ("held", "context_checkpoint_invalid"))
        with (
            patch("code_sensei.context_checkpoint.loads", return_value=[]),
            self.assertRaises(CodeSenseiError) as error,
        ):
            verify_history(self.store, journal)
        self.assertEqual(error.exception.code, "context_checkpoint_invalid")
        probe.assert_not_called()
        self.assertEqual(self.calls, [])

    def test_unrelated_selection_digest_holds_before_recovery_probe(self):
        self.crash("after_launch_intent:ImplementationPlanner")
        journal = self.store.setting(_ckpt_key(self.run_id))
        entry = journal["stages"]["plan"]
        record = loads(self.store.get_blob(entry[REF]))
        record["selection_digest"] = "9" * 64
        entry[REF] = self.store.put_blob(canonical_bytes(record))["sha256"]
        journal["context_stage_refs"]["plan"] = entry[REF]
        self.store.set_setting(_ckpt_key(self.run_id), journal)

        with self.assertRaises(CodeSenseiError) as error:
            verify_history(self.store, journal)
        self.assertEqual(error.exception.code, "context_checkpoint_invalid")
        probe = Mock(side_effect=AssertionError)
        result = reconcile_staged_workflow(self.store, original_status_probe=probe, **self.args)
        self.assertEqual(result["reason"], "context_checkpoint_invalid")
        probe.assert_not_called()
        self.assertEqual(self.calls, [])

    def test_legacy_receipt_retains_its_original_selector_digest_and_resumes(self):
        self.crash("before_launch:ImplementationPlanner")
        journal = self.store.setting(_ckpt_key(self.run_id))
        entry = journal["stages"]["plan"]
        receipt = loads(self.store.get_blob(entry[REF]))
        receipt["schema"] = "sensei.code.context-checkpoint/1"
        receipt["selection_digest"] = receipt.pop("selector_digest")
        legacy_ref = self.store.put_blob(canonical_bytes(receipt))["sha256"]
        entry[REF] = journal["context_stage_refs"]["plan"] = legacy_ref
        self.store.set_setting(_ckpt_key(self.run_id), journal)

        self.admit.reset_mock()
        result = reconcile_staged_workflow(self.store, **self.args)
        self.assertTrue(result["verified_pass"])
        self.assertEqual([call.args[0].stage for call in self.admit.call_args_list], ["Coder", "SelfReviewer"])
        self.assertEqual(result["context_checkpoints"]["stages"]["plan"], legacy_ref)
        self.assertEqual(replay_staged_workflow(self.store, run_id=self.run_id)["new_model_calls"], 0)

    def test_legacy_receipt_allows_wire_bytes_above_max_input_bytes(self):
        self.crash("before_launch:ImplementationPlanner")
        journal = self.store.setting(_ckpt_key(self.run_id))
        entry = journal["stages"]["plan"]
        receipt = loads(self.store.get_blob(entry[REF]))
        receipt["schema"] = "sensei.code.context-checkpoint/1"
        receipt["selection_digest"] = receipt.pop("selector_digest")
        receipt["input"]["wire_bytes"] = receipt["request"]["budget"]["max_input_bytes"] + 1
        legacy_ref = self.store.put_blob(canonical_bytes(receipt))["sha256"]
        entry[REF] = journal["context_stage_refs"]["plan"] = legacy_ref
        verify_history(self.store, journal)
        self.assertEqual(loads(self.store.get_blob(legacy_ref))["schema"], "sensei.code.context-checkpoint/1")

    def test_legacy_receipt_rejects_v2_fields_and_invalid_selection_digest(self):
        self.crash("before_launch:ImplementationPlanner")
        journal = self.store.setting(_ckpt_key(self.run_id))
        entry = journal["stages"]["plan"]
        base = loads(self.store.get_blob(entry[REF]))
        for mutate in (
            lambda doc: doc.update(schema="sensei.code.context-checkpoint/1"),
            lambda doc: (doc.update(schema="sensei.code.context-checkpoint/1", selection_digest="not-hex"),
                         doc.pop("selector_digest")),
        ):
            receipt = dict(base)
            mutate(receipt)
            ref = self.store.put_blob(canonical_bytes(receipt))["sha256"]
            entry[REF] = journal["context_stage_refs"]["plan"] = ref
            with self.assertRaises(CodeSenseiError) as error:
                verify_history(self.store, journal)
            self.assertEqual(error.exception.code, "context_checkpoint_invalid")

    def test_bound_wire_sha_checked_while_preserving_privacy_projection(self):
        from code_sensei.outbound_privacy import outbound_privacy
        from code_sensei.staged_runner import _invoke_stage
        from test_sensei_core_3 import _Screen

        route = {
            "route_id": "openai:gpt-5", "provider": "openai", "model": "gpt-5",
            "budget": {"max_input_bytes": {"effective": 65536}, "timeout_seconds": {"effective": 30},
                       "max_output_tokens": {"effective": 512}},
        }
        envelope = {"subject": {"repo": "app", "base": "a" * 40}}
        sanitizer = SanitizationSession(task_scope="bound-wire-test")
        with self.assertRaises(CodeSenseiError) as refused:
            _invoke_stage(
                stage="ImplementationPlanner", resolved_route=route, envelope=envelope,
                stage_executor=None, sanitizer=sanitizer, sanitization_mode="sanitize-and-continue",
                attempt_id="op:plan:0", timeout_seconds=30, bound_wire_sha256="0" * 64,
            )
        self.assertEqual(refused.exception.code, "context_projection_mismatch")

        from code_sensei.staged_runner import _render_context_wire

        valid_sha = sha256(_render_context_wire("ImplementationPlanner", route, envelope, None)).hexdigest()
        captured = {}

        def fake_dispatch(**kwargs):
            captured.update(kwargs)
            return {"output": {"summary": "ok"}, "observed_route": "openai:gpt-5",
                    "usage_cost": "unknown", "finish_reason": "completed", "calls": 1}

        with (
            outbound_privacy(_Screen(), require_clean=_Screen.clean),
            patch("code_sensei.staged_runner._stage_dispatcher", return_value=fake_dispatch),
        ):
            _invoke_stage(
                stage="ImplementationPlanner", resolved_route=route, envelope=envelope,
                stage_executor=None, sanitizer=sanitizer, sanitization_mode="sanitize-and-continue",
                attempt_id="op:plan:0", timeout_seconds=30, bound_wire_sha256=valid_sha,
            )
        self.assertTrue(captured["allow_privacy_projection"])
        self.assertNotIn("expected_wire_sha256", captured)

        captured.clear()
        with (
            outbound_privacy(_Screen(), require_clean=_Screen.clean),
            patch("code_sensei.staged_runner._stage_dispatcher", return_value=fake_dispatch),
        ):
            _invoke_stage(
                stage="ImplementationPlanner", resolved_route=route, envelope=envelope,
                stage_executor=None, sanitizer=sanitizer, sanitization_mode="reject",
                attempt_id="op:plan:0", timeout_seconds=30, bound_wire_sha256=valid_sha,
            )
        self.assertFalse(captured["allow_privacy_projection"])
        self.assertEqual(captured["expected_wire_sha256"], valid_sha)

    def test_stage_swap_and_concurrent_resume_hold(self):
        self.crash("after_result_before_receipt:Coder")
        journal = self.store.setting(_ckpt_key(self.run_id))
        original = journal["stages"]["attempt:0"][REF]
        journal["stages"]["attempt:0"][REF] = journal["stages"]["plan"][REF]
        self.store.set_setting(_ckpt_key(self.run_id), journal)
        result = reconcile_staged_workflow(self.store, **self.args)
        self.assertEqual(result["reason"], "context_checkpoint_invalid")
        self.assertEqual(len(self.calls), 2)

        journal["stages"]["attempt:0"][REF] = original
        self.store.set_setting(_ckpt_key(self.run_id), journal)
        with self.store.guard(self.run_id, "dispatch"), Store(self.store.root) as competitor:
            result = reconcile_staged_workflow(competitor, **self.args)
        self.assertEqual(result["reason"], "concurrent_writer_active")
        self.assertEqual(len(self.calls), 2)
        result = reconcile_staged_workflow(self.store, **self.args)
        self.assertTrue(result["verified_pass"])
        self.assertEqual(result["new_model_calls"], 1)

    def test_unknown_send_holds_and_shared_export_contains_only_existing_fields(self):
        self.crash("after_launch_intent:ImplementationPlanner")
        result = reconcile_staged_workflow(self.store, **self.args)
        self.assertEqual(result["reason"], "original_provider_status_unknown")
        self.assertEqual(self.calls, [])
        ws = self.root / "workspace"
        init_workspace_root(ws)
        registered = init_code_run_workspace(ws, repository_id="github:demo/app", native_run_id=self.run_id,
                                             subject_ref="f" * 64)
        export_code_run_to_workspace(ws, run_namespace=registered["run_namespace"], store=self.store)
        checkpoints = list(ws.rglob("*.checkpoint.json"))
        self.assertTrue(checkpoints)
        for path in checkpoints:
            exported = path.read_text()
            self.assertNotIn(REF, exported)
            self.assertNotIn("scope_digest", exported)
            self.assertNotIn("app.py", exported)

    def test_orphan_blob_does_not_authorize_dispatch(self):
        original = self.store.set_setting

        def fail_before_native_pointer(key, value):
            if key == _ckpt_key(self.run_id) and "plan" in value["stages"]:
                raise Crash("after blob, before intent")
            return original(key, value)

        with patch.object(self.store, "set_setting", side_effect=fail_before_native_pointer), self.assertRaises(Crash):
            run_staged_workflow(self.store, **self.args)
        self.assertNotIn("plan", self.store.setting(_ckpt_key(self.run_id))["stages"])
        self.assertGreater(len(list(self.store.blob_root.iterdir())), 0)
        self.assertEqual(self.calls, [])
        result = reconcile_staged_workflow(self.store, **self.args)
        self.assertTrue(result["verified_pass"])
        self.assertEqual(self.admit.call_args_list[0].args[0].stage, "ImplementationPlanner")
        self.assertEqual(self.admit.call_args_list[1].args[0].stage, "ImplementationPlanner")

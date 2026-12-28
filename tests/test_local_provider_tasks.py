"""Task preparation checks source truth and output scope before inference."""
import copy
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from code_sensei.errors import CodeSenseiError
from code_sensei.local_provider_tasks import prepare_task, render_prompt, validate_plan, verify_task
from code_sensei.local_sanitizer import LocalSanitizer, Projection, active_sanitizer, current_sanitizer, privacy_task
from code_sensei.sanitization import SanitizationSession, adapt_local_sanitizer
from code_sensei.validation import digest


@unittest.skipUnless(os.name == "posix", "Current owned Git observation is POSIX-only")
class ProviderTaskTests(unittest.TestCase):
    def setUp(self):
        self.environment = patch.dict(os.environ, {"GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"})
        self.environment.start()
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name).resolve()
        self.git("init", "-b", "main")
        self.git("config", "user.name", "Synthetic Operator")
        self.git("config", "user.email", "synthetic@example.invalid")
        self.git("config", "commit.gpgsign", "false")
        (self.root / "target.py").write_text("answer = 1\n")
        (self.root / "reference.txt").write_text("Public reference only.\n")
        self.git("add", ".")
        self.git("commit", "-m", "Synthetic source baseline")
        self.base = self.git("rev-parse", "HEAD")

    def tearDown(self):
        self.temp.cleanup()
        self.environment.stop()

    def git(self, *args):
        p = subprocess.run(["git", "-c", "core.hooksPath=" + os.devnull, "-C", str(self.root), *args],
                           capture_output=True, check=True, timeout=15)
        return p.stdout.decode().strip()

    def plan(self, **kw):
        args = {"base_commit": self.base, "task": "Create the declared module using the public reference.",
                "provider": "muse", "model": "example-model", "reasoning_effort": "high",
                "read_paths": ["reference.txt"], "writable_paths": ["new.py", "target.py"]}
        return prepare_task(self.root, **(args | kw))

    def test_new_outputs_are_explicit_and_references_are_read_only(self):
        plan = self.plan()
        self.assertEqual(set(plan["writable_outputs"]), {"new.py", "target.py"})
        self.assertIsNone(plan["writable_outputs"]["new.py"])
        self.assertEqual(plan["writable_outputs"]["target.py"]["content"], "answer = 1\n")
        self.assertEqual(set(plan["read_context"]), {"reference.txt"})
        self.assertEqual(verify_task(plan, repository=self.root), plan)
        prompt = render_prompt(plan)
        self.assertNotIn(str(self.root).encode(), prompt)
        self.assertIn(b"read-only reference", prompt)
        self.assertNotIn("live_dispatch_allowed", plan)

    def test_missing_outputs_and_scope_aliases_fail_before_any_runtime(self):
        for kw in ({"writable_paths": []}, {"writable_paths": ["target.py", "TARGET.py"]},
                   {"writable_paths": ["reference.txt"]}, {"writable_paths": ["a", "a/b.py"]},
                   {"writable_paths": ["../escape"]}, {"read_paths": [".env"]},
                   {"writable_paths": ["new.py", "new.py"]}):
            with self.subTest(kw=kw), self.assertRaises(CodeSenseiError):
                self.plan(**kw)

    def test_dirty_source_and_different_base_are_not_resigned(self):
        plan = self.plan()
        (self.root / "target.py").write_text("answer = 2\n")
        with self.assertRaises(CodeSenseiError):
            verify_task(plan, repository=self.root)
        self.git("add", "target.py")
        self.git("commit", "-m", "Changed source")
        with self.assertRaises(CodeSenseiError):
            verify_task(plan, repository=self.root)
        with self.assertRaises(CodeSenseiError):
            self.plan(base_commit="0" * 40)

    def test_validly_resealed_fake_snapshot_still_fails_source_verification(self):
        plan = self.plan()
        snapshot = plan["writable_outputs"]["target.py"]
        snapshot["content"] = "answer = 8\n"
        import hashlib
        snapshot["sha256"] = hashlib.sha256(snapshot["content"].encode()).hexdigest()
        snapshot["bytes"] = len(snapshot["content"].encode())
        from code_sensei.local_provider_tasks import _intent
        plan["intent_digest"] = _intent(plan)
        plan["digest"] = digest(plan)
        validate_plan(plan)  # Integrity alone intentionally does not establish truth.
        with self.assertRaises(CodeSenseiError):
            verify_task(plan, repository=self.root)

    def test_artifact_format_does_not_allocate_a_new_intent(self):
        old = self.plan()
        new = self.plan(artifact_format="unified-diff/1")
        self.assertEqual(old["intent_digest"], new["intent_digest"])
        self.assertNotEqual(old["digest"], new["digest"])
        self.assertIn(b"unified diff", render_prompt(new))

    def test_explicit_task_limits_bind_the_plan_without_renewing_an_intent(self):
        original = self.plan()
        limits = {"max_read_paths": 33, "min_proposal_bytes": 65537}
        expanded = self.plan(task_limits=limits)
        self.assertEqual(original["format"], "configured-provider-task-plan/1")
        self.assertNotIn("task_limits", original)
        self.assertEqual(expanded["format"], "configured-provider-task-plan/2")
        self.assertEqual(original["intent_digest"], expanded["intent_digest"])
        self.assertNotEqual(original["digest"], expanded["digest"])
        limits["max_read_paths"] = 7
        self.assertEqual(expanded["task_limits"]["max_read_paths"], 33)
        self.assertEqual(verify_task(expanded, repository=self.root), expanded)
        expanded["task_limits"]["max_read_paths"] = 7
        with self.assertRaises(CodeSenseiError):
            validate_plan(expanded)

    def test_task_limits_are_closed_and_do_not_change_output_roles(self):
        for limits in ({}, [], {"max_snapshot_bytes": True}, {"max_file_bytes": 0},
                       {"min_proposal_bytes": 1048577}, {"max_read_paths": 4097},
                       {"max_writable_paths": 50}, {"max_proposal_bytes": 1048576}):
            with self.subTest(limits=limits), self.assertRaises(CodeSenseiError) as caught:
                self.plan(task_limits=limits)
            self.assertEqual(caught.exception.code, "provider_task_limits_invalid")
        with self.assertRaises(CodeSenseiError) as caught:
            self.plan(task_limits={"max_read_paths": 33},
                      writable_paths=[f"change-{i}" for i in range(33)])
        self.assertEqual(caught.exception.code, "provider_task_scope_invalid")

    def test_projected_aggregate_stops_at_first_cross_role_overflow(self):
        (self.root / "z.py").write_text("z\n")
        self.git("add", "z.py")
        self.git("commit", "-m", "Later output must not be projected on overflow")
        self.base = self.git("rev-parse", "HEAD")
        seen = []

        def expand(text, *, path_label):
            seen.append(path_label)
            return "π" * 40 if path_label == "writable_outputs:target.py" else text

        session = SanitizationSession(task_scope="synthetic-expansion")
        with patch.object(session, "sanitize_text", side_effect=expand), self.assertRaises(CodeSenseiError) as caught:
            self.plan(writable_paths=["target.py", "z.py"], sanitization_mode="sanitize-and-continue",
                      sanitization_session=session, task_limits={"max_file_bytes": 90, "max_snapshot_bytes": 100})
        self.assertIn("max_snapshot_bytes", str(caught.exception))
        self.assertEqual(caught.exception.effect_outcome, "not_sent")
        self.assertEqual(seen, ["task", "read_context:reference.txt", "writable_outputs:target.py"])

    def test_reader_rejects_a_plan_one_byte_over_only_after_sealing(self):
        import hashlib
        from code_sensei.local_provider_tasks import _intent
        from code_sensei.validation import MAX_DOCUMENT_BYTES, canonical_bytes

        plan = self.plan(task_limits={"max_file_bytes": MAX_DOCUMENT_BYTES,
                                      "max_snapshot_bytes": MAX_DOCUMENT_BYTES})
        snap = plan["read_context"]["reference.txt"]
        snap["bytes"] = MAX_DOCUMENT_BYTES
        snap["content"] = ""
        size = MAX_DOCUMENT_BYTES + 1 - len(canonical_bytes(plan))
        snap.update(content="x" * size, bytes=size, sha256=hashlib.sha256(b"x" * size).hexdigest())
        plan["intent_digest"] = _intent(plan)
        plan["digest"] = digest(plan)
        self.assertEqual(len(json.dumps(plan, separators=(",", ":")).encode()), MAX_DOCUMENT_BYTES + 1)
        with self.assertRaises(CodeSenseiError) as caught:
            validate_plan(plan)
        self.assertEqual(caught.exception.code, "document_too_large")

    def test_json_escaping_still_has_to_fit_the_complete_plan(self):
        (self.root / "reference.txt").write_text('"' * 524288)
        self.git("add", ".")
        self.git("commit", "-m", "Escaped source data")
        self.base = self.git("rev-parse", "HEAD")
        with self.assertRaises(CodeSenseiError) as caught:
            self.plan(writable_paths=["new.py"], task_limits={"max_file_bytes": 524288})
        self.assertEqual(caught.exception.code, "provider_task_plan_limit")
        self.assertEqual(caught.exception.effect_outcome, "not_sent")

    def test_source_limits_apply_to_sanitized_content_too(self):
        session = SanitizationSession(task_scope="synthetic-bounded-projection")
        with patch.object(session, "sanitize_text", return_value="projected text" * 10):
            with self.assertRaises(CodeSenseiError) as caught:
                self.plan(task_limits={"max_file_bytes": 100}, sanitization_mode="sanitize-and-continue",
                          sanitization_session=session)
            self.assertEqual(caught.exception.code, "provider_task_snapshot_limit")

    def test_explicit_source_limits_cover_every_selected_file_before_and_after_projection(self):
        from code_sensei import workspace

        paths = [f"ref-{i}.txt" for i in range(33)]
        for i, path in enumerate(paths):
            (self.root / path).write_text("x" * (262145 if i < 2 else 1))
        self.git("add", ".")
        self.git("commit", "-m", "Selected references")
        self.base = self.git("rev-parse", "HEAD")
        total = 2 * 262145 + 31
        limits = {"max_read_paths": 33, "max_file_bytes": 262145, "max_snapshot_bytes": total}
        kwargs = {"read_paths": paths, "writable_paths": ["new.py"]}
        with self.assertRaises(CodeSenseiError) as caught:
            self.plan(**kwargs)
        self.assertEqual(caught.exception.code, "provider_task_scope_invalid")
        with patch.object(workspace, "_git", wraps=workspace._git) as refused:
            for key in limits:
                with self.subTest(key=key), self.assertRaises(CodeSenseiError) as caught:
                    self.plan(**kwargs, task_limits=limits | {key: limits[key] - 1})
                self.assertIn(key, str(caught.exception))
            self.assertFalse(any(c.args[1] == "cat-file" for c in refused.call_args_list))
        with patch.object(workspace, "_git", wraps=workspace._git) as run_git:
            plan = self.plan(**kwargs, task_limits=limits, sanitization_mode="sanitize-and-continue")
        commands = [c.args[1] for c in run_git.call_args_list]
        self.assertEqual(commands.count("ls-tree"), 1)
        self.assertEqual(commands.count("cat-file"), 1)
        self.assertEqual(set(plan["read_context"]), set(paths))
        self.assertEqual(sum(v["bytes"] for v in plan["read_context"].values()), total)
        verify_task(plan, repository=self.root, sanitization_mode="sanitize-and-continue")
        self.assertIn(b"ref-32.txt", render_prompt(plan))

    def test_long_literal_path_batches_preserve_each_snapshot_and_role(self):
        from code_sensei import workspace

        contents = {f"ref-{i:03d}-" + "a" * 222: ("", "π\n", "last line")[i % 3] for i in range(140)}
        for path, content in contents.items():
            (self.root / path).write_text(content, encoding="utf-8")
        self.git("add", ".")
        self.git("commit", "-m", "Long reference list")
        self.base = self.git("rev-parse", "HEAD")
        with patch.object(workspace, "_git", wraps=workspace._git) as run_git:
            plan = self.plan(read_paths=list(reversed(contents)), task_limits={"max_read_paths": len(contents)})
        commands = [c.args[1] for c in run_git.call_args_list]
        self.assertEqual(commands.count("ls-tree"), 2)
        self.assertEqual(commands.count("cat-file"), 1)
        self.assertEqual({p: s["content"] for p, s in plan["read_context"].items()}, contents)
        self.assertIsNone(plan["writable_outputs"]["new.py"])
        self.assertEqual(plan["writable_outputs"]["target.py"]["content"], "answer = 1\n")

    def test_rendered_provider_prompt_projects_private_text(self):
        plan = self.plan(task="Contact avery.person@example.invalid about this sample.")
        prompt = render_prompt(plan)
        self.assertNotIn(b"avery.person@example.invalid", prompt)
        self.assertIn(b"[SENSEI_PRIVATE_", prompt)
        self.assertIn("avery.person@example.invalid", plan["task"])

    def test_local_sanitizer_task_isolation_consistency_and_adapter_interop(self):
        sample = "avery.person@example.invalid"
        with privacy_task():
            first_a = active_sanitizer().text(f"First {sample}.").text
            first_b = active_sanitizer().text(f"Second {sample}.").text
            label_a = first_a.removeprefix("First ").removesuffix(".")
            label_b = first_b.removeprefix("Second ").removesuffix(".")
            self.assertEqual(label_a, label_b)
            self.assertNotIn(sample, first_a)
            removed = active_sanitizer().text("opaque-value", field_name="api_password")
            self.assertEqual(removed.text, "[SENSEI_FIELD_REMOVED]")
            self.assertEqual(removed.removed_fields, 1)
        with privacy_task():
            other = active_sanitizer().text(f"Other {sample}.").text
            label_other = other.removeprefix("Other ").removesuffix(".")
            self.assertNotEqual(label_a, label_other)

        adapter = adapt_local_sanitizer(LocalSanitizer())
        adapted_removed, adapted_findings = adapter.sanitize_text("opaque-value", field_name="api_password")
        self.assertEqual(adapted_removed, "[SENSEI_FIELD_REMOVED]")
        self.assertEqual(adapted_findings, [{"category": "SENSITIVE_FIELD", "whole_field": True, "count": 1}])

        session = SanitizationSession(
            task_scope="interop-test",
            backend=adapter,
        )
        out_email = session.sanitize_text(f"Contact {sample}.", path_label="task")
        self.assertNotIn(sample, out_email)
        self.assertIn("[SENSEI_PRIVATE_", out_email)
        out_field = session.sanitize_structure({"password": "synthetic-password-value"}, path_label="cfg")
        self.assertNotIn("synthetic-password-value", out_field["password"])
        self.assertGreaterEqual(session.report()["whole_field_replacements"], 1)

    def test_render_prompt_ephemeral_fallback_delegation_and_unicode_error(self):
        sample = "avery.person@example.invalid"
        plan = self.plan(task=f"Contact {sample} about this sample.")

        def extract_payload(raw_prompt: bytes) -> dict:
            return json.loads(raw_prompt.decode("utf-8").splitlines()[1])

        # Unwrapped direct calls use ephemeral sanitizers and do not leak labels.
        self.assertIsNone(current_sanitizer())
        payload_1 = extract_payload(render_prompt(plan))
        payload_2 = extract_payload(render_prompt(plan))
        self.assertIsNone(current_sanitizer())
        self.assertEqual(payload_1["bundle_digest"], plan["digest"])
        self.assertEqual(payload_2["bundle_digest"], plan["digest"])
        self.assertNotIn(sample, payload_1["request"]["task"])
        self.assertNotIn(sample, payload_2["request"]["task"])
        self.assertNotEqual(payload_1["request"]["task"], payload_2["request"]["task"])

        # Calls inside one privacy_task() share labels and reset on exit.
        with privacy_task():
            wrapped_1 = extract_payload(render_prompt(plan))
            wrapped_2 = extract_payload(render_prompt(plan))
            self.assertIsNotNone(current_sanitizer())
        self.assertIsNone(current_sanitizer())
        self.assertEqual(wrapped_1["request"]["task"], wrapped_2["request"]["task"])
        self.assertEqual(wrapped_1["bundle_digest"], plan["digest"])

        # Explicit SanitizationSession delegation bypasses active_sanitizer().
        session = SanitizationSession(task_scope="explicit-delegation-test")
        delegated = extract_payload(render_prompt(plan, sanitization_session=session))
        self.assertEqual(delegated["bundle_digest"], plan["digest"])
        self.assertNotIn(sample, delegated["request"]["task"])
        self.assertNotIn("[SENSEI_PRIVATE_", delegated["request"]["task"])
        self.assertGreaterEqual(session.report()["redaction_count"], 1)

        # Invalid UTF-8 surrogate falls back to whole-field removal.
        self.assertEqual(
            LocalSanitizer().text("\ud800"),
            Projection("[SENSEI_FIELD_REMOVED]", 0, 1),
        )

    def test_untracked_existing_output_and_symlink_targets_fail(self):
        (self.root / "new.py").write_text("Do not overwrite.\n")
        with self.assertRaises(CodeSenseiError):
            self.plan()
        (self.root / "new.py").unlink()
        (self.root / "new.py").symlink_to(self.root / "target.py")
        with self.assertRaises(CodeSenseiError):
            self.plan()
        self.assertEqual((self.root / "target.py").read_text(), "answer = 1\n")

    def test_new_output_with_regular_file_ancestor_is_not_absent(self):
        with self.assertRaises(CodeSenseiError):
            self.plan(writable_paths=["target.py/new.py"])
        self.assertTrue((self.root / "target.py").is_file())

    def test_git_filemode_setting_cannot_hide_changed_source_mode(self):
        plan = self.plan()
        self.git("config", "core.filemode", "false")
        (self.root / "target.py").chmod(0o755)
        with self.assertRaises(CodeSenseiError):
            self.plan()
        with self.assertRaises(CodeSenseiError):
            verify_task(plan, repository=self.root)

    def test_invalid_unicode_paths_have_safe_typed_errors(self):
        for key in ("read_paths", "writable_paths"):
            with self.subTest(key=key), self.assertRaises(CodeSenseiError):
                self.plan(**{key: ["\ud800"]})

    def test_unselected_assets_symlinks_and_untracked_private_files_are_not_inputs(self):
        (self.root / "asset.bin").write_bytes(b"\x00\xff")
        (self.root / "alias").symlink_to("asset.bin")
        self.git("add", "asset.bin", "alias")
        self.git("commit", "-m", "Unselected assets")
        self.base = self.git("rev-parse", "HEAD")
        (self.root / "untracked-note").write_text("Never sent.\n")
        plan = self.plan()
        self.assertNotIn(b"Never sent", render_prompt(plan))
        with self.assertRaises(CodeSenseiError):
            self.plan(read_paths=["alias"])
        with self.assertRaises(CodeSenseiError):
            self.plan(read_paths=["asset.bin"])

    def test_plan_shape_and_snapshot_tampering_are_closed(self):
        original = self.plan()
        for patch_value in ({"read_context": 1}, {"writable_outputs": []}, {"context_policy": []},
                            {"artifact_format": "guess"}, {"production_dispatch_allowed": True}):
            with self.subTest(patch_value=patch_value), self.assertRaises(CodeSenseiError):
                validate_plan(original | patch_value)
        bad = copy.deepcopy(original)
        bad["writable_outputs"]["target.py"]["git_mode"] = []
        with self.assertRaises(CodeSenseiError):
            validate_plan(bad)
        with self.assertRaises(CodeSenseiError):
            self.plan(task="\ud800")
        self.assertEqual(json.loads(json.dumps(original)), original)

    def test_cat_file_batch_aborts_on_header_mismatch_before_reading_payload(self):
        import io
        from code_sensei import workspace

        oid = self.git("rev-parse", "HEAD:target.py")
        size = len((self.root / "target.py").read_bytes())

        class TrackingStdout(io.BytesIO):
            def __init__(self, data):
                super().__init__(data)
                self.read_calls = []

            def read(self, n=-1):
                self.read_calls.append(n)
                return super().read(n)

        class FakeProc:
            def __init__(self, stdout_bytes):
                self.stdin = io.BytesIO()
                self.stdout = TrackingStdout(stdout_bytes)
                self.returncode = None
                self.killed = False

            def kill(self):
                self.killed = True

            def wait(self, timeout=None):
                if self.returncode is None:
                    self.returncode = -9 if self.killed else 0
                return self.returncode

        real_popen = workspace.subprocess.Popen

        def only_cat_file(fake):
            def factory(command, *args, **kwargs):
                if "cat-file" in command and "--batch" in command:
                    return fake
                return real_popen(command, *args, **kwargs)
            return factory

        oversized = FakeProc(f"{oid} blob {size + 1000000}\n".encode("ascii") + b"x" * 1024)
        with patch.object(workspace.subprocess, "Popen", side_effect=only_cat_file(oversized)):
            with self.assertRaises(CodeSenseiError) as caught:
                self.plan()
        self.assertEqual(caught.exception.code, "provider_task_snapshot_changed")
        self.assertTrue(oversized.killed)
        self.assertEqual(oversized.stdout.read_calls, [])

        # Extra byte after the approved blob also fails closed.
        valid_body = (self.root / "target.py").read_bytes()
        trailing = FakeProc(f"{oid} blob {size}\n".encode("ascii") + valid_body + b"\n!")
        with patch.object(workspace.subprocess, "Popen", side_effect=only_cat_file(trailing)):
            with self.assertRaises(CodeSenseiError) as caught:
                self.plan()
        self.assertEqual(caught.exception.code, "provider_task_snapshot_changed")
        self.assertTrue(trailing.killed)

    def test_cat_file_batch_enforces_deadline_during_streaming_io(self):
        import sys
        import time
        from code_sensei import workspace

        real_popen = workspace.subprocess.Popen
        spawned = []

        def stall_cat_file(command, *args, **kwargs):
            if "cat-file" in command and "--batch" in command:
                proc = real_popen([sys.executable, "-c", "import time; time.sleep(30)"], *args, **kwargs)
                spawned.append(proc)
                return proc
            return real_popen(command, *args, **kwargs)

        started = time.monotonic()
        with (patch.object(workspace, "_GIT_TIMEOUT_SECONDS", 0.2),
              patch.object(workspace.subprocess, "Popen", side_effect=stall_cat_file)):
            with self.assertRaises(CodeSenseiError) as caught:
                self.plan()
        elapsed = time.monotonic() - started
        self.assertEqual(caught.exception.code, "git_unavailable")
        self.assertLess(elapsed, 5.0)
        self.assertEqual(len(spawned), 1)
        self.assertIsNotNone(spawned[0].returncode)
        self.assertNotEqual(spawned[0].returncode, 0)

    def test_cat_file_batch_times_out_when_descendant_retains_stdout_pipe(self):
        import os
        import signal
        import sys
        import time
        from code_sensei import workspace

        oid = self.git("rev-parse", "HEAD:target.py")
        body = (self.root / "target.py").read_bytes()
        header = f"{oid} blob {len(body)}\n".encode("ascii")
        real_popen = workspace.subprocess.Popen
        grandchild_pid_file = self.root / "grandchild.pid"
        # Direct child prints valid header + body, spawns a descendant inheriting stdout, and exits.
        script = (
            "import os, subprocess, sys; "
            f"p = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)'], "
            "stdin=subprocess.DEVNULL, stdout=sys.stdout, stderr=subprocess.DEVNULL, start_new_session=True); "
            f"open({str(grandchild_pid_file)!r}, 'w').write(str(p.pid)); "
            f"sys.stdout.buffer.write({header!r} + {body!r} + b'\\n'); sys.stdout.buffer.flush()"
        )

        def leak_pipe(command, *args, **kwargs):
            if "cat-file" in command and "--batch" in command:
                return real_popen([sys.executable, "-c", script], *args, **kwargs)
            return real_popen(command, *args, **kwargs)

        try:
            started = time.monotonic()
            with (patch.object(workspace, "_GIT_TIMEOUT_SECONDS", 0.2),
                  patch.object(workspace.subprocess, "Popen", side_effect=leak_pipe)):
                with self.assertRaises(CodeSenseiError) as caught:
                    self.plan(read_paths=[], writable_paths=["target.py"])
            elapsed = time.monotonic() - started
            self.assertEqual(caught.exception.code, "git_unavailable")
            self.assertLess(elapsed, 5.0)
        finally:
            if grandchild_pid_file.exists():
                try:
                    os.kill(int(grandchild_pid_file.read_text()), signal.SIGKILL)
                except OSError:
                    pass

    def test_cat_file_batch_kills_process_group_descendant_on_timeout(self):
        import os
        import signal
        import sys
        import time
        from code_sensei import workspace

        oid = self.git("rev-parse", "HEAD:target.py")
        body = (self.root / "target.py").read_bytes()
        header = f"{oid} blob {len(body)}\n".encode("ascii")
        real_popen = workspace.subprocess.Popen
        child_pid_file = Path(self.temp.name) / "ingroup.pid"
        script = (
            "import subprocess, sys; "
            "p = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)'], "
            "stdin=subprocess.DEVNULL, stdout=sys.stdout, stderr=subprocess.DEVNULL); "
            f"open({str(child_pid_file)!r}, 'w').write(str(p.pid)); "
            f"sys.stdout.buffer.write({header!r} + {body!r} + b'\\n'); sys.stdout.buffer.flush(); "
            "p.wait()"
        )

        def stall_group(command, *args, **kwargs):
            if "cat-file" in command and "--batch" in command:
                return real_popen([sys.executable, "-c", script], *args, **kwargs)
            return real_popen(command, *args, **kwargs)

        exited = False
        try:
            with (patch.object(workspace, "_GIT_TIMEOUT_SECONDS", 0.2),
                  patch.object(workspace.subprocess, "Popen", side_effect=stall_group)):
                with self.assertRaises(CodeSenseiError) as caught:
                    self.plan(read_paths=[], writable_paths=["target.py"])
            self.assertEqual(caught.exception.code, "git_unavailable")
            pid = int(child_pid_file.read_text())

            def is_live(target_pid):
                try:
                    os.kill(target_pid, 0)
                except ProcessLookupError:
                    return False
                proc_stat = Path(f"/proc/{target_pid}/stat")
                if proc_stat.exists():
                    state = proc_stat.read_text().rsplit(")", 1)[1].split()[0]
                    return state != "Z"
                out = subprocess.run(["ps", "-o", "state=", "-p", str(target_pid)],
                                     capture_output=True, text=True, check=False).stdout.strip()
                return bool(out) and not out.startswith("Z")

            deadline = time.monotonic() + 2.0
            while time.monotonic() < deadline:
                if not is_live(pid):
                    exited = True
                    break
                time.sleep(0.02)
            else:
                self.fail("In-group descendant survived streaming Git timeout")
        finally:
            if not exited and child_pid_file.exists():
                try:
                    os.kill(int(child_pid_file.read_text()), signal.SIGKILL)
                except OSError:
                    pass

    def test_cat_file_batch_translates_early_exit_broken_pipe(self):
        import sys
        from code_sensei import workspace

        real_popen = workspace.subprocess.Popen

        def exit_early(command, *args, **kwargs):
            if "cat-file" in command and "--batch" in command:
                return real_popen([sys.executable, "-c", "import sys; sys.exit(0)"], *args, **kwargs)
            return real_popen(command, *args, **kwargs)

        with (patch.object(workspace.os, "write", side_effect=BrokenPipeError("closed")),
              patch.object(workspace.subprocess, "Popen", side_effect=exit_early)):
            with self.assertRaises(CodeSenseiError) as caught:
                self.plan(read_paths=[], writable_paths=["target.py"])
        self.assertEqual(caught.exception.code, "git_unavailable")

    def test_source_observer_refuses_missing_blob_without_lazy_fetch(self):
        from code_sensei import workspace

        seen_envs = []
        real_git = workspace._git

        def capture(*args, **kwargs):
            if len(args) >= 2 and args[1] in ("ls-tree", "cat-file"):
                seen_envs.append(workspace._env(kwargs.get("env")))
            return real_git(*args, **kwargs)

        with patch.object(workspace, "_git", side_effect=capture):
            self.plan()
        self.assertTrue(seen_envs)
        for env in seen_envs:
            self.assertEqual(env.get("GIT_NO_LAZY_FETCH"), "1")
            self.assertEqual(env.get("GIT_NO_REPLACE_OBJECTS"), "1")
            self.assertEqual(env.get("GIT_ALLOW_PROTOCOL"), "")

    def test_cat_file_batch_cleanup_wait_is_bounded(self):
        import io
        from code_sensei import workspace

        oid = self.git("rev-parse", "HEAD:target.py")
        size = len((self.root / "target.py").read_bytes())
        real_popen = workspace.subprocess.Popen

        class UnreapableProc:
            def __init__(self):
                self.stdin = io.BytesIO()
                self.stdout = io.BytesIO(f"{oid} blob {size + 10}\n".encode("ascii"))
                self.returncode = None
                self.wait_timeouts = []

            def kill(self):
                pass

            def wait(self, timeout=None):
                self.wait_timeouts.append(timeout)
                raise subprocess.TimeoutExpired(["git"], timeout or 0)

        fake = UnreapableProc()

        def factory(command, *args, **kwargs):
            if "cat-file" in command and "--batch" in command:
                return fake
            return real_popen(command, *args, **kwargs)

        with (patch.object(workspace, "_GIT_CLEANUP_TIMEOUT_SECONDS", 0.25),
              patch.object(workspace.subprocess, "Popen", side_effect=factory)):
            with self.assertRaises(CodeSenseiError) as caught:
                self.plan(read_paths=[], writable_paths=["target.py"])
        self.assertEqual(caught.exception.code, "git_unavailable")
        self.assertEqual(fake.wait_timeouts, [0.25])


if __name__ == "__main__":
    unittest.main()

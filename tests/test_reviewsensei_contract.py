"""Actual released CLI + offline schema admission; no live inference."""
import copy
from dataclasses import replace
import hashlib
import importlib.metadata
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from code_sensei.errors import CodeSenseiError
from code_sensei.integrations.review_install import Installation, WHEEL_SHA256, installed_review
from code_sensei.process import ProcessBoundaryError, run_bounded as actual_run_bounded
from code_sensei.integrations.reviewsensei import ReviewSenseiAdapter, diff_inventory, validate_review_documents

DIFF = (b"diff --git a/answer.py b/answer.py\nindex 1111111..2222222 100644\n--- a/answer.py\n+++ b/answer.py\n"
        b"@@ -1 +1 @@\n-answer = 1\n+answer = 2\n")


class DiffInventoryTests(unittest.TestCase):
    def test_git_diff_keeps_source_separators_inside_physical_hunk_lines(self):
        for configuration in ("normal", "conflicting"):
            for separator in ("\r", "\v", "\f", "\x1c", "\x1d", "\x1e", "\x85", "\u2028", "\u2029"):
                with self.subTest(configuration=configuration, separator=repr(separator)), tempfile.TemporaryDirectory() as name:
                    root = Path(name)
                    for directory, value in (("old", "before"), ("new", "after")):
                        (root / directory).mkdir()
                        (root / directory / "answer.py").write_bytes(
                            f'answer = "{value}{separator}text"\n'.encode("utf-8"))
                    overrides = {}
                    if configuration == "conflicting":
                        config = root / "conflicting.gitconfig"
                        config.write_text("[color]\n\tui = always\n[diff]\n\tnoprefix = true\n"
                                          "\toutputIndicatorNew = !\n\toutputIndicatorOld = ?\n")
                        overrides = {"GIT_CONFIG_GLOBAL": str(config), "GIT_CONFIG_COUNT": "2",
                                     "GIT_CONFIG_KEY_0": "color.ui", "GIT_CONFIG_VALUE_0": "always",
                                     "GIT_CONFIG_KEY_1": "diff.noprefix", "GIT_CONFIG_VALUE_1": "true"}
                    with patch.dict(os.environ, overrides):
                        # This generated no-index fixture must not inherit Git
                        # configuration or attributes from the developer's host.
                        env = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
                        env.update(GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1", GIT_ATTR_NOSYSTEM="1")
                        result = subprocess.run(
                            ["git", "-c", "core.attributesFile=" + os.devnull, "-c", "core.autocrlf=false",
                             "diff", "--no-index", "--no-ext-diff", "--no-textconv", "--no-color",
                             "--src-prefix=a/", "--dst-prefix=b/", "--", "old/answer.py", "new/answer.py"],
                            cwd=root, env=env, capture_output=True, timeout=10)
                    self.assertEqual(result.returncode, 1, result.stderr)
                    self.assertIn(separator.encode("utf-8"), result.stdout)
                    self.assertEqual(diff_inventory(result.stdout),
                                     (["new/answer.py"], [(1, "new/answer.py")]))

    def test_inventory_uses_global_hunk_indices(self):
        second = DIFF.replace(b"answer.py", b"other.py")
        self.assertEqual(diff_inventory(DIFF + second), (["answer.py", "other.py"], [(1, "answer.py"), (2, "other.py")]))

    def test_added_header_like_content_remains_a_hunk_line(self):
        content = DIFF.replace(b"@@ -1 +1 @@\n-answer = 1\n+answer = 2\n",b"@@ -1 +1 @@\n-answer = 1\n+++ b/not-a-header\n")
        self.assertEqual(diff_inventory(content),(["answer.py"],[(1,"answer.py")]))

    def test_unsupported_or_ambiguous_changes_fail_closed(self):
        for value in (b"", DIFF.replace(b"b/answer.py", b"b/../escape"), DIFF + DIFF,
                      DIFF.replace(b"@@ -1 +1 @@", b"@@ invalid"), DIFF + b"GIT binary patch\n"):
            with self.subTest(value=value[:40]), self.assertRaises(CodeSenseiError):
                diff_inventory(value)


class ReviewProcessOutcomeTests(unittest.TestCase):
    """Actual external synthetic processes cannot forge review quiescence.

    The schema/version payloads are intentionally synthetic boundary data. No
    result is accepted by these fixtures; released-schema behavior is exercised
    separately by ReleasedReviewTests.
    """
    STAGES = ("schemas", "version", "inventory", "review")

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name).resolve()
        self.subject = {"base_commit": "1" * 40, "candidate_commit": "2" * 40,
                        "candidate_tree": "3" * 40, "diff_sha256": hashlib.sha256(DIFF).hexdigest()}

        # Exercise process lifecycle independently, never use this double
        # to accept a result. Release tests require the real installation.
        self.enterContext(patch("code_sensei.integrations.reviewsensei.installed_review",
                                return_value=Installation(self.root, {"diff-inventory": {}}, WHEEL_SHA256)))

    def invocation(self, name, *, detached_stage=None, slow_stage=None):
        root = self.root / name
        root.mkdir()
        config = root / "config.yml"
        config.write_text("schema: 1\n")
        fixture = root / "fixture.json"
        fixture.write_text('{"summary":"Synthetic unadmitted boundary output.","comments":[]}')
        schema_executable, executable = root / "observe-schemas", root / "observe-review"
        inventory = json.dumps({"schema_version": "1.0", "diff_sha256": self.subject["diff_sha256"],
                                "paths": ["answer.py"], "hunks": [{"index": 1, "path": "answer.py"}]})
        program = (
            f"#!{sys.executable}\n"
            "import os,sys,time\nfrom pathlib import Path\n"
            f"root=Path({str(root)!r})\n"
            "stage='schemas' if Path(sys.argv[0]).name=='observe-schemas' else ('version' if '--version' in sys.argv else ('inventory' if 'plan' in sys.argv else 'review'))\n"
            "(root/(stage+'.dispatched')).write_text('synthetic target entered')\n"
            f"if stage=={detached_stage!r}:\n"
            "    child=os.fork()\n"
            "    if child==0:\n"
            "        os.setsid()\n"
            "        null=os.open(os.devnull,os.O_RDWR)\n"
            "        for fd in (0,1,2): os.dup2(null,fd)\n"
            "        if null>2: os.close(null)\n"
            "        time.sleep(0.4)\n"
            "        os._exit(0)\n"
            f"print('review-sensei 0.9.5' if stage=='version' else ({inventory!r} if stage=='inventory' else '{{}}'),flush=True)\n"
            f"if stage=={slow_stage!r}: time.sleep(3)\n"
        )
        for path in (schema_executable, executable):
            path.write_text(program)
            path.chmod(0o700)
        adapter = ReviewSenseiAdapter(executable, python_executable=schema_executable)
        def invoke(**kwargs):
            return adapter.review(DIFF, self.subject, config_path=config, qualification="synthetic",
                                  invocation_dir=root / "output", expected_config_digest=hashlib.sha256(config.read_bytes()).hexdigest(),
                                  fixture_response=fixture, **kwargs)
        return root, adapter, invoke

    @staticmethod
    def stage(argv):
        if Path(argv[0]).name == "observe-schemas":
            return "schemas"
        return "version" if "--version" in argv else ("inventory" if "plan" in argv else "review")

    def test_inventory_requires_exactly_one_consistent_capture_and_no_diagnostics(self):
        for label in ("missing", "duplicate", "different-stdout", "stderr", "post-plan-diff"):
            root, _, invoke = self.invocation(label)

            def intercept(argv, **kwargs):
                if self.stage(argv) != "inventory":
                    return actual_run_bounded(argv, **kwargs)
                capture = kwargs.pop("_capture_private_output")
                process = actual_run_bounded(argv, **kwargs)
                if label != "missing":
                    capture(process.stdout, b"diagnostic" if label == "stderr" else process.stderr)
                if label == "duplicate":
                    capture(process.stdout, process.stderr)
                if label == "different-stdout":
                    # Same length, legal JSON whitespace, different bytes.
                    process = replace(process, stdout=process.stdout[:-1] + b" ")
                if label == "post-plan-diff":
                    Path(argv[argv.index("--diff") + 1]).write_bytes(b"changed")
                return process

            with (self.subTest(label=label),
                  patch("code_sensei.integrations.reviewsensei.run_bounded", side_effect=intercept)):
                with self.assertRaises(CodeSenseiError) as error:
                    invoke()
                self.assertEqual(error.exception.effect_outcome, "known")
                self.assert_stopped_before_later_stages(root, "inventory")

    def assert_stopped_before_later_stages(self, root, stage):
        for later in self.STAGES[self.STAGES.index(stage) + 1:]:
            self.assertFalse((root / (later + ".dispatched")).exists(), later + " must not dispatch after an unresolved process")

    @unittest.skipUnless(hasattr(os, "fork"), "Requires the supported POSIX process boundary")
    def test_real_escaped_child_keeps_all_four_process_stages_uncertain(self):
        for stage in self.STAGES:
            with self.subTest(stage=stage):
                root, adapter, invoke = self.invocation("escaped-" + stage, detached_stage=stage)
                with self.assertRaises(CodeSenseiError) as failure:
                    invoke()
                self.assertEqual(failure.exception.effect_outcome, "uncertain")
                self.assertEqual(failure.exception.exit_code, 5)
                self.assertEqual(failure.exception.code, "review_process_unreconciled")
                self.assertTrue((root / (stage + ".dispatched")).exists())
                self.assert_stopped_before_later_stages(root, stage)

    def test_lost_cessation_field_never_becomes_a_successful_probe(self):
        for stage in self.STAGES:
            with self.subTest(stage=stage):
                root, adapter, invoke = self.invocation("lost-cessation-" + stage)
                def boundary(argv, **kwargs):
                    process = actual_run_bounded(argv, **kwargs)
                    if self.stage(argv) == stage:
                        # Inject receipt loss after a real external invocation;
                        # never synthesize a successful producer or approval.
                        fields = dict(vars(process))
                        fields.pop("termination_confirmed")
                        return SimpleNamespace(**fields)
                    return process
                with patch("code_sensei.integrations.reviewsensei.run_bounded", side_effect=boundary):
                    with self.assertRaises(CodeSenseiError) as failure:
                        invoke()
                self.assertEqual(failure.exception.effect_outcome, "uncertain")
                self.assertEqual(failure.exception.exit_code, 5)
                self.assert_stopped_before_later_stages(root, stage)

    def test_real_predispatch_gate_fault_preserves_not_sent_in_every_stage(self):
        for stage in self.STAGES:
            with self.subTest(stage=stage):
                root, adapter, invoke = self.invocation("gate-" + stage)
                def boundary(argv, **kwargs):
                    if self.stage(argv) == stage:
                        def fail_gate(_receipt):
                            raise ProcessBoundaryError("synthetic unavailable gate", code="runtime_lifecycle_unsupported", effect_outcome="not_sent")
                        kwargs["on_spawn"] = fail_gate
                    return actual_run_bounded(argv, **kwargs)
                with patch("code_sensei.integrations.reviewsensei.run_bounded", side_effect=boundary):
                    with self.assertRaises(CodeSenseiError) as failure:
                        invoke()
                self.assertEqual(failure.exception.effect_outcome, "not_sent")
                self.assertEqual(failure.exception.exit_code, 3)
                self.assertFalse((root / (stage + ".dispatched")).exists())
                self.assert_stopped_before_later_stages(root, stage)

    def test_real_postdispatch_callback_error_preserves_uncertainty_in_every_stage(self):
        for stage in self.STAGES:
            with self.subTest(stage=stage):
                root, adapter, invoke = self.invocation("callback-" + stage)
                def boundary(argv, **kwargs):
                    if self.stage(argv) == stage:
                        def lose_receipt(_line):
                            raise ProcessBoundaryError("synthetic lost receipt", effect_outcome="uncertain")
                        kwargs["on_stdout_line"] = lose_receipt
                    return actual_run_bounded(argv, **kwargs)
                with patch("code_sensei.integrations.reviewsensei.run_bounded", side_effect=boundary):
                    with self.assertRaises(CodeSenseiError) as failure:
                        invoke()
                self.assertEqual(failure.exception.effect_outcome, "uncertain")
                self.assertEqual(failure.exception.exit_code, 5)
                self.assertTrue((root / (stage + ".dispatched")).exists())
                self.assert_stopped_before_later_stages(root, stage)

    def test_unconfirmed_closed_gate_cleanup_stays_uncertain_in_every_stage(self):
        from code_sensei import process as boundary
        tracker_type = boundary._LinuxTracker if sys.platform == "linux" else boundary._DescendantTracker
        real_close = tracker_type.close
        for stage in self.STAGES:
            with self.subTest(stage=stage):
                root, adapter, invoke = self.invocation("unconfirmed-gate-" + stage)
                observed = []
                def fail_close(tracker):
                    real_close(tracker)
                    raise OSError(5, "PRIVATE_REVIEW_CLEANUP")
                def owned_boundary(argv, **kwargs):
                    if self.stage(argv) != stage:
                        return actual_run_bounded(argv, **kwargs)
                    def veto(_receipt):
                        raise ProcessBoundaryError("Synthetic closed gate", effect_outcome="not_sent")
                    kwargs["on_spawn"] = veto
                    try:
                        with patch.object(tracker_type, "close", fail_close):
                            return actual_run_bounded(argv, **kwargs)
                    except ProcessBoundaryError as exc:
                        observed.append(exc)
                        raise
                with patch("code_sensei.integrations.reviewsensei.run_bounded", side_effect=owned_boundary):
                    with self.assertRaises(CodeSenseiError) as failure:
                        invoke()
                self.assertEqual(len(observed), 1)
                self.assertEqual(observed[0].effect_outcome, "not_sent")
                self.assertFalse(observed[0].process_result.termination_confirmed)
                self.assertIn(("tracker_close", 5), observed[0].boundary_failures)
                self.assertEqual(failure.exception.effect_outcome, "uncertain")
                self.assertEqual(failure.exception.exit_code, 5)
                self.assertNotIn("PRIVATE_REVIEW_CLEANUP", str(failure.exception))
                self.assertFalse((root / (stage + ".dispatched")).exists())
                self.assert_stopped_before_later_stages(root, stage)

    def test_control_callback_default_not_sent_does_not_relabel_dispatched_child(self):
        root, adapter, invoke = self.invocation("heartbeat", slow_stage="schemas")
        def lost_control():
            if (root / "schemas.dispatched").exists():
                raise CodeSenseiError("revision_conflict", "Synthetic changed control-plane revision.", exit_code=4)
        with self.assertRaises(CodeSenseiError) as failure:
            invoke(heartbeat=lost_control)
        self.assertEqual(failure.exception.effect_outcome, "uncertain")
        self.assertEqual(failure.exception.exit_code, 5)
        self.assertTrue((root / "schemas.dispatched").exists())
        self.assertFalse((root / "version.dispatched").exists())

    def test_confirmed_postdispatch_release_failure_is_known(self):
        root, adapter, invoke = self.invocation("unsupported-version")
        source = Path(adapter.executable)
        source.write_text(source.read_text().replace("review-sensei 0.9.5", "review-sensei 99.0.0"))
        adapter = ReviewSenseiAdapter(source, python_executable=adapter.python_executable)
        with self.assertRaises(CodeSenseiError) as failure:
            adapter.review(DIFF, self.subject, config_path=root / "config.yml", qualification="synthetic",
                           invocation_dir=root / "output", expected_config_digest=hashlib.sha256((root / "config.yml").read_bytes()).hexdigest(),
                           fixture_response=root / "fixture.json")
        self.assertEqual(failure.exception.code, "review_release_unsupported")
        self.assertEqual(failure.exception.effect_outcome, "known")
        self.assertEqual(failure.exception.exit_code, 3)
        self.assertFalse((root / "review.dispatched").exists())


class ReleasedReviewTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.python = os.environ.get("CODE_SENSEI_REVIEW_PYTHON", sys.executable)
        cls.executable = os.environ.get("CODE_SENSEI_REVIEW_EXECUTABLE")
        if not cls.executable:
            try:
                if importlib.metadata.version("review-sensei") == "0.9.5":
                    cls.executable = shutil.which("review-sensei")
            except importlib.metadata.PackageNotFoundError:
                pass
        if not cls.executable:
            raise unittest.SkipTest("optional released 0.9.5 integration environment unavailable; installed harness requires it")

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.config = self.root / "approved.yml"
        self.config.write_text("schema: 1\n")
        self.fixture = self.root / "response.json"
        self.fixture.write_text('{"summary":"Synthetic clean review.","comments":[]}\n')
        self.config_digest = hashlib.sha256(self.config.read_bytes()).hexdigest()
        self.subject = {"base_commit": "1" * 40, "candidate_commit": "2" * 40,
                        "candidate_tree": "3" * 40, "diff_sha256": hashlib.sha256(DIFF).hexdigest()}
        self.adapter = ReviewSenseiAdapter(self.executable, python_executable=self.python)

    def review(self, name="invocation", **kwargs):
        return self.adapter.review(DIFF, self.subject, config_path=self.config, qualification="synthetic",
                                   invocation_dir=self.root / name, expected_config_digest=self.config_digest,
                                   fixture_response=self.fixture, **kwargs)

    def test_actual_released_fixture_contract(self):
        receipt = self.review()
        self.assertEqual(receipt.version, "0.9.5")
        measured = self.adapter._installation(self.root)
        self.assertEqual(receipt.to_dict()["wheel_sha256"], measured.wheel_sha256)
        self.assertEqual(receipt.outcome["provider_calls"], 1)
        self.assertEqual(receipt.result["evidence_policy"], "legacy")
        self.assertEqual(receipt.to_dict()["assurance"], "full-reviewed-diff-v1")
        self.assertNotIn("summary", receipt.to_dict())
        self.assertNotIn("schema_version", receipt.result)  # v1 review-result deliberately has no root version

    def test_frozen_git_text_changes_match_the_installed_inventory_and_retain_bytes(self):
        repo = self.root / "frozen"
        repo.mkdir()

        def git(*args):
            env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
            env.update(GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1", GIT_ATTR_NOSYSTEM="1")
            return subprocess.run(["git", "-c", "core.hooksPath=/dev/null", "-c", "core.autocrlf=false",
                                   "-c", "core.precomposeunicode=true", "-c", "core.quotePath=true",
                                   "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
                                   *args], cwd=repo, env=env, capture_output=True, check=True, timeout=15).stdout

        git("init", "-b", "main")
        (repo / "retired.txt").write_bytes(b"removed\n")
        (repo / "zeta.py").write_bytes(b"before\n" + b"middle\n" * 12 + b"old\n")
        git("add", ".")
        git("commit", "-m", "Synthetic baseline")
        (repo / "retired.txt").unlink()
        (repo / "with space.txt").write_bytes(b"@@ -0,0 +1 @@\ndiff --git a/f b/f\n--- literal\n+++ markers\n")
        (repo / "café.txt").write_bytes("Value\u2028separator\n".encode())
        (repo / "zeta.py").write_bytes(b"after\n" + b"middle\n" * 12 + b"new\n")
        git("add", "-A")
        git("commit", "-m", "Freeze fixture only")
        diff = git("diff", "--binary", "--no-renames", "--no-ext-diff", "--no-textconv", "HEAD^", "HEAD")
        self.assertIn(b"+++ b/with space.txt\t\n", diff)
        self.assertIn("Value\u2028separator".encode(), diff)
        self.assertIn(b"deleted file mode", diff)
        subject = {"base_commit": git("rev-parse", "HEAD^").decode().strip(),
                   "candidate_commit": git("rev-parse", "HEAD").decode().strip(),
                   "candidate_tree": git("rev-parse", "HEAD^{tree}").decode().strip(),
                   "diff_sha256": hashlib.sha256(diff).hexdigest()}
        with patch("code_sensei.integrations.reviewsensei.run_bounded", wraps=actual_run_bounded) as runs:
            receipt = self.adapter.review(diff, subject, config_path=self.config, qualification="synthetic",
                invocation_dir=self.root / "frozen-call", expected_config_digest=self.config_digest,
                fixture_response=self.fixture)
        commands = [call.args[0] for call in runs.call_args_list]
        self.assertEqual(sum("--diff-inventory-only" in cmd for cmd in commands), 1)
        self.assertEqual(sum("--exit-semantics" in cmd for cmd in commands), 1)
        original_result, original_outcome, inventory_bytes = receipt.originals
        self.assertEqual(original_result, (self.root / "frozen-call" / "result.json").read_bytes())
        self.assertEqual(original_outcome, (self.root / "frozen-call" / "outcome.json").read_bytes())
        for raw, artifact in zip(receipt.originals, receipt.artifacts, strict=True):
            self.assertEqual((hashlib.sha256(raw).hexdigest(), len(raw)), (artifact["sha256"], artifact["bytes"]))
        inventory = json.loads(inventory_bytes)
        paths = ["café.txt", "retired.txt", "with space.txt", "zeta.py"]
        hunk_paths = paths + ["zeta.py"]
        self.assertEqual(inventory, {"schema_version": "1.0", "diff_sha256": subject["diff_sha256"],
                                     "paths": paths, "hunks": [{"index": n, "path": p}
                                                                for n, p in enumerate(hunk_paths, 1)]})
        self.assertEqual(receipt.result["coverage"]["enumerated_paths"], paths)
        schemas = self.adapter._installation(self.root).schemas
        # Native file outcomes are a set, unlike path and hunk enumeration.
        reordered = copy.deepcopy(receipt.result)
        reordered["coverage"]["files"].reverse()
        validate_review_documents(reordered, receipt.outcome, schemas=schemas, diff=diff, inventory=inventory,
            subject=subject, exit_code=0, qualification="synthetic", expected_provider="fixture")
        def drop_tail_file(inventory, coverage):
            removed = inventory["paths"].pop()
            coverage["enumerated_paths"].pop()
            coverage["files"] = [f for f in coverage["files"] if f["path"] != removed]
            for document in (inventory, coverage):
                document["hunks"] = [h for h in document["hunks"] if h["path"] != removed]

        def relabel_first_file(inventory, coverage):
            inventory["paths"][0] = coverage["enumerated_paths"][0] = "another.txt"
            inventory["hunks"][0]["path"] = coverage["hunks"][0]["path"] = "another.txt"
            next(f for f in coverage["files"] if f["path"] == paths[0])["path"] = "another.txt"

        for label, mutate in (
            ("both-omit-last-hunk", lambda i, c: (i["hunks"].pop(), c["hunks"].pop())),
            ("both-omit-file", drop_tail_file),
            ("both-relabel-file", relabel_first_file),
            ("diff", lambda i, c: i.update(diff_sha256="0" * 64)),
            ("unknown-inventory-field", lambda i, c: i.update(extra=True)),
            ("skipped-index", lambda i, c: i["hunks"][0].update(index=2)),
            ("path-order", lambda i, c: c["enumerated_paths"].reverse()),
            ("duplicate-file", lambda i, c: c["files"].__setitem__(1, c["files"][0])),
            ("hunk-order", lambda i, c: c["hunks"].reverse()),
            ("missing-hunk", lambda i, c: c["hunks"].pop()),
            ("deleted-skip", lambda i, c: c["files"][1].update(outcome="unsupported", reason="deleted")),
        ):
            changed = copy.deepcopy(inventory)
            result = copy.deepcopy(receipt.result)
            mutate(changed, result["coverage"])
            with self.subTest(label=label), self.assertRaises(CodeSenseiError):
                validate_review_documents(result, receipt.outcome, schemas=schemas, diff=diff, inventory=changed,
                    subject=subject, exit_code=0, qualification="synthetic", expected_provider="fixture")

    def test_unsupported_text_inventory_never_dispatches_a_review(self):
        for name, diff in (
            ("binary", b"diff --git a/a b/a\nindex 1111111..2222222 100644\nBinary files a/a and b/a differ\n"),
            ("mode", b"diff --git a/a b/a\nold mode 100644\nnew mode 100755\n"),
            ("rename", b"diff --git a/a b/b\nsimilarity index 100%\nrename from a\nrename to b\n"),
            ("duplicate", DIFF + DIFF),
            ("malformed", DIFF.replace(b"@@ -1 +1 @@", b"@@ -1 +2,2 @@")),
        ):
            subject = dict(self.subject, diff_sha256=hashlib.sha256(diff).hexdigest())
            with self.subTest(name=name), patch("code_sensei.integrations.reviewsensei.run_bounded",
                                                wraps=actual_run_bounded) as runs:
                with self.assertRaises(CodeSenseiError) as error:
                    self.adapter.review(diff, subject, config_path=self.config, qualification="synthetic",
                        invocation_dir=self.root / name, expected_config_digest=self.config_digest,
                        fixture_response=self.fixture)
                self.assertEqual(error.exception.code, "review_inventory_unavailable")
                self.assertFalse(any("--exit-semantics" in call.args[0] for call in runs.call_args_list))

    def test_native_verdict_and_advisories_cannot_clear_a_hold(self):
        self.config.write_text("schema: 1\nreview:\n  quality: high-signal\n")
        self.config_digest = hashlib.sha256(self.config.read_bytes()).hexdigest()
        empty = self.review("empty")
        self.assertEqual(empty.result["review_verdict"]["selected_admission"], "")
        self.assertEqual(empty.result["evidence_policy"], "legacy")
        self.fixture.write_text('{"summary":"Optional","comments":[{"path":"answer.py","line":1,'
                                '"body":"Consider a clarifying comment.","blocking":false}]}')
        advisory = self.review("advisory")
        self.assertEqual(advisory.result["review_verdict"]["selected_admission"], "A")
        schemas = self.adapter._installation(self.root).schemas
        for label, receipt, mutate in (
            ("omitted-blocker", empty, lambda r: r["review_verdict"].update(unselected_blocking_defect=True)),
            ("omitted-human", empty, lambda r: r["review_verdict"].update(unselected_human_decision=True)),
            ("no-record", empty, lambda r: r.update(finding_lifecycles=advisory.result["finding_lifecycles"])),
            ("missing-verdict", advisory, lambda r: r.pop("review_verdict")),
            ("uncertain", advisory, lambda r: r["finding_lifecycles"][0].update(state="uncertain")),
            ("unbound", advisory, lambda r: r["comments"][0].update(body="Substitution")),
            ("blocked", advisory, lambda r: r["review_verdict"].update(selected_admission="B")),
            ("human", advisory, lambda r: r["review_verdict"].update(selected_admission="H")),
        ):
            result = copy.deepcopy(receipt.result)
            mutate(result)
            with self.subTest(label=label), self.assertRaises(CodeSenseiError):
                validate_review_documents(result, receipt.outcome, schemas=schemas, diff=DIFF,
                    inventory=json.loads(receipt.originals[2]), subject=self.subject, exit_code=0,
                    qualification="synthetic", expected_provider="fixture")

    def test_producer_owned_correspondence_vector_is_observation_only(self):
        # This is a fixed, private interoperability vector, not production
        # authority. Neither importing it nor reading it again can run a review.
        directory = Path(__file__).parent / "fixtures/review-correspondence/v1"
        blobs = {p.name: p.read_bytes() for p in directory.iterdir() if p.is_file()}
        trusted = "a8fcf300b4bb25fac0de9d72caf95778f2bf40b8a8280aa5f11c0fe4473841da"

        def observe(evidence):
            def checked(name, expected):
                if name not in evidence or hashlib.sha256(evidence[name]).hexdigest() != expected:
                    raise ValueError("missing or substituted evidence: " + name)
                return evidence[name]

            receipt = json.loads(checked("receipt.json", trusted))
            request = json.loads(checked("request.json", receipt["request_sha256"]))
            candidate = json.loads(checked("candidate.json", request["candidate_sha256"]))
            diff = checked("candidate.patch", request["diff_sha256"])
            inventory = json.loads(checked("inventory.json", request["inventory_sha256"]))
            result = json.loads(checked("result.json", receipt["result_sha256"]))
            outcome = json.loads(checked("outcome.json", receipt["outcome_sha256"]))
            self.assertEqual(receipt["schema"], "review-sensei.qualification.receipt/1")
            self.assertEqual(request["schema"], "review-sensei.qualification.request/1")
            # Preserve the historical producer bytes. This offline vector cannot
            # authenticate a new dispatch or a current Manager settlement.
            self.assertEqual(request["wheel_sha256"], "83f64f830198ebb7f708762f9f2c8500353d978ea6f011d202c4056c16f21264")
            self.assertNotEqual(request["wheel_sha256"], WHEEL_SHA256)
            self.assertEqual(request["generation_profile"], "git-diff-binary-v1")
            self.assertEqual(request["profile"], "fixture")
            self.assertEqual((request["provider"], request["model"]), ("fixture", "fixture-v1"))
            self.assertEqual(request["model"], result["model"])
            self.assertEqual(result["review_verdict"]["policy_digest"], request["policy_sha256"])
            self.assertEqual((request["base_sha"], request["merge_base_sha"], request["head_sha"],
                              request["tree_sha"], request["diff_sha256"]),
                             (candidate["base_commit"], candidate["base_commit"], candidate["commit"],
                              candidate["tree"], candidate["diff_sha256"]))
            self.assertEqual((receipt["obligations"], receipt["recovery"], receipt["publication"], receipt["effect"]),
                             ([], "none", None, "not_requested"))
            self.assertEqual(outcome["provider_calls"], 0)
            installation = installed_review(self.adapter.executable, self.adapter.python_executable,
                                            self.adapter.executable_sha256)
            validate_review_documents(result, outcome, schemas=installation.schemas, diff=diff, inventory=inventory,
                subject={"base_commit": candidate["base_commit"], "candidate_commit": candidate["commit"],
                         "candidate_tree": candidate["tree"], "diff_sha256": candidate["diff_sha256"]},
                exit_code=receipt["exit_code"], qualification="synthetic", expected_provider=request["provider"])
            return receipt

        with patch("subprocess.Popen", side_effect=AssertionError("no fallback review permitted")):
            self.assertEqual(observe(blobs), observe(blobs.copy()))
            # Keep each document parseable while changing an identity field
            # under its original, independently supplied parent digest.
            for name, field in (
                ("receipt.json", "request_sha256"), ("request.json", "candidate_sha256"),
                ("candidate.json", "commit"), ("inventory.json", "diff_sha256"),
                ("result.json", "model"), ("outcome.json", "head_sha"),
            ):
                document = json.loads(blobs[name])
                value = document[field].encode()
                altered = blobs[name].replace(value, b"0" * len(value), 1)
                self.assertNotEqual(json.loads(altered)[field], document[field])
                with self.subTest(changed=name), self.assertRaisesRegex(ValueError, "substituted evidence: " + name):
                    observe({**blobs, name: altered})
            for name in blobs:
                for mismatch in (None, blobs[name] + b"\n"):
                    with self.subTest(name=name, missing=mismatch is None), self.assertRaises(ValueError):
                        substituted = blobs.copy()
                        if mismatch is None:
                            del substituted[name]
                        else:
                            substituted[name] = mismatch
                        observe(substituted)

    def test_existing_output_directory_and_changed_config_block(self):
        (self.root / "stale").mkdir()
        with self.assertRaises(CodeSenseiError) as exc:
            self.review("stale")
        self.assertEqual(exc.exception.code, "review_stale_output")
        self.assertEqual(exc.exception.effect_outcome, "not_sent")
        self.config.write_text("schema: 1\n# changed\n")
        with self.assertRaises(CodeSenseiError) as exc:
            self.review()
        self.assertEqual(exc.exception.code, "review_config_changed")
        self.assertEqual(exc.exception.effect_outcome, "not_sent")

    def test_aggregate_output_budget_blocks_before_fixture_dispatch(self):
        with self.assertRaises(CodeSenseiError) as exc:
            self.review(max_output_bytes=10)
        self.assertEqual(exc.exception.code,"review_output_budget_exhausted")
        self.assertEqual(exc.exception.effect_outcome,"known")
        self.assertFalse((self.root / "invocation" / "result.json").exists())

    def test_unsupported_release_and_missing_fresh_output_block(self):
        for version in ("99.0.0", "0.9.5"):
            fake=self.root / ("fake-review-"+version)
            fake.write_text(f"#!{sys.executable}\nimport sys\nif '--version' in sys.argv: print('review-sensei {version}')\n")
            fake.chmod(0o700)
            adapter=ReviewSenseiAdapter(fake,python_executable=self.python)
            with self.subTest(version=version),self.assertRaises(CodeSenseiError) as exc:
                adapter.review(DIFF,self.subject,config_path=self.config,qualification="synthetic",
                               invocation_dir=self.root / version,expected_config_digest=self.config_digest,fixture_response=self.fixture)
            self.assertEqual(exc.exception.code, "review_artifact_mismatch")
            self.assertEqual(exc.exception.effect_outcome, "not_sent")

        def withhold(argv, **kwargs):
            result = actual_run_bounded(argv, **kwargs)
            if "--output" in argv:
                Path(argv[argv.index("--output") + 1]).rename(self.root / "withheld")
            return result
        with patch("code_sensei.integrations.reviewsensei.run_bounded", side_effect=withhold):
            with self.assertRaises(CodeSenseiError) as exc:
                self.review()
        self.assertEqual(exc.exception.code, "review_output_missing")
        self.assertEqual(exc.exception.effect_outcome, "known")
        self.assertTrue((self.root / "withheld").is_file())

    def test_installation_drift_after_review_refuses_the_completed_result(self):
        completed = []

        def observe(argv, **kwargs):
            process = actual_run_bounded(argv, **kwargs)
            if "--exit-semantics" in argv:
                completed.append(process.exit_code)
            return process

        def installation(*args):
            if completed:
                raise CodeSenseiError("review_artifact_mismatch", "The installation changed.", exit_code=3)
            return installed_review(*args)

        with (patch("code_sensei.integrations.reviewsensei.installed_review", side_effect=installation),
              patch("code_sensei.integrations.reviewsensei.run_bounded", side_effect=observe),
              self.assertRaises(CodeSenseiError) as error):
            self.review()
        self.assertEqual(completed, [0])
        self.assertEqual(error.exception.code, "review_artifact_mismatch")
        self.assertEqual(error.exception.effect_outcome, "known")

    def test_same_version_schema_drift_refuses_the_completed_result(self):

        def measured(*args):
            current = installed_review(*args)
            if (self.root / "invocation/result.json").exists():
                return replace(current, schemas={**current.schemas, "diff-inventory": {}})
            return current

        with (patch("code_sensei.integrations.reviewsensei.installed_review", side_effect=measured),
              self.assertRaises(CodeSenseiError) as error):
            self.review()
        self.assertEqual(error.exception.code, "review_artifact_mismatch")
        self.assertEqual(error.exception.effect_outcome, "known")

    def test_fixture_never_enters_production(self):
        with self.assertRaises(CodeSenseiError) as exc:
            self.adapter.review(DIFF, self.subject, config_path=self.config, qualification="production",
                                invocation_dir=self.root / "live", expected_config_digest=self.config_digest,
                                fixture_response=self.fixture)
        self.assertEqual(exc.exception.code, "fixture_in_production")
        self.assertFalse((self.root / "live").exists())

    def test_real_nonzero_review_with_blocking_finding(self):
        self.fixture.write_text('{"summary":"Required fix.","comments":[{"path":"answer.py","line":1,"body":"[P1] Synthetic required fix.","blocking":true}]}')
        with self.assertRaises(CodeSenseiError) as failure:
            self.review()
        self.assertEqual(failure.exception.effect_outcome, "known")
        self.assertEqual(failure.exception.exit_code, 3)

    def test_exact_output_gate_rejects_each_mandatory_failure(self):
        receipt = self.review()
        schemas = self.adapter._installation(self.root).schemas
        mutations = [
            ("missing-confirmed-verdict", lambda r, o: r.update(evidence_policy="confirmed")),
            ("missing-other-model-verdict", lambda r, o: r.update(model="other-fixture")),
            ("wrong-head", lambda r, o: o.update(head_sha="4" * 40)),
            ("summary-only", lambda r, o: r.update(review_status="summary-only")),
            ("partial", lambda r, o: r.update(coverage_only_partial=True)),
            ("missing-hunk", lambda r, o: r["coverage"].update(hunks=[])),
            ("missing-file", lambda r, o: r["coverage"].update(files=[])),
            ("incomplete-enumeration", lambda r, o: r["coverage"].update(enumeration_complete=False)),
            ("budget", lambda r, o: r["coverage"]["hunks"][0].update(outcome="budget-exhausted")),
            ("wrong-provider", lambda r, o: r.update(provider="openrouter")),
            ("stale-outcome", lambda r, o: o.update(status="skipped_stale")),
            ("blocking-contradiction", lambda r, o: r["comments"].append({"path":"answer.py","line":1,"body":"fix","blocking":True})),
        ]
        for label, mutate in mutations:
            result, outcome = copy.deepcopy(receipt.result), copy.deepcopy(receipt.outcome)
            mutate(result, outcome)
            with self.subTest(label=label), self.assertRaises(CodeSenseiError):
                validate_review_documents(result, outcome, schemas=schemas, diff=DIFF, inventory=json.loads(receipt.originals[2]), subject=self.subject,
                                          exit_code=0, qualification="synthetic", expected_provider="fixture")
        for code in (1, 2, 130, None):
            with self.subTest(exit=code), self.assertRaises(CodeSenseiError):
                validate_review_documents(receipt.result, receipt.outcome, schemas=schemas, diff=DIFF, inventory=json.loads(receipt.originals[2]),
                                          subject=self.subject, exit_code=code,
                                          qualification="synthetic", expected_provider="fixture")


if __name__ == "__main__":
    unittest.main()

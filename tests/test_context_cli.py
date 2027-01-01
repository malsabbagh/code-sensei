"""Local CLI and API round trips with no provider or workspace service."""
from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
from dataclasses import replace
from hashlib import sha256
from io import StringIO
import json
import os
from pathlib import Path
import stat
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch

from code_sensei.api import ContextPlanManifest, ContextTask, context_explain, context_plan, context_validate
from code_sensei.cli import main
from code_sensei.context_index import LOOKUP, IndexArtifact, IndexCache
from code_sensei.context_preflight import Obligation
from code_sensei.context_profiles import select_snapshot_context
from code_sensei.errors import CodeSenseiError
from code_sensei.validation import digest
from code_sensei.workspace import git, isolated_git
from context_cli_fixture import make_fixture, signed, wire, write
from test_context_selection import CALLER, DISTRACTOR, FORBIDDEN, GRAPH, POLICY, TEST, FixtureRanker

STAGE = "ImplementationPlanner"


class ContextCliTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        scratch = cls.enterClassContext(TemporaryDirectory(prefix="ce08-context-cli-"))
        cls.scratch = Path(scratch).resolve()
        cls.repo, cls.base = make_fixture(cls.scratch)

    def setUp(self):
        self.local = Path(self.enterContext(TemporaryDirectory(dir=self.scratch))).resolve()
        self.manifest = self.local / "plan.json"
        self.state = self.local / "native-state"
        self.workspace = self.local / "workspace"
        self.context = self.enterContext(patch.dict(os.environ, {"XDG_STATE_HOME": str(self.state),
                                                                 "SENSEI_DIR": str(self.workspace)}))
        self.inference = self.enterContext(patch("code_sensei.staged_runner.dispatch_stage_api",
                                                side_effect=AssertionError("unexpected inference")))
        self.addCleanup(self.inference.assert_not_called)
        store = self.enterContext(patch("code_sensei.api.RunService",
                                        side_effect=AssertionError("unexpected native state")))
        self.addCleanup(store.assert_not_called)

    def run_cli(self, *args, code=0, json_result=True):
        stdout, stderr = StringIO(), StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            status = main(["--state-dir", str(self.state), "context", *map(str, args),
                           *(["--json"] if json_result else [])])
        self.assertEqual(status, code, stdout.getvalue() + stderr.getvalue())
        self.assertNotIn(str(self.scratch), stdout.getvalue() + stderr.getvalue())
        self.assertNotIn(FORBIDDEN, stdout.getvalue() + stderr.getvalue())
        self.assertFalse(self.state.exists())
        self.assertFalse(self.workspace.exists())
        return json.loads(stdout.getvalue()) if json_result else stdout.getvalue()

    def task(self, name):
        return ContextTask(json.loads((self.scratch / f"{name}.json").read_bytes()))

    def plan_cli(self, name="full", stage=STAGE, *extra, code=0):
        return self.run_cli("plan", "--task", self.scratch / f"{name}.json", "--repo", self.repo,
                            "--base", self.base, "--stage", stage, "--output", self.manifest, *extra, code=code)

    def validate_cli(self, name="full", *extra, code=0, base=None):
        return self.run_cli("validate", "--manifest", self.manifest, "--task", self.scratch / f"{name}.json",
                            "--repo", self.repo, "--base", base or self.base, *extra, code=code)

    def view(self):
        return ContextPlanManifest(json.loads(self.manifest.read_bytes()))

    def opt_in(self):
        return ("--snapshot", self.scratch / "snapshot.json", "--grant", self.scratch / "grant.json", "--no-cache")

    def test_full_cli_api_round_trip_and_private_output(self):
        expected = self.plan_cli()["data"]
        self.assertEqual(expected["status"], "ready")
        self.assertEqual(expected["scope"]["reads"], 4)
        self.assertEqual(expected["coverage"], {"selected": 5, "excluded": 0, "missing": 0})
        self.assertEqual(expected["approved_instructions"], 1)
        if os.name == "posix":
            self.assertEqual(stat.S_IMODE(self.manifest.stat().st_mode), 0o400)
        manifest = self.view()
        self.assertEqual(context_explain(manifest), expected)
        self.assertEqual(self.run_cli("explain", "--manifest", self.manifest)["data"], expected)
        text = self.run_cli("explain", "--manifest", self.manifest, json_result=False)
        self.assertIn("5 selected, 0 excluded, 0 missing", text)
        with patch("code_sensei.context_operations.select_context", side_effect=AssertionError("validation reselected")):
            result = self.validate_cli()["data"]
        self.assertTrue(result["validated"])
        self.assertEqual(result, context_validate(manifest, self.task("full"), repo=self.repo, base=self.base))
        api_plan = context_plan(self.task("full"), repo=self.repo, base=self.base, stage=STAGE)
        self.assertEqual(api_plan.manifest, manifest)
        self.assertEqual(api_plan.redacted()["selection_digest"], result["selection_digest"])
        self.assertNotIn("def caption", self.manifest.read_text())
        self.assertNotIn(str(self.repo), self.manifest.read_text())

    def test_fixture_git_ignores_ambient_git_paths(self):
        scratch = self.local / "fixture"
        scratch.mkdir()
        git_dir = self.local / "foreign-git"
        index = self.local / "foreign-index"
        config = self.local / "config"
        (config / "git").mkdir(parents=True)
        (config / "git" / "ignore").write_text("*.py\n", encoding="ascii")
        with patch.dict(os.environ, {
            "GIT_DIR": str(git_dir),
            "GIT_WORK_TREE": str(self.local),
            "GIT_INDEX_FILE": str(index),
            "XDG_CONFIG_HOME": str(config),
        }):
            repo, base = make_fixture(scratch)
        self.assertEqual(base, self.base)
        self.assertTrue((repo / ".git").is_dir())
        self.assertEqual((scratch / "base").read_text().strip(), base)
        self.assertFalse(git_dir.exists())
        self.assertFalse(index.exists())

    def test_preexisting_explicit_coverage_plan_still_validates(self):
        # Emitted by `context plan` at de9b5141f157b00787f0ce81a9971ebccd43cad8
        # using make_fixture's full task and the ImplementationPlanner stage.
        fixture = Path(__file__).parent / "fixtures" / "context-v1" / "explicit-coverage-plan.json"
        self.manifest.write_bytes(fixture.read_bytes())
        self.manifest.chmod(0o400)
        saved = json.loads(self.manifest.read_bytes())
        self.assertNotIn("source_coverage_encoding", saved["operator"])

        with patch("code_sensei.context_operations.select_context", side_effect=AssertionError("validation reselected")):
            verified = self.validate_cli()["data"]
        self.assertTrue(verified["validated"])
        self.assertEqual(verified["manifest_digest"], saved["digest"])
        self.assertEqual(verified["sizing"], saved["operator"]["sizing"])
        current = context_plan(self.task("full"), repo=self.repo, base=self.base, stage=STAGE).redacted()
        self.assertEqual(current["coverage"], verified["coverage"])
        self.assertLess(current["sizing"]["input_bytes"], verified["sizing"]["input_bytes"])

    def test_selected_plan_uses_snapshot_and_only_approved_rules(self):
        result = self.plan_cli("selected", STAGE, *self.opt_in(), "--ranking", self.scratch / "ranking.json")["data"]
        self.assertEqual((result["mode"], result["status"]), ("selected", "ready"))
        self.assertEqual(result["advisory_facts"], 1)
        self.assertEqual(result["approved_rules"], 1)
        self.assertEqual(result["selection_reasons"]["approved_rule"], 1)
        selection = self.view().to_document()["selection"]
        selected = {row["path"] for row in selection["evidence"] if row["disposition"] == "selected"}
        self.assertTrue({CALLER, POLICY, TEST} <= selected)
        with patch("code_sensei.context_operations.select_snapshot_context",
                   side_effect=AssertionError("validation reselected")):
            validated = self.validate_cli("selected", *self.opt_in())["data"]
        self.assertEqual(validated["selection_digest"], result["selection_digest"])
        self.assertTrue(validated["validated"])
        self.assertEqual(self.validate_cli("selected", code=3)["errors"][0]["code"], "context_index_unavailable")
        changed = json.loads((self.scratch / "grant.json").read_bytes())
        changed["paths"]["workshop"].remove("examples/caption.py")
        changed_file = self.local / "changed-grant.json"
        changed_file.write_text(json.dumps(changed))
        changed_file.chmod(0o600)
        refusal = self.validate_cli("selected", "--snapshot", self.scratch / "snapshot.json",
                                    "--grant", changed_file, code=4)
        self.assertEqual(refusal["errors"][0]["code"], "context_manifest_stale")

    def test_validation_requires_an_approved_rule_for_a_fact_listed_in_both_roles(self):
        document = self.task("selected").to_document()
        snapshot = json.loads((self.scratch / "snapshot.json").read_bytes())
        with isolated_git():
            blob = git(self.repo, "rev-parse", f"HEAD:{CALLER}")
        fact = signed({
            "repo": document["repository"], "path": CALLER, "blob": blob, "start": 1, "end": 1,
            "kind": "symbol", "subject": "caption", "target": "", "origin": "observed", "confidence": "exact",
            "evidence_digest": sha256((self.repo / CALLER).read_bytes()).hexdigest(),
        })
        document["approved_rule_ids"] = document["required_fact_ids"] = [fact["id"]]
        snapshot.pop("digest")
        snapshot.update(facts=[fact], policy_digest=ContextTask(document).policy_digest)
        pin = sha256(wire(snapshot)).hexdigest()
        document["index"]["snapshot_digest"] = pin
        task = ContextTask(document)
        grant = json.loads((self.scratch / "grant.json").read_bytes()) | {
            "policy_digest": task.policy_digest, "snapshot_digest": pin,
        }
        options = {"repo": self.repo, "base": self.base, "artifact": wire(snapshot | {"digest": pin}), "grant": grant}
        held = context_plan(task, stage=STAGE, ranker=FixtureRanker(), **options).redacted()
        self.assertEqual((held["status"], held["reasons"]), ("hold", ["missing"]))

        def ignore_rule_requirement(request, snapshot, *, signals, **kwargs):
            return select_snapshot_context(request, snapshot, signals=replace(signals, required_rule_ids=()), **kwargs)

        # Construct a ready saved plan with the weaker observed-fact obligation. Validation receives no mocks.
        with (
            patch("code_sensei.context_operations.select_snapshot_context", side_effect=ignore_rule_requirement),
            patch("code_sensei.context_operations._approvals", return_value=(Obligation(fact["id"], (CALLER,)),)),
        ):
            claimed = context_plan(task, stage=STAGE, ranker=FixtureRanker(), **options)
        self.assertEqual((claimed.redacted()["status"], claimed.redacted()["approved_rules"]), ("ready", 0))
        with self.assertRaises(CodeSenseiError) as caught:
            context_validate(claimed.manifest, task, **options)
        self.assertEqual(caught.exception.code, "context_manifest_stale")


    def test_preview_later_stages_is_provisional_in_both_modes(self):
        for stage, role in (("Coder", "implementation"), ("SelfReviewer", "review")):
            for name in ("full", "selected"):
                with self.subTest(stage=stage, mode=name):
                    opts = (*self.opt_in(), "--ranking", self.scratch / f"ranking-{stage}.json") if name == "selected" else ()
                    self.manifest = self.local / f"{stage}-{name}.json"
                    output = self.plan_cli(name, stage, *opts)["data"]
                    self.assertEqual((output["status"], output["role"]), ("provisional", role))
                    self.assertGreater(output["sizing"]["input_bytes"], 0)
                    validated = self.validate_cli(name, *(self.opt_in() if name == "selected" else ()))["data"]
                    self.assertEqual(validated["next_action"], "supply_later_stage_inputs")

    def test_hold_capacity_and_no_unselected_source_fetch_during_explain(self):
        held = self.plan_cli("hold", code=3)
        self.assertEqual(held["errors"][0]["code"], "context_insufficient")
        self.assertEqual(held["data"]["reasons"], ["missing"])
        self.assertEqual(held["data"]["coverage"]["missing"], 1)
        self.assertEqual(held["data"]["next_action"], "review_required_evidence")
        self.assertEqual(held["next_actions"], [{"action": "review_required_evidence"}])
        with patch("code_sensei.context_operations._base", side_effect=AssertionError("source access")):
            self.assertEqual(self.run_cli("explain", "--manifest", self.manifest)["data"]["status"], "hold")
        self.assertEqual(self.validate_cli("hold", code=3)["errors"][0]["code"], "context_insufficient")

        document = self.task("full").to_document()
        document["budget"]["max_input_bytes"] = 32
        result = context_plan(ContextTask(document), repo=self.repo, base=self.base, stage=STAGE).redacted()
        self.assertEqual(result["reasons"], ["capacity"])
        self.assertEqual(result["failure_bytes"][1], 32)

    def test_nested_create_and_one_source_fit_the_exact_evidence_budget(self):
        repo = self.local / "nested"
        source, target = "src/pkg/only.py", "src/pkg/generated.py"
        (repo / source).parent.mkdir(parents=True)
        (repo / source).write_text("def example(): pass\n", encoding="utf-8")
        with isolated_git():
            git(repo, "init", "--quiet", "--template=", "--initial-branch=main", "--object-format=sha1")
            git(repo, "add", "--all")
            git(repo, "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid", "commit", "-qm", "Nested source")
            base = git(repo, "rev-parse", "HEAD")
            for ancestor in ("src", "src/pkg"):
                self.assertEqual(git(repo, "cat-file", "-t", f"{base}:{ancestor}"), "tree")
        task = {
            **self.task("full").to_document(),
            "read_scopes": ["src/"],
            "required_reads": ["src/"],
            "edit_targets": [{"path": target, "operation": "create"}],
            "budget": {"max_evidence_items": 2},
        }

        def plan(name, changes=None, *, code=0):
            task_path = write(self.local, f"{name}.json", {**task, **(changes or {})})
            self.manifest = self.local / f"{name}-plan.json"
            result = self.run_cli("plan", "--task", task_path, "--repo", repo, "--base", base,
                                  "--stage", STAGE, "--output", self.manifest, code=code)
            return task_path, result

        task_path, result = plan("exact")
        report = result["data"]
        self.assertEqual(report["status"], "ready")
        self.assertEqual(report["sizing"]["evidence_items"], 2)
        manifest = self.view().to_document()
        self.assertEqual([row["path"] for row in manifest["selection"]["evidence"]], [source])
        self.assertEqual(manifest["request"]["edit_targets"], task["edit_targets"])
        validated = self.run_cli("validate", "--manifest", self.manifest, "--task", task_path,
                                 "--repo", repo, "--base", base)["data"]
        self.assertTrue(validated["validated"])
        self.assertFalse((repo / target).exists())

        _, limited = plan("limited", {"budget": {"max_evidence_items": 1}}, code=3)
        self.assertEqual(limited["errors"][0]["code"], "context_over_budget")
        self.assertEqual(limited["data"]["reasons"], ["capacity"])
        _, missing = plan("missing", {"required_reads": ["src/", "src/pkg/missing.py"]}, code=3)
        self.assertEqual(missing["errors"][0]["code"], "context_insufficient")
        self.assertEqual(missing["data"]["reasons"], ["missing"])

    def test_wire_overflow_for_many_singleton_facts_stays_a_capacity_hold(self):
        import hashlib

        repo = self.local / "facts"
        (repo / "src").mkdir(parents=True)
        paths = [f"src/fact_{index:02}.py" for index in range(65)]
        content = b"def example(): pass\n"
        for path in paths:
            (repo / path).write_bytes(content)
        with isolated_git():
            git(repo, "init", "--quiet", "--template=", "--initial-branch=main", "--object-format=sha1")
            git(repo, "add", "--all")
            git(repo, "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid", "commit", "-qm", "Facts")
            base, tree, blob = git(repo, "rev-parse", "HEAD", "HEAD^{tree}", f"HEAD:{paths[0]}").splitlines()
        source_sha = hashlib.sha256(content).hexdigest()
        facts = [signed({"repo": "workshop", "path": path, "blob": blob, "start": 1, "end": 1,
                         "kind": "symbol", "subject": "example", "target": "", "origin": "observed",
                         "confidence": "exact", "evidence_digest": source_sha}) for path in paths]
        document = {
            "repository": "workshop", "goal": "Preserve the facts.", "acceptance": ["Keep the example."],
            "read_scopes": ["src/"], "required_reads": [paths[0]], "edit_targets": [{"path": paths[0], "operation": "modify"}],
            "mode": "selected", "candidates": paths, "graph_identity": GRAPH,
            "index": {"interface": "sensei.knowledge/1", "producer": "fixture-index", "extractor": "python-ast.v1",
                      "snapshot_digest": "0" * 64},
            "required_fact_ids": [fact["id"] for fact in facts], "budget": {"max_input_bytes": 512},
        }
        task = ContextTask(document)
        header = {"producer": "fixture-index", "extractor": "python-ast.v1", "policy_digest": task.policy_digest,
                  "scope_digest": task.scope_digest, "repositories": [{"id": "workshop", "commit": base, "tree": tree}]}
        body = header | {"schema": "sensei.knowledge/1", "coverage": "complete", "redaction": "passed", "omissions": 0,
                         "facts": sorted(facts, key=lambda fact: fact["id"])}
        snapshot_digest = hashlib.sha256(wire(body)).hexdigest()
        document["index"]["snapshot_digest"] = snapshot_digest
        snapshot = wire(body | {"digest": snapshot_digest})
        grant = header | {"paths": {"workshop": paths}, "snapshot_digest": snapshot_digest}
        result = context_plan(ContextTask(document), repo=repo, base=base, stage=STAGE, artifact=snapshot,
                              grant=grant, ranker=FixtureRanker(), no_cache=True).redacted()
        self.assertEqual((result["status"], result["reasons"], result["next_action"]),
                         ("hold", ["capacity"], "review_stage_budget"))
        self.assertEqual(result["failure_bytes"][1], 512)
        self.assertGreater(result["failure_bytes"][0], 512)

    def test_exhausted_coverage_search_round_trips_as_saved_hold(self):
        task = self.task("selected").to_document()
        task["budget"]["max_input_bytes"] = 512
        task_path = write(self.scratch, f"{self.local.name}-limited.json", task)
        artifact = (self.scratch / "snapshot.json").read_bytes()
        grant = json.loads((self.scratch / "grant.json").read_bytes())
        ranker = FixtureRanker()
        sized = context_plan(ContextTask(task), repo=self.repo, base=self.base, stage=STAGE,
                             artifact=artifact, grant=grant, ranker=ranker, no_cache=True)
        ranking = write(self.local, "ranking.json", {
            "request_digest": sized.redacted()["request_digest"], "ranking": ranker.rank(ranker.seen[0]),
        })
        alternatives = (Obligation("a" * 64, (DISTRACTOR, TEST)),)
        with (
            patch("code_sensei.context_operations._approvals", return_value=alternatives),
            patch("code_sensei.context_preflight._MAX_COVER_STATES", 1),
        ):
            held = self.plan_cli(task_path.stem, STAGE, *self.opt_in(), "--ranking", ranking, code=3)
        self.assertEqual(held["errors"][0]["code"], "context_insufficient")
        report = held["data"]
        self.assertEqual((report["status"], report["reasons"]), ("hold", ["coverage_search_exhausted"]))
        action = "narrow_mandatory_evidence_alternatives"
        self.assertEqual(report["next_action"], action)
        self.assertEqual(held["errors"][0]["recovery"], [{"action": action}])
        self.assertEqual(held["next_actions"], [{"action": action}])
        self.assertIsNone(report["failure_bytes"])
        document = self.view().to_document()
        self.assertIsNone(document["selection"])
        self.assertIsNone(document["wire_digest"])
        self.assertEqual(self.run_cli("explain", "--manifest", self.manifest)["data"], report)
        refusal = self.validate_cli(task_path.stem, *self.opt_in(), code=3)
        self.assertEqual(refusal["errors"][0]["code"], "context_insufficient")
        self.assertEqual(refusal["next_actions"], [{"action": action}])

    def test_task_base_policy_and_dirty_selected_bytes_are_stale(self):
        self.plan_cli()
        for alternative in (self.validate_cli("changed-policy", code=4), self.validate_cli(base="1" * 40, code=4)):
            self.assertEqual(alternative["errors"][0]["code"], "context_manifest_stale")
        caller = self.repo / CALLER
        original = caller.read_bytes()
        try:
            caller.write_bytes(original + b"\n# local change\n")
            self.assertEqual(self.validate_cli(code=4)["errors"][0]["code"], "context_manifest_stale")
        finally:
            caller.write_bytes(original)

    def test_saved_create_target_conflicts_with_a_current_file_or_dangling_link(self):
        target = "src/planned-fixture.py"
        task = self.task("full").to_document() | {"edit_targets": [{"path": target, "operation": "create"}]}
        task_path = write(self.local, "create-task.json", task)
        common = ("--task", task_path, "--repo", self.repo, "--base", self.base)
        planned = self.run_cli("plan", *common, "--stage", STAGE, "--output", self.manifest)["data"]
        self.assertEqual(planned["status"], "ready")
        validation = ("validate", *common, "--manifest", self.manifest)
        self.assertTrue(self.run_cli(*validation)["data"]["validated"])

        path = self.repo / target
        for scenario in ("regular-file", "dangling-symlink"):
            with self.subTest(scenario=scenario):
                try:
                    if scenario == "regular-file":
                        path.write_text("# Local fixture conflict\n", encoding="utf-8")
                    else:
                        path.symlink_to(self.local / "missing-fixture-target")
                    refused = self.run_cli(*validation, code=4)
                    self.assertEqual(refused["errors"][0]["code"], "context_manifest_stale")
                finally:
                    path.unlink(missing_ok=True)
        self.assertTrue(self.run_cli(*validation)["data"]["validated"])

    def test_only_preview_commands_redact_argparse_errors(self):
        option = "--unexpected-private-fixture"
        cases = (
            (["configure-provider", "context", "--config", "plan", option], False),
            (["--workspace-config", "plan", "context", "index", "status", option], False),
            (["--json", "context", "--workspace-config=fixture", "explain",
              "--manifest", "fixture.json", option], True),
            (["--state-dir", "context", "context", "--sensei-dir", "plan", "explain",
              "--manifest", "fixture.json", option], True),
            (["context", "plan", "--stage", "private-stage-fixture"], True),
            (["context", "--repo", option, "plan"], True),
            (["context", "--repo", option, "plan", "--json"], True),
        )
        for argv, preview in cases:
            with self.subTest(argv=argv):
                stdout, stderr = StringIO(), StringIO()
                with redirect_stdout(stdout), redirect_stderr(stderr):
                    self.assertEqual(main(argv), 2)
                if not preview:
                    self.assertEqual(stdout.getvalue(), "")
                    self.assertIn(f"unrecognized arguments: {option}", stderr.getvalue())
                elif "--json" in argv:
                    self.assertEqual(stderr.getvalue(), "")
                    error = json.loads(stdout.getvalue())["errors"][0]
                    self.assertEqual(error["code"], "invalid_cli")
                    self.assertNotIn(option, stdout.getvalue())
                else:
                    self.assertEqual(stdout.getvalue(), "")
                    self.assertEqual(stderr.getvalue(), "invalid_cli: The command syntax is invalid; use --help.\n")

    def test_malformed_and_sealed_forgeries_are_rejected(self):
        self.plan_cli()
        decoded = self.view().to_document()
        modified = decoded | {"wire_digest": "a" * 64}
        with self.assertRaises(CodeSenseiError) as error:
            ContextPlanManifest(modified)
        self.assertEqual(error.exception.code, "context_manifest_invalid")
        # Even a self-consistent re-seal cannot replay changed packet bytes.
        forged = ContextPlanManifest(modified | {"digest": digest(modified)})
        with self.assertRaises(CodeSenseiError) as error:
            context_validate(forged, self.task("full"), repo=self.repo, base=self.base)
        self.assertEqual(error.exception.code, "context_manifest_stale")
        invalid = self.run_cli("explain", "--manifest", self.manifest, "--repo", self.repo, code=2)
        self.assertEqual(invalid["errors"][0]["code"], "invalid_cli")
        with self.assertRaises(CodeSenseiError) as error:
            context_plan(ContextTask(self.task("full").to_document() | {"read_scopes": ["../private"]}),
                         repo=self.repo, base=self.base, stage=STAGE)
        self.assertEqual(error.exception.code, "context_task_invalid")
        # Never overwrite an existing file or create anything inside source.
        with self.assertRaises(CodeSenseiError) as error:
            self.view().save(self.manifest, repo=self.repo)
        self.assertEqual(error.exception.code, "context_output_invalid")
        with self.assertRaises(CodeSenseiError):
            self.view().save(self.repo / "new.json", repo=self.repo)
        self.assertFalse((self.repo / "new.json").exists())

    def test_validation_derives_fact_counts_from_the_fixed_selection(self):
        grant = json.loads((self.scratch / "grant.json").read_bytes())
        snapshot = json.loads((self.scratch / "snapshot.json").read_bytes())
        # Discovery sees the extra advisory fact, but validation reopens only
        # the saved selection, which excludes its source.
        with isolated_git():
            distractor_blob = git(self.repo, "rev-parse", f"HEAD:{DISTRACTOR}")
        source = (self.repo / DISTRACTOR).read_bytes()
        snapshot["facts"].append(signed({
            "repo": "workshop", "path": DISTRACTOR, "blob": distractor_blob, "start": 1, "end": 1,
            "kind": "hint", "subject": "example_hint", "target": "", "origin": "generated",
            "confidence": "advisory", "evidence_digest": sha256(source).hexdigest(),
        }))
        snapshot["facts"].sort(key=lambda row: row["id"])
        snapshot.pop("digest")
        snapshot["digest"] = sha256(wire(snapshot)).hexdigest()
        grant["snapshot_digest"] = snapshot["digest"]
        selected = self.task("selected").to_document()
        selected["index"]["snapshot_digest"] = snapshot["digest"]
        policy_blob = next(fact["blob"] for fact in snapshot["facts"] if fact["path"] == POLICY)

        for task, options, expected_counts in (
            (self.task("full"), {}, (0, 0)),
            (ContextTask(selected), {"artifact": wire(snapshot), "grant": grant}, (1, 1)),
        ):
            mode = task.to_document()["mode"]
            with self.subTest(mode=mode):
                result = context_plan(task, repo=self.repo, base=self.base, stage=STAGE,
                                      ranker=FixtureRanker() if options else None, **options)
                document = result.manifest.to_document()
                if options:
                    self.assertEqual(document["operator"]["advisory_facts"], 2)
                    self.assertNotIn(DISTRACTOR, {row["path"] for row in document["selection"]["evidence"]
                                                  if row["disposition"] == "selected"})
                document["operator"].update(approved_rules=9, advisory_facts=10)
                resealed = ContextPlanManifest(document | {"digest": digest(document)})
                for label, manifest in (("original", result.manifest), ("resealed", resealed)):
                    with self.subTest(manifest=label):
                        with patch("code_sensei.staged_evidence.git", wraps=git) as observed:
                            validated = context_validate(manifest, task, repo=self.repo, base=self.base, **options)
                        self.assertTrue(validated["validated"])
                        self.assertEqual((validated["approved_rules"], validated["advisory_facts"]), expected_counts)
                        if options:
                            reopened = {call.args[3] for call in observed.call_args_list
                                        if call.args[1:3] == ("cat-file", "blob")}
                            self.assertIn(policy_blob, reopened)
                            self.assertNotIn(distractor_blob, reopened)

    def test_explicit_api_projection_is_credential_free(self):
        task = ContextTask(self.task("full").to_document() | {"route": {"provider": "openai", "model": "fixture-model"}})
        with patch("code_sensei.staged_api._credential", side_effect=AssertionError("unexpected credential read")):
            planned = context_plan(task, repo=self.repo, base=self.base, stage=STAGE)
            validated = context_validate(planned.manifest, task, repo=self.repo, base=self.base)
        self.assertEqual(validated["route"]["provider"], "openai")
        self.assertEqual(validated["model_calls"], 0)
        self.assertNotIn("fixture-model", repr(validated))
        self.assertGreater(validated["sizing"]["input_bytes"], validated["sizing"]["envelope_bytes"])

    def test_saved_ranking_rejects_a_different_stage(self):
        result = self.plan_cli("selected", "Coder", *self.opt_in(), "--ranking", self.scratch / "ranking.json", code=2)
        self.assertEqual(result["errors"][0]["code"], "context_ranking_invalid")
        self.assertFalse(self.manifest.exists())

    def test_no_cache_bypasses_explicit_optional_client(self):
        artifact = (self.scratch / "snapshot.json").read_bytes()
        grant = json.loads((self.scratch / "grant.json").read_bytes())
        local_cache = self.local / "index-cache"
        local_cache.mkdir(mode=0o700)
        cache = IndexCache(local_cache, "tenant")
        client = Mock(capabilities=frozenset({LOOKUP}))
        client.lookup.return_value = IndexArtifact(artifact)

        def plan(**options):
            return context_plan(self.task("selected"), repo=self.repo, base=self.base, stage=STAGE,
                                grant=grant, ranker=FixtureRanker(), index_client=client, cache=cache, **options)

        self.assertEqual(plan().redacted()["status"], "ready")
        client.lookup.assert_called_once()
        client.lookup.reset_mock()

        with self.assertRaises(CodeSenseiError) as caught:
            plan(no_cache=True)
        self.assertEqual((caught.exception.code, caught.exception.exit_code), ("context_index_unavailable", 3))
        self.assertEqual(plan(artifact=artifact, no_cache=True).redacted()["status"], "ready")
        client.lookup.assert_not_called()

    def test_lookup_requires_grant_bound_to_exact_task_and_revision(self):
        raw = (self.scratch / "snapshot.json").read_bytes()
        grant = json.loads((self.scratch / "grant.json").read_bytes())
        local_cache = self.local / "index-cache"
        local_cache.mkdir(mode=0o700)
        cache = IndexCache(local_cache, "tenant")
        client = Mock(capabilities=frozenset({LOOKUP}))
        client.lookup.return_value = IndexArtifact(raw)

        def plan(supplied):
            return context_plan(self.task("selected"), repo=self.repo, base=self.base, stage=STAGE,
                                grant=supplied, ranker=FixtureRanker(), index_client=client, cache=cache)

        self.assertEqual(plan(grant).redacted()["status"], "ready")
        client.lookup.assert_called_once()
        self.assertEqual(client.lookup.call_args.args[0].grant, grant)
        client.lookup.reset_mock()
        pin = grant["repositories"][0]
        with isolated_git():
            other_commit = git(self.repo, "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
                               "commit-tree", pin["tree"], "-p", pin["commit"], "-m", "Different pinned revision")
        for changes, expected in (
            ({"paths": {"workshop": sorted([*grant["paths"]["workshop"], FORBIDDEN])}}, "context_index_denied"),
            ({"repositories": [{**pin, "commit": other_commit}]}, "context_manifest_stale"),
            ({"snapshot_digest": "0" * 64}, "context_manifest_stale"),
            ({"policy_digest": "0" * 64}, "context_index_denied"),
        ):
            with self.subTest(fields=tuple(changes)):
                with self.assertRaises(CodeSenseiError) as caught:
                    plan({**grant, **changes})
                self.assertEqual(caught.exception.code, expected)
                client.lookup.assert_not_called()

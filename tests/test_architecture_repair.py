"""Disposable Git and installed CLI controls. No real inference or network."""
from __future__ import annotations

import copy
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from types import SimpleNamespace

from code_sensei.architecture_evidence import h, sha
from code_sensei.architecture_repair import fingerprint
from code_sensei.errors import CodeSenseiError
from code_sensei.store import Store

FIX = Path(__file__).parent / "fixtures/architecture"
SCOPE = "core/service.py"
FROZEN = "1c73f1ff6b4f7cee3b1facddca962fe54daaedf305a48648346a04c23d5ce262"


def git(repo, *args):
    return subprocess.check_output(["git", "-C", repo, "-c", "core.hooksPath=/dev/null", *args],
        env={"PATH": os.environ["PATH"], "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull,
             **{"GIT_" + role + "_" + k: v for role in ["AUTHOR", "COMMITTER"]
                for k, v in dict(NAME="Fixture", EMAIL="fixture@example.invalid",
                                 DATE="2025-01-01T00:00:00Z").items()}}).decode().strip()


def write(path, obj):
    path.write_text(json.dumps(obj, sort_keys=True) + "\n")
    return path


def golden(root):
    app, peer = root / "app", root / "peer"
    for repo in (app, peer):
        repo.mkdir()
        git(repo, "init", "-q", "-b", "main", "--object-format=sha1")
    def commit(repo, msg):
        git(repo, "add", "-A")
        git(repo, "commit", "-qm", msg)
    (app / "core").mkdir()
    (app / "docs").mkdir()
    (app / "docs/rule.md").write_bytes(b"# Layer rules\nKeep concrete SDKs out of core. Match the published contract.\n")
    (app / SCOPE).write_bytes(b"import sdk_tools\n")
    (app / "api.txt").write_bytes(b"v1\n")
    commit(app, "clean")
    (app / SCOPE).write_bytes(b"import sdk\n")
    commit(app, "drift")
    (app / SCOPE).rename(app / "core/new.py")
    commit(app, "rename")
    (peer / "public").mkdir()
    (peer / "public/api.txt").write_bytes(b"v2\n")
    commit(peer, "peer")


def wrapper(root, req, rep):
    finding = rep["findings"][0]
    proposal = dict(project_id=req["project_id"], run_id="test", role="code", repository_id="app",
                    finding_id=finding["finding_id"], rule_id=finding["rule_id"], paths=[finding["scope"]],
                    objective=finding["expected"], request_sha256=fingerprint(root / "request.json"),
                    report_sha256=fingerprint(root / "report.json"), baseline_sha256=req["baseline_digest"],
                    vector_sha256=h(req["snapshot"]))
    return dict(schema="sensei.manager.architecture.followup/1.0", proposal=proposal,
                proposal_sha256=h(proposal), approval=dict(owner="Pilot", authority_ref="fixture",
                                                           proposal_sha256=h(proposal)))


def plan(root, view):
    return dict(schema="sensei.code.architecture-plan/1.0", key="pilot", expires_at="2099-01-01T00:00:00Z",
                evidence_mode="fixture", effect="propose_only", scope=view["proposed_scope"],
                route=dict(provider="codex", model="fixture", route_id="pilot", profile_id="pilot",
                           harness="codex", route_mode="live_provider", qualified=True, health="healthy",
                           capabilities=["plan", "edit", "review"]),
                checks=[dict(check_id="ready", path="check.py", sha256=fingerprint(root / "app/check.py"))],
                qa=dict(obligation_id="ARCH-e4ef752f003ad4990d5d2c5605cbea47", check_ids=["CoreCLI", "INT-Cold"],
                        frozen_sha256=FROZEN))


def provider(root):
    # Protocol double on a private PATH. Exercise the native subprocess, never a real model.
    binary = root / "codex"
    binary.write_text("#!" + sys.executable + "\n" + r'''
import json, sys
from pathlib import Path
root = Path(__file__).parent
payload = json.loads(sys.stdin.read().split("STAGE_INPUT_ENVELOPE_JSON:\n")[1])
stage = payload["stage"]
with (root / "calls").open("a") as f:
    f.write(stage + "\n")
if (root / "interrupt").exists():
    sys.exit(1)
path = "core/service.py"
if stage == "ImplementationPlanner":
    if (root / "stale").exists():
        (root / "pilot/baseline.json").write_text("{}")
    value = dict(summary="Use adapter", steps=[dict(step_id="replace", order=1, description="Local dependency",
                 target_paths=[path], verification_checks=["ready"])], scope_summary=[path], risks=[])
elif stage == "Coder":
    content = "import json\nfrom core.adapter import ready\n\ndef main():\n    print(json.dumps({'ready': ready}))\n"
    if (root / "delete").exists():
        content = None
    if (root / "bad-check").exists():
        content = "ready = False\n"
    value = dict(summary="Use adapter", changes=[dict(path=path, content=content)], claimed_steps=["replace"],
                 claimed_outcomes=["ac-1"], claimed_effects=["modify"], claimed_checks=[], unresolved_work=[])
    if (root / "multiple").exists():
        value["changes"].append(dict(path="core/adapter.py", content="ready = False\n"))
else:
    assert stage == "SelfReviewer"
    value = dict(summary="Review complete", clean=True, findings=[])
Path(sys.argv[sys.argv.index("--output-last-message")+1]).write_text(json.dumps(value))
print('{"type":"turn.started"}')
print('{"type":"turn.completed"}')
''')
    binary.chmod(0o700)


def report_for(root, req, *, drift=True):
    # Fixture conformance only. No ReviewSensei invocation here.
    report = json.loads((FIX / ("drift.report.json" if drift else "clean.report.json")).read_bytes())
    for key in ("project_id", "repo_id", "baseline_digest", "snapshot", "evaluated_at"):
        report[key] = req[key]
    repo = root / "app"
    lines = git(repo, "ls-tree", "-r", "HEAD").splitlines()
    inventory = []
    for line in lines:
        meta, path = line.split("\t")
        mode, _, oid = meta.split()
        inventory.append([path, mode, oid])
    report.update(request_digest=h(req), inventory_digest=h(sorted(inventory)))
    anchor = report["coverage"][0]["evidence"][0]
    anchor.update(blob=git(repo, "rev-parse", "HEAD:" + SCOPE), line=3 if drift else 1, end_line=3 if drift else 1)
    if drift:
        report["findings"][0].update(evidence=[anchor], expected=req["baseline"]["rules"][0]["expected"],
                                      finding_id=h(["pilot", "app", "core", SCOPE, [["app", SCOPE, 3]]]))
    report.pop("report_digest")
    report["report_digest"] = h(report)
    return report


class Architecture(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.repo = self.root / "app"
        self.state = self.root / "state"
        self.calls = self.root / "calls"
        self.env = dict(os.environ, PATH=str(self.root) + os.pathsep + os.environ["PATH"])
        provider(self.root)

    def cli(self, action, *args, ok=True):
        exe = os.environ.get("ARCHITECTURE_CODE_BIN")
        cmd = [exe] if exe else [sys.executable, "-B", "-m", "code_sensei"]
        p = subprocess.run([*cmd, "--state-dir", self.state, "architecture-repair", action, "--json", *args],
                           capture_output=True, text=True, env=self.env, timeout=90)
        self.assertTrue(p.stdout, p.stderr)
        value = json.loads(p.stdout)
        self.assertEqual(p.returncode == 0, ok, (p.returncode, p.stderr, value.get("errors"), value.get("state")))
        return value["data"] if value["ok"] else value["errors"][0]

    def inputs(self, req, rep):
        args = ["--request", write(self.root / "request.json", req),
                "--report", write(self.root / "report.json", rep),
                "--baseline", write(self.root / "baseline.json", req["baseline"]),
                "--approved-baseline", req["baseline_digest"] or "absent", "--report-digest", rep["report_digest"],
                "--finding", rep["findings"][0]["finding_id"] if rep["findings"] else "none"]
        for pin in req["snapshot"]:
            args.extend(["--repo", pin["repo_id"] + "=" + str(self.root / pin["repo_id"])])
        return args

    def fixture(self, name):
        req, rep = [json.loads((FIX / f"{name}.{kind}.json").read_bytes()) for kind in ("request", "report")]
        git(self.repo, "checkout", "-q", "--detach", req["snapshot"][0]["commit"])
        return req, rep

    def test_golden_and_manager(self):
        golden(self.root)
        for name in ("drift", "renamed", "boundary", "expiry", "before", "clean", "partial", "absent"):
            with self.subTest(name=name):
                req, rep = self.fixture(name)
                args = self.inputs(req, rep)
                ok = name in ("drift", "renamed", "boundary", "expiry")
                index = fingerprint(self.repo / ".git/index")
                view = self.cli("preview", *args, ok=ok)
                if name == "renamed":
                    self.assertEqual(view["finding"]["scope"], "core/new.py")
                    self.assertEqual(git(self.repo, "rev-parse", "HEAD:core/new.py"),
                                     git(self.repo, "rev-parse", "HEAD^:" + SCOPE))
                if ok:
                    manager = write(self.root / "manager.json", wrapper(self.root, req, rep))
                    self.assertEqual(view, self.cli("preview", *args, "--manager", manager))
                    self.assertFalse(view["delivery_authorized"])
                self.assertEqual(index, fingerprint(self.repo / ".git/index"))
                self.assertEqual(git(self.repo, "status", "--porcelain"), "")
        self.assertFalse(self.state.exists() or self.calls.exists())

    def test_foreign_retry_path_blocks_local_import_repair_and_saved_observation(self):
        from unittest.mock import patch
        from code_sensei.architecture_evidence import preview
        from code_sensei.architecture_observation import _observe

        golden(self.root)
        boundary, _ = self.fixture("boundary")
        req, rep = self.fixture("drift")
        baseline = req["baseline"]
        baseline["repositories"].extend(r for r in boundary["baseline"]["repositories"] if r["repo_id"] == "peer")
        req["snapshot"].extend(p for p in boundary["snapshot"] if p["repo_id"] == "peer")
        path = [
            dict(layer="gateway", repo_id="peer", module="public/api.txt",
                 entry="receive", default_unit="retries"),
            dict(layer="service", repo_id="app", module="api.txt",
                 entry="send", default_unit="retries"),
        ]
        baseline["rules"].append(dict(
            rule_id="PEER-001", repo_id="peer", kind="retry_amplification", scope=["public/api.txt"],
            target="sdk", peer="app", expected="Only the gateway retries.",
            document=baseline["rules"][0]["document"],
            retry_policy=dict(id="PEER-001", operation="POST /", dependency="sdk",
                              max_total_attempts=3, max_retry_layers=1, retry_owner="gateway",
                              require_backoff=True, require_jitter=True, unit="attempts_per_request", path=path),
        ))

        def inputs():
            req["baseline_digest"] = h(baseline)
            rep.update(baseline_digest=h(baseline), snapshot=req["snapshot"], request_digest=h(req))
            del rep["report_digest"]
            rep["report_digest"] = h(rep)
            return self.inputs(req, rep)

        view = self.cli("preview", *inputs())
        self.assertEqual(view["finding"]["scope"], SCOPE)
        self.assertNotIn("retry_repair", view)

        for name in (SCOPE, SCOPE.upper()):
            with self.subTest(phase="preview", module=name):
                path[1]["module"] = name
                refusal = self.cli("preview", *inputs(), ok=False)
                self.assertEqual(refusal["code"], "architecture_incomplete")
        # A stored candidate from before the guard must stop before independent replay.
        args = SimpleNamespace(baseline=self.root / "baseline.json", approved_baseline=h(baseline),
                               review_bin="review", request=self.root / "request.json",
                               report=self.root / "report.json", report_digest=rep["report_digest"],
                               repo=[f"{pin['repo_id']}={self.root / pin['repo_id']}" for pin in req["snapshot"]],
                               finding=rep["findings"][0]["finding_id"], manager=None)
        frozen_preview = preview(args)
        with self.subTest(phase="observation"), patch("code_sensei.architecture_observation._replay") as replay:
            with self.assertRaises(CodeSenseiError) as caught:
                _observe(args, {}, frozen_preview, rep, {})
            self.assertEqual(caught.exception.code, "architecture_incomplete")
            replay.assert_not_called()
        with self.subTest(phase="qa only"), patch("code_sensei.architecture_observation._qa") as qa:
            args.review_bin = args.request = args.report = args.report_digest = None
            with self.assertRaises(CodeSenseiError) as caught:
                _observe(args, {}, frozen_preview, rep, {})
            self.assertEqual(caught.exception.code, "architecture_incomplete")
            qa.assert_not_called()
        self.assertFalse(self.calls.exists())

    def test_foreign_contract_peer_uses_repository_and_normalized_path(self):
        from code_sensei.architecture_repair import require_repair_coverage

        rule = dict(rule_id="peer", kind="contract", repo_id="api", peer="unrelated",
                    target="Service/Cafe\u0301.py")
        view = dict(request=dict(repo_id="app", baseline=dict(rules=[rule])),
                    finding=dict(rule_id="local", scope="service/café.py"))
        require_repair_coverage(view)
        rule["peer"] = "app"
        with self.assertRaises(CodeSenseiError) as held:
            require_repair_coverage(view)
        self.assertEqual(held.exception.code, "architecture_incomplete")
        rule["target"] = "service/other.py"
        require_repair_coverage(view)

    def test_top_level_command(self):
        from code_sensei.cli import parser
        from contextlib import redirect_stderr
        from io import StringIO
        root = parser()
        self.assertEqual(root.parse_args(["architecture-repair", "read", "--key", "pilot"]).action, "read")
        for command in ("run", "provider-operation", "review-envelope-import"):
            with self.assertRaises(SystemExit), redirect_stderr(StringIO()):
                root.parse_args([command, "architecture-repair", "read", "--key", "pilot"])

    def test_empty_source(self):
        from code_sensei.architecture_evidence import sources
        self.repo.mkdir()
        git(self.repo, "init", "-q", "-b", "main", "--object-format=sha1")
        git(self.repo, "commit", "-qm", "empty", "--allow-empty")
        pin = dict(repo_id="app", commit=git(self.repo, "rev-parse", "HEAD"),
                   tree=git(self.repo, "rev-parse", "HEAD^{tree}"))
        with self.assertRaises(CodeSenseiError) as error:
            sources([pin], {"app": self.repo}, "app", h([]))
        self.assertEqual(error.exception.code, "architecture_incomplete")

    def test_absent_baseline_and_literal_coverage(self):
        golden(self.root)
        req, rep = self.fixture("absent")
        refused = self.cli("preview", *self.inputs(req, rep), ok=False)
        self.assertEqual(refused["code"], "architecture_not_confirmed")
        req, rep = self.fixture("drift")
        rep["coverage"][0]["scope"] = SCOPE.upper()
        rep.pop("report_digest")
        rep["report_digest"] = h(rep)
        refused = self.cli("preview", *self.inputs(req, rep), ok=False)
        self.assertEqual(refused["code"], "architecture_coverage_mismatch")

    def test_mismatched_anchor(self):
        golden(self.root)
        req, rep = self.fixture("drift")
        for row in (rep["coverage"][0], rep["findings"][0]):
            row["evidence"][0].update(path="api.txt", blob=git(self.repo, "rev-parse", "HEAD:api.txt"))
        rep.pop("report_digest")
        rep["report_digest"] = h(rep)
        error = self.cli("preview", *self.inputs(req, rep), ok=False)
        self.assertEqual(error["code"], "architecture_anchor_missing")

    def test_corruption(self):
        golden(self.root)
        req, rep = self.fixture("boundary")
        for mutation in (lambda x: x["findings"].append(x["findings"][0]),
                         lambda x: x["coverage"].pop(),
                         lambda x: x["findings"][0].update(disposition="observation"),
                         lambda x: x["coverage"][1]["evidence"].pop(),
                         lambda x: x["findings"][0]["evidence"].pop(),
                         lambda x: x["coverage"][1].update(status="unknown"),
                         lambda x: x.update(inventory_digest="0"*64),
                         lambda x: x["findings"][0].update(expected="Unrelated"),
                         lambda x: x.update(unknown=True)):
            altered = copy.deepcopy(rep)
            mutation(altered)
            altered.pop("report_digest")
            altered["report_digest"] = h(altered)
            self.cli("preview", *self.inputs(req, altered), ok=False)
        self.assertFalse(self.state.exists() or self.calls.exists())

    def prepare(self, *, manager=False):
        subprocess.check_output([sys.executable, "-B", FIX / "pilot.py", self.root / "pilot"])
        self.root = self.root / "pilot"
        self.repo = self.root / "app"
        req = json.loads((self.root / "request.json").read_bytes())
        rep = report_for(self.root, req)
        args = self.inputs(req, rep)
        if manager:
            args += ["--manager", write(self.root / "manager.json", wrapper(self.root, req, rep))]
        view = self.cli("preview", *args)
        args += ["--plan", write(self.root / "plan.json", plan(self.root, view)), "--key", "pilot"]
        approved = self.cli("preview", *args)
        return [*args, "--approve", approved["approval_sha256"]]

    def test_run(self):
        args = self.prepare()
        refused = self.cli("run", *args[:-1], "0"*64, ok=False)
        self.assertEqual(refused["code"], "architecture_unapproved")
        with Store(self.state, _existing_only=True) as store:
            self.assertFalse(store.has_unexpected_settings(set()))
        self.assertFalse(self.calls.exists())
        result = self.cli("run", *args)
        self.assertEqual(result["state"], "candidate_frozen")
        self.assertFalse(result["independently_accepted"])
        self.assertEqual(self.calls.read_text().splitlines(), ["ImplementationPlanner", "Coder", "SelfReviewer"])
        self.assertEqual(git(self.repo, "status", "--porcelain"), "")
        self.assertEqual(git(self.repo, "rev-parse", "HEAD"), result["subject"]["base_commit"])
        candidate = Path(result["portable"]["repository"])
        self.assertEqual(git(candidate, "diff", "--name-only", "HEAD^", "HEAD"), SCOPE)
        historical = self.cli("run", *args)
        self.assertEqual(historical["new_model_calls"], 0)
        self.assertEqual(self.cli("read", "--key", "pilot")["qa"], result["qa"])
        proof = self.cessation(result)
        refusal = self.cli("reconcile", "--key", "pilot", "--cessation", proof, "--confirm",
                           fingerprint(proof), ok=False)
        self.assertEqual(refusal["code"], "architecture_already_settled")
        self.assertEqual(self.cli("read", "--key", "pilot")["subject"], result["subject"])
        self.assertEqual(self.cli("run", *args[:-1], "0"*64, ok=False)["code"], "operation_key_conflict")
        self.assertEqual(len(self.calls.read_text().splitlines()), 3)

        from unittest.mock import patch

        from code_sensei.architecture_repair import command
        from code_sensei.cli import parser

        invocation = parser().parse_args(
            ["--state-dir", str(self.state), "architecture-repair", "run", *map(str, args)],
        )
        for guard, code in (
            ("refuse_unintegrated_provider", "provider_contract_transport_unsupported"),
            ("refuse_opaque_outbound", "outbound_privacy_unsupported"),
        ):
            with (self.subTest(guard=guard),
                  patch(f"code_sensei.architecture_repair.{guard}",
                        side_effect=CodeSenseiError(code, "Fixture disallows new dispatch.")) as refusal,
                  patch("code_sensei.architecture_repair.run_staged_workflow") as runner):
                self.assertEqual(command(invocation), historical)
                changed = copy.copy(invocation)
                changed.approve = "0" * 64
                with self.assertRaises(CodeSenseiError) as conflict:
                    command(changed)
                self.assertEqual(conflict.exception.code, "operation_key_conflict")
                refusal.assert_not_called()

                fresh = copy.copy(invocation)
                fresh.key = "blocked-new-attempt"
                with self.assertRaises(CodeSenseiError) as blocked:
                    command(fresh)
                self.assertEqual(blocked.exception.code, code)
                refusal.assert_called_once_with()
                runner.assert_not_called()

    def test_requested_retry_capability_refuses_without_evidence_before_reservation(self):
        args = self.prepare()
        refusal = self.cli("run", *args, "--retry-mode", "full", ok=False)
        self.assertEqual(refusal["code"], "architecture_retry_evidence_required")
        self.assertFalse(self.calls.exists())
        with Store(self.state, _existing_only=True) as store:
            self.assertFalse(store.has_unexpected_settings(set()))

    def test_unknown_dispatch(self):
        args = self.prepare(manager=True)
        (self.calls.parent / "interrupt").touch()
        self.assertEqual(self.cli("run", *args, ok=False)["code"], "architecture_dispatch_held")
        held = self.cli("run", *args, ok=False)
        self.assertEqual(held["state"], "held_unknown")
        grant = json.loads((self.root / "plan.json").read_bytes())
        write(self.root / "plan.json", dict(grant, key="second"))
        retry = args[:-2]
        retry[retry.index("--key") + 1] = "second"
        approved = self.cli("preview", *retry)
        blocked = self.cli("run", *retry, "--approve", approved["approval_sha256"], ok=False)
        self.assertEqual(blocked["code"], "architecture_reconciliation_required")
        self.assertIn(held["pending"], blocked["message"])
        proof = self.cessation(held)
        self.assertEqual(self.cli("reconcile", "--key", "pilot", "--cessation", proof,
                                  "--confirm", fingerprint(proof))["state"], "ceased")
        self.assertEqual(self.calls.read_text().splitlines(), ["ImplementationPlanner"])

    def test_stale_head(self):
        args = self.prepare()
        git(self.repo, "checkout", "--detach", "-q", "HEAD^")
        self.cli("run", *args, ok=False)
        self.assertFalse(self.calls.exists())

    def test_manager_approved_and_missing_receipts(self):
        args = self.prepare(manager=True)
        manager = self.root / "manager.json"
        original = json.loads(manager.read_bytes())
        write(manager, dict(original, approval=None))
        self.cli("run", *args, ok=False)
        altered = copy.deepcopy(original)
        altered["proposal"]["paths"].append("check.py")
        altered["proposal_sha256"] = altered["approval"]["proposal_sha256"] = h(altered["proposal"])
        write(manager, altered)
        self.cli("preview", *args[:-2], ok=False)
        self.assertFalse(self.calls.exists())
        write(manager, original)
        result = self.cli("run", *args)
        self.assertEqual(result["state"], "candidate_frozen")
        baseline = args[args.index("--baseline"):args.index("--baseline") + 4]
        with Store(self.state, _existing_only=True) as store, store.guard(result["run_id"], "verify"):
            from code_sensei.architecture_repair import _verify_staged
            staged = json.loads(store.get_blob(result["staged_sha256"]))
            auth = json.loads(store.get_blob(result["preview_sha256"]))["authorization_subject"]
            run = result["run_id"]
            for route in auth["resolved_routes"]:
                budget = route["budget"]
                self.assertEqual(budget, staged["stage_routes"][route["stage"]]["budget"])
                self.assertEqual(budget["timeout_seconds"]["effective"], 120)
                self.assertEqual(budget["max_calls"]["effective"], 1)
                self.assertEqual(budget["max_retries"]["effective"], 0)
            different = copy.deepcopy(auth)
            different["resolved_routes"][0]["budget"]["timeout_seconds"]["effective"] += 1
            proposal = h(dict(run_id=run, proposal_digest=staged["proposal_digest"], subject=staged["subject"]))
            with self.assertRaises(CodeSenseiError) as mismatch:
                _verify_staged(store, run, different, staged, proposal)
            self.assertEqual(mismatch.exception.code, "architecture_lineage_mismatch")
            for changed in (dict(staged, stage_routes={}), dict(staged, proposal_digest="f"*64),
                            dict(staged, handoff=dict(staged["handoff"], subject={}))):
                proposal = h(dict(run_id=run, proposal_digest=changed["proposal_digest"], subject=changed["subject"]))
                with self.assertRaises(CodeSenseiError) as error:
                    _verify_staged(store, run, auth, changed, proposal)
                self.assertEqual(error.exception.code, "architecture_lineage_mismatch")
            busy = self.cli("observe", "--key", "pilot", *baseline, ok=False)
            self.assertEqual(busy["code"], "operation_in_progress")
        unbound = self.cli("observe", "--key", "pilot", *baseline, "--candidate-index",
                           self.root / "unbound.json", "--candidate-sha256", "1"*64, ok=False)
        self.assertEqual(unbound["code"], "architecture_reaudit_incomplete")
        half = self.cli("observe", "--key", "pilot", *baseline, "--candidate-sha256", "1"*64, ok=False)
        self.assertEqual(half["code"], "architecture_qa_incomplete")
        held = self.cli("observe", "--key", "pilot", *baseline, ok=False)
        self.assertEqual(self.cli("observe", "--key", "pilot", *baseline, ok=False), held)
        self.assertEqual(held["state"], "incomplete")
        self.assertEqual(held["review"]["status"], "missing")
        self.assertEqual(held["qa"]["after"]["status"], "missing")
        self.assertFalse(held["resolved"])
        replay = self.cli("read", "--key", "pilot", "--observation", held["observation_sha256"])
        self.assertEqual(replay["state"], "incomplete")
        self.assertTrue(replay["replayed"])
        self.assertEqual(len(self.calls.read_text().splitlines()), 3)

    def test_baseline_changes_between_planning_and_coding(self):
        args = self.prepare()
        (self.calls.parent / "stale").touch()
        self.cli("run", *args, ok=False)
        self.assertEqual(self.calls.read_text().splitlines(), ["ImplementationPlanner"])
        self.assertEqual(self.cli("read", "--key", "pilot")["state"], "held_unknown")

    def test_failed_check_consumes_attempt_without_freeze(self):
        args = self.prepare()
        (self.calls.parent / "bad-check").touch()
        result = self.cli("run", *args, ok=False)
        self.assertEqual(result["state"], "held")
        self.assertEqual(self.cli("read", "--key", "pilot")["state"], "held")
        self.assertNotIn("portable", result)
        self.assertIsNone(result["publication"])
        with Store(self.state, _existing_only=True) as store:
            self.assertIsNone(store.setting(result["pending"]))
        self.assertEqual(self.cli("run", *args, ok=False)["new_model_calls"], 0)
        self.assertEqual(self.calls.read_text().splitlines(), ["ImplementationPlanner", "Coder", "SelfReviewer"])

    def test_multiple_coder_changes_refused_before_worktree(self):
        from code_sensei.story_routing import read_story_routing
        args = self.prepare()
        (self.calls.parent / "multiple").touch()
        self.assertEqual(self.cli("run", *args, ok=False)["code"], "architecture_dispatch_held")
        held = self.cli("read", "--key", "pilot")
        with Store(self.state, _existing_only=True) as store:
            routed = read_story_routing(store, run_id=held["run_id"])
            self.assertEqual(routed["hold"]["reason"], "stage_scope_violation")
        self.assertEqual(self.calls.read_text().splitlines(), ["ImplementationPlanner", "Coder"])
        self.assertFalse(list(self.state.glob("candidate-*")))
        self.assertFalse(git(self.repo, "status", "--porcelain"))

    def test_delete_is_refused_before_candidate(self):
        args = self.prepare()
        (self.calls.parent / "delete").touch()
        self.cli("run", *args, ok=False)
        self.assertEqual(self.calls.read_text().splitlines(), ["ImplementationPlanner", "Coder"])
        self.assertFalse(list(self.state.glob("candidate-*")))
        self.assertTrue((self.repo / SCOPE).is_file())

    def test_review_binds_finding_identity(self):
        from unittest.mock import patch
        from code_sensei.architecture_observation import _review
        self.prepare()
        request = json.loads((self.root / "request.json").read_bytes())
        original = json.loads((self.root / "report.json").read_bytes())
        view = self.cli("preview", *self.inputs(request, original))
        pin, = request["snapshot"]
        subject = dict(repo="app", candidate_commit=pin["commit"], candidate_tree=pin["tree"])
        result = dict(review=dict(after=request["snapshot"]), portable=dict(repository=str(self.repo)), subject=subject)
        for line in (3, 2, None):
            report = report_for(self.root, request, drift=line is not None)
            if line:
                report["coverage"][0]["evidence"][0].update(line=line, end_line=line)
                report["findings"][0]["finding_id"] = h(["pilot", "app", "core", SCOPE, [["app", SCOPE, line]]])
            report.pop("report_digest")
            report["report_digest"] = h(report)
            args = SimpleNamespace(request=self.root / "request.json",
                                   report=write(self.root / "reaudit.json", report),
                                   approved_baseline=request["baseline_digest"], report_digest=report["report_digest"])
            with patch("code_sensei.architecture_observation._replay", return_value=(h("review"), {})) as replay:
                for field in ("candidate_commit", "candidate_tree", "repo"):
                    wrong = dict(result, subject=dict(subject, **{field: "0"*40}))
                    with self.assertRaises(CodeSenseiError) as error:
                        _review({}, args, view, wrong, self.root, original)
                    self.assertEqual(error.exception.code, "architecture_reaudit_mismatch")
                mutations = [
                    ("architecture_report_mismatch", lambda r: r.update(request_digest="0"*64)),
                    ("architecture_blob_mismatch", lambda r: r["coverage"][0]["evidence"][0].update(blob="0"*40)),
                    ("architecture_line_mismatch", lambda r: r["coverage"][0]["evidence"][0].update(end_line=9999)),
                ]
                if line:
                    mutations.append(("architecture_invalid", lambda r: r["findings"][0].update(expected="other")))
                for code, mutate in mutations:
                    changed = copy.deepcopy(report)
                    mutate(changed)
                    changed.pop("report_digest")
                    changed["report_digest"] = h(changed)
                    write(args.report, changed)
                    with self.assertRaises(CodeSenseiError) as error:
                        _review({}, SimpleNamespace(**dict(vars(args), report_digest=changed["report_digest"])),
                                view, result, self.root, original)
                    self.assertEqual(error.exception.code, code)
                write(args.report, report)
                replay.assert_not_called()
                observed = _review({}, args, view, result, self.root, original)
            self.assertEqual(replay.call_count, 2)
            self.assertEqual(observed["status"], "failed" if line else "passed")
            self.assertEqual(observed["blocking_finding_ids"], [f["finding_id"] for f in report["findings"]])

    def test_bad_authority_and_changed_inputs(self):
        args = self.prepare()
        plan_file = self.root / "plan.json"
        original = json.loads(plan_file.read_bytes())
        for edit in (lambda p: p.update(effect="publish"),
                     lambda p: p["scope"][0].update(operation="rename"),
                     lambda p: p["scope"][0].update(path="core/./service.py"),
                     lambda p: p["scope"][0].update(blob="0"*40),
                     lambda p: p["checks"][0].update(path=SCOPE, sha256=fingerprint(self.repo / SCOPE)),
                     lambda p: p["route"].update(qualified=False),
                     lambda p: p["route"].update(data_policy_tags=[], measured_cost_units=0),
                     lambda p: p["route"].update(model="different"),
                     lambda p: p["route"].update(profile_id="other"),
                     lambda p: p["route"].update(capabilities=["plan", "edit"]),
                     lambda p: p.update(expires_at="2001-01-01T00:00:00Z"),
                     lambda p: p["qa"].update(frozen_sha256="0"*64)):
            value = copy.deepcopy(original)
            edit(value)
            write(plan_file, value)
            self.cli("run", *args, ok=False)
        write(plan_file, original)
        (self.repo / "check.py").write_text("pass\n")
        self.cli("run", *args, ok=False)
        self.assertFalse(self.calls.exists())

    def test_oversize_inventory_is_not_truncated(self):
        golden(self.root)
        req, rep = self.fixture("drift")
        folder = self.repo / "data"
        folder.mkdir()
        for i in range(4094):
            (folder / str(i)).touch()
        git(self.repo, "add", "data")
        git(self.repo, "commit", "-qm", "over bound")
        req["snapshot"][0].update(commit=git(self.repo, "rev-parse", "HEAD"),
                                  tree=git(self.repo, "rev-parse", "HEAD^{tree}"))
        rep["snapshot"] = req["snapshot"]
        rep["request_digest"] = h(req)
        rep.pop("report_digest")
        rep["report_digest"] = h(rep)
        error = self.cli("preview", *self.inputs(req, rep), ok=False)
        self.assertEqual(error["code"], "candidate_inventory_unsupported")
        self.assertFalse(self.state.exists() or self.calls.exists())

    def cessation(self, prior):
        proof = {k: prior[k] for k in ("run_id", "attempt_id", "approval_sha256")}
        proof.update(schema="sensei.code.architecture-cessation/1.0", authority_ref="fixture-owner",
                     evidence_ref="fixture-process-exited", resolution="confirmed_ceased_failed")
        return write(self.root / "proof.json", proof)

    def test_reconcile_closes_without_resubmission(self):
        args = self.prepare()
        (self.calls.parent / "interrupt").touch()
        self.cli("run", *args, ok=False)
        prior = self.cli("read", "--key", "pilot")
        path = self.cessation(prior)
        flags = ["--key", "pilot", "--cessation", path, "--confirm"]
        self.cli("reconcile", *flags, "0"*64, ok=False)
        settled = self.cli("reconcile", *flags, fingerprint(path))
        self.assertEqual(settled["state"], "ceased")
        from code_sensei.architecture_repair import _finish, _load, _name
        with Store(self.state, _existing_only=True) as store:
            name = _name("pilot")
            claim = _load(store, name)
            self.assertTrue(_finish(store, name, claim, settled)["replayed"])
            store.set_setting(claim["pending"], {"sha256": h(claim)})
            self.assertEqual(_finish(store, name, claim, dict(settled, state="held"))["state"], "ceased")
            self.assertIsNone(store.setting(claim["pending"]))
            with self.assertRaises(CodeSenseiError) as error:
                _finish(store, name, dict(claim, run_id="other"), settled)
            self.assertEqual(error.exception.code, "architecture_claim_conflict")
            other = {"sha256": h("other owner")}
            store.set_setting(claim["pending"], other)
            self.assertTrue(_finish(store, name, claim, settled)["replayed"])
            self.assertEqual(store.setting(claim["pending"]), other)
        self.assertTrue(self.cli("reconcile", *flags, fingerprint(path))["replayed"])
        self.assertEqual(self.cli("run", *args)["state"], "ceased")
        self.assertEqual(self.calls.read_text().splitlines(), ["ImplementationPlanner"])


class IndependentObservations(unittest.TestCase):
    def test_observation_reuses_verified_blobs_before_publication(self):
        from code_sensei.architecture_repair import _blob, _load, _save
        with tempfile.TemporaryDirectory() as tmp, Store(Path(tmp).resolve() / "state") as store:
            value = {"fixture": "observed"}
            identity = _blob(store, value)
            self.assertIsNone(_load(store, "pending-observation"))
            self.assertEqual(_blob(store, value), identity)
            _save(store, "pending-observation", value)
            _save(store, "pending-observation", value)
            self.assertEqual(_load(store, "pending-observation"), value)
            with self.assertRaises(CodeSenseiError) as error:
                _save(store, "pending-observation", {"fixture": "different"})
            self.assertEqual(error.exception.code, "architecture_observation_conflict")

    def test_reaudit_rejects_moved_drift(self):
        from code_sensei.architecture_observation import _remaining_drift
        target = dict(repo_id="app", rule_id="core", scope=SCOPE, finding_id="a", disposition="confirmed_drift")
        prior = dict(target, scope="other.py", finding_id="b")
        original = [target, prior]
        self.assertEqual(_remaining_drift(target, original, [prior]), [])
        with self.assertRaises(CodeSenseiError):
            _remaining_drift(dict(target, scope="different"), original, [])
        exempt = dict(prior, disposition="approved_exception")
        self.assertEqual(_remaining_drift(target, [target, exempt], [prior]), ["b"])
        self.assertEqual(_remaining_drift(target, original, [dict(target, disposition="approved_exception")]), [])
        for item in (dict(prior, expected="different"), dict(prior, evidence=[]),
                     target, dict(target, finding_id="c"), dict(target, scope="moved.py", finding_id="d"),
                     dict(target, rule_id="other", scope="independent.py", finding_id="e")):
            self.assertEqual(_remaining_drift(target, original, [item]), [item["finding_id"]])

        retry = dict(prior, rule_id="other-retry", obligation="budget", proven_bound=9,
                     comparison={"status": "introduced", "previous_bound": 3})
        same = dict(retry, comparison={"status": "unchanged", "previous_bound": 9})
        self.assertEqual(_remaining_drift(target, [target, retry], [same]), [])
        for changed in (dict(same, proven_bound=27), dict(same, obligation="owner"),
                        dict(same, evidence=[]), dict(same, ordered_factors=[])):
            self.assertEqual(_remaining_drift(target, [target, retry], [changed]), ["b"])
        self.assertEqual(_remaining_drift(retry, [retry], [same]), ["b"])

    def test_guarded_stages_reject_reuse_before_work(self):
        from code_sensei.staged_runner import run_staged_workflow
        from uuid import uuid4
        calls = []
        for guard in (dict(exact_modify_path=SCOPE), dict(before_dispatch=lambda: calls.append("checked")),
                      dict(exact_modify_path=SCOPE, before_dispatch=lambda: calls.append("exact"))):
            with self.assertRaises(CodeSenseiError) as error:
                run_staged_workflow(None, repository="unused", base_commit="0"*40, config={}, task={},
                                    run_id=str(uuid4()), operation_key="pilot", base_run_id=str(uuid4()),
                                    stage_executor=self.fail, **guard)
            self.assertEqual(error.exception.code, "stage_reuse_unavailable")
        self.assertEqual(calls, [])

    def test_dispatch_uses_authorized_executable(self):
        from unittest.mock import patch
        from code_sensei import staged_runner as runner
        with tempfile.TemporaryDirectory() as tmp:
            binary = Path(tmp) / "provider"
            binary.write_bytes(b"approved")
            pin = (str(binary), fingerprint(binary))
            for dispatch in (runner._dispatch_codex, runner._dispatch_claude_code):
                for changed in (False, True):
                    binary.write_bytes(b"other" if changed else b"approved")
                    def execute(cmd, **kwargs):
                        self.assertEqual(cmd[0], str(binary))
                        binary.write_bytes(b"changed")
                    with patch.object(runner.shutil, "which", side_effect=AssertionError),                          patch.object(runner, "run_bounded", side_effect=execute) as spawn,                          self.assertRaises(CodeSenseiError) as error:
                        dispatch(stage="Coder", model="fixture", envelope={}, timeout_seconds=1, executable_pin=pin)
                    self.assertEqual(spawn.call_count, 0 if changed else 1)
                    self.assertEqual(error.exception.effect_outcome, "not_sent" if changed else "unknown")

    def test_exact_modification_contract(self):
        from code_sensei.staged_runner import _require_exact_modification
        path = "core/caf\u00e9.py"
        entry = dict(path=path, content="pass")
        _require_exact_modification([entry], path)
        for changes in ([], [entry, entry], [dict(entry, mode="100755")], [dict(entry, content=None)],
                        [dict(entry, path=path.upper())], [dict(entry, path="core/cafe\u0301.py")]):
            with self.assertRaises(CodeSenseiError) as error:
                _require_exact_modification(changes, path)
            self.assertEqual(error.exception.code, "stage_scope_violation")

    def test_candidate_check_set_and_bytes(self):
        from code_sensei.architecture_repair import _verify_developer_checks
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = root / "check.py"
            path.write_text("pass\n")
            spec = dict(check_id="ready", path=path.name, sha256=fingerprint(path))
            auth = dict(plan=dict(checks=[spec]), python=sys.executable)
            pin = dict(commit="1"*40, tree="2"*40)
            row = dict(**pin, check_id="ready", status="passed", exit_code=0, phase="candidate",
                       observed_by="code-sensei-runner", command=f"{sys.executable} -B check.py")
            _verify_developer_checks(root, pin, auth, [row])
            subset = dict(auth, plan=dict(checks=[spec, dict(spec, check_id="second")]))
            with self.assertRaises(CodeSenseiError) as error:
                _verify_developer_checks(root, pin, subset, [row])
            self.assertEqual(error.exception.code, "architecture_check_mismatch")
            for checks in ([], [row, row], [dict(row, check_id="other")], [dict(row, command="other")],
                           [dict(row, status="failed")], [dict(row, commit="3"*40)], [dict(row, tree="4"*40)]):
                with self.assertRaises(CodeSenseiError):
                    _verify_developer_checks(root, pin, auth, checks)
            path.write_text("raise SystemExit(1)\n")
            with self.assertRaises(CodeSenseiError):
                _verify_developer_checks(root, pin, auth, [row])

    def test_resolved_route_identity(self):
        from code_sensei.architecture_repair import _verify_routes
        from code_sensei.staged_workflow import resolve_stage_route, STAGE_CONFIG_SCHEMA
        route = dict(provider="codex", model="fixture", route_id="pilot", profile_id="pilot",
                     harness="codex", route_mode="live_provider", qualified=True, health="healthy",
                     capabilities=["plan", "edit", "review"])
        config = dict(schema=STAGE_CONFIG_SCHEMA, default_route=route)
        stages = [("ImplementationPlanner", "plan"), ("Coder", "edit"), ("SelfReviewer", "review")]
        outputs = [resolve_stage_route(config, stage, required_capabilities=[cap]) for stage, cap in stages]
        admission = _verify_routes(route, stages, outputs)
        self.assertEqual(admission, dict(route, capabilities=["edit", "plan", "review"]))
        from code_sensei.architecture_repair import _admit
        for field, value in (("model", "other"), ("capabilities", ["edit"])):
            changed = copy.deepcopy(outputs)
            changed[1][field] = value
            view = dict(authorization_subject=dict(plan=dict(route=route), resolved_routes=changed),
                        request={}, finding={})
            with self.assertRaises(CodeSenseiError) as error:
                _admit(None, view, "unused")
            self.assertEqual(error.exception.code, "no_qualified_route")
        for field in ("harness", "profile_id"):
            dropped = copy.deepcopy(outputs)
            del dropped[1]["requested_route"][field]
            with self.assertRaises(CodeSenseiError) as error:
                _verify_routes(route, stages, dropped)
            self.assertEqual(error.exception.code, "no_qualified_route")
        resolved, stages = outputs[1], [stages[1]]
        for changed in ([], [dict(resolved, model="other")], [dict(resolved, fallback_used=True)],
                        [dict(resolved, requested_route=dict(resolved["requested_route"], profile_id="other"))]):
            with self.assertRaises(CodeSenseiError):
                _verify_routes(route, stages, changed)

    def test_missing_grant(self):
        from code_sensei.architecture_repair import _input_digest
        with self.assertRaises(CodeSenseiError) as error:
            _input_digest(SimpleNamespace())
        self.assertEqual(error.exception.code, "architecture_unapproved")

    def test_distinct_artifacts_and_receipts(self):
        from code_sensei.architecture_observation import _qa_transition
        contract = dict(obligation_id="obligation", frozen_sha256=FROZEN, check_ids=["ready"])
        before = dict(phase="before", status="failed", expectations=h("ready"), verifier_sha256=h("qa"), contract=contract,
                      evidence=dict(oracle_sha256=h("oracle"), receipt_sha256=h("old"), artifact_sha256=h("a")))
        after = dict(before, phase="after", status="passed", evidence=dict(before["evidence"], receipt_sha256=h("new"),
                                                           artifact_sha256=h("b")))
        self.assertEqual(_qa_transition(before, after), "passed")
        for wrong in (dict(before, phase="after"), dict(before, phase=None)):
            with self.assertRaises(CodeSenseiError):
                _qa_transition(wrong, after)
        for status in ("unsupported", "manual", "incomplete", "missing"):
            self.assertEqual(_qa_transition(dict(status=status), after), "incomplete")
        self.assertEqual(_qa_transition(before, dict(after, status="failed")), "failed")
        with self.assertRaises(CodeSenseiError) as error:
            _qa_transition(dict(before, status="passed"), after)
        self.assertEqual(error.exception.code, "architecture_qa_original_not_failed")
        for altered in (dict(contract, frozen_sha256=h("other")), dict(contract, obligation_id="another"),
                        dict(contract, check_ids=["different"])):
            with self.assertRaises(CodeSenseiError) as error:
                _qa_transition(before, dict(after, contract=altered))
            self.assertEqual(error.exception.code, "architecture_qa_mismatch")
        for key in ("receipt_sha256", "artifact_sha256"):
            repeated = copy.deepcopy(after)
            repeated["evidence"][key] = before["evidence"][key]
            with self.assertRaises(CodeSenseiError) as error:
                _qa_transition(before, repeated)
            self.assertEqual(error.exception.code, "architecture_build_mismatch")

    def test_original_build_context(self):
        from code_sensei.architecture_observation import _build_receipt
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            pin = dict(repo_id="app", commit="1"*40, tree="2"*40)
            binding = dict(before=[pin], finding=dict(repo_id="app"))
            evidence = dict(artifact_sha256=h("wheel"))
            def check(index):
                return _build_receipt(root / "index.json", index, binding, "before", evidence)
            with self.assertRaises(CodeSenseiError) as error:
                check({})
            self.assertEqual(error.exception.code, "architecture_qa_incomplete")
            receipt = dict(base_commit=pin["commit"], commit=pin["commit"], tree=pin["tree"],
                           repository="app", diff_sha256=sha(b""), output_sha256=h("wheel"))
            for value in (None, dict(receipt, diff_sha256=h("nonempty")), receipt):
                path = write(root / "context.json", dict(subject=dict(builds=dict(app=dict(receipt=value)))))
                index = dict(context_sha256=fingerprint(path))
                if value == receipt:
                    self.assertEqual(check(index), receipt)
                else:
                    with self.assertRaises(CodeSenseiError):
                        check(index)

    def test_evidence_identity_and_mandatory_checks(self):
        from code_sensei.architecture_observation import _qa_row

        request = json.loads((FIX / "drift.request.json").read_bytes())
        finding = json.loads((FIX / "drift.report.json").read_bytes())["findings"][0]
        binding = dict(project_id=request["project_id"], baseline_digest=request["baseline_digest"],
                       baseline_revision="r1", before=request["snapshot"], finding=finding,
                       contract=dict(obligation_id="o", frozen_sha256=FROZEN, check_ids=["a"]))
        evidence = {k + "_sha256": h(k) for k in ("oracle", "plan", "receipt", "artifact", "export")}
        evidence.update(gate=dict(verdict="failed", source_qualified=True, lineage_status="verified",
                                  cleanup_status="clean"),
                        checks=[dict(check_id="a", required=True, reason="expected_mismatch", status="failed",
                                     observed={"ready": False}, expected={"ready": True})])
        row = dict(obligation_id="o", repo_id="app", rule_id="core", status="failed", reason="expected_mismatch",
                   finding_ids=[finding["finding_id"]], evidence=evidence)
        index = dict(schema="sensei.qa.architecture-evidence/1.0", project_id=request["project_id"],
                     baseline_digest=request["baseline_digest"], baseline_revision="r1", stage="pre_merge",
                     snapshot=request["snapshot"], frozen_sha256=FROZEN, rules=[row])
        self.assertEqual(_qa_row(index, binding, "before")["status"], "failed")
        for mutation in (lambda i: i["snapshot"][0].update(tree="0"*40),
                         lambda i: i["snapshot"][0].update(repo_id="another"),
                         lambda i: i.update(baseline_digest="0"*64),
                         lambda i: i.update(frozen_sha256="0"*64),
                         lambda i: i["rules"][0].update(rule_id="other"),
                         lambda i: i["rules"][0].update(obligation_id="different"),
                         lambda i: i["rules"][0].update(finding_ids=[]),
                         lambda i: i["rules"][0]["evidence"].update(gate=None),
                         lambda i: i["rules"][0]["evidence"].update(checks=[]),
                         lambda i: i["rules"][0]["evidence"]["checks"][0].update(observed=None),
                         lambda i: i["rules"][0]["evidence"]["checks"][0].update(expected={"ready": False}),
                         lambda i: i["rules"][0]["evidence"]["checks"][0].update(required=False),
                         lambda i: i["rules"][0]["evidence"]["checks"][0].update(check_id="b")):
            swapped = copy.deepcopy(index)
            mutation(swapped)
            with self.assertRaises(CodeSenseiError):
                _qa_row(swapped, binding, "before")

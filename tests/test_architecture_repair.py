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

from code_sensei.architecture_evidence import h, sha
from code_sensei.architecture_repair import fingerprint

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
    value = dict(summary="Use adapter", changes=[dict(path=path, content=content)], claimed_steps=["replace"],
                 claimed_outcomes=["ac-1"], claimed_effects=["modify"], claimed_checks=[], unresolved_work=[])
else:
    assert stage == "SelfReviewer"
    value = dict(summary="Review complete", clean=True, findings=[])
Path(sys.argv[sys.argv.index("--output-last-message")+1]).write_text(json.dumps(value))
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
                if ok:
                    manager = write(self.root / "manager.json", wrapper(self.root, req, rep))
                    self.assertEqual(view, self.cli("preview", *args, "--manager", manager))
                    self.assertFalse(view["delivery_authorized"])
                self.assertEqual(index, fingerprint(self.repo / ".git/index"))
                self.assertEqual(git(self.repo, "status", "--porcelain"), "")
        self.assertFalse(self.state.exists() or self.calls.exists())

    def test_corruption(self):
        golden(self.root)
        req, rep = self.fixture("boundary")
        for mutation in (lambda x: x["findings"].append(x["findings"][0]),
                         lambda x: x["coverage"].pop(),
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
        self.cli("run", *args[:-1], "0"*64, ok=False)
        self.assertFalse(self.calls.exists())
        result = self.cli("run", *args)
        self.assertEqual(result["state"], "candidate_frozen")
        self.assertFalse(result["independently_accepted"])
        self.assertEqual(self.calls.read_text().splitlines(), ["ImplementationPlanner", "Coder", "SelfReviewer"])
        self.assertEqual(git(self.repo, "status", "--porcelain"), "")
        self.assertEqual(git(self.repo, "rev-parse", "HEAD"), result["subject"]["base_commit"])
        candidate = Path(result["portable"]["repository"])
        self.assertEqual(git(candidate, "diff", "--name-only", "HEAD^", "HEAD"), SCOPE)
        self.assertEqual(self.cli("run", *args)["new_model_calls"], 0)
        self.assertEqual(self.cli("read", "--key", "pilot")["qa"], result["qa"])
        self.assertEqual(self.cli("run", *args[:-1], "0"*64, ok=False)["code"], "operation_key_conflict")
        self.assertEqual(len(self.calls.read_text().splitlines()), 3)

    def test_unknown_dispatch(self):
        args = self.prepare(manager=True)
        (self.calls.parent / "interrupt").touch()
        self.assertEqual(self.cli("run", *args, ok=False)["code"], "architecture_dispatch_held")
        self.assertEqual(self.cli("run", *args, ok=False)["state"], "held_unknown")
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
        held = self.cli("observe", "--key", "pilot", *baseline, ok=False)
        self.assertEqual(held["state"], "incomplete")
        self.assertEqual(held["review"]["status"], "missing")
        self.assertEqual(held["qa"]["after"]["status"], "missing")
        self.assertFalse(held["resolved"])
        replay = self.cli("read", "--key", "pilot", "--observation", held["observation_sha256"], ok=False)
        self.assertTrue(replay["replayed"])
        self.assertEqual(len(self.calls.read_text().splitlines()), 3)

    def test_baseline_changes_between_planning_and_coding(self):
        args = self.prepare()
        (self.calls.parent / "stale").touch()
        self.cli("run", *args, ok=False)
        self.assertEqual(self.calls.read_text().splitlines(), ["ImplementationPlanner"])
        self.assertEqual(self.cli("read", "--key", "pilot", ok=False)["state"], "held_unknown")

    def test_delete_is_refused_before_candidate(self):
        args = self.prepare()
        (self.calls.parent / "delete").touch()
        self.cli("run", *args, ok=False)
        self.assertEqual(self.calls.read_text().splitlines(), ["ImplementationPlanner", "Coder"])
        self.assertFalse(list(self.state.glob("candidate-*")))
        self.assertTrue((self.repo / SCOPE).is_file())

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

    def test_reconcile_closes_without_resubmission(self):
        args = self.prepare()
        (self.calls.parent / "interrupt").touch()
        self.cli("run", *args, ok=False)
        prior = self.cli("read", "--key", "pilot", ok=False)
        proof = {k: prior[k] for k in ("run_id", "attempt_id", "approval_sha256")}
        proof.update(schema="sensei.code.architecture-cessation/1.0", authority_ref="fixture-owner",
                     evidence_ref="fixture-process-exited", resolution="confirmed_ceased_failed")
        path = write(self.root / "proof.json", proof)
        flags = ["--key", "pilot", "--cessation", path, "--confirm"]
        self.cli("reconcile", *flags, "0"*64, ok=False)
        self.assertEqual(self.cli("reconcile", *flags, fingerprint(path))["state"], "ceased")
        self.assertTrue(self.cli("reconcile", *flags, fingerprint(path))["replayed"])
        self.assertEqual(self.cli("run", *args)["state"], "ceased")
        self.assertEqual(self.calls.read_text().splitlines(), ["ImplementationPlanner"])


class IndependentObservations(unittest.TestCase):
    def test_evidence_identity_and_mandatory_checks(self):
        from code_sensei.architecture_observation import _qa_row
        from code_sensei.errors import CodeSenseiError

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
                         lambda i: i["rules"][0]["evidence"].update(checks=[]),
                         lambda i: i["rules"][0]["evidence"]["checks"][0].update(observed=None),
                         lambda i: i["rules"][0]["evidence"]["checks"][0].update(expected={"ready": False}),
                         lambda i: i["rules"][0]["evidence"]["checks"][0].update(required=False),
                         lambda i: i["rules"][0]["evidence"]["checks"][0].update(check_id="b")):
            swapped = copy.deepcopy(index)
            mutation(swapped)
            with self.assertRaises(CodeSenseiError):
                _qa_row(swapped, binding, "before")

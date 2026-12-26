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
        (root / "baseline.json").write_text("{}")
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

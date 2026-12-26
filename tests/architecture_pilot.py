"""Installed architecture pilot, with a private coding protocol double.

Run via the installed Code Python. Requires trusted Review and QA installations
and a separate build Python with setuptools, wheel and build already installed.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile

from test_architecture_repair import FIX, FROZEN, SCOPE, fingerprint, git, h, plan, provider, sha, write


def invoke(*args, env=None, cwd=None):
    result = subprocess.run(args, capture_output=True, env=env, cwd=cwd, timeout=180)
    if result.returncode:
        raise RuntimeError((args[0], result.returncode, result.stdout[-1500:], result.stderr[-700:]))
    return result.stdout


def build(python, directory, repo, base):
    directory.mkdir()
    commit = git(repo, "rev-parse", "HEAD")
    pin = dict(repo_id="app", commit=commit, tree=git(repo, "rev-parse", "HEAD^{tree}"))
    with tempfile.TemporaryDirectory() as temp:
        archive = directory / "source.tar"
        archive.write_bytes(invoke("git", "-C", repo, "archive", "HEAD"))
        with tarfile.open(archive) as stream:
            stream.extractall(temp, filter="data")
        invoke(python, "-m", "build", "--wheel", "--no-isolation", "--outdir", directory, cwd=temp)
    wheel, = directory.glob("*.whl")
    lock = directory / "requirements.txt"
    output = fingerprint(wheel)
    lock.write_text("layer-pilot==1.0.0 --hash=sha256:" + output + "\n")
    diff = invoke("git", "-C", repo, "diff", "--no-ext-diff", "--no-textconv", "--binary", base, commit, "--")
    receipt = dict(schema="sensei.code.build-receipt/1.0", repository="app", base_commit=base,
                   commit=commit, tree=pin["tree"], diff_sha256=sha(diff), output_sha256=output,
                   recipe_sha256=h(["git archive HEAD", "python -m build --wheel --no-isolation"]),
                   materials_sha256=h(pin), builder_id="local", builder_profile="offline-wheel",
                   producer="operator", stage="pre_merge", operation_id="pilot-" + commit,
                   output_kind="wheel", platform="py3-none-any", digest_scope="wheel_archive",
                   digest_algorithm="sha256")
    subject = dict(schema="sensei.qa.architecture-subject/1.0", stage="pre_merge",
                   snapshot=[pin], repositories={"app": str(repo)},
                   builds={"app": dict(wheel=str(wheel), lock=str(lock), receipt=receipt)})
    return write(directory / "subject.json", subject)


def main():
    parser = argparse.ArgumentParser()
    for field in ("root", "review", "qa", "build-python", "frozen", "code"):
        parser.add_argument("--" + field, type=Path, required=True)
    parser.add_argument("--manager", type=Path)
    args = parser.parse_args()
    root = args.root.resolve()
    assert fingerprint(args.frozen) == FROZEN
    approved = invoke(sys.executable, "-B", FIX / "pilot.py", root).decode().strip()
    assert approved == "f7f17be4ce44ca7dea0c816617d29a370ee2ef63e2c6a033a92c6c21ec85b6cf"
    repo = root / "app"
    base = git(repo, "rev-parse", "HEAD")
    assert base == "641a15a3c95c809713a954b0a6273c2a937c92f2"
    request, report = root / "request.json", root / "report.json"
    provider(root)
    env = dict(os.environ, PATH=str(root) + os.pathsep + os.defpath)
    assert shutil.which("codex", path=env["PATH"]) == str(root / "codex")

    def code(action, *flags):
        value = json.loads(invoke(args.code, "--state-dir", root / "state", "architecture-repair",
                                  action, "--key", "pilot", *flags, "--json", env=env))
        return value["data"]

    def audit(source, rq, rep):
        raw = invoke(args.review, "architecture-audit", "--request", rq, "--approved-baseline", approved,
                     "--repo", f"app={source}", "--format", "json")
        rep.write_bytes(raw)
        return json.loads(raw)

    def qa(phase, source, rq, rep):
        subject = build(args.build_python, root / ("build-" + phase), source, base)
        directory = root / ("qa-" + phase)
        command = [args.qa, "architecture", "run", "--out", directory]
        for key, path in (("frozen", args.frozen), ("subject", subject), ("request", rq), ("report", rep)):
            command.extend(["--" + key, path, "--" + key + "-sha256", fingerprint(path)])
        print(phase, invoke(*command).decode(), flush=True)
        return directory / "index.json"

    manager = []
    if args.manager:
        for path in (request, report):
            shutil.copyfile(args.manager / path.name, path)
        manager = ["--manager", args.manager / "approved.json"]
        initial = json.loads(report.read_bytes())
        verified = invoke(args.review, "architecture-audit", "--request", request, "--approved-baseline", approved,
                          "--repo", f"app={repo}", "--verify", report, "--report-digest", initial["report_digest"])
        assert json.loads(verified) == initial
    else:
        initial = audit(repo, request, report)
    baseline_value = json.loads((root / "baseline.json").read_bytes())
    assert h(baseline_value) == approved == initial["baseline_digest"]
    assert json.loads(request.read_bytes())["baseline"] == baseline_value
    finding, = initial["findings"]
    assert finding["scope"] == SCOPE and finding["disposition"] == "confirmed_drift"
    baseline = ["--baseline", root / "baseline.json", "--approved-baseline", approved]
    flags = [*baseline, "--repo", f"app={repo}", "--request", request, "--report", report,
             "--report-digest", initial["report_digest"], "--finding", finding["finding_id"]]
    index = fingerprint(repo / ".git/index")
    view = code("preview", *flags)
    if manager:
        assert view == code("preview", *flags, *manager)
    flags += [*manager, "--plan", write(root / "plan.json", plan(root, view))]
    proposed = code("preview", *flags)
    assert not (root / "state").exists() and not (root / "calls").exists()
    assert fingerprint(repo / ".git/index") == index
    before = qa("before", repo, request, report)
    assert json.loads(before.read_bytes())["rules"][0]["reason"] == "expected_mismatch"
    grant = proposed["approval_sha256"]
    write(root / "preview.json", proposed)
    result = code("run", *flags, "--approve", grant)
    write(root / "candidate.json", result)
    assert result["state"] == "candidate_frozen" and result["publication"] is None
    assert code("run", *flags, "--approve", grant)["new_model_calls"] == 0
    assert (root / "calls").read_text().splitlines() == ["ImplementationPlanner", "Coder", "SelfReviewer"]
    assert git(repo, "rev-parse", "HEAD") == base and not git(repo, "status", "--porcelain")
    candidate = Path(result["portable"]["repository"])
    assert git(candidate, "diff", "--name-only", base, "HEAD") == SCOPE
    print(result["subject"], flush=True)
    fresh = dict(json.loads(request.read_bytes()), snapshot=result["review"]["after"], mode="full")
    from datetime import datetime, timezone
    fresh["evaluated_at"] = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    rq = write(root / "candidate.request.json", fresh)
    rep = root / "candidate.report.json"
    audited = audit(candidate, rq, rep)
    after = qa("after", candidate, rq, rep)
    observed = code("observe", *baseline, "--review-bin", args.review, "--request", rq, "--report", rep,
                    "--report-digest", audited["report_digest"], "--qa-bin", args.qa,
                    "--original-index", before, "--original-sha256", fingerprint(before),
                    "--candidate-index", after, "--candidate-sha256", fingerprint(after))
    write(root / "observed.json", observed)
    assert observed["state"] == "observed" and not observed["resolved"]
    assert code("read", "--observation", observed["observation_sha256"])["replayed"]
    print(observed["observation_sha256"], "independent evidence observed, no closure")


if __name__ == "__main__":
    main()

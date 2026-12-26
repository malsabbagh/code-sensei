"""Build the disposable architecture pilot source. No provider or network."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys


def h(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def build(root):
    root.mkdir()
    repo = root / "app"
    repo.mkdir()
    env = {"PATH": os.environ["PATH"], "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull}
    for who in ("AUTHOR", "COMMITTER"):
        env.update({f"GIT_{who}_NAME": "Pilot", f"GIT_{who}_EMAIL": "pilot@example.invalid",
                    f"GIT_{who}_DATE": "2025-01-01T00:00:00Z"})

    def git(*args):
        return subprocess.check_output(["git", "-C", repo, *args], env=env).decode().strip()

    git("init", "-q", "-b", "main", "--object-format=sha1")
    policy = b"# Core boundary\nUse the local adapter. Core must never import sdk.\n"
    (repo / "policy.md").write_bytes(policy)
    git("add", ".")
    git("commit", "-qm", "Approve core boundary")
    policy_commit = git("rev-parse", "HEAD")
    (repo / "pyproject.toml").write_text(
        '[build-system]\nrequires=["setuptools>=77"]\nbuild-backend="setuptools.build_meta"\n'
        '[project]\nname="layer-pilot"\nversion="1.0.0"\n'
        '[project.scripts]\nlayer-pilot="core.service:main"\n'
        '[tool.setuptools]\npackages=["core"]\n')
    (repo / "core").mkdir()
    (repo / "core/__init__.py").touch()
    (repo / "core/adapter.py").write_text("ready = True\n")
    (repo / "core/service.py").write_text(
        "import json\ntry:\n    import sdk\n    ready = sdk.ready\n"
        "except ImportError:\n    ready = False\n\ndef main():\n    print(json.dumps({'ready': ready}))\n")
    (repo / "check.py").write_text(
        "from core.service import ready\nraise SystemExit(0 if ready is True else 1)\n")
    git("add", ".")
    git("commit", "-qm", "Introduce forbidden SDK dependency")
    snapshot = [dict(repo_id="app", commit=git("rev-parse", "HEAD"), tree=git("rev-parse", "HEAD^{tree}"))]
    baseline = dict(schema="architecture-baseline/v1", project_id="pilot", revision="r1",
                    approved_by="Pilot owner", repositories=[dict(repo_id="app", default_ref="refs/heads/main")],
                    modules=[dict(repo_id="app", module_id="core", paths=["core/*.py"])], exceptions=[],
                    rules=[dict(repo_id="app", rule_id="core", scope=["core/service.py"], kind="forbidden_import",
                                expected="Use core.adapter instead of sdk. Preserve status JSON.", target="sdk", peer="",
                                document=dict(repo_id="app", commit=policy_commit, path="policy.md",
                                              sha256=hashlib.sha256(policy).hexdigest()))])
    request = dict(schema="architecture-request/v1", baseline=baseline, baseline_digest=h(baseline),
                   project_id="pilot", repo_id="app", snapshot=snapshot, evaluated_at="2026-01-01T00:00:00Z",
                   profile="static-v1", mode="full")
    for name, value in (("request", request), ("baseline", baseline), ("snapshot", snapshot)):
        (root / (name + ".json")).write_text(json.dumps(value, sort_keys=True, indent=2) + "\n")
    return request


if __name__ == "__main__":
    print(build(Path(sys.argv[1]))["baseline_digest"])

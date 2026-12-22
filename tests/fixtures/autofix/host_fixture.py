"""Build a fresh synthetic host test case for the installed CLI and trusted review client."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import time


def canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def event(case, source_id=93):
    request = {**case, "source_id": source_id, "source_sha256": sha(canonical({"synthetic_comment": source_id}))}
    request["operation_key"] = sha(canonical({k: v for k, v in request.items() if k != "expires_at"}))
    return request


def prepare(root, cli):
    root = Path(root).resolve()
    root.mkdir(mode=0o700, exist_ok=True)
    paths = {name: root / name for name in ("state", "controller", "service", "repository", "oracle",
                                           "request", "case", "admission", "provider", "config")}
    repo = paths["repository"]
    repo.mkdir(mode=0o700)
    env = {"PATH": os.defpath, "HOME": str(root), "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}

    def git(*args, raw=False):
        value = subprocess.run(["git", "-c", "core.hooksPath=/dev/null", "-c", "commit.gpgsign=false", *args],
                               cwd=repo, env=env, capture_output=True, check=True, timeout=15).stdout
        return value if raw else value.decode().strip()

    git("init", "-b", "main")
    git("config", "user.name", "Synthetic Fixture")
    git("config", "user.email", "fixture@example.invalid")
    (repo / "rules.json").write_text('{"limit": 3, "strict": true}\n')
    git("add", ".")
    git("commit", "-m", "Synthetic base")
    base = git("rev-parse", "HEAD")
    (repo / "rules.json").write_text('{"limit": 1, "strict": true}\n')
    git("commit", "-am", "Synthetic head")
    head = git("rev-parse", "HEAD")
    diff = git("diff", "--no-ext-diff", "--no-textconv", "--binary", "--full-index", "--no-renames",
               "--no-color", "--src-prefix=a/", "--dst-prefix=b/", "--diff-algorithm=myers",
               "--no-indent-heuristic", "-U3", base, head, "--", raw=True)
    oracle = {"schema": "sensei.autofix-oracle/1", "kind": "json-fields", "checks": [
        {"path": "rules.json", "field": "limit", "before": 1, "expected": 2},
        {"path": "rules.json", "field": "strict", "before": True, "expected": True}]}
    paths["oracle"].write_bytes(canonical(oracle))
    exe = paths["provider"]
    exe.write_bytes(Path(__file__).with_name("host_provider.py").read_bytes())
    exe.chmod(0o500)
    profile = {"format": "configured-provider-profile/1", "provider": "codex",
               "adapter_configuration": {"format": "codex-local/1", "model": "synthetic-model",
                  "executable": {"path": str(exe), "version": "host-fixture/1", "sha256": sha(exe.read_bytes())},
                  "context": "native-only", "effort": "high", "runtime_closure": {"kind": "native"}},
               "limits": {"attempt_seconds": 60, "max_output_bytes": 4194304, "max_record_bytes": 1048576,
                          "max_protocol_records": 8192, "max_proposal_bytes": 65536, "max_controller_submissions": 1}}
    paths["config"].write_bytes(canonical(profile))
    configured = subprocess.run([cli, "--state-dir", paths["state"], "configure-provider", "codex",
                                 "--config", paths["config"], "--json"], check=True, cwd=root, timeout=30,
                                capture_output=True, env=env)
    config = json.loads(configured.stdout)["data"]["configuration_digest"]
    case = json.loads(Path(__file__).with_name("request.json").read_bytes())
    for key in ("operation_key", "source_id", "source_sha256"):
        del case[key]
    case.update(base_sha=base, merge_base_sha=base, head_sha=head, tree_sha=git("rev-parse", "HEAD^{tree}"),
                diff_sha256=sha(diff), configuration_sha256=config, oracle_sha256=sha(canonical(oracle)),
                files=[{"path": "rules.json", "mode": "100644", "access": "write",
                        "blob_sha": git("rev-parse", "HEAD:rules.json")}], expires_at=int(time.time()) + 3600,
                source_kind="issue_comment", behavior="Increase the stock limit from one to two. Keep strict mode.")
    request = event(case)
    paths["case"].write_bytes(canonical(case))
    paths["request"].write_bytes(canonical(request))
    return {**paths, "document": request}

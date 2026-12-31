"""Build a disposable public example for the installed context CLI."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

from code_sensei.api import ContextTask, context_plan
from test_context_selection import CALLER, CONTENT, DISTRACTOR, FORBIDDEN, GRAPH, POLICY, TEST, FixtureRanker


def wire(document):
    return json.dumps(document, sort_keys=True, separators=(",", ":")).encode("ascii")


def signed(document):
    return document | {"id": hashlib.sha256(wire(document)).hexdigest()}


def write(parent, name, document):
    target = parent / name
    target.write_bytes(wire(document))
    target.chmod(0o600)
    return target


def make_fixture(root):
    root = Path(root).resolve()
    repo = root / "repo"
    repo.mkdir()

    def git(*args):
        env = {key: value for key, value in os.environ.items() if not key.upper().startswith("GIT_")}
        env.update(GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1", GIT_ATTR_NOSYSTEM="1",
                   GIT_AUTHOR_DATE="2000-01-01T00:00:00+00:00", GIT_COMMITTER_DATE="2000-01-01T00:00:00+00:00")
        return subprocess.run(
            ["git", "-C", str(repo), "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
             "-c", "commit.gpgsign=false", "-c", f"core.hooksPath={os.devnull}",
             "-c", f"core.attributesFile={os.devnull}", "-c", f"core.excludesFile={os.devnull}", *args],
            check=True, capture_output=True, text=True, timeout=15, env=env,
        ).stdout.strip()

    git("init", "--quiet", "--template=", "--initial-branch=main", "--object-format=sha1")
    for path, content in CONTENT.items():
        file = repo / path
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_bytes(content.encode())
    git("add", "--all")
    git("commit", "--quiet", "-m", "Public caption example")
    base, tree = git("rev-parse", "HEAD", "HEAD^{tree}").splitlines()
    (root / "base").write_text(base + "\n")
    full = {
        "repository": "workshop", "category": "refactor",
        "goal": "Preserve the caption. Narrative mentions operator/private-note.txt.",
        "acceptance": ["Keep displayed labels identical."],
        "read_scopes": ["src/", "tests/", "docs/", "examples/"], "required_reads": [CALLER],
        "edit_targets": [{"path": CALLER, "operation": "modify"}],
        "approved_instructions": ["Keep the existing write boundary."],
    }
    write(root, "full.json", full)
    write(root, "hold.json", full | {"required_reads": [CALLER, "docs/missing-policy.md"]})
    write(root, "changed-policy.json", full | {"approved_instructions": ["Require independent review."]})
    paths = sorted(set(CONTENT) - {FORBIDDEN})
    fact = {"repo": "workshop", "path": POLICY, "blob": git("rev-parse", f"HEAD:{POLICY}"),
            "start": 1, "end": 1, "subject": "caption_contract", "target": "",
            "evidence_digest": hashlib.sha256(CONTENT[POLICY].encode()).hexdigest()}
    rule = signed(fact | {"kind": "rule", "origin": "declared", "confidence": "exact"})
    advisory = signed(fact | {"kind": "hint", "origin": "generated", "confidence": "advisory",
                              "subject": "unapproved_scope_expansion"})
    selected = full | {
        "mode": "selected", "candidates": paths, "graph_identity": GRAPH,
        "approved_rule_ids": [rule["id"]], "required_fact_ids": [rule["id"]],
        "index": {"interface": "sensei.knowledge/1", "producer": "fixture-index",
                  "extractor": "python-ast.v1", "snapshot_digest": "0" * 64},
        "symbols": ["src.label.render_label"],
    }
    preliminary = ContextTask(selected)
    header = {
        "producer": selected["index"]["producer"], "extractor": selected["index"]["extractor"],
        "scope_digest": preliminary.scope_digest, "policy_digest": preliminary.policy_digest,
        "repositories": [{"id": "workshop", "commit": base, "tree": tree}],
    }
    body = header | {"schema": "sensei.knowledge/1", "coverage": "complete", "redaction": "passed",
                     "omissions": 0, "facts": sorted((rule, advisory), key=lambda item: item["id"])}
    snapshot = body | {"digest": hashlib.sha256(wire(body)).hexdigest()}
    grant = header | {"paths": {"workshop": paths}, "snapshot_digest": snapshot["digest"]}
    selected["index"]["snapshot_digest"] = snapshot["digest"]
    write(root, "selected.json", selected)
    write(root, "snapshot.json", snapshot)
    write(root, "grant.json", grant)
    for stage in ("ImplementationPlanner", "Coder", "SelfReviewer"):
        ranker = FixtureRanker()
        result = context_plan(ContextTask(selected), repo=repo, base=base, stage=stage,
                              artifact=wire(snapshot), grant=grant, ranker=ranker, no_cache=True)
        summary = result.redacted()
        expected_status = "ready" if stage == "ImplementationPlanner" else "provisional"
        if summary["status"] != expected_status:
            raise AssertionError(f"{stage} fixture expected a {expected_status} preview")
        ranking = ranker.rank(ranker.seen[0])
        if not ranking["optional"] or ranking["optional"][0]["path"] != TEST:
            raise AssertionError(f"{stage} fixture did not rank the related test first")
        if DISTRACTOR not in paths or not any(row["reason"] == "no_relevance" for row in ranking["exclusions"]):
            raise AssertionError(f"{stage} fixture did not demonstrate a relevance exclusion")
        filename = "ranking.json" if stage == "ImplementationPlanner" else f"ranking-{stage}.json"
        write(root, filename, {"request_digest": summary["request_digest"], "ranking": ranking})
    return repo, base


if __name__ == "__main__":
    make_fixture(sys.argv[1])

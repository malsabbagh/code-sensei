"""Regenerate a synthetic archive with the pinned, pre-cutover Python package only.

No operator inputs, live configuration, network, existing store or worker.
Run the documented comparison from a separate, verified source archive.
"""
import hashlib
from importlib.resources import files
import json
from pathlib import Path
import tempfile
from unittest.mock import patch

from taskalong import local_provider_runtime as provider
from taskalong import steps, store
from taskalong.cli import envelope
from taskalong.validation import canonical_bytes, digest, loads, schema, seal, validate_versioned


ORIGIN = "42290432ee5dd230f218330980b5d9589518243c"
WHEN = "2026-01-01T00:00:00Z"


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def identity(n):
    return f"00000000-0000-4000-8000-{n:012d}"


def observe_gap(owner, task):
    """Use the original reservation and claim writers, stopping before dispatch."""
    request = {"task_id": task["task_id"], "intent": task["digest"]}
    plan = {"intent_digest": digest(request)}
    plan["digest"] = digest(plan)
    config = {"digest": "b" * 64, "limits": {"attempt_seconds": 30}}
    key = "synthetic-gap"

    def stop_after_claim(*args, _run_id, **kwargs):
        provider._claim(owner, {"run_id": _run_id, "configuration_digest": config["digest"]}, plan)

    with (patch.object(provider, "_configuration", return_value=config),
          patch.object(provider, "prepare", return_value=plan),
          patch.object(provider, "identifier", return_value=identity(5)),
          patch.object(provider.time, "time", return_value=1767225600),
          patch.object(provider, "run", side_effect=stop_after_claim) as boundary):
        provider.run_once(owner, "codex", request=request, output=None, key=key)
        held = provider.run_once(owner, "codex", request=request, output=None, key=key)
        if boundary.call_count != 1 or held["automatic_retry_allowed"] is not False:
            raise ValueError("Expected exactly one claim and a held retry")
    return {
        "request": request, "hold": held,
        "claim": owner.setting("configured-provider-claim:" + plan["intent_digest"]),
        "operation": owner.setting("configured-provider-operation:" + key),
    }


def completed_step(owner):
    """Generate a separate ordered-step artifact from synthetic worker inputs."""
    run = {"run_id": identity(6), "spec_digest": "a" * 64, "steps": [{"step_id": "sum"}]}
    item = {"step_index": 0, "attempt_id": identity(7), "lease_generation": 1,
            "packet": {"digest": "c" * 64}, "starting_snapshot_digest": "d" * 64,
            "reservation": {"attempts": 1}}
    result = {"process": {"exit_code": 0}, "checkpoint": {"content_digest": "e" * 64}}
    with patch.object(owner, "spec", return_value={"schema_version": "2.7"}):
        return steps.completed_receipt(owner, run, item, result, {"status": "completed"})


def make_archive(root):
    spec = json.loads(Path(__file__).with_name("v1-canonical.json").read_bytes())["task-spec"]
    with (patch.object(store, "identifier", side_effect=map(identity, (1, 2, 3))),
          patch.object(store, "now", return_value=WHEN), store.Store(root) as owner):
        run = owner.create_run(spec, "synthetic-submit")
        rid = run["run_id"]
        approval = owner.add_authority(rid, seal("authority", {
            "authority_id": identity(4), "run_id": rid, "source": "local_operator",
            "principal": "1000", "decision": "authorized", "scope": ["execute"],
            "intent_digest": spec["digest"], "issued_at": WHEN, "expires_at": "2026-01-01T01:00:00Z",
            "human_decision_observed": False, "qualification": "synthetic",
        }))
        saved = owner.operation("submit", "", "synthetic-submit", spec)
        if saved != run:
            raise ValueError("Missing original operation result")
        # A completed submission, never an acceptance of the proposed work.
        receipt = envelope("submit", data=saved, operation_key="synthetic-submit")
        blob = owner.put_blob(canonical_bytes(receipt))
        step_sha = completed_step(owner)
        gap = observe_gap(owner, spec)

    def snapshot():
        return {p.relative_to(root): sha(p.read_bytes()) for p in root.rglob("*") if p.is_file()}

    before = snapshot()
    with store.Store(root) as reader:
        reader.db.execute("PRAGMA query_only=ON")
        event, = reader.events(rid)
        if reader.get_blob(blob["sha256"]) != canonical_bytes(receipt):
            raise ValueError("Receipt changed")
        if reader.detail("authorities", approval["authority_id"]) != approval:
            raise ValueError("Authority changed")
        records = {"task-spec": spec, "task-run": run, "authority": approval,
                   "run-event": event, "command-result": receipt,
                   "step-receipt": loads(reader.get_blob(step_sha))}
        for name, value in records.items():
            validate_versioned(name, value, expected_version=value["schema_version"])
    if snapshot() != before:
        raise ValueError("Inspection rewrote the store or evidence")
    return {
        "origin": ORIGIN, "application": "taskalong", "format_version": 1,
        "sql_sha256": sha(files("taskalong.resources").joinpath("sql/001-initial.sql").read_bytes()),
        "schema_ids": {k: schema(k, version=v["schema_version"])["$id"] for k, v in records.items()},
        "sha256": {k: sha(canonical_bytes(v)) for k, v in (records | gap).items()},
        "records": records | gap,
    }


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as directory:
        print(json.dumps(make_archive(Path(directory).resolve() / "state"), indent=2, sort_keys=True))

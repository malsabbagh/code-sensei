"""The last pre-cutover store belongs to its original reader, including open claims."""
from contextlib import closing, redirect_stdout
import hashlib
from importlib.resources import files
import io
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

from code_sensei import cli, maintenance
from code_sensei.api import RunService
from code_sensei.store import Store
from code_sensei.validation import canonical_bytes, digest, loads, schema
from code_sensei.workflow import Workflow


ARCHIVE = Path(__file__).parent / "fixtures/cutover-history.json"
EXPECTED = "d322a24a0621f01d6aa7f0d0e43798cb4511a9226e9584572c864c0294a3ac56"


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def document(value):
    return canonical_bytes(value).decode()


def historical_copy(root, archive):
    """Reconstitute only synthetic records. Never open an operator store."""
    sql = files("code_sensei.resources").joinpath("sql/001-initial.sql").read_bytes()
    if sha(sql) != archive["sql_sha256"]:
        raise ValueError("Format 1 no longer matches the archived schema")
    root.mkdir(mode=0o700)
    for name in ("maintenance.lock", "initialize.lock", "state.sqlite3"):
        (root / name).touch(mode=0o600)
    records = archive["records"]
    spec, run = records["task-spec"], records["task-run"]
    approval, event = records["authority"], records["run-event"]
    claim, operation = records["claim"], records["operation"]
    rid = run["run_id"]
    (root / "blobs").mkdir(mode=0o700)
    with closing(sqlite3.connect(root / "state.sqlite3")) as db, db:
        db.executescript(sql.decode())
        db.execute("PRAGMA user_version=1")
        db.executemany("INSERT INTO metadata VALUES (?,?)", [
            ("application", archive["application"]), ("format_version", "1"),
            ("store_uuid", "00000000-0000-4000-8000-000000000001"),
            ("created_at", run["created_at"]), ("runtime_version", "0.1.0a1")])
        db.execute("INSERT INTO task_specs VALUES (?,?,?,?)",
                   (spec["task_id"], spec["revision"], spec["digest"], document(spec)))
        db.execute("INSERT INTO runs VALUES (?,?,?,?,?,?)",
                   (rid, run["task_id"], run["task_revision"], run["revision"], run["state"], document(run)))
        db.execute("INSERT INTO operations VALUES ('submit','',?,?,?)",
                   (event["operation_key"], spec["digest"], document(run)))
        db.execute("INSERT INTO authorities VALUES (?,?,?)", (approval["authority_id"], rid, document(approval)))
        db.execute("INSERT INTO events(event_id,run_id,seq,run_revision,document) VALUES (?,?,?,?,?)",
                   (event["event_id"], rid, event["seq"], event["run_revision"], document(event)))
        for name in ("command-result", "step-receipt"):
            blob = root / "blobs" / archive["sha256"][name]
            receipt = canonical_bytes(records[name])
            blob.touch(mode=0o600)
            blob.write_bytes(receipt)
            db.execute("INSERT INTO blobs VALUES (?,?,'application/json','1')", (blob.name, len(receipt)))
        db.executemany("INSERT INTO settings VALUES (?,?)", [
            ("configured-provider-claim:" + claim["intent_digest"], document(claim)),
            ("configured-provider-operation:" + operation["operation_key"], document(operation))])


class CutoverHistoryTests(unittest.TestCase):
    def setUp(self):
        raw = ARCHIVE.read_bytes()
        self.assertEqual(sha(raw), EXPECTED)
        self.archive = loads(raw)
        self.records = self.archive["records"]

    def test_origin_and_unknown_effect_are_bound_independently(self):
        self.assertEqual(self.archive["origin"], "42290432ee5dd230f218330980b5d9589518243c")
        self.assertEqual(self.archive["application"], "taskalong")
        self.assertEqual(self.archive["sha256"], {k: sha(canonical_bytes(v)) for k, v in self.records.items()})
        for name, urn in self.archive["schema_ids"].items():
            version = self.records[name]["schema_version"]
            family = "v1" if version == "1.0" else "v2.7"
            self.assertEqual(urn, f"urn:taskalong:schema:{family}:{name}")
            self.assertNotEqual(urn, schema(name, version=version)["$id"])
        step = self.records["step-receipt"]
        self.assertEqual(step["digest"], digest(step))
        receipt = self.records["command-result"]
        self.assertTrue(receipt["ok"])
        self.assertEqual(receipt["data"], self.records["task-run"])
        self.assertEqual(receipt["run_id"], self.records["run-event"]["run_id"])
        self.assertEqual(self.records["authority"]["intent_digest"], self.records["task-spec"]["digest"])
        claim, op, hold = (self.records[k] for k in ("claim", "operation", "hold"))
        self.assertEqual(op["digest"], digest(op))
        self.assertEqual(claim["intent_digest"], digest(self.records["request"]))
        self.assertEqual(claim["plan_digest"], op["plan_digest"])
        self.assertEqual(claim["run_id"], op["run_id"])
        self.assertEqual(claim["reserved_controller_submissions"], 1)
        self.assertEqual(claim["remote_usage"], "unknown")
        self.assertIs(claim["automatic_retry_allowed"], False)
        self.assertEqual(hold["run_id"], op["run_id"])
        self.assertEqual(hold["state"], "blocked")
        self.assertIs(hold["automatic_retry_allowed"], False)
        self.assertEqual(hold["blockers"], [{"code": "provider_operation_unresolved", "effect_outcome": "uncertain"}])

    def refused(self, root, args, exit_code, code):
        output = io.StringIO()
        with redirect_stdout(output):
            result = cli.main(["--json", "--state-dir", str(root), *args])
        self.assertEqual(result, exit_code, output.getvalue())
        error, = json.loads(output.getvalue())["errors"]
        self.assertEqual(error["code"], code)
        self.assertEqual(error["effect_outcome"], "not_sent")
        self.assertFalse(error["retryable"])

    def test_historical_work_cannot_start_resume_or_migrate(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name).resolve()
        old, fresh = root / "archive", root / "fresh"
        historical_copy(old, self.archive)
        spec, request = root / "spec.json", root / "request.json"
        spec.write_bytes(canonical_bytes(self.records["task-spec"]))
        request.write_bytes(canonical_bytes(self.records["request"]))
        rid = self.records["task-run"]["run_id"]
        authority = self.records["authority"]["authority_id"]
        op = self.records["operation"]["operation_key"]

        def snapshot():
            return {p.relative_to(old): sha(p.read_bytes()) for p in old.rglob("*") if p.is_file()}

        before = snapshot()
        with (patch.object(Workflow, "_launch_supervisor") as worker,
              patch.object(RunService, "run_provider") as submit,
              patch.object(maintenance, "upgrade") as migrate):
            for command in (
                ["events", rid], ["status", rid],
                ["submit", "--spec", str(spec), "--key", "synthetic-submit"],
                ["start", rid, "--key", "start", "--expected-revision", "1", "--authority-id", authority],
                ["resume", rid, "--mode", "native", "--key", "resume", "--expected-revision", "1",
                 "--authority-id", authority],
                ["run", "--provider", "codex", "--request", str(request), "--key", op],
            ):
                with self.subTest(command=command[0]):
                    self.refused(old, command, 70, "unsupported_store_application")
                    self.assertEqual(snapshot(), before)
            self.refused(fresh, ["submit", "--spec", str(ARCHIVE), "--key", "archived"], 2, "schema_validation")
            # The bare v1 shape is portable. It cannot carry the old registration.
            self.refused(fresh, ["submit", "--spec", str(spec), "--key", "synthetic-submit"],
                         3, "repository_not_registered")
            for name in ("authority", "operation", "claim", "step-receipt"):
                item = root / f"{name}.json"
                item.write_bytes(canonical_bytes(self.records[name]))
                with self.subTest(archived=name):
                    self.refused(fresh, ["submit", "--spec", str(item), "--key", op], 2, "schema_validation")
            with Store(fresh) as current:
                for table in ("runs", "authorities", "settings", "operations", "events", "attempts"):
                    self.assertEqual(current.db.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0], 0)
            worker.assert_not_called()
            submit.assert_not_called()
            migrate.assert_not_called()
        self.assertEqual(snapshot(), before)

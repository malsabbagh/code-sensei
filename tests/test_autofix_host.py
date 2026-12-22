"""Two independent job clients, one installed controller and no live credentials."""
from __future__ import annotations

from contextlib import closing
import hashlib
import hmac
import json
import os
from pathlib import Path
import runpy
import sqlite3
import stat
import subprocess
import sys
import tempfile
import time
import unittest

from code_sensei.autofix_host import EXTENSION, verified_evidence
from code_sensei.errors import CodeSenseiError
from code_sensei.store import Store

FIXTURE = runpy.run_path(str(Path(__file__).resolve().parent / "fixtures" / "autofix" / "host_fixture.py"))
CLI = str(Path(sys.executable).parent / "code-sensei")
canonical, sha = FIXTURE["canonical"], FIXTURE["sha"]


@unittest.skipUnless(sys.platform in {"linux", "darwin"}, "Local fixture qualification")
class ControllerTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.paths = FIXTURE["prepare"](self.root, CLI)
        self.first, self.second = self.root / "job-1", self.root / "job-2"
        self.first.mkdir(mode=0o700)
        self.second.mkdir(mode=0o700)

    def env(self, job):
        return {"PATH": os.defpath, "HOME": str(job), "XDG_CACHE_HOME": str(job / "cache"),
                "GITHUB_TOKEN": "synthetic-canary", "GH_TOKEN": "synthetic-canary",
                "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "synthetic-canary", "OPENAI_API_KEY": "synthetic-canary",
                "ACTIONS_ID_TOKEN_REQUEST_URL": "synthetic-canary", "SYNTHETIC_CANARY": "synthetic-canary"}

    def argv(self, action, *extra, state=None, request=None, admission=None):
        paths = self.paths
        args = [CLI, "--state-dir", state or paths["state"], "autofix-host", action,
                "--controller", paths["controller"], "--json"]
        if action in {"baseline", "propose", "verify", "read"}:
            args.extend(["--request", request or paths["request"], "--admission", admission or paths["admission"]])
        return [*args, *extra]

    def call(self, action, *extra, job=None, error=None, **kwargs):
        job = job or self.second
        proc = subprocess.run(self.argv(action, *extra, **kwargs), cwd=job, env=self.env(job),
                              capture_output=True, timeout=60)
        self.assertFalse(proc.stderr, proc.stderr)
        self.assertNotIn(str(self.root).encode(), proc.stdout)
        self.assertNotIn(b"synthetic-canary", proc.stdout)
        self.assertNotIn(b"diff --git", proc.stdout)
        self.assertNotIn(b'"behavior":', proc.stdout)
        envelope = json.loads(proc.stdout)
        if error:
            self.assertNotEqual(proc.returncode, 0, envelope)
            self.assertFalse(envelope["ok"])
            self.assertEqual(envelope["errors"][0]["code"], error, envelope)
            self.assertFalse(envelope["errors"][0]["retryable"])
            return
        self.assertEqual(proc.returncode, 0, envelope)
        self.assertTrue(envelope["ok"])
        data = envelope["data"]
        proof = envelope["extensions"][EXTENSION]
        mac = proof.pop("mac_sha256")
        service = (self.paths["service"] / "admission.key").read_bytes()
        self.assertEqual(mac, hmac.new(service, b"code-sensei:autofix-host-response/1\0" + canonical(proof),
                                      hashlib.sha256).hexdigest())
        self.assertEqual(proof["data_sha256"], sha(canonical(data)))
        self.assertEqual(proof["phase"], action)
        self.assertEqual(proof["qualification"], "synthetic")
        self.assertFalse(proof["accepted"])
        self.assertFalse(proof["live_enabled"])
        self.assertFalse(proof["workspace_reusable"])
        return data

    def register(self, *, fixture=True, error=None):
        p = self.paths
        return self.call("register", "--case", p["case"], "--repository", p["repository"],
                         "--oracle", p["oracle"], "--review-service", p["service"],
                         *(["--fixture"] if fixture else []), error=error)

    def authorize(self, *, error=None, request=None, output=None):
        p = self.paths
        return self.call("authorize", "--review-service", p["service"], "--request", request or p["request"],
                         "--admission-output", output or p["admission"], error=error)

    def before(self):
        self.register()
        self.authorize()
        result = self.call("baseline", job=self.first)
        self.assertEqual(result["status"], "reproduced")
        return result

    def count(self):
        path = self.root / "calls"
        return len(path.read_text().splitlines()) if path.exists() else 0

    def interrupt(self, *, after_generation):
        # Fault injection lives in this external interpreter, never in the CLI.
        script = """
from code_sensei import cli, autofix_host as host
from code_sensei.autofix_host_control import Controller
def interrupt(*args):
    raise KeyboardInterrupt()
if AFTER:
    original = Controller.record
    def record(self, name, data):
        if name == 'propose-receipt':
            interrupt()
        return original(self, name, data)
    Controller.record = record
else:
    host._generate = interrupt
raise SystemExit(cli.main())
""".replace("AFTER", str(after_generation))
        proc = subprocess.run([sys.executable, "-I", "-B", "-c", script, *self.argv("propose")[1:]],
                              cwd=self.first, env=self.env(self.first), capture_output=True, timeout=60)
        self.assertEqual(proc.returncode, 130, (proc.stdout, proc.stderr))
        self.assertFalse(proc.stdout)

    def test_new_job_recovers_lost_ack_and_authenticates_private_evidence(self):
        before = self.before()
        capabilities = self.call("capabilities")
        self.assertEqual(capabilities["profiles"][0]["model"], "synthetic-model")
        self.interrupt(after_generation=True)
        self.assertEqual(self.count(), 1)
        original = self.call("read")
        self.assertEqual(original["state"], "proposal_ready")
        self.assertEqual(self.call("propose"), original)
        self.assertEqual(self.call("baseline", "--read-only"), before)
        if sys.platform == "darwin":
            self.assertEqual(original["provenance"]["owned_descendant_cessation"], "unknown")
        proof = self.call("verify")
        self.assertEqual(proof["status"], "verified")
        self.assertFalse(proof["independently_accepted"])
        self.assertIsNone(proof["publication"])
        self.assertEqual(proof["run_id"], original["run_id"])
        self.assertEqual(proof["patch_sha256"], original["patch_sha256"])
        self.assertEqual(self.call("verify", "--read-only", job=self.first), proof)
        patch = self.root / "private.patch"
        self.call("read", "--patch-output", patch, error="autofix_host_service_required")
        self.call("read", "--review-service", self.second, "--patch-output", patch,
                  error="autofix_host_service_mismatch")
        self.assertFalse(patch.exists())
        self.assertEqual(self.call("read", "--review-service", self.paths["service"], "--patch-output", patch), original)
        self.assertEqual(stat.S_IMODE(patch.stat().st_mode), 0o400)
        self.assertEqual(sha(patch.read_bytes()), original["patch_sha256"])
        with closing(Store(self.paths["state"], _lookup_only=True)) as store:
            evidence = verified_evidence(store, self.paths["document"], controller=self.paths["controller"],
                                         repository=self.paths["repository"])
            self.assertEqual(evidence, {"result": original, "baseline": before, "verification": proof})
            with self.assertRaises(CodeSenseiError):
                verified_evidence(store, self.paths["document"], controller=self.paths["controller"],
                                  repository=self.root / "other")
        self.assertEqual(self.count(), 1)

    def test_registration_refuses_live_and_operator_selected_fake(self):
        self.register(fixture=False, error="autofix_host_live_unqualified")
        self.assertFalse(self.paths["controller"].exists())
        self.assertFalse(self.paths["service"].exists())
        p = self.paths
        config = json.loads(p["config"].read_bytes())
        p["provider"].chmod(0o700)
        p["provider"].write_text("#!/bin/sh\nexit 0\n")
        p["provider"].chmod(0o500)
        config["adapter_configuration"]["executable"]["sha256"] = sha(p["provider"].read_bytes())
        p["config"].write_bytes(canonical(config))
        configured = subprocess.run([CLI, "--state-dir", p["state"], "configure-provider", "codex", "--config",
                                     p["config"], "--json"], env=self.env(self.first), cwd=self.first,
                                    timeout=20, check=True, capture_output=True)
        case = json.loads(p["case"].read_bytes())
        case["configuration_sha256"] = json.loads(configured.stdout)["data"]["configuration_digest"]
        p["case"].write_bytes(canonical(case))
        self.register(error="autofix_host_isolation_unqualified")
        self.assertFalse(p["controller"].exists())
        self.assertEqual(self.count(), 0)

    def test_unrelated_state_and_changed_authorization_do_not_grant_ownership(self):
        with closing(Store(self.paths["state"], _existing_only=True)) as store:
            store.set_setting("unrelated-operation", {"state": "held"})
        self.register(error="autofix_host_state_not_dedicated")
        self.assertFalse(self.paths["controller"].exists())
        self.assertEqual(self.count(), 0)

    def test_new_comment_requires_matching_authority_and_cannot_replace_one_case(self):
        self.register()
        case = json.loads(self.paths["case"].read_bytes())
        another = self.root / "another"
        for key, changed in (("actor_id", 100), ("repository_id", 999), ("head_sha", "5"*40),
                             ("policy_sha256", "2"*64), ("expires_at", case["expires_at"] + 60)):
            another.write_bytes(canonical(FIXTURE["event"](case | {key: changed})))
            self.authorize(request=another, error="autofix_host_case_mismatch")
        another.write_bytes(canonical(FIXTURE["event"](case | {"expires_at": 1})))
        self.authorize(request=another, error="autofix_expired")
        self.authorize()
        another.write_bytes(canonical(FIXTURE["event"](case, source_id=555)))
        self.authorize(request=another, output=self.root / "other-proof", error="autofix_host_case_consumed")
        unsigned = self.root / "unsigned"
        unsigned.write_bytes(b"{}")
        unsigned.chmod(0o400)
        self.call("baseline", admission=unsigned, error="autofix_host_admission_invalid")
        grant = json.loads(self.paths["admission"].read_bytes())
        foreign = self.root / "substitution"
        foreign.write_bytes(canonical(grant | {"request_sha256": sha(another.read_bytes())}))
        foreign.chmod(0o400)
        self.call("baseline", admission=foreign, error="autofix_host_admission_invalid")
        self.call("propose", error="autofix_host_intent_missing")
        self.assertFalse((self.paths["controller"] / "baseline-intent.json").exists())
        self.assertEqual(self.count(), 0)

    def test_disappeared_owner_after_fence_is_a_permanent_hold(self):
        self.before()
        self.interrupt(after_generation=False)
        for action in ("read", "propose", "propose"):
            observed = self.call(action)
            self.assertEqual((observed["state"], observed["reason"]), ("held", "provider_operation_unobserved"))
        self.assertEqual(self.count(), 0)

    def test_empty_or_partially_restored_state_and_tampered_patch_do_not_redispatch(self):
        self.before()
        original = self.call("propose", job=self.first)
        missing = self.root / "missing"
        self.call("propose", state=missing, error="store_missing")
        self.assertFalse(missing.exists())
        replaced = self.root / "fresh"
        with closing(Store(replaced)):
            pass
        self.call("propose", state=replaced, error="autofix_host_checkpoint_mismatch")
        patch = self.paths["state"] / "provider-output" / original["run_id"] / "proposed.patch"
        patch.chmod(0o600)
        patch.write_bytes(b"altered\n")
        patch.chmod(0o400)
        self.call("read", error="autofix_host_result_mismatch")
        db = self.paths["state"] / "state.sqlite3"
        with closing(sqlite3.connect(db)) as database, database:
            database.execute("DELETE FROM settings WHERE name='autofix-host:propose-intent'")
        self.call("propose", error="autofix_host_checkpoint_mismatch")
        self.assertEqual(self.count(), 1)

    def test_stale_lease_and_revocation_are_not_retry_permissions(self):
        self.before()
        lock = self.paths["controller"] / "lease"
        lock.chmod(0o600)
        lock.write_bytes(b"0"*32)
        lock.chmod(0o400)
        self.call("propose", error="autofix_host_lease_changed")
        self.assertEqual(self.call("revoke")["state"], "revoked")
        self.call("propose", error="autofix_host_revoked")
        self.assertTrue((self.paths["controller"] / "baseline-receipt.json").exists())
        self.assertEqual(self.count(), 0)

    def test_overlapping_job_and_native_cancel_cannot_retry(self):
        self.before()
        pause = self.root / "pause"
        pause.touch()
        with subprocess.Popen(self.argv("propose"), cwd=self.first, env=self.env(self.first),
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE) as client:
            try:
                deadline = time.monotonic() + 30
                while not self.count() and client.poll() is None and time.monotonic() < deadline:
                    time.sleep(.05)
                self.assertEqual(self.count(), 1)
                self.call("propose", error="autofix_host_busy")
                with closing(Store(self.paths["state"], _lookup_only=True)) as store:
                    operation = store.setting("configured-provider-operation:" + self.paths["document"]["operation_key"])
                    record = store.setting("provider-run:" + operation["run_id"])
                self.assertEqual(record["state"], "running")
                request = subprocess.run([CLI, "--state-dir", self.paths["state"], "cancel", record["run_id"],
                                          "--expected-revision", str(record["revision"]), "--key", "fixture-cancel",
                                          "--json"], cwd=self.second, env=self.env(self.second),
                                         capture_output=True, check=True, timeout=15)
                self.assertEqual(json.loads(request.stdout)["data"]["status"], "requested")
                raw, error = client.communicate(timeout=25)
                self.assertFalse(error)
                self.assertEqual(json.loads(raw)["data"]["state"], "held")
            finally:
                pause.unlink(missing_ok=True)
        self.assertEqual(self.call("propose")["state"], "held")
        self.assertEqual(self.count(), 1)

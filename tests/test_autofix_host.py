"""Two independent job clients, one installed controller and no live credentials."""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import runpy
import sqlite3
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from contextlib import closing, contextmanager
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from code_sensei import autofix_host
from code_sensei import autofix_host_control as control
from code_sensei.autofix_host import EXTENSION, verified_evidence
from code_sensei.cli import parser
from code_sensei.errors import CodeSenseiError
from code_sensei.store import Store

FIXTURE = runpy.run_path(str(Path(__file__).resolve().parent / "fixtures" / "autofix" / "host_fixture.py"))
CLI = str(Path(sys.executable).parent / "code-sensei")
canonical, sha = FIXTURE["canonical"], FIXTURE["sha"]


@unittest.skipUnless(sys.platform in {"linux", "darwin"}, "Local fixture qualification")
class ControllerTests(unittest.TestCase):
    def setUp(self):
        self.assertTrue(os.access(CLI, os.X_OK), "Run with the installed wheel’s Python and sibling code-sensei CLI")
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

    def argv(self, action, *extra, state=None, request=None, admission=None, controller=None):
        paths = self.paths
        args = [CLI, "--state-dir", state or paths["state"], "autofix-host", action,
                "--controller", controller or paths["controller"], "--json"]
        if action in {"baseline", "propose", "verify", "read"}:
            args.extend(["--request", request or paths["request"], "--admission", admission or paths["admission"]])
        return [*args, *extra]

    def call(self, action, *extra, job=None, error=None, **kwargs):
        job = job or self.second
        proc = subprocess.run(self.argv(action, *extra, **kwargs), cwd=job, env=self.env(job),
                              capture_output=True, timeout=60, check=False)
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
            return envelope["errors"][0]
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
    def record(self, name, data, *, request):
        if name == 'propose-receipt':
            interrupt()
        return original(self, name, data, request=request)
    Controller.record = record
else:
    host._generate = interrupt
raise SystemExit(cli.main())
""".replace("AFTER", str(after_generation))
        proc = subprocess.run([sys.executable, "-I", "-B", "-c", script, *self.argv("propose")[1:]],
                              cwd=self.first, env=self.env(self.first), capture_output=True, timeout=60, check=False)
        self.assertEqual(proc.returncode, 130, (proc.stdout, proc.stderr))
        self.assertFalse(proc.stdout)

    def test_new_job_recovers_lost_ack_and_authenticates_private_evidence(self):
        before = self.before()
        capabilities = self.call("capabilities")
        self.assertEqual(capabilities["profiles"][0]["model"], "synthetic-model")
        self.interrupt(after_generation=True)
        self.assertEqual(self.count(), 1)
        receipt = self.paths["controller"] / "propose-receipt.json"
        self.assertFalse(receipt.exists())
        original = self.call("read")
        self.assertEqual(original["state"], "proposal_ready")
        self.assertFalse(receipt.exists())
        another = self.root / "different-comment"
        case = json.loads(self.paths["case"].read_bytes())
        another.write_bytes(canonical(FIXTURE["event"](case, source_id=555)))
        self.call("read", request=another, error="autofix_host_admission_invalid")
        self.assertEqual(self.call("propose"), original)
        self.assertTrue(receipt.is_file())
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
        self.call("read", "--review-service", self.paths["service"], error="autofix_host_service_required")
        self.call("read", "--patch-output", patch, error="autofix_host_service_required")
        self.call("read", "--review-service", self.second, "--patch-output", patch,
                  error="autofix_host_service_mismatch")
        self.assertFalse(patch.exists())
        self.assertEqual(self.call("read", "--review-service", self.paths["service"], "--patch-output", patch), original)
        self.assertEqual(stat.S_IMODE(patch.stat().st_mode), 0o400)
        self.assertEqual(sha(patch.read_bytes()), original["patch_sha256"])
        # A later job may observe the proposal without the service key. Neither
        # observation may create or rewrite the original witnesses or export.
        def witnesses():
            root = self.paths["controller"]
            return [(p.stat().st_ino, p.stat().st_mtime_ns, p.read_bytes())
                    for p in (root / "propose-intent.json", root / "propose-receipt.json", patch)]

        saved = witnesses()
        for _ in range(2):
            self.assertEqual(self.call("read", job=self.second), original)
            self.assertEqual(witnesses(), saved)
            self.assertEqual(self.count(), 1)
        with closing(Store(self.paths["state"], _lookup_only=True)) as store:
            evidence = verified_evidence(store, self.paths["document"], controller=self.paths["controller"],
                                         repository=self.paths["repository"])
            self.assertEqual(evidence, {"result": original, "baseline": before, "verification": proof})
            with self.assertRaises(CodeSenseiError):
                verified_evidence(store, self.paths["document"], controller=self.paths["controller"],
                                  repository=self.root / "other")
        self.assertEqual(self.count(), 1)

    def test_interleaved_registration_creates_only_the_winning_controller(self):
        p = self.paths
        losing, service = self.root / "late-controller", self.root / "late-service"
        command = self.argv("register", "--case", p["case"], "--repository", p["repository"],
                            "--oracle", p["oracle"], "--review-service", service, "--fixture", controller=losing)
        frozen = control.frozen_oracle

        def interleave(*args):
            result = frozen(*args)
            # The second installed CLI finishes registration during the first
            # client's independent source and oracle checks.
            self.register()
            return result

        with patch.object(control, "frozen_oracle", interleave), self.assertRaises(CodeSenseiError) as failure:
            autofix_host.command(parser().parse_args(list(map(str, command[1:]))))
        self.assertFalse(losing.exists())
        self.assertFalse(service.exists())
        self.assertEqual(failure.exception.code, "autofix_host_already_registered")
        self.authorize()
        self.assertEqual(self.count(), 0)

    def test_registration_rechecks_dedicated_state_after_source_validation(self):
        p = self.paths
        command = self.argv("register", "--case", p["case"], "--repository", p["repository"],
                            "--oracle", p["oracle"], "--review-service", p["service"], "--fixture")
        frozen = control.frozen_oracle

        def interleave(*args):
            result = frozen(*args)
            with Store(p["state"], _existing_only=True) as other:
                other.set_setting("unrelated-operation", {"state": "held"})
            return result

        with patch.object(control, "frozen_oracle", interleave), self.assertRaises(CodeSenseiError) as failure:
            autofix_host.command(parser().parse_args(list(map(str, command[1:]))))
        self.assertEqual(failure.exception.code, "autofix_host_state_not_dedicated")
        self.assertFalse(p["controller"].exists())
        self.assertFalse(p["service"].exists())
        with Store(p["state"], _lookup_only=True) as store:
            self.assertEqual(store.setting("unrelated-operation"), {"state": "held"})
            self.assertIsNone(store.setting("autofix-host:registration"))
        self.assertEqual(self.count(), 0)

    def test_runtime_change_after_intent_cannot_launch_or_release_the_claim(self):
        self.before()
        intent = self.paths["controller"] / "propose-intent.json"
        runtime = control._runtime

        def upgraded(*args):
            measured = runtime(*args)
            if intent.exists():
                measured["package_sha256"] = "0" * 64
            return measured

        args = parser().parse_args(list(map(str, self.argv("propose")[1:])))
        with patch.object(control, "_runtime", upgraded), self.assertRaises(CodeSenseiError) as failure:
            autofix_host.command(args)
        self.assertEqual(failure.exception.code, "autofix_host_environment_changed")
        self.assertTrue(intent.is_file())
        for action in ("read", "propose"):
            result = self.call(action)
            self.assertEqual((result["state"], result["reason"]), ("held", "provider_operation_unobserved"))
        self.assertEqual(self.count(), 0)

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

    def test_historical_profile_cannot_substitute_boolean_for_integer_limit(self):
        self.register()
        with closing(Store(self.paths["state"], _existing_only=True)) as store:
            key = "provider-config:" + self.paths["document"]["configuration_sha256"]
            config = store.setting(key)
            config["limits"]["max_controller_submissions"] = True
            store.set_setting(key, config)
        direct = subprocess.run([CLI, "--state-dir", self.paths["state"], "autofix", "capabilities", "--json"],
                                cwd=self.first, env=self.env(self.first), check=True, capture_output=True, timeout=20)
        profile, = json.loads(direct.stdout)["data"]["profiles"]
        self.assertFalse(profile["available"])
        self.assertEqual(profile["reason"], "provider_configuration_changed")
        self.call("capabilities", error="provider_configuration_changed")
        self.authorize(error="provider_configuration_changed")
        self.assertFalse((self.paths["controller"] / "request.json").exists())
        self.assertEqual(self.count(), 0)

    def test_failed_lease_close_preserves_the_original_error(self):
        self.register()
        p = self.paths
        original = RuntimeError("operation interrupted")
        cleanup = OSError("lease close uncertain")

        def close(fd):
            os.close(fd)
            raise cleanup

        scoped_os = SimpleNamespace(**(vars(os) | {"close": close}))
        with Store(p["state"], _existing_only=True) as store:
            with (patch.object(control, "os", scoped_os), self.assertRaises(RuntimeError) as failure,
                  control.opened(store, p["controller"])):
                raise original
            self.assertIs(failure.exception, original)
            self.assertIs(failure.exception.__cause__, cleanup)
            with (patch.object(control, "os", scoped_os), self.assertRaises(OSError) as failure,
                  control.opened(store, p["controller"])):
                pass
            self.assertIs(failure.exception, cleanup)
            with control.opened(store, p["controller"]):
                pass
        self.assertEqual(self.count(), 0)

    def test_activation_only_parent_refuses_enrollment_and_generation(self):
        p = self.paths
        # The parent sees the installed wheel via PYTHONPATH. The same
        # interpreter in isolated mode sees only its empty environment.
        isolated = self.root / "activation-only"
        subprocess.run([sys.executable, "-I", "-B", "-m", "venv", "--symlinks", "--without-pip", isolated],
                       cwd=self.second, env={"PATH": os.defpath}, check=True, capture_output=True, timeout=30)
        env = {"PATH": os.defpath, "PYTHONPATH": str(Path(autofix_host.__file__).resolve().parents[1])}

        def refused(argv):
            result = subprocess.run([isolated / "bin" / "python", "-B", "-m", "code_sensei", *argv[1:]],
                                    cwd=self.second, env=env, capture_output=True, timeout=60)
            self.assertNotEqual(result.returncode, 0)
            self.assertFalse(result.stderr)
            error = json.loads(result.stdout)["errors"][0]
            self.assertEqual(error["code"], "autofix_host_installation_unproven")
            self.assertFalse(error["retryable"])
            self.assertEqual(self.count(), 0)

        refused(self.argv("register", "--case", p["case"], "--repository", p["repository"],
                          "--oracle", p["oracle"], "--review-service", p["service"], "--fixture"))
        self.assertFalse(p["controller"].exists())
        self.assertFalse(p["service"].exists())
        self.before()
        refused(self.argv("propose"))
        self.assertTrue((p["controller"] / "propose-intent.json").is_file())
        self.assertFalse((p["controller"] / "propose-receipt.json").exists())
        self.assertEqual(self.call("propose")["state"], "held")
        self.assertEqual(self.count(), 0)

    def test_isolated_interpreter_must_resolve_the_registered_installation(self):
        p = self.paths
        # A second interpreter can see a different package without activation.
        # It may not stand in for the distribution measured by the controller.
        isolated = self.root / "other-environment"
        subprocess.run([sys.executable, "-I", "-B", "-m", "venv", "--symlinks", "--without-pip", isolated],
                       cwd=self.second, env={"PATH": os.defpath}, check=True, capture_output=True, timeout=30)
        interpreter = str(isolated / "bin" / "python")
        site = subprocess.check_output([interpreter, "-I", "-B", "-c",
                                        "import sysconfig; print(sysconfig.get_path('purelib'))"],
                                       cwd=self.second, env={"PATH": os.defpath}, text=True, timeout=15)
        package = Path(site.strip()) / "code_sensei"
        package.mkdir()
        (package / "__init__.py").write_text("")
        command = self.argv("register", "--case", p["case"], "--repository", p["repository"],
                            "--oracle", p["oracle"], "--review-service", p["service"], "--fixture")
        with patch.object(control.sys, "executable", interpreter), self.assertRaises(CodeSenseiError) as failure:
            autofix_host.command(parser().parse_args(list(map(str, command[1:]))))
        self.assertEqual(failure.exception.code, "autofix_host_installation_unproven")
        self.assertFalse(p["controller"].exists())
        self.assertFalse(p["service"].exists())
        self.assertEqual(self.count(), 0)

    def test_isolated_entry_files_must_match_the_measured_wheel(self):
        p = self.paths
        command = self.argv("register", "--case", p["case"], "--repository", p["repository"],
                            "--oracle", p["oracle"], "--review-service", p["service"], "--fixture")
        check = control.check_isolated_owner
        for name in ("__init__", "__main__", "cli", "autofix_host"):
            def changed(directory, entries):
                self.assertEqual(set(entries), {"__init__", "__main__", "cli", "autofix_host"})
                check(directory, {**entries, name: "0" * 64})

            with self.subTest(name=name), patch.object(control, "check_isolated_owner", changed):
                with self.assertRaises(CodeSenseiError) as failure:
                    autofix_host.command(parser().parse_args(list(map(str, command[1:]))))
                self.assertEqual(failure.exception.code, "autofix_host_installation_unproven")
                self.assertFalse(p["controller"].exists())
                self.assertFalse(p["service"].exists())
        self.assertEqual(self.count(), 0)

    def test_isolated_interpreter_change_after_enrollment_cannot_generate(self):
        self.before()
        enabled = control.check_isolated_owner
        intent = self.paths["controller"] / "propose-intent.json"

        def changed(directory, entries):
            if intent.exists():
                entries = {**entries, "__main__": "0" * 64}
            enabled(directory, entries)

        args = parser().parse_args(list(map(str, self.argv("propose")[1:])))
        with patch.object(control, "check_isolated_owner", changed), self.assertRaises(CodeSenseiError) as failure:
            autofix_host.command(args)
        self.assertEqual(failure.exception.code, "autofix_host_installation_unproven")
        self.assertTrue(intent.exists())
        for action in ("read", "propose"):
            self.assertEqual(self.call(action)["state"], "held")
        self.assertEqual(self.count(), 0)

    def test_read_rejects_a_mismatched_existing_intent_before_native_lookup(self):
        self.before()
        self.interrupt(after_generation=False)
        args = parser().parse_args(list(map(str, self.argv("read")[1:])))
        observe = control.Controller.observe
        with (patch.object(autofix_host.autofix, "read", side_effect=AssertionError("unexpected lookup")),
              patch.object(control.Controller, "record", side_effect=AssertionError("unexpected record"))):
            for field in ("operation_key", "request_sha256", "predecessor_sha256"):
                def different(host, name):
                    value = observe(host, name)
                    if name == "propose-intent":
                        return {**value, field: "0" * 64}
                    return value

                with self.subTest(field=field), patch.object(control.Controller, "observe", different):
                    with self.assertRaises(CodeSenseiError) as failure:
                        autofix_host.command(args)
                    self.assertEqual(failure.exception.code, "autofix_host_intent_mismatch")
        self.assertEqual(self.count(), 0)

    def test_plain_read_does_not_create_or_update_a_proposal(self):
        self.before()
        p = self.paths
        files = [p["controller"] / f"propose-{name}.json" for name in ("intent", "receipt")]
        args = parser().parse_args(list(map(str, self.argv("read")[1:])))
        with (patch.object(control.Controller, "record", side_effect=AssertionError("unexpected record")),
              patch.object(autofix_host, "_generate", side_effect=AssertionError("unexpected generation"))):
            with self.assertRaises(CodeSenseiError) as failure:
                autofix_host.command(args)
            self.assertEqual(failure.exception.code, "autofix_host_intent_missing")
            self.assertTrue(all(not path.exists() for path in files))
            self.assertEqual(self.count(), 0)
            original = self.call("propose")
            before = [path.read_bytes() for path in files]
            self.assertEqual(autofix_host.command(args)[0], original)
            self.assertEqual([path.read_bytes() for path in files], before)
        self.assertEqual(self.count(), 1)

    def test_native_child_fails_before_submission_and_is_not_relaunched(self):
        self.before()
        p = self.paths
        codes = []

        def stop(command, **options):
            # A lost request at child startup makes the installed CLI exit nonzero.
            original = p["controller"] / "request.json"
            aside = original.with_name("request-offline")
            original.rename(aside)
            try:
                result = subprocess.run(command, **options)
                codes.append(result.returncode)
                return result
            finally:
                aside.rename(original)

        child = SimpleNamespace(run=stop, DEVNULL=subprocess.DEVNULL, TimeoutExpired=subprocess.TimeoutExpired)
        args = parser().parse_args(list(map(str, self.argv("propose")[1:])))
        with patch.object(autofix_host, "subprocess", child):
            observed, _ = autofix_host.command(args)
        self.assertEqual(len(codes), 1)
        self.assertNotEqual(codes[0], 0)
        self.assertEqual(observed["state"], "held")
        self.assertTrue((p["controller"] / "propose-intent.json").exists())
        self.assertFalse((p["controller"] / "propose-receipt.json").exists())
        for action in ("read", "propose"):
            self.assertEqual(self.call(action), observed)
        self.assertEqual(self.count(), 0)

    def test_phase_uses_installed_interpreter_without_environment_activation(self):
        self.before()
        launches = []

        def run(command, **options):
            self.assertEqual(command[:5], [sys.executable, "-I", "-B", "-m", "code_sensei"])
            self.assertEqual(options["env"], {"PATH": os.defpath, "LC_ALL": "C"})
            result = subprocess.run(command, **options)
            launches.append(result.returncode)
            return result

        child = SimpleNamespace(run=run, DEVNULL=subprocess.DEVNULL, TimeoutExpired=subprocess.TimeoutExpired)
        args = parser().parse_args(list(map(str, self.argv("propose")[1:])))
        with patch.object(autofix_host, "subprocess", child):
            observed, _ = autofix_host.command(args)
        self.assertEqual(launches, [0])
        self.assertEqual(observed["state"], "proposal_ready")
        self.assertEqual(self.call("read"), observed)
        self.assertEqual(self.count(), 1)

    def test_registration_preflight_sees_only_committed_settings(self):
        p = self.paths
        case = json.loads(p["case"].read_bytes())
        with Store(p["state"], _existing_only=True) as other, Store(p["state"], _existing_only=True) as observer:
            expected = control._registration_runtime(observer, case, str(p["repository"]))
            with other.transaction() as db:
                db.execute("INSERT INTO settings VALUES (?,?)", ("unrelated-operation", "{}"))
                self.assertIsNone(observer.setting("unrelated-operation"))
                self.assertEqual(control._registration_runtime(observer, case, str(p["repository"])), expected)
            with self.assertRaises(CodeSenseiError) as rejected:
                control._registration_runtime(observer, case, str(p["repository"]))
            self.assertEqual(rejected.exception.code, "autofix_host_state_not_dedicated")
        self.assertFalse(p["controller"].exists())
        self.assertEqual(self.count(), 0)

    def test_native_reservation_during_authorization_wait_prevents_staging(self):
        self.register()
        p = self.paths
        with Store(p["state"], _existing_only=True) as store, control.opened(store, p["controller"]) as host:
            transaction = store.transaction
            key = "autofix-subject:" + p["document"]["operation_key"]

            @contextmanager
            def interleave():
                with Store(p["state"], _existing_only=True) as other:
                    other.set_setting(key, {"state": "held"})
                with transaction() as db:
                    yield db

            with patch.object(store, "transaction", interleave), self.assertRaises(CodeSenseiError) as failure:
                host.authorize(p["document"], p["service"], p["admission"])
            self.assertEqual(failure.exception.code, "autofix_host_existing_operation")
            self.assertEqual(store.setting(key), {"state": "held"})
            self.assertIsNone(store.setting("autofix-host:authorized"))
        self.assertFalse((p["controller"] / "request.json").exists())
        self.assertFalse(p["admission"].exists())

    def test_service_change_before_commit_leaves_only_a_conflict(self):
        self.register()
        p = self.paths
        write = control._write

        def changed(root, name, raw):
            write(root, name, raw)
            if name == "authorized.json":
                key = p["service"] / "admission.key"
                key.chmod(0o600)
                key.write_bytes(b"x" * 32)
                key.chmod(0o400)

        with Store(p["state"], _existing_only=True) as store, control.opened(store, p["controller"]) as host:
            with patch.object(control, "_write", changed), self.assertRaises(CodeSenseiError) as failure:
                host.authorize(p["document"], p["service"], p["admission"])
            self.assertEqual(failure.exception.code, "autofix_host_service_mismatch")
            self.assertIsNone(store.setting("autofix-host:authorized"))
            self.assertTrue((p["controller"] / "authorized.json").exists())
            with self.assertRaises(CodeSenseiError) as conflict:
                host.observe("authorized")
            self.assertEqual(conflict.exception.code, "autofix_host_checkpoint_mismatch")
        self.assertFalse(p["admission"].exists())
        self.assertEqual(self.count(), 0)

    def test_read_without_proposal_receipt_rechecks_binding_between_phases(self):
        self.before()
        self.interrupt(after_generation=True)
        p = self.paths
        receipt = p["controller"] / "propose-receipt.json"
        verified = self.call("verify")
        self.assertEqual(verified["status"], "verified")
        original = self.call("read")
        self.assertEqual(original["state"], "proposal_ready")
        self.assertFalse(receipt.exists())
        # Calling the helpers with a writable Store must still be an
        # observation. The CLI's lookup-only connection is independent.
        with (Store(p["state"], _existing_only=True) as store, control.opened(store, p["controller"]) as host,
              patch.object(control.Controller, "record", side_effect=AssertionError("unexpected receipt")),
              patch.object(autofix_host, "_generate", side_effect=AssertionError("unexpected launch"))):
            changes = store.db.total_changes
            previous = autofix_host._baseline(host, p["document"])
            self.assertEqual(autofix_host._proposal(host, p["document"], previous), original)
            self.assertEqual(store.db.total_changes, changes)
        self.assertFalse(receipt.exists())
        self.assertEqual(self.count(), 1)
        before = autofix_host._baseline

        def changed(*args):
            result = before(*args)
            path = p["controller"] / "request.json"
            path.chmod(0o600)
            path.write_bytes(b"{}")
            path.chmod(0o400)
            return result

        args = parser().parse_args(list(map(str, self.argv("read")[1:])))
        with (patch.object(autofix_host, "_baseline", changed),
              patch.object(autofix_host.autofix, "read", wraps=autofix_host.autofix.read) as native,
              self.assertRaises(CodeSenseiError) as failure):
            autofix_host.command(args)
        self.assertEqual(failure.exception.code, "autofix_host_admission_mismatch")
        native.assert_not_called()
        self.assertFalse(receipt.exists())
        self.assertEqual(self.count(), 1)

    def test_authorization_expiry_while_waiting_for_state_cannot_commit(self):
        self.register()
        p = self.paths
        request = dict(p["document"], expires_at=p["document"]["expires_at"] - 600)
        with Store(p["state"], _existing_only=True) as store, control.opened(store, p["controller"]) as host:
            transaction = store.transaction
            clock = [request["expires_at"] - 1]

            @contextmanager
            def after_wait():
                with transaction() as db:
                    clock[0] += 1
                    yield db

            with (patch.object(store, "transaction", after_wait),
                  patch("code_sensei.autofix_contract.time", SimpleNamespace(time=lambda: clock[0])),
                  self.assertRaises(CodeSenseiError) as error):
                host.authorize(request, p["service"], p["admission"])
            self.assertEqual(error.exception.code, "autofix_expired")
            self.assertIsNone(store.setting("autofix-host:authorized"))
        self.assertFalse((p["controller"] / "authorized.json").exists())
        self.assertFalse((p["controller"] / "request.json").exists())
        self.assertFalse(p["admission"].exists())
        self.assertEqual(self.count(), 0)

    def test_lease_must_remain_current_after_baseline_intent(self):
        self.register()
        self.authorize()
        p = self.paths
        record = control.Controller.record
        current = control.Controller.current
        committed = False

        def save(host, name, data, *, request):
            nonlocal committed
            record(host, name, data, request=request)
            if name == "baseline-intent":
                committed = True

        def check(host):
            if committed:
                control.refuse("autofix_host_lease_changed")
            current(host)

        args = parser().parse_args(list(map(str, self.argv("baseline")[1:])))
        with (patch.object(control.Controller, "record", save),
              patch.object(control.Controller, "current", check),
              patch.object(autofix_host.autofix_verify, "baseline", wraps=autofix_host.autofix_verify.baseline) as native,
              self.assertRaises(CodeSenseiError) as error):
            autofix_host.command(args)
        self.assertEqual(error.exception.code, "autofix_host_lease_changed")
        native.assert_not_called()
        self.assertTrue((p["controller"] / "baseline-intent.json").is_file())
        self.assertFalse((p["controller"] / "baseline-receipt.json").exists())
        self.assertEqual(self.count(), 0)

    def test_historical_observation_rechecks_request_expiry_at_return(self):
        p = self.paths
        request = dict(p["document"], expires_at=p["document"]["expires_at"] - 600)
        p["request"].write_bytes(canonical(request))
        self.before()
        self.call("propose")
        self.assertEqual(self.call("verify")["status"], "verified")
        clock = [request["expires_at"] - 1]
        verify = autofix_host.autofix_verify.verify

        def finish(*args, **kwargs):
            result = verify(*args, **kwargs)
            clock[0] += 1
            return result

        with (Store(p["state"], _lookup_only=True) as store,
              patch("code_sensei.autofix_contract.time", SimpleNamespace(time=lambda: clock[0])),
              patch.object(autofix_host.autofix_verify, "verify", finish),
              self.assertRaises(CodeSenseiError) as error):
            verified_evidence(store, request, controller=p["controller"])
        self.assertEqual(error.exception.code, "autofix_expired")
        self.assertEqual(clock[0], request["expires_at"])
        self.assertEqual(self.count(), 1)

    def changed_during_authorization(self, path, reason):
        self.register()
        p = self.paths
        original = control._write

        def change(root, name, raw):
            original(root, name, raw)
            if name == "request.json":
                path.chmod(0o600)
                path.write_bytes(b"{}" if path.name == name else b"x" * 32)
                path.chmod(0o400)

        with closing(Store(p["state"], _existing_only=True)) as store:
            with (patch.object(control, "_write", change), self.assertRaises(CodeSenseiError) as failure,
                  control.opened(store, p["controller"]) as host):
                host.authorize(p["document"], p["service"], p["admission"])
            self.assertEqual(failure.exception.code, reason)
            self.assertIsNone(store.setting("autofix-host:authorized"))
        self.assertFalse((p["controller"] / "authorized.json").exists())
        self.assertFalse(p["admission"].exists())
        self.assertEqual(self.count(), 0)

    def test_staged_request_must_match_before_authorization(self):
        self.changed_during_authorization(self.paths["controller"] / "request.json", "autofix_host_admission_mismatch")

    def test_controller_key_must_still_match_before_authorization(self):
        self.changed_during_authorization(self.paths["controller"] / "controller.key", "autofix_host_lease_changed")

    def test_review_key_must_still_match_before_authorization(self):
        self.changed_during_authorization(self.paths["service"] / "admission.key", "autofix_host_service_mismatch")

    def test_truncated_service_key_cannot_stage_a_request(self):
        self.register()
        key = self.paths["service"] / "admission.key"
        key.chmod(0o600)
        key.write_bytes(b"x" * 31)
        key.chmod(0o400)
        self.authorize(error="autofix_host_service_mismatch")
        self.assertFalse((self.paths["controller"] / "request.json").exists())

    def test_absent_authorization_or_proof_cannot_start_a_phase(self):
        self.register()
        p = self.paths
        with (Store(p["state"], _lookup_only=True) as store, self.assertRaises(CodeSenseiError) as failure):
            verified_evidence(store, p["document"], controller=p["controller"])
        self.assertEqual(failure.exception.code, "autofix_host_admission_mismatch")
        self.authorize()
        missing = self.root / "absent-admission"
        for action in ("read", "baseline", "verify"):
            self.call(action, admission=missing, error="artifact_file_invalid")
        self.assertFalse(any(p["controller"].glob("*-intent.json")))
        self.assertEqual(self.count(), 0)

    def test_lost_admission_output_preserves_exact_original_binding(self):
        self.register()
        p = self.paths
        occupied = self.root / "existing-output"
        occupied.write_bytes(b"occupied")
        self.authorize(output=occupied, error="artifact_file_invalid")
        self.assertEqual(occupied.read_bytes(), b"occupied")
        self.assertFalse((p["controller"] / "request.json").exists())
        original = control._write

        def lose(root, name, raw):
            if root / name == p["admission"]:
                raise OSError("interrupted proof copy")
            original(root, name, raw)

        with (closing(Store(p["state"], _existing_only=True)) as store, patch.object(control, "_write", lose),
              self.assertRaises(OSError), control.opened(store, p["controller"]) as host):
            host.authorize(p["document"], p["service"], p["admission"])
        retained = p["controller"] / "authorized.json"
        first = retained.read_bytes()
        self.assertFalse(p["admission"].exists())
        shorter = self.root / "shorter"
        shorter.write_bytes(canonical(p["document"] | {"expires_at": p["document"]["expires_at"] - 1}))
        self.authorize(request=shorter, error="autofix_host_case_consumed")
        self.assertFalse(p["admission"].exists())
        self.authorize()
        self.assertEqual(retained.read_bytes(), first)
        self.assertEqual(self.call("baseline")["status"], "reproduced")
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
        for action in ("baseline", "verify"):
            self.call(action, request=another, error="autofix_host_admission_invalid")
        self.call("verify", "--read-only", error="autofix_host_intent_missing")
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

    def test_native_child_loss_after_submission_never_reopens_the_claim(self):
        self.before()
        # Only the disposable child stops. The inert provider has completed,
        # but no terminal proposal event has been committed.
        program = """
import os
from code_sensei import cli, local_provider_runtime as owner
original = owner._event
def stop(store, record, root, state, **fields):
    if state == 'proposal_ready':
        os._exit(73)
    return original(store, record, root, state, **fields)
owner._event = stop
raise SystemExit(cli.main())
"""

        def interrupted(command, **options):
            self.assertEqual(command[1:5], ["-I", "-B", "-m", "code_sensei"])
            self.assertIs(options.pop("check"), False)
            child = subprocess.run([*command[:3], "-c", program, *command[5:]], check=False, **options)
            self.assertEqual(child.returncode, 73)
            return child

        child = SimpleNamespace(run=interrupted, DEVNULL=subprocess.DEVNULL, TimeoutExpired=subprocess.TimeoutExpired)
        args = parser().parse_args(list(map(str, self.argv("propose")[1:])))
        with patch.object(autofix_host, "subprocess", child):
            observed, _ = autofix_host.command(args)
        self.assertEqual(observed["state"], "held")
        self.assertEqual(self.count(), 1)
        for action in ("read", "propose"):
            self.assertEqual(self.call(action), observed)
        self.assertEqual(self.count(), 1)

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
        self.assertEqual(self.call("revoke")["state"], "revoked")
        self.call("propose", error="autofix_host_revoked")
        self.assertTrue((self.paths["controller"] / "baseline-receipt.json").exists())
        self.assertEqual(self.count(), 0)

    def test_missing_registered_controller_cannot_confirm_revocation(self):
        self.register()
        error = self.call("revoke", controller="relative", error="autofix_host_path_invalid")
        self.assertEqual(error["effect_outcome"], "not_sent")
        self.paths["controller"].rename(self.root / "unavailable")
        error = self.call("revoke", error="autofix_host_original_unavailable")
        self.assertEqual(error["effect_outcome"], "uncertain")
        self.assertFalse(self.paths["controller"].exists())
        with closing(Store(self.paths["state"], _lookup_only=True)) as store:
            self.assertIsNone(store.setting("autofix-host:revoked"))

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
                controller = self.paths["controller"]
                self.assertTrue((controller / "propose-intent.json").is_file())
                self.assertFalse((controller / "propose-receipt.json").exists())
                self.call("read", error="autofix_host_busy")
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

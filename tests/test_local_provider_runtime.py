"""Configured owner conformance with inert synthetic native observations.

No vendor executable, network, credentials or historical State is used.
"""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch, Mock

from code_sensei.api import RunService
from code_sensei.errors import CodeSenseiError
from code_sensei import local_provider_runtime as owner
from code_sensei.process import ProcessReceipt, ProcessResult, ProcessBoundaryError
from code_sensei.validation import canonical_bytes, digest
from test_local_provider_adapters import configuration, wire


@unittest.skipUnless(os.name == "posix", "Configured POSIX owner")
class ProviderOwnerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name).resolve()
        self.repo = self.root / "repo"
        self.repo.mkdir()
        self.env = patch.dict(os.environ, {"GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"})
        self.env.start()
        os.environ.pop("CODEX_HOME", None)  # Tests never inspect an operator root.
        for args in (("init", "-b", "main"), ("config", "user.name", "Synthetic Operator"),
                     ("config", "user.email", "synthetic@example.invalid"), ("config", "commit.gpgsign", "false")):
            self.git(*args)
        (self.repo / "reference.txt").write_text("Public reference.\n")
        self.git("add", ".")
        self.git("commit", "-m", "Synthetic baseline")
        self.base = self.git("rev-parse", "HEAD")
        self.exe = self.root / "inert-not-an-executable"
        self.exe.write_bytes(b"Synthetic descriptor bytes; never executed")
        self.exe.chmod(0o700)
        self.sha = hashlib.sha256(self.exe.read_bytes()).hexdigest()
        self.service = RunService(self.root / "state")
        self.calls = []

    def tearDown(self):
        self.service.close()
        self.env.stop()
        self.temp.cleanup()

    def git(self, *args):
        return subprocess.run(["git", "-c", "core.hooksPath=" + os.devnull, "-C", str(self.repo), *args],
                              capture_output=True, check=True, timeout=15).stdout.decode().strip()

    def request(self, **kw):
        return {"repository": str(self.repo), "base_commit": self.base,
                "task": "Create the declared public module.", "read_paths": ["reference.txt"],
                "writable_paths": ["new.py"]} | kw

    def configure(self, provider="codex", **fields):
        config = configuration(provider)
        config.update(fields)
        config["adapter_configuration"]["executable"] = {"path": str(self.exe), "sha256": self.sha, "version": "synthetic"}
        return self.service.configure_provider(provider, config)

    def claims(self):
        return self.service._store.db.execute("SELECT count(*) FROM settings WHERE name LIKE 'configured-provider-claim:%'").fetchone()[0]

    def route_configuration(self, backend="native-chatgpt"):
        from test_codex_route_profile import route_profile
        value = route_profile(backend)
        value["adapter_configuration"]["executable"] = {"path":str(self.exe),"sha256":self.sha,"version":"0.163.0"}
        return value

    def test_unconfigured_proposal_refuses_before_owner(self):
        self.configure()
        # Configuring an available runtime isn't selecting it as a default.
        with patch.dict(os.environ, {}, clear=True), patch.object(owner, "_process") as native:
            with self.assertRaises(CodeSenseiError) as caught:
                self.service.run_provider(request=self.request())
        native.assert_not_called()
        self.assertEqual(caught.exception.code, "llm_route_unconfigured")
        self.assertEqual(self.claims(), 0)

    def test_shared_proposal_route_is_frozen_on_keyed_replay(self):
        profile = self.configure()
        (self.repo / ".sensei.yml").write_text(
            "schema: 1\nllm:\n  tools:\n    code:\n      stages:\n"
            "        proposal: {provider: codex, model: " + profile["model"] + "}\n",
            encoding="utf-8",
        )
        with patch.object(owner, "_process", side_effect=self.process) as native:
            result = self.service.run_provider(request=self.request(), operation_key="routed-once")
        native.assert_called_once()
        self.assertEqual(result["state"], "proposal_ready")
        with patch.dict(os.environ, {"SENSEI_PROVIDER": "openai-compatible", "SENSEI_MODEL": "other"}), \
                patch.object(owner, "_process") as native:
            repeated = self.service.run_provider(request=self.request(), operation_key="routed-once")
        native.assert_not_called()
        self.assertEqual(repeated["run_id"], result["run_id"])
        self.assertEqual(repeated["configuration_digest"], result["configuration_digest"])
        self.assertEqual(self.claims(), 1)

    def test_proposal_effort_must_match_existing_profile_and_is_frozen_on_replay(self):
        profile = self.configure()
        effort = profile["reasoning_effort"]
        with patch.object(owner, "_process") as process:
            with self.assertRaises(CodeSenseiError) as caught:
                self.service.run_provider("codex", reasoning="off", request=self.request())
        process.assert_not_called()
        self.assertEqual(caught.exception.code, "llm_route_incompatible")
        with patch.dict(os.environ, {"SENSEI_CODE_PROPOSAL_REASONING": effort}), \
                patch.object(owner, "_process", side_effect=self.process) as process:
            original = self.service.run_provider("codex", request=self.request(), operation_key="effort")
        self.assertEqual(original["state"], "proposal_ready")
        argv = process.call_args.args[2]["argv"]
        self.assertIn("model_reasoning_effort=" + json.dumps(effort), argv)
        with patch.dict(os.environ, {"SENSEI_CODE_PROPOSAL_REASONING": "off"}), \
                patch.object(owner, "_process") as process:
            replay = self.service.run_provider("codex", request=self.request(), operation_key="effort")
        vector_path = Path(__file__).parent / "fixtures/llm-routing/provider-capability-v1/vectors.json"
        vector = next(v for v in json.loads(vector_path.read_bytes())["resolution"] if v["id"] == "retained-operation")
        self.assertEqual(process.call_count, vector["expect"]["new_provider_calls"])
        self.assertEqual(vector["expect"]["receipt_route"], "original")
        self.assertEqual(replay["run_id"], original["run_id"])
        self.assertEqual(replay["configuration_digest"], original["configuration_digest"])

    def test_proposal_provider_change_cannot_use_a_different_profile_model(self):
        self.configure()
        with patch.dict(os.environ, {"SENSEI_CODE_PROPOSAL_MODEL": "different"}), \
                patch.object(owner, "_process") as native, self.assertRaises(CodeSenseiError) as caught:
            self.service.run_provider("codex", request=self.request())
        self.assertEqual(caught.exception.code, "llm_route_incompatible")
        native.assert_not_called()
        self.assertEqual(self.claims(), 0)

    def test_explicit_native_route_uses_the_same_owner_and_persists_requested_not_proven_identity(self):
        config = self.route_configuration()
        view = self.service.configure_provider("codex",config)
        self.assertEqual(view["requested_route"],config["route"])
        self.assertEqual(view["capabilities"]["authenticated_account"],"unknown")
        def process(configured, prepared, invocation, **callbacks):
            self.assertIn('openai_base_url="https://chatgpt.com/backend-api/codex"',invocation["argv"])
            self.assertEqual(prepared["route_digest"],digest(config["route"]))
            self.assertNotIn("--ignore-user-config",invocation["argv"])
            self.assertFalse(any("forced_login_method" in arg for arg in invocation["argv"]))
            return self.process(configured,prepared,invocation,**callbacks)
        with patch.object(owner,"_process",side_effect=process):
            result = self.service.run_provider("codex",request=self.request())
        self.assertEqual(result["state"],"proposal_ready")
        self.assertEqual(result["requested_route"],config["route"])
        self.assertEqual(result["remote_usage"],"unknown")
        self.assertEqual(result["capture"]["schema_version"],"2.0")
        self.assertIn("structured_result_reference",result["observation"])
        self.assertEqual(self.claims(),1)

    def test_explicit_proxy_route_binds_existing_native_roots_without_reading_auth(self):
        config = self.route_configuration("existing-ollama-proxy")
        native = self.root/"existing-native-root";native.mkdir()
        (native/"auth.json").write_text("Synthetic sentinel; never read by the framework.\n")
        config["native_roots"] = {"CODEX_HOME":str(native)}
        self.service.configure_provider("codex",config)
        def process(configured,prepared,invocation,**callbacks):
            self.assertEqual(invocation["env_overrides"],{"CODEX_HOME":str(native)})
            self.assertIn('openai_base_url="http://127.0.0.1:11434/api/codex/v1"',invocation["argv"])
            self.assertNotIn("--oss",invocation["argv"])
            self.assertNotIn("--local-provider",invocation["argv"])
            return self.process(configured,prepared,invocation,**callbacks)
        real_read = owner.read_regular
        def reading(root,name,**options):
            if Path(root)==native:self.fail("No native credential contents may be inspected")
            return real_read(root,name,**options)
        with patch.dict(os.environ,{"CODEX_HOME":"unselected ambient root"}), \
                patch.object(owner,"read_regular",side_effect=reading),patch.object(owner,"_process",side_effect=process):
            result = self.service.run_provider("codex",request=self.request())
        self.assertEqual(result["state"],"proposal_ready")
        self.assertEqual(result["requested_route"],config["route"])

    def test_route_and_profile_change_do_not_refund_a_consumed_legacy_intent(self):
        self.configure()
        with patch.object(owner,"_process",side_effect=self.process):
            original = self.service.run_provider("codex",request=self.request())
        self.service.configure_provider("codex",self.route_configuration("existing-ollama-proxy"))
        with patch.object(owner,"_process") as native,self.assertRaises(CodeSenseiError) as caught:
            self.service.run_provider("codex",request=self.request())
        self.assertEqual(caught.exception.code,"provider_already_submitted")
        self.assertEqual(self.claims(),1)
        native.assert_not_called()
        self.assertEqual(self.service._store.setting("provider-run:"+original["run_id"]),original)

    def test_codex_receives_only_declared_files_in_a_distinct_git_snapshot(self):
        self.configure()
        def process(config, prepared, invocation, **callbacks):
            workspace = Path(prepared["workspace"])
            self.assertEqual((workspace / "reference.txt").read_text(), "Public reference.\n")
            self.assertFalse((workspace / "new.py").exists())
            head = subprocess.run(["git", "-C", str(workspace), "rev-parse", "HEAD"],
                capture_output=True, check=True, timeout=15).stdout.decode().strip()
            self.assertNotEqual(head, self.base)
            self.assertNotIn("--skip-git-repo-check", invocation["argv"])
            return self.process(config, prepared, invocation, **callbacks)
        with patch.object(owner, "_process", side_effect=process):
            result = self.service.run_provider("codex", request=self.request())
        self.assertEqual(result["state"], "proposal_ready")
        self.assertEqual(result["workspace_snapshot"]["source_base_commit"], self.base)
        self.assertNotEqual(result["workspace_snapshot"]["head"], self.base)
        self.assertEqual(self.git("rev-parse", "HEAD"), self.base)
        self.assertEqual(self.git("status", "--porcelain=v1"), "")

    def test_owned_workspace_failure_precedes_provider_claim_and_dispatch(self):
        from code_sensei import local_provider_workspace as owned
        self.configure()
        failure = CodeSenseiError("provider_workspace_invalid", "Synthetic setup failure.", effect_outcome="not_sent")
        with patch.object(owned, "prepare_owned_workspace", side_effect=failure), \
                patch.object(owner, "_process") as native, self.assertRaises(CodeSenseiError) as caught:
            self.service.run_provider("codex", request=self.request())
        self.assertEqual(caught.exception.effect_outcome, "not_sent")
        self.assertEqual(self.claims(), 0)
        native.assert_not_called()

    def test_owned_workspace_tampering_keeps_native_gate_closed_and_claim_retained(self):
        self.configure()
        reached = []
        def process(config, prepared, invocation, **callbacks):
            path = Path(prepared["workspace"]) / "reference.txt"
            path.chmod(0o600)
            path.write_text("Changed after preparation.\n")
            callbacks["spawned"](ProcessReceipt("synthetic-invocation", 100, 100, 101, 1234567, self.sha))
            reached.append(True)
            self.fail("Native gate must remain closed")
        with patch.object(owner, "_process", side_effect=process), self.assertRaises(CodeSenseiError) as caught:
            self.service.run_provider("codex", request=self.request())
        self.assertEqual(caught.exception.effect_outcome, "uncertain")
        self.assertEqual(self.claims(), 1)
        self.assertEqual(reached, [])

    def test_legacy_and_empty_roots_refuse_any_ambient_codex_home_before_claim(self):
        for version in (1, 2, 3):
            fields = {"format": f"configured-provider-profile/{version}"}
            if version == 3:
                fields["native_roots"] = {}
            self.configure(**fields)
            for value in ("", "relative", "/synthetic/ambient-root"):
                with self.subTest(version=version, value=value), patch.dict(os.environ, {"CODEX_HOME": value}), \
                        patch.object(owner, "_process") as native:
                    with self.assertRaises(CodeSenseiError) as caught:
                        self.service.run_provider("codex", request=self.request())
                    self.assertEqual((caught.exception.code, caught.exception.effect_outcome),
                                     ("provider_native_root_unsupported", "not_sent"))
                    with self.assertRaises(CodeSenseiError):
                        self.configure(**fields)
                    native.assert_not_called()
            self.assertEqual(self.claims(), 0)
        self.assertEqual(self.service._store.db.execute("SELECT count(*) FROM settings WHERE name LIKE 'provider-run:%'").fetchone()[0], 0)

    def test_profile_three_default_root_keeps_existing_owner_entry(self):
        self.configure(format="configured-provider-profile/3", native_roots={})
        from code_sensei.executors.codex_cli import CodexCLI
        original = CodexCLI.run
        entries = []
        def counted(executor, *args, **kwargs):
            entries.append(executor.profile["format"])
            return original(executor, *args, **kwargs)
        def process(config, prepared, invocation, **callbacks):
            self.assertEqual(invocation["env_overrides"], {})
            return self.process(config, prepared, invocation, **callbacks)
        with patch.object(CodexCLI, "run", counted), patch.object(owner, "_process", side_effect=process):
            result = self.service.run_provider("codex", request=self.request())
        self.assertEqual(result["state"], "proposal_ready")
        self.assertEqual(entries, ["configured-provider-profile/3"])

    def test_explicit_root_overrides_ambient_without_opening_native_contents(self):
        root = self.root / "native-root"
        root.mkdir(mode=0o755)
        with patch.dict(os.environ, {"CODEX_HOME": "invalid ambient selection"}):
            self.configure(format="configured-provider-profile/3", native_roots={"CODEX_HOME": str(root)})
            def process(config, prepared, invocation, **callbacks):
                self.assertEqual(invocation["env_overrides"], {"CODEX_HOME": str(root)})
                return self.process(config, prepared, invocation, **callbacks)
            with patch.object(owner, "_process", side_effect=process):
                result = self.service.run_provider("codex", request=self.request())
        self.assertEqual(result["state"], "proposal_ready")
        config = self.service._store.setting("provider:codex")
        pointer = self.service._store.setting("provider-native-roots:" + config["digest"])
        bound = self.service._store.setting("provider-native-root-observation:" + pointer["observation_digest"])
        self.assertEqual(bound["configuration_digest"], config["digest"])
        self.assertEqual(bound["roots"]["CODEX_HOME"]["inode"], root.stat().st_ino)
        self.assertEqual(list(root.iterdir()), [])

    def test_native_root_must_exist_as_owned_directory_without_symlinks(self):
        file = self.root / "file"
        file.write_bytes(b"inert")
        target = self.root / "target"
        target.mkdir()
        link = self.root / "link"
        link.symlink_to(target, target_is_directory=True)
        for root in (self.root / "missing", file, link, link / "child"):
            with self.subTest(root=root), self.assertRaises(CodeSenseiError) as caught:
                self.configure(format="configured-provider-profile/3", native_roots={"CODEX_HOME": str(root)})
            self.assertEqual(caught.exception.code, "provider_native_root_unavailable")
        self.assertIsNone(self.service._store.setting("provider:codex"))
        self.assertEqual(self.claims(), 0)

    def test_replaced_root_refuses_until_explicit_reconfigure_retaining_history(self):
        root = self.root / "native-root"
        root.mkdir()
        fields = {"format": "configured-provider-profile/3", "native_roots": {"CODEX_HOME": str(root)}}
        self.configure(**fields)
        config = self.service._store.setting("provider:codex")
        old_pointer = self.service._store.setting("provider-native-roots:" + config["digest"])
        old_binding = self.service._store.setting("provider-native-root-observation:" + old_pointer["observation_digest"])
        self.configure(**fields)
        self.assertEqual(self.service._store.setting("provider-native-roots:" + config["digest"]), old_pointer)
        root.rename(self.root / "retained-original")
        with patch.object(owner, "_process") as native, self.assertRaises(CodeSenseiError) as caught:
            self.service.run_provider("codex", request=self.request())
        self.assertEqual((caught.exception.code, caught.exception.effect_outcome), ("provider_native_root_unavailable", "not_sent"))
        native.assert_not_called()
        root.mkdir()
        with patch.object(owner, "_process") as native:
            with self.assertRaises(CodeSenseiError) as caught:
                self.service.run_provider("codex", request=self.request())
            self.assertEqual((caught.exception.code, caught.exception.effect_outcome), ("provider_native_root_changed", "not_sent"))
            native.assert_not_called()
        self.assertEqual(self.claims(), 0)
        self.configure(**fields)
        new_pointer = self.service._store.setting("provider-native-roots:" + config["digest"])
        self.assertNotEqual(new_pointer, old_pointer)
        self.assertEqual(self.service._store.setting("provider-native-root-observation:" + old_binding["digest"]), old_binding)
        self.assertEqual(self.service._store.setting("provider:codex"), config)
        with patch.object(owner, "_process", side_effect=self.process):
            result = self.service.run_provider("codex", request=self.request())
        self.assertEqual(result["state"], "proposal_ready")
        self.assertEqual(result["native_root_binding"]["digest"], new_pointer["observation_digest"])

    def test_root_change_after_preparation_refuses_before_submission_claim(self):
        root = self.root / "native-root"
        root.mkdir()
        self.configure(format="configured-provider-profile/3", native_roots={"CODEX_HOME": str(root)})
        original = owner.verify_task
        def verify(*args, **kwargs):
            root.rename(self.root / "retained-original")
            root.mkdir()
            return original(*args, **kwargs)
        with patch.object(owner, "verify_task", side_effect=verify), patch.object(owner, "_process") as native, \
                self.assertRaises(CodeSenseiError) as caught:
            self.service.run_provider("codex", request=self.request())
        self.assertEqual((caught.exception.code, caught.exception.effect_outcome), ("provider_native_root_changed", "not_sent"))
        self.assertEqual(self.claims(), 0)
        native.assert_not_called()

    def test_replaced_root_at_gate_release_stops_without_releasing_target(self):
        root = self.root / "native-root"
        root.mkdir()
        self.configure(format="configured-provider-profile/3", native_roots={"CODEX_HOME": str(root)})
        def process(config, prepared, invocation, **callbacks):
            root.rename(self.root / "retained-original")
            root.mkdir()
            # A concurrent explicit reconfigure cannot replace this run's binding.
            self.service.configure_provider("codex", owner._passive(config))
            callbacks["spawned"](ProcessReceipt("synthetic", 100, 100, 101, 1234567, self.sha))
            self.fail("target gate released")
        with patch.object(owner, "_process", side_effect=process), self.assertRaises(CodeSenseiError) as caught:
            self.service.run_provider("codex", request=self.request())
        self.assertEqual(caught.exception.code, "provider_native_root_changed")
        self.assertEqual(self.claims(), 1)

    def test_explicit_reconfigure_retains_consumed_claim_and_old_run_binding(self):
        root = self.root / "native-root"
        root.mkdir()
        fields = {"format": "configured-provider-profile/3", "native_roots": {"CODEX_HOME": str(root)}}
        self.configure(**fields)
        with patch.object(owner, "_process", side_effect=self.process):
            first = self.service.run_provider("codex", request=self.request())
        old_binding = first["native_root_binding"]
        root.rename(self.root / "retained-original")
        root.mkdir()
        self.configure(**fields)
        with patch.object(owner, "_process") as native, self.assertRaises(CodeSenseiError) as caught:
            self.service.run_provider("codex", request=self.request())
        self.assertEqual(caught.exception.code, "provider_already_submitted")
        native.assert_not_called()
        self.assertEqual(self.service.inspect(first["run_id"])["native_root_binding"], old_binding)
        self.assertEqual(self.service._store.setting("provider-native-root-observation:" + old_binding["digest"]), old_binding)
        with patch.object(owner, "_process", side_effect=self.process):
            second = self.service.run_provider("codex", request=self.request(task="Create a separately authorized public module."))
        self.assertNotEqual(second["native_root_binding"]["digest"], old_binding["digest"])
        self.assertEqual(self.claims(), 2)

    def test_approved_key_rejects_real_plan_and_profile_changes_before_first_claim(self):
        request = self.request()
        approved = self.configure()["configuration_digest"]
        plan = self.service.prepare_provider_task("codex", request=request)
        args = dict(request=request, operation_key="prepared", expected_plan_digest=plan["digest"],
                    expected_configuration_digest=approved)

        def assert_unreserved(current_request):
            with patch.object(owner, "_process") as process, self.assertRaises(CodeSenseiError) as exc:
                self.service.run_provider("codex", **(args | {"request": current_request}))
            self.assertEqual((exc.exception.code, exc.exception.effect_outcome),
                             ("provider_approval_mismatch", "not_sent"))
            process.assert_not_called()
            self.assertIsNone(self.service._store.setting("configured-provider-operation:prepared"))
            self.assertEqual(self.claims(), 0)

        with self.subTest(changed="task", fixed="configuration"):
            revised = self.request(task="Create a different declared public module.")
            other = self.service.prepare_provider_task("codex", request=revised)
            self.assertNotEqual(other["digest"], plan["digest"])
            assert_unreserved(revised)

        with self.subTest(changed="configuration", fixed="task"):
            changed = self.configure(format="configured-provider-profile/3", native_roots={})
            self.assertNotEqual(changed["configuration_digest"], approved)
            self.assertEqual(self.service.prepare_provider_task("codex", request=request)["digest"], plan["digest"])
            assert_unreserved(request)

        self.assertEqual(self.configure()["configuration_digest"], approved)
        with patch.object(owner, "_process", side_effect=self.process) as process:
            result = self.service.run_provider("codex", **args)
            self.assertEqual(result["state"], "proposal_ready")
            self.assertEqual(self.service.provider_operation("codex", **args), result)
            reserved = self.service._store.setting("configured-provider-operation:prepared")
            self.assertEqual(reserved["plan_digest"], plan["digest"])
            self.assertEqual(reserved["configuration_digest"], approved)
            # Use both real digests from the alternate preparations, one at a
            # time. The request and key continue to identify the original run.
            for lookup in (self.service.run_provider, self.service.provider_operation):
                for change in ({"expected_plan_digest": other["digest"]},
                               {"expected_configuration_digest": changed["configuration_digest"]}):
                    with self.subTest(replay=lookup.__name__, changed=next(iter(change))):
                        with self.assertRaises(CodeSenseiError) as exc:
                            lookup("codex", **(args | change))
                        self.assertEqual((exc.exception.code, exc.exception.effect_outcome),
                                         ("provider_approval_mismatch", "uncertain"))
                        self.assertEqual(self.service._store.setting("configured-provider-operation:prepared"),
                                         reserved)
                self.assertEqual(lookup("codex", **args), result)
            process.assert_called_once()
        self.assertEqual(self.claims(), 1)

    def test_approved_key_preserves_an_interrupted_reservation_across_route_drift(self):
        request = self.request()
        route = self.configure()
        plan = self.service.prepare_provider_task("codex", request=request)
        pins = {"expected_plan_digest": plan["digest"],
                "expected_configuration_digest": route["configuration_digest"]}
        args = dict(request=request, operation_key="approved", **pins)
        # The plan can change between the initial reservation and the owner's
        # fresh preparation. Leave the original operation visible without retry.
        changed = plan | {"digest": "a" * 64}
        with (patch.object(owner, "prepare", side_effect=[plan, changed]),
              patch.object(owner, "_process") as process, self.assertRaises(CodeSenseiError) as exc):
            self.service.run_provider("codex", **args)
        self.assertEqual(exc.exception.code, "provider_operation_mismatch")
        process.assert_not_called()
        self.assertEqual(self.claims(), 0)
        original = self.service._store.setting("configured-provider-operation:approved")
        self.assertEqual(original["configuration_digest"], pins["expected_configuration_digest"])
        self.assertEqual(original["plan_digest"], pins["expected_plan_digest"])
        with patch.object(owner, "run") as run:
            held = self.service.provider_operation("codex", **args)
            self.assertEqual(held["run_id"], original["run_id"])
            self.assertEqual(held["native_state"], "unknown")
            self.assertFalse(held["automatic_retry_allowed"])
            self.assertEqual(self.service.run_provider("codex", **args), held)
            with self.assertRaises(CodeSenseiError) as uncertain:
                self.service.run_provider("codex", **(args | {"expected_plan_digest": changed["digest"]}))
            self.assertEqual(uncertain.exception.effect_outcome, "uncertain")
        run.assert_not_called()
        self.assertEqual(self.service._store.setting("configured-provider-operation:approved"), original)
        self.assertEqual(self.claims(), 0)

    def test_root_version_and_selection_changes_cannot_reset_consumed_claim(self):
        self.configure()
        with patch.object(owner, "_process", side_effect=self.process):
            self.service.run_provider("codex", request=self.request())
        root = self.root / "native-root"
        root.mkdir()
        config = owner._passive(self.service._store.setting("provider:codex"))
        config.update(format="configured-provider-profile/3", native_roots={"CODEX_HOME": str(root)})
        config["limits"]["attempt_seconds"] = 1440
        self.service.configure_provider("codex", config)
        with patch.object(owner, "_process") as native, self.assertRaises(CodeSenseiError) as caught:
            self.service.run_provider("codex", request=self.request())
        self.assertEqual(caught.exception.code, "provider_already_submitted")
        native.assert_not_called()
        self.assertEqual(self.claims(), 1)

    def test_process_environment_forwards_only_explicit_root_and_no_secrets(self):
        receipt = ProcessReceipt("synthetic", 100, 100, 101, 1234567, self.sha)
        process = ProcessResult(0, b"", b"", False, False, True, True, False, receipt, 1, 0, "linux-child-subreaper", False, None)
        prepared = {"remaining_budget": {"attempt_seconds": 720, "max_output_bytes": 1024},
                    "absolute_deadline": __import__('time').time()*1000+720000, "workspace": str(self.root)}
        ambient = {"HOME": "/synthetic/default-home", "CODEX_HOME": "/synthetic/ambient", "OPENAI_API_KEY": "synthetic-secret",
                   "ANTHROPIC_API_KEY": "synthetic-secret", "HTTPS_PROXY": "http://synthetic.invalid", "API_TOKEN": "synthetic-secret"}
        invocation = {"argv": [str(self.exe)], "stdin": b"", "env_overrides": {"CODEX_HOME": "/synthetic/selected"}}
        with patch.dict(os.environ, ambient, clear=True), patch.object(owner.sys, "platform", "linux"), \
                patch.object(owner, "run_bounded", return_value=process) as boundary:
            self.assertNotIn("CODEX_HOME", owner.minimal_environment())
            self.assertNotIn("CODEX_HOME", owner.minimal_environment(runtime_parent=True))
            owner._process({}, prepared, invocation, output_chunk=lambda *_: None, cancelled=lambda: False, spawned=lambda _: None)
        env = boundary.call_args.kwargs["env"]
        self.assertEqual(env["CODEX_HOME"], "/synthetic/selected")
        self.assertEqual(env["HOME"], ambient["HOME"])
        for key in ("OPENAI_API_KEY", "ANTHROPIC_API_KEY", "HTTPS_PROXY", "API_TOKEN"):
            self.assertNotIn(key, env)

    def process(self, config, prepared, invocation, *, output_chunk, cancelled, spawned, new_text="answer = 42\n"):
        self.calls.append(prepared)
        raw_chunk = output_chunk
        observed = 0
        def output_chunk(stream, data):
            nonlocal observed
            observed += len(data)
            raw_chunk(stream, data)
        receipt = ProcessReceipt("synthetic-invocation", 100, 100, 101, 1234567, self.sha)
        spawned(receipt)
        response = {"bundle_digest": prepared["bundle_digest"], "changes": {"new.py": new_text}}
        provider = prepared["provider"]
        if provider == "codex":
            output_chunk("stdout", wire({"type": "thread.started", "thread_id": "synthetic-session"},
                {"type": "turn.completed", "usage": {"input_tokens": 3}}))
            result = Path(prepared["result_file"])
            result.write_bytes(canonical_bytes(response))
            result.chmod(0o600)
        elif provider == "antigravity":
            schema = owner._adapters().proposal_schema(owner._passive(config), prepared)
            output_chunk("stdout", wire({"event": "init", "conversation_id": "synthetic-session", "init": {
                "cwd": prepared["workspace"], "model": "synthetic-model", "tools": [],
                "permission_mode": "request-review", "json_schema": schema}},
                {"event": "result", "result": {"conversation_id": "synthetic-session", "status": "SUCCESS",
                    "response": "Synthetic structured result", "structured_output": response,
                    "num_turns": 1, "duration_seconds": 1.0}}))
        else:
            common = {"session_id": prepared["attempt_id"], "parent_tool_use_id": None}
            output_chunk("stdout", wire(common | {"type": "system", "subtype": "init", "model": "synthetic-model", "tools": []},
                common | {"type": "result", "subtype": "success", "is_error": False,
                    "permission_denials": [], "structured_output": response}))
        return {"receipt": receipt.to_dict(), "root_exit_code": 0, "root_exit_observed": True,
                "group_termination_confirmed": True, "descendant_cessation": "unknown",
                "timed_out": False, "cancelled": False, "output_limited": False,
                "observed_output_bytes": observed, "termination_confirmed": False}

    def test_normal_api_stages_each_adapter_without_application_or_acceptance(self):
        for provider in ("codex", "antigravity", "claude-code"):
            with self.subTest(provider=provider):
                view = self.configure(provider)
                self.assertFalse(view["activation_required"])
                with patch.object(owner, "_process", side_effect=self.process):
                    result = self.service.run_provider(provider, request=self.request())
                self.assertEqual(result["state"], "proposal_ready")
                self.assertEqual(result["controller_submissions"], 1)
                self.assertEqual(result["remote_usage"], "unknown")
                self.assertFalse(result["acceptance_allowed"])
                self.assertFalse((self.repo / "new.py").exists())
                self.assertTrue(Path(result["proposal_path"]).read_bytes().startswith(b"diff --git "))
                self.assertEqual(self.service.inspect(result["run_id"])["state"], "proposal_ready")
                self.assertEqual(self.service.result(result["run_id"])["runtime_observation"]["local_termination"], "observed")
                receipt = self.service.cancel(result["run_id"], operation_key="cancel-"+provider,
                                              expected_revision=result["revision"])
                self.assertEqual(receipt["status"], "observation_only")
        self.assertEqual(len(self.calls), 3)

    def test_megabyte_response_is_separate_and_reference_is_verified(self):
        self.configure(format="configured-provider-profile/4", native_roots={}, limits={
            **configuration()["limits"], "attempt_seconds": 1440,
            "max_proposal_bytes": 1048576, "max_record_bytes": 4194304})
        plan = self.service.prepare_provider_task("codex", request=self.request())
        response = {"bundle_digest": plan["digest"], "changes": {"new.py": "\n"}}
        remaining = 1048576 - len(canonical_bytes(response))
        response["changes"]["new.py"] = "x" * remaining + "\n"
        self.assertEqual(len(canonical_bytes(response)), 1048576)
        decoder = Mock()
        decoder.finish.return_value = {"terminal_status": "completed", "protocol_errors": [],
                                       "structured_result": response}
        with patch.object(owner._adapters(), "decoder", return_value=decoder), \
                patch.object(owner, "_process", side_effect=self.process):
            result = self.service.run_provider("codex", request=self.request())
        self.assertEqual(result["state"], "proposal_ready")
        self.assertLess(len(canonical_bytes(result)), 1048576)
        self.assertIsNone(result["observation"]["structured_result"])
        reference = result["observation"]["structured_result_reference"]
        self.assertEqual(reference["bytes"], 1048576)
        path = Path(result["output"]) / reference["path"]
        self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), reference["sha256"])
        self.assertEqual(self.service.inspect(result["run_id"])["state"], "proposal_ready")
        path.chmod(0o600)
        path.write_bytes(b"{}")
        path.chmod(0o400)
        with self.assertRaises(CodeSenseiError):
            self.service.inspect(result["run_id"])
        self.assertEqual(self.claims(), 1)

    def test_changed_budget_or_transport_does_not_redispatch_consumed_intent(self):
        self.configure()
        with patch.object(owner, "_process", side_effect=self.process):
            first = self.service.run_provider("codex", request=self.request())
        expanded = self.request(task_limits={"max_read_paths": 33, "min_proposal_bytes": 4096})
        with patch.object(owner, "_process") as spawn:
            budget = self.service.provider_budget("codex", request=expanded)
            self.assertEqual(budget["capacity"]["blocking_limits"], [])
            self.assertNotEqual(budget["plan_digest"], first["request_digest"])
            with self.assertRaises(CodeSenseiError) as caught:
                self.service.run_provider("codex", request=expanded)
            self.assertEqual(caught.exception.code, "provider_already_submitted")
            spawn.assert_not_called()
            self.assertEqual(self.claims(), 1)
        with patch.object(owner, "_process") as spawn:
            with self.assertRaises(CodeSenseiError) as caught:
                self.service.run_provider("codex", request=self.request(artifact_format="unified-diff/1"))
            self.assertEqual(caught.exception.code, "provider_already_submitted")
            spawn.assert_not_called()
        self.assertEqual(self.service.result(first["run_id"])["controller_submissions"], 1)
        config=owner._passive(self.service._store.setting("provider:codex"))
        config["format"]="configured-provider-profile/2"
        config["limits"]["attempt_seconds"]=1440
        self.service.configure_provider("codex",config)
        with patch.object(owner,"_process") as spawn:
            with self.assertRaises(CodeSenseiError) as caught:
                self.service.run_provider("codex",request=self.request())
            self.assertEqual(caught.exception.code,"provider_already_submitted")
            spawn.assert_not_called()

    def test_model_free_preparation_and_budget_have_no_claim_or_native_effect(self):
        self.configure()
        with patch.object(owner, "_process") as native:
            plan = self.service.prepare_provider_task("codex", request=self.request())
            budget = self.service.provider_budget("codex", request=self.request())
            self.assertEqual(plan["digest"], budget["plan_digest"])
            blobs, trees = owner._projected_git_objects(
                {**plan["read_context"], **{p: s for p, s in plan["writable_outputs"].items() if s is not None}}
            )
            buckets = {oid[:2] for oid in blobs | trees}
            self.assertEqual(budget["capacity"]["required_workspace_entries"],
                             1 + owner.codex_git_entry_floor(len(blobs), object_directories=len(buckets),
                                                             tree_count=len(trees)))
            self.assertFalse(budget["response_fit_guaranteed"])
            native.assert_not_called()
        self.assertEqual(self.service._store.db.execute("SELECT count(*) FROM settings WHERE name LIKE 'configured-provider-claim:%'").fetchone()[0], 0)

    def test_codex_rejects_an_impossible_reference_count_before_observation(self):
        from code_sensei import workspace
        from code_sensei.local_provider_workspace import _MAX_ENTRIES

        self.configure()
        # The files and .git itself fit exactly. Even .git/HEAD cannot fit.
        count = _MAX_ENTRIES - 1
        request = self.request(read_paths=[f"ref-{i}" for i in range(count)],
                               task_limits={"max_read_paths": count})
        with (patch.object(workspace, "_git", wraps=workspace._git) as run_git,
              patch.object(owner, "_process") as native, self.assertRaises(CodeSenseiError) as caught):
            self.service.provider_budget("codex", request=request)
        self.assertEqual(caught.exception.code, "provider_capacity_insufficient")
        self.assertIn(f"workspace_entry_limit={_MAX_ENTRIES}", str(caught.exception))
        self.assertIn(f"at least {count + owner.codex_git_entry_floor(1)} entries", str(caught.exception))
        self.assertFalse(any(c.args[1] in ("ls-tree", "cat-file") for c in run_git.call_args_list))
        native.assert_not_called()
        self.assertEqual(self.claims(), 0)

    def test_codex_budget_counts_distinct_snapshot_entries_before_workspace_setup(self):
        from contextlib import redirect_stdout
        from io import StringIO

        from code_sensei.cli import main
        from code_sensei.local_provider_workspace import _MAX_ENTRIES

        # 31 branches of 32 entries and 31 files in a shared directory.
        # The 1,023 existing entries fit only if Git contents are omitted.
        branches = [f"ref{i}/" + "dir/" * 30 for i in range(31)]
        reads = [base + "doc.txt" for base in branches] + [branches[0] + f"other{i}.txt" for i in range(30)]
        existing = branches[0] + "edit.txt"
        for path in [*reads, existing]:
            target = self.repo / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text("example\n")
        self.git("add", ".")
        self.git("commit", "-m", "Nested reference set")
        self.base = self.git("rev-parse", "HEAD")
        self.configure()
        request = self.request(read_paths=reads, writable_paths=[existing, "new/path.txt"],
                               task_limits={"max_read_paths": len(reads)})
        task = self.root / "request.json"
        task.write_text(json.dumps(request))
        args = ["--state-dir", str(self.root / "state"), "--json", "provider-budget", "codex", "--request", str(task)]
        with (patch.object(owner, "_process") as native,
              patch.object(owner, "_projected_git_objects", wraps=owner._projected_git_objects) as project_objects,
              redirect_stdout(StringIO()) as out):
            self.assertEqual(main(args), 3)
            report = json.loads(out.getvalue())["data"]
            self.assertEqual(report["state"], "blocked")
            cap = report["capacity"]
            self.assertEqual(cap["blocking_limits"], ["workspace_entry_limit"])
            self.assertEqual(cap["workspace_entry_limit"], _MAX_ENTRIES)
            # Filesystem entries plus minimum Git metadata already exceed 1,024,
            # so projected Git tree hashing is skipped completely.
            project_objects.assert_not_called()
            required = len(branches) * 32 + 31 + owner.codex_git_entry_floor(1)
            self.assertEqual(cap["required_workspace_entries"], required)
            self.assertEqual(list(owner.capacity_shortfalls(report["limits"], cap)),
                             [("workspace_entry_limit", _MAX_ENTRIES, required)])
            native.assert_not_called()
        self.assertEqual(self.claims(), 0)

    def test_codex_floor_covers_initialized_git_ref_directories(self):
        from code_sensei.local_provider_workspace import prepare_owned_workspace

        self.configure()
        plan = self.service.prepare_provider_task("codex", request=self.request())
        budget = self.service.provider_budget("codex", request=self.request())
        work = self.root / "floor-work"
        ctrl = self.root / "floor-ctrl"
        work.mkdir(mode=0o700)
        ctrl.mkdir(mode=0o700)
        receipt = prepare_owned_workspace(plan, workspace=work, control_root=ctrl)
        inv = receipt["inventory"]
        for mandatory in (".git", ".git/HEAD", ".git/config", ".git/index", ".git/refs",
                          ".git/refs/heads", ".git/refs/heads/code-sensei-snapshot", ".git/refs/tags",
                          ".git/objects", ".git/objects/info", ".git/objects/pack"):
            self.assertIn(mandatory, inv)
        required = budget["capacity"]["required_workspace_entries"]
        self.assertLessEqual(required, len(inv))
        # Independently check minimum: 1 file + 11 mandatory entries + 1 commit + 1 root tree + 1 blob + >=1 bucket.
        self.assertGreaterEqual(required, 1 + 11 + 1 + 1 + 1 + 1)

    def test_codex_budget_counts_distinct_sibling_trees_and_deduplicates_identical_subtrees(self):
        from contextlib import redirect_stdout
        from io import StringIO
        from code_sensei.cli import main
        from code_sensei.local_provider_workspace import _MAX_ENTRIES

        # Wide shallow scope: 450 sibling directories with unique filenames sharing one blob.
        # 900 workspace entries + 1 blob + 451 distinct trees + object buckets exceeds 1,024.
        reads = [f"d{i:03d}/f{i:03d}.txt" for i in range(450)]
        for path in reads:
            target = self.repo / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text("example\n")
        self.git("add", ".")
        self.git("commit", "-m", "Wide shallow unique-name reference set")
        self.base = self.git("rev-parse", "HEAD")
        self.configure()
        request = self.request(read_paths=reads, writable_paths=["new/path.txt"],
                               task_limits={"max_read_paths": len(reads)})
        task = self.root / "wide_request.json"
        task.write_text(json.dumps(request))
        args = ["--state-dir", str(self.root / "state"), "--json", "provider-budget", "codex", "--request", str(task)]
        with (patch.object(owner, "_process") as native, redirect_stdout(StringIO()) as out):
            self.assertEqual(main(args), 3)
            report = json.loads(out.getvalue())["data"]
            self.assertEqual(report["state"], "blocked")
            cap = report["capacity"]
            self.assertEqual(cap["blocking_limits"], ["workspace_entry_limit"])
            blobs, trees = owner._projected_git_objects(
                {p: {"content": "example\n", "git_mode": "100644"} for p in reads}
            )
            self.assertEqual(len(blobs), 1)
            self.assertEqual(len(trees), 451)
            buckets = {oid[:2] for oid in blobs | trees}
            required = 900 + owner.codex_git_entry_floor(
                1, object_directories=len(buckets), tree_count=451)
            self.assertEqual(cap["required_workspace_entries"], required)
            self.assertGreater(required, _MAX_ENTRIES)
            native.assert_not_called()
        self.assertEqual(self.claims(), 0)

        # Identical sibling subtrees deduplicate to 2 trees (root + 1 shared subtree) and match Git.
        same_files = {f"d{i:03d}/same.txt": {"content": "example\n", "git_mode": "100644"} for i in range(450)}
        same_blobs, same_trees = owner._projected_git_objects(same_files)
        self.assertEqual(len(same_blobs), 1)
        self.assertEqual(len(same_trees), 2)
        # Mode change produces a distinct subtree object.
        mixed_files = dict(same_files)
        mixed_files["d000/same.txt"] = {"content": "example\n", "git_mode": "100755"}
        _, mixed_trees = owner._projected_git_objects(mixed_files)
        self.assertEqual(len(mixed_trees), 3)
        # Verify exact OID parity against real Git tree objects (including directory vs '-' sort order).
        parity_paths = {"a-b": "1\n", "a.txt": "2\n", "a/c.txt": "3\n"}
        for rel, content in parity_paths.items():
            target = self.repo / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content)
        self.git("add", ".")
        self.git("commit", "-m", "Tree sort parity")
        git_tree_lines = self.git("ls-tree", "-r", "-t", "HEAD").splitlines()
        actual_trees = {line.split()[2] for line in git_tree_lines if line.split()[1] == "tree"}
        actual_trees.add(self.git("rev-parse", "HEAD^{tree}"))
        actual_blobs = {line.split()[2] for line in git_tree_lines if line.split()[1] == "blob"}
        observed = {rel: {"content": content, "git_mode": "100644"} for rel, content in parity_paths.items()}
        # Include pre-existing file from setUp fixture if present.
        for rel in self.git("ls-files").splitlines():
            if rel not in observed:
                mode = self.git("ls-files", "-s", "--", rel).split()[0]
                observed[rel] = {"content": (self.repo / rel).read_text(), "git_mode": mode}
        calc_blobs, calc_trees = owner._projected_git_objects(observed)
        self.assertEqual(calc_blobs, actual_blobs)
        self.assertEqual(calc_trees, actual_trees)

    def test_budget_exposes_legacy_capacity_and_holds_before_submission(self):
        self.configure()
        request = self.request(task_limits={"min_proposal_bytes": 65537})
        with patch.object(owner, "_process") as native:
            budget = self.service.provider_budget("codex", request=request)
            self.assertEqual(budget["profile"], "configured-provider-profile/1")
            self.assertEqual(budget["capacity"]["blocking_limits"], ["max_proposal_bytes"])
            self.assertEqual(budget["capacity"]["required_proposal_bytes"], 65537)
            self.assertEqual(budget["capacity"]["proposal_ceiling_bytes"], 65536)
            self.assertEqual(budget["capacity"]["patch_limit_bytes"], 1048576)
            self.assertFalse(budget["response_fit_guaranteed"])
            self.assertEqual(budget["task_limits"]["min_proposal_bytes"]["source"], "request.task_limits")
            self.assertEqual(budget["task_limits"]["max_read_paths"]["source"], "default")
            with self.assertRaises(CodeSenseiError) as caught:
                self.service.run_provider("codex", request=request)
            self.assertEqual(caught.exception.code, "provider_capacity_insufficient")
            self.assertIn("65537", str(caught.exception))
            self.assertIn("65536", str(caught.exception))
            native.assert_not_called()
        self.assertEqual(self.claims(), 0)

    def test_replacement_reservation_includes_the_generated_patch_before_submission(self):
        from contextlib import redirect_stdout
        from io import StringIO
        from code_sensei.cli import main
        from code_sensei.local_provider_artifacts import validate_response

        raw = "x " * 519999 + "x\n"
        path = "large.txt"
        (self.repo / path).write_bytes(raw.encode())
        self.git("add", path)
        self.git("commit", "-m", "A long single line")
        self.base = self.git("rev-parse", "HEAD")
        self.configure()
        limits = {"max_file_bytes": len(raw), "max_snapshot_bytes": len(raw)}
        request = self.request(read_paths=[], writable_paths=[path], task_limits=limits)
        with patch.object(owner, "_process") as native:
            plan = self.service.prepare_provider_task("codex", request=request)
            response = {"bundle_digest": plan["digest"], "changes": {path: "\n"}}
            minimum_patch = len(validate_response(plan, response).patch_bytes)
            spare = 1048576 - minimum_patch
            # A tab needs two canonical JSON bytes and a single patch byte.
            response["changes"][path] = "\t" * spare + "\n"
            reachable = len(canonical_bytes(response))
            self.assertLess(reachable, 65536)
            self.assertEqual(len(validate_response(plan, response).patch_bytes), 1048576)
            response["changes"][path] = "\t" * spare + "x\n"
            self.assertEqual(len(canonical_bytes(response)), reachable + 1)
            with self.assertRaisesRegex(CodeSenseiError, "generated patch"):
                validate_response(plan, response)
            for reserve in (65536, reachable + 1, reachable):
                with self.subTest(reserve=reserve):
                    request["task_limits"] = limits | {"min_proposal_bytes": reserve}
                    report = self.service.provider_budget("codex", request=request)
                    cap = report["capacity"]
                    self.assertEqual(cap["proposal_ceiling_bytes"], reachable)
                    if reserve == reachable:
                        self.assertEqual(cap["blocking_limits"], [])
                        self.assertEqual(report["state"], "measured")
                        continue
                    self.assertEqual(cap["blocking_limits"], ["patch_limit_bytes"])
                    self.assertEqual(cap["required_patch_bytes"], minimum_patch + spare + (reserve - reachable + 1) // 2)
                    if reserve == 65536:
                        task = self.root / "task.json"
                        task.write_text(json.dumps(request), encoding="utf-8")
                        args = ["--state-dir", str(self.root / "state"), "provider-budget", "codex",
                                "--request", str(task)]
                        with redirect_stdout(StringIO()) as text:
                            self.assertEqual(main(args), 3)
                        self.assertIn(f"Blocked by patch_limit_bytes=1048576. Requires at least {cap['required_patch_bytes']}.",
                                      text.getvalue())
                        with redirect_stdout(StringIO()) as wire:
                            self.assertEqual(main(["--json", *args]), 3)
                        self.assertEqual(json.loads(wire.getvalue())["data"]["capacity"], cap)
                    for submit in (self.service.prepare_provider_task, self.service.run_provider):
                        with self.assertRaises(CodeSenseiError) as caught:
                            submit("codex", request=request)
                        self.assertEqual(caught.exception.code, "provider_capacity_insufficient")
                        self.assertIn("patch_limit_bytes=1048576", str(caught.exception))
            self.assertEqual(self.claims(), 0)
            native.assert_not_called()

    def test_preparation_budget_and_run_all_require_the_complete_rendered_prompt(self):
        from contextlib import redirect_stdout
        from io import StringIO
        from code_sensei.cli import main
        from code_sensei.validation import MAX_DOCUMENT_BYTES

        self.configure()

        def source(unescaped):
            # Keep raw lengths constant. Each quote adds one byte of JSON escaping.
            (self.repo / "reference.txt").write_text('"' * (524288 - unescaped) + "x" * unescaped)
            self.git("add", ".")
            self.git("commit", "-m", "Measure escaped prompt")
            self.base = self.git("rev-parse", "HEAD")
            return self.request(task_limits={"max_file_bytes": 524288})

        with patch.object(owner, "_process") as native:
            probe = self.service.prepare_provider_task("codex", request=source(4096))
            request = source(4096 - (MAX_DOCUMENT_BYTES - len(canonical_bytes(probe))))
            local = owner.prepare_task(self.repo, base_commit=self.base, task=request["task"],
                provider="codex", model="synthetic-model", reasoning_effort="high",
                read_paths=request["read_paths"], writable_paths=request["writable_paths"],
                task_limits=request["task_limits"])
            self.assertEqual(len(canonical_bytes(local)), MAX_DOCUMENT_BYTES)
            for method in (self.service.prepare_provider_task, self.service.provider_budget, self.service.run_provider):
                with self.subTest(method=method.__name__):
                    with self.assertRaises(CodeSenseiError) as caught:
                        method("codex", request=request)
                    self.assertEqual(caught.exception.code, "provider_prompt_too_large")
                    self.assertEqual(caught.exception.effect_outcome, "not_sent")
            path = self.root / "oversize.json"
            path.write_text(json.dumps(request))
            with redirect_stdout(StringIO()) as output:
                rc = main(["--state-dir", str(self.root / "state"), "--json",
                           "prepare-provider-task", "codex", "--request", str(path)])
            self.assertEqual(rc, 3)
            self.assertEqual(json.loads(output.getvalue())["errors"][0]["code"], "provider_prompt_too_large")
            native.assert_not_called()
            self.assertEqual(self.claims(), 0)

    def test_budget_distinguishes_original_and_projected_snapshot_sizes(self):
        self.configure()
        raw = b"synthetic-contact-atlas-long-sample@example.invalid\n" * 4
        (self.repo / "reference.txt").write_bytes(raw)
        (self.repo / "existing.py").write_bytes(b"line\n")
        self.git("add", ".")
        self.git("commit", "-m", "Compare aggregate and largest input sizes")
        self.base = self.git("rev-parse", "HEAD")
        request = self.request(sanitization_mode="sanitize-and-continue", writable_paths=["existing.py", "new.py"])
        with patch.object(owner, "_process") as native:
            plan = self.service.prepare_provider_task("codex", request=request)
            report = self.service.provider_budget("codex", request=request)
            projected = plan["read_context"]["reference.txt"]["bytes"]
            self.assertLess(projected, len(raw))
            self.assertEqual(report["source"]["original"],
                             {"snapshot_bytes": len(raw) + 5, "largest_snapshot_bytes": len(raw)})
            self.assertEqual(report["source"]["projected"],
                             {"snapshot_bytes": projected + 5, "largest_snapshot_bytes": projected})
            self.assertNotIn("example.invalid", json.dumps(report))
            self.assertNotIn("reference.txt", json.dumps(report["source"]))
            self.assertEqual(report["plan_digest"], plan["digest"])
            native.assert_not_called()
            self.assertEqual(self.claims(), 0)

    def test_runtime_rejects_a_larger_limit_between_launch_and_preparation_reads(self):
        store = self.service._store
        limits = configuration()["limits"]
        self.configure(format="configured-provider-profile/4", native_roots={}, limits=limits)
        original = owner._configuration(store, "codex")
        self.configure(format="configured-provider-profile/4", native_roots={},
                       limits=limits | {"max_proposal_bytes": 1048576})
        expanded = owner._configuration(store, "codex")
        request = self.request(task_limits={"min_proposal_bytes": 65537})
        # Direct runtime callers need not supply a route digest.
        with (patch.object(owner, "_configuration", side_effect=[original, expanded]),
              patch.object(owner, "_process", side_effect=self.process) as native):
            with self.assertRaises(CodeSenseiError) as caught:
                owner.run(store, "codex", request=request)
        self.assertEqual(caught.exception.code, "provider_configuration_changed")
        self.assertEqual(caught.exception.effect_outcome, "not_sent")
        native.assert_not_called()
        self.assertEqual(self.claims(), 0)

    def test_explicit_capacity_reaches_the_workspace_and_original_profile_limit_is_preserved(self):
        raw = "public example\n" * 18000
        references = {"reference.txt": raw, "second.txt": "second example\n" * 18000}
        references.update({f"read-{i}.txt": f"selected {i}\n" for i in range(31)})
        for name, content in references.items():
            (self.repo / name).write_bytes(content.encode())
        total = sum(len(content.encode()) for content in references.values())
        self.git("add", ".")
        self.git("commit", "-m", "33 references exceeding the default file and total allowances")
        self.base = self.git("rev-parse", "HEAD")
        self.configure(format="configured-provider-profile/4", native_roots={}, limits={
            **configuration()["limits"], "max_proposal_bytes": 1048576, "max_record_bytes": 4194304})
        with self.assertRaises(CodeSenseiError) as caught:
            self.service.provider_budget("codex", request=self.request())
        self.assertEqual(caught.exception.code, "provider_task_snapshot_limit")
        request = self.request(read_paths=list(references), task_limits={
            "max_read_paths": 33, "max_file_bytes": len(raw), "max_snapshot_bytes": total,
            "min_proposal_bytes": 65537})
        budget = self.service.provider_budget("codex", request=request)
        self.assertEqual(budget["source"]["original"]["snapshot_bytes"], total)
        self.assertEqual(budget["source"]["original"], budget["source"]["projected"])
        self.assertEqual(budget["source"]["read_paths"], 33)
        self.assertEqual(budget["source"]["writable_paths"], 1)
        self.assertEqual(budget["capacity"]["proposal_ceiling_bytes"], 1048576)
        self.assertEqual(budget["capacity"]["patch_limit_bytes"], 4194304)
        self.assertEqual(budget["capacity"]["blocking_limits"], [])
        self.assertEqual(budget["limits"]["attempt_seconds"], 720)
        response = {"bundle_digest": budget["plan_digest"], "changes": {"new.py": "\n"}}
        new_text = "x" * (65537 - len(canonical_bytes(response))) + "\n"
        response["changes"]["new.py"] = new_text
        expected = canonical_bytes(response)
        self.assertEqual(len(expected), 65537)

        def process(config, prepared, invocation, **callbacks):
            workspace = Path(prepared["workspace"])
            required = budget["capacity"]["required_workspace_entries"]
            self.assertGreaterEqual(required, 2 * len(references) + 3)  # files, unique blobs, Git, tree, commit
            self.assertLessEqual(required, sum(1 for _ in workspace.rglob("*")))
            for name, content in references.items():
                staged = workspace / name
                self.assertEqual(staged.read_bytes(), content.encode(), name)
                self.assertEqual(staged.stat().st_mode & 0o222, 0, name)
            return self.process(config, prepared, invocation, new_text=new_text, **callbacks)

        with (patch.object(owner, "_process", side_effect=process),
              patch.object(owner, "render_prompt", wraps=owner.render_prompt) as render):
            result = self.service.run_provider("codex", request=request)
        render.assert_called_once()
        self.assertEqual(result["state"], "proposal_ready")
        reference = result["observation"]["structured_result_reference"]
        self.assertEqual(result["capture"]["streams"]["result"]["retained_bytes"], len(expected))
        self.assertEqual((Path(result["output"]) / reference["path"]).read_bytes(), expected)
        self.assertTrue(Path(result["proposal_path"]).read_bytes().endswith(b"\n+" + new_text.encode()))
        self.assertEqual(result["request_digest"], budget["plan_digest"])
        self.assertEqual(self.calls[0]["remaining_budget"], budget["limits"])
        self.assertEqual(len(self.calls), 1)

    def test_impossible_result_record_or_protocol_count_consumes_no_submission(self):
        for field, value in (("max_record_bytes", 32), ("max_proposal_bytes", 4),
                             ("max_protocol_records", 1)):
            with self.subTest(field=field), patch.object(owner, "_process") as native:
                self.configure(limits=configuration()["limits"] | {field: value})
                budget = self.service.provider_budget("codex", request=self.request())
                self.assertIn(field, budget["capacity"]["blocking_limits"])
                with self.assertRaises(CodeSenseiError) as caught:
                    self.service.run_provider("codex", request=self.request())
                self.assertEqual(caught.exception.code, "provider_capacity_insufficient")
                native.assert_not_called()
                self.assertEqual(self.claims(), 0)

    def test_diff_header_only_capacity_stops_before_submission(self):
        request = self.request(artifact_format="unified-diff/1")
        headers = "--- /dev/null\n+++ b/new.py\n"
        def size(patch_text):
            return len(canonical_bytes({"bundle_digest": "0" * 64, "patch": patch_text}))

        minimum = size(headers + "@@ -0,0 +1 @@\n+\n")
        with patch.object(owner, "_process") as native:
            for limit in (size(headers), minimum - 1):
                self.configure(limits=configuration()["limits"] | {"max_proposal_bytes": limit})
                budget = self.service.provider_budget("codex", request=request)
                self.assertEqual(budget["capacity"]["blocking_limits"], ["max_proposal_bytes"])
                self.assertEqual(budget["capacity"]["required_proposal_bytes"], minimum)
                for submit in (self.service.prepare_provider_task, self.service.run_provider):
                    with self.assertRaises(CodeSenseiError) as caught:
                        submit("codex", request=request)
                    self.assertEqual(caught.exception.code, "provider_capacity_insufficient")
            self.configure(limits=configuration()["limits"] | {"max_proposal_bytes": minimum})
            plan = self.service.prepare_provider_task("codex", request=request)
            self.assertEqual(plan["artifact_format"], "unified-diff/1")
            native.assert_not_called()
            self.assertEqual(self.claims(), 0)

    def test_budget_rejects_unsupported_diff_and_counts_structured_output_framing(self):
        self.configure("claude-code", limits=configuration()["limits"] | {"max_record_bytes": 65536})
        with patch.object(owner, "_process") as native:
            with self.assertRaises(CodeSenseiError) as caught:
                self.service.provider_budget("claude-code", request=self.request(artifact_format="unified-diff/1"))
            self.assertEqual(caught.exception.code, "local_provider_artifact_format_unsupported")
            request = self.request(task_limits={"min_proposal_bytes": 65536})
            data = self.service.provider_budget("claude-code", request=request)
            self.assertEqual(data["capacity"]["blocking_limits"], ["max_record_bytes"])
            self.assertLess(data["capacity"]["proposal_ceiling_bytes"], 65536)
            self.assertEqual(data["state"], "blocked")
            native.assert_not_called()
            self.assertEqual(self.claims(), 0)

    def test_native_minima_are_decodable_and_one_byte_less_holds(self):
        size = len(canonical_bytes({"bundle_digest": "0" * 64, "changes": {"new.py": "answer = 42\n"}}))
        request = self.request(task_limits={"min_proposal_bytes": size})
        for provider in ("codex", "claude-code", "antigravity"):
            with self.subTest(provider=provider):
                separate = size if provider == "codex" else 0
                self.configure(provider)
                report = self.service.provider_budget(provider, request=request)
                required = report["capacity"]["required_minimum"]
                limits = report["limits"] | required
                previous = self.claims()
                for key in ("max_record_bytes", "max_output_bytes"):
                    self.configure(provider, limits=limits | {key: required[key] - 1})
                    with patch.object(owner, "_process") as native:
                        with self.assertRaises(CodeSenseiError) as caught:
                            self.service.run_provider(provider, request=request)
                        self.assertEqual(caught.exception.code, "provider_capacity_insufficient")
                        self.assertIn(key, str(caught.exception))
                        native.assert_not_called()
                        self.assertEqual(self.claims(), previous)

                def compact(init, terminal):
                    if provider == "codex":
                        init["thread_id"] = "a"
                        terminal.pop("usage")
                    elif provider == "claude-code":
                        init.pop("parent_tool_use_id")
                        terminal.pop("parent_tool_use_id")
                    else:
                        init["conversation_id"] = "a"
                        terminal["result"].update(conversation_id="a", response="")
                        terminal["result"].pop("duration_seconds")
                    records = [canonical_bytes(init), canonical_bytes(terminal)]
                    self.assertEqual(max(separate, *map(len, records)), required["max_record_bytes"])
                    stream = b"".join(line + b"\n" for line in records)
                    self.assertEqual(len(stream) + separate, required["max_output_bytes"])
                    return stream

                self.configure(provider, limits=limits)
                if provider == "antigravity":
                    longer = str(self.root / ("longer-output-" * 14))
                    with patch.object(owner, "_process") as native, self.assertRaises(CodeSenseiError) as caught:
                        self.service.run_provider(provider, request=request, output=longer)
                    self.assertEqual(caught.exception.code, "provider_capacity_insufficient")
                    native.assert_not_called()
                    self.assertEqual(self.claims(), previous)
                with (patch(__name__ + ".wire", side_effect=compact),
                      patch.object(owner, "_process", side_effect=self.process)):
                    result = self.service.run_provider(provider, request=request)
                self.assertEqual(result["state"], "proposal_ready")
                self.assertEqual(self.claims(), previous + 1)
                streams = result["capture"]["streams"]
                self.assertEqual(streams["result"]["retained_bytes"], separate)
                self.assertEqual(streams["stdout"]["retained_bytes"] + separate, required["max_output_bytes"])

    def test_budget_cli_reports_short_native_timeout_and_required_headroom_without_dispatch(self):
        from contextlib import redirect_stdout
        from io import StringIO
        from code_sensei.cli import main

        inner = configuration("antigravity")["adapter_configuration"]
        inner["print_timeout_seconds"] = 23
        self.configure("antigravity", adapter_configuration=inner)
        task = self.root / "task.json"
        args = ["--state-dir", str(self.root / "state"), "provider-budget", "antigravity", "--request", str(task)]
        with patch.object(owner, "_process") as native:
            task.write_text(json.dumps(self.request(task_limits={"min_proposal_bytes": 65537})))
            with redirect_stdout(StringIO()) as blocked:
                self.assertEqual(main(args), 3)
            self.assertIn("Blocked by max_proposal_bytes=65536", blocked.getvalue())
            self.assertIn("23s maximum", blocked.getvalue())
            self.assertIn("original source bytes", blocked.getvalue())
            self.assertIn("projected source bytes", blocked.getvalue())
            task.write_text(json.dumps(self.request()))
            with redirect_stdout(StringIO()) as ok:
                self.assertEqual(main(["--json", *args]), 0)
            data = json.loads(ok.getvalue())["data"]
            self.assertEqual(data["limits"]["attempt_seconds"], 720)
            self.assertEqual(data["effective_timeout_ceiling_seconds"], 23)
            self.assertNotIn("workspace_entry_limit", data["capacity"])
            self.assertEqual(data["capacity"]["blocking_limits"], [])
            self.assertFalse(data["response_fit_guaranteed"])
            self.assertNotIn("Public reference.", ok.getvalue())
            native.assert_not_called()
            self.assertEqual(self.claims(), 0)

    def test_binary_change_and_invalid_scope_stop_before_claim(self):
        self.configure()
        self.exe.write_bytes(b"changed")
        with patch.object(owner, "_process") as native:
            with self.assertRaises(CodeSenseiError):
                self.service.run_provider("codex", request=self.request())
            native.assert_not_called()
        self.assertEqual(self.service._store.db.execute("SELECT count(*) FROM settings WHERE name LIKE 'configured-provider-claim:%'").fetchone()[0], 0)

    def test_failure_preserves_claim_capture_and_cannot_be_retried(self):
        self.configure()
        def invalid(config, prepared, invocation, **callbacks):
            self.calls.append(prepared)
            callbacks["spawned"](ProcessReceipt("synthetic-invocation",100,100,101,1234567,self.sha))
            callbacks["output_chunk"]("stdout", b"not valid protocol\n")
            callbacks["output_chunk"]("stderr", b"retained after parser rejection\n")
            self.assertTrue(callbacks["cancelled"]())
            return {"receipt": ProcessReceipt("synthetic-invocation",100,100,101,1234567,self.sha).to_dict(),
                "root_exit_code": 130, "root_exit_observed": True, "timed_out": False, "cancelled": True,
                "output_limited": False, "group_termination_confirmed": True, "termination_confirmed": False,
                "observed_output_bytes": len(b"not valid protocol\nretained after parser rejection\n")}
        with patch.object(owner, "_process", side_effect=invalid):
            self.service.run_provider("codex", request=self.request())
        run_id = self.calls[0]["run_id"]
        result = self.service.inspect(run_id)
        self.assertEqual(result["state"], "failed")
        self.assertEqual(result["controller_submissions"], 1)
        self.assertEqual(result["remote_usage"], "unknown")
        self.assertTrue(result["process"]["process_stream_complete"])
        self.assertEqual(result["capture"]["streams"]["stderr"]["retained_bytes"], len(b"retained after parser rejection\n"))
        with patch.object(owner, "_process") as native:
            with self.assertRaises(CodeSenseiError):
                self.service.run_provider("codex", request=self.request())
            native.assert_not_called()
        self.assertEqual(len(self.calls), 1)

    def test_codex_run_is_only_entry_and_does_not_change_production_refusal(self):
        self.configure()
        from code_sensei.executors.codex_cli import CodexCLI
        original = CodexCLI.run
        entries = []
        def counted(executor, *a, **kw):
            entries.append(executor.profile["provider"])
            return original(executor, *a, **kw)
        with patch.object(CodexCLI, "run", counted), patch.object(owner, "_process", side_effect=self.process):
            self.service.run_provider("codex", request=self.request())
        self.assertEqual(entries, ["codex"])
        config = self.service._store.setting("provider:codex")
        with self.assertRaises(CodeSenseiError):
            CodexCLI(config).run({}, workspace="/wrong", output_dir="/wrong")

    def test_actual_stdlib_process_roundtrip_and_darwin_diagnostics_are_json(self):
        self.configure()
        original = owner._process
        def stdlib_process(config, prepared, invocation, **callbacks):
            # An injected inert test transport, never native Codex execution.
            code = ("import json,pathlib,sys\n"
                "sys.stdin.buffer.read()\n"
                "p=pathlib.Path(" + repr(prepared["result_file"]) + ")\n"
                "p.write_text(json.dumps(" + repr({"bundle_digest": prepared["bundle_digest"], "changes": {"new.py": "answer = 42\n"}}) + "))\n"
                "p.chmod(0o600)\n"
                "print(json.dumps({'type':'thread.started','thread_id':'synthetic-session'}),flush=True)\n"
                "print(json.dumps({'type':'turn.completed'}),flush=True)\n"
                "print('retained diagnostic',file=sys.stderr,flush=True)\n")
            return original(config, prepared, invocation | {"argv": [sys.executable, "-I", "-c", code]}, **callbacks)
        with patch.object(owner, "_process", side_effect=stdlib_process):
            result = self.service.run_provider("codex", request=self.request())
        self.assertEqual(result["state"], "proposal_ready")
        self.assertTrue(result["process"]["process_stream_complete"])
        self.assertEqual(result["capture"]["streams"]["stderr"]["retained_bytes"], 20)
        self.assertEqual(self.service.inspect(result["run_id"])["runtime_observation"]["local_termination"], "observed")
        self.assertFalse(result["acceptance_allowed"])
        self.assertEqual(result["descendant_cessation"], "unknown")

    def test_actual_parser_rejection_keeps_drained_stderr_and_truthful_capture(self):
        self.configure()
        original = owner._process
        def stdlib_process(config, prepared, invocation, **callbacks):
            self.calls.append(prepared)
            code = "import os;os.write(1,b'invalid\\n');os.write(2,b'buffered diagnostic\\n')"
            return original(config, prepared, invocation | {"argv": [sys.executable,"-I","-c",code]}, **callbacks)
        with patch.object(owner, "_process", side_effect=stdlib_process):
            result = self.service.run_provider("codex", request=self.request())
        self.assertEqual(result["state"], "failed")
        self.assertTrue(result["process"]["process_stream_complete"])
        streams = result["capture"]["streams"]
        self.assertEqual(sum(streams[s]["observed_bytes"] for s in ("stdout", "stderr")), result["process"]["observed_output_bytes"])
        self.assertEqual(streams["stderr"]["retained_bytes"], len(b"buffered diagnostic\n"))
        self.assertEqual(result["remote_usage"], "unknown")

    def test_cancel_before_spawn_revision_prevents_target_gate_release(self):
        self.configure()
        original = owner._process
        target_marker = self.root / "must-not-run"
        def stdlib_process(config, prepared, invocation, **callbacks):
            record = self.service._store.setting("provider-run:" + prepared["run_id"])
            receipt = self.service.cancel(record["run_id"], operation_key="before-spawn",
                                          expected_revision=record["revision"])
            self.assertEqual(receipt["status"], "requested")
            code = "from pathlib import Path;Path(" + repr(str(target_marker)) + ").touch()"
            return original(config, prepared, invocation | {"argv": [sys.executable,"-I","-c",code]}, **callbacks)
        with patch.object(owner, "_process", side_effect=stdlib_process):
            result = self.service.run_provider("codex", request=self.request())
        self.assertEqual(result["state"], "failed")
        self.assertEqual(result["process"]["failure_code"], "cancel_pending")
        self.assertFalse(target_marker.exists())
        self.assertEqual(result["controller_submissions"], 1)
        self.assertEqual(result["remote_usage"], "unknown")

    def test_oversized_result_keeps_cleanup_and_consumed_claim_observable(self):
        self.configure()
        def oversized(config, prepared, invocation, **callbacks):
            process = self.process(config, prepared, invocation, **callbacks)
            Path(prepared["result_file"]).write_bytes(b" " * (1048576 + 1))
            return process
        with patch.object(owner, "_process", side_effect=oversized):
            with self.assertRaises(CodeSenseiError):
                self.service.run_provider("codex", request=self.request())
        run_id = self.calls[0]["run_id"]
        result = self.service.inspect(run_id)
        self.assertEqual(result["state"],"failed")
        self.assertEqual(result["controller_submissions"],1)
        self.assertEqual(result["remote_usage"],"unknown")
        self.assertEqual(result["runtime_observation"]["local_termination"],"observed")
        self.assertFalse(result["patch_applied"])

    def test_linux_owned_boundary_failure_keeps_observation_without_redispatch(self):
        receipt=ProcessReceipt("synthetic-invocation",100,100,101,1234567,self.sha)
        process=ProcessResult(None,b"",b"",False,False,True,True,False,receipt,1,0,"linux-child-subreaper",False,None)
        error=ProcessBoundaryError("synthetic stopped before gate release",code="cancel_pending",effect_outcome="not_sent",process_result=process)
        prepared={"remaining_budget":{"attempt_seconds":1440,"max_output_bytes":1048576},
                  "absolute_deadline":__import__('time').time()*1000+1440000,"workspace":str(self.root)}
        with patch.object(owner.sys,"platform","linux"),patch.object(owner,"run_bounded",side_effect=error) as run:
            observed=owner._process({},prepared,{"argv":[str(self.exe)],"stdin":b"","env_overrides":{}},
                output_chunk=lambda *_:None,cancelled=lambda:False,spawned=lambda _:None)
        self.assertEqual(observed["failure_code"],"cancel_pending")
        self.assertEqual(observed["effect_outcome"],"not_sent")
        self.assertFalse(observed["root_exit_observed"])
        run.assert_called_once()

    def test_deadline_expiring_during_running_event_keeps_target_gate_closed(self):
        self.configure()
        original_process, original_event = owner._process, owner._event
        clock = {"time": __import__('time').time()}
        marker = self.root / "must-not-run-after-deadline"
        attempts = []
        def delayed_event(store, record, root, state, **values):
            value = original_event(store, record, root, state, **values)
            if state == "running":
                clock["time"] += 721
            return value
        def stdlib_process(config, prepared, invocation, **callbacks):
            attempts.append(prepared["run_id"])
            code = "from pathlib import Path;Path(" + repr(str(marker)) + ").touch()"
            return original_process(config, prepared,
                invocation | {"argv": [sys.executable, "-I", "-c", code]}, **callbacks)
        with patch.object(owner.time, "time", side_effect=lambda: clock["time"]), \
             patch.object(owner, "_event", side_effect=delayed_event), \
             patch.object(owner, "_process", side_effect=stdlib_process):
            result = self.service.run_provider("codex", request=self.request())
        self.assertEqual(result["state"], "failed")
        self.assertEqual(result["process"]["failure_code"], "provider_deadline_expired")
        self.assertFalse(result["process"]["root_exit_observed"])
        self.assertTrue(result["process"]["group_termination_confirmed"])
        self.assertFalse(marker.exists())
        self.assertEqual(result["controller_submissions"], 1)
        self.assertEqual(result["remote_usage"], "unknown")
        self.assertEqual(self.service.inspect(result["run_id"])["process"], result["process"])
        with patch.object(owner, "_process") as dispatch:
            with self.assertRaises(CodeSenseiError) as caught:
                self.service.run_provider("codex", request=self.request())
            self.assertEqual(caught.exception.code, "provider_already_submitted")
            dispatch.assert_not_called()
        self.assertEqual(attempts, [result["run_id"]])

    def test_run_once_checks_legacy_claims_inside_transaction_after_existing_reservation(self):
        from contextlib import contextmanager

        self.configure()
        store = self.service._store
        request = self.request()
        config = owner._configuration(store, "codex")
        plan = owner.prepare(store, "codex", request=request)
        key = "dup-op-key"
        name, payload = owner._operation_identity("codex", request, None, key)
        in_tx = {"active": False}
        tx_checks = []
        original_tx = store.transaction

        @contextmanager
        def tracking_tx():
            in_tx["active"] = True
            try:
                with original_tx() as db:
                    yield db
            finally:
                in_tx["active"] = False

        # First verify a racing caller sees the winning reservation rather than failing early.
        original_setting = store.setting
        seen = {"initial": False}
        winning = {"state": "blocked", "run_id": "win-1", "automatic_retry_allowed": False,
                   "native_state": "unknown", "blockers": [{"code": "provider_operation_unresolved", "effect_outcome": "uncertain"}]}
        reservation = {"operation_key": key, "payload_digest": payload, "run_id": "r" * 32,
                       "configuration_digest": config["digest"], "plan_digest": plan["digest"],
                       "deadline_ms": 9999999999999}
        reservation["digest"] = owner.digest(reservation)

        def racing_setting(setting_name):
            if setting_name == name and not seen["initial"]:
                seen["initial"] = True
                return None
            if setting_name == name and in_tx["active"]:
                return reservation
            return original_setting(setting_name)

        def record_legacy_check(*args, **kwargs):
            tx_checks.append(in_tx["active"])

        with (
            patch.object(store, "transaction", side_effect=tracking_tx),
            patch.object(store, "setting", side_effect=racing_setting),
            patch.object(owner.configured_selection, "require_fixture", return_value=object()),
            patch.object(owner, "prepare", return_value={**plan, "format": owner.configured_selection.PLAN_FORMAT}),
            patch.object(owner, "_check_approval"),
            patch.object(owner, "_check_retained_legacy_claims", side_effect=record_legacy_check),
            patch.object(owner, "_reserved_result", return_value=winning) as reserved,
        ):
            result = owner.run_once(
                store, "codex", request=request, output=None, key=key,
                expected_plan_digest=plan["digest"], expected_configuration_digest=config["digest"],
            )
        self.assertEqual(result, winning)
        reserved.assert_called_once()
        self.assertEqual(tx_checks, [])

        # And when there is no reservation yet, _check_retained_legacy_claims runs inside transaction.
        selected_request = {**request, "context_selection": {}}

        def fake_prepare(*args, _prompt_out=None, **kwargs):
            if _prompt_out is not None:
                _prompt_out.append("prompt")
            return {**plan, "format": owner.configured_selection.PLAN_FORMAT}

        with (
            patch.object(store, "transaction", side_effect=tracking_tx),
            patch.object(owner.configured_selection, "require_fixture", return_value=object()),
            patch.object(owner, "prepare", side_effect=fake_prepare),
            patch.object(owner, "_check_approval"),
            patch.object(owner, "_require_available_claim"),
            patch.object(owner, "_check_retained_legacy_claims", side_effect=record_legacy_check),
            patch.object(owner.configured_selection, "run_fixture", return_value={"state": "fixture_proposal_ready"}),
        ):
            owner.run_once(
                store, "codex", request=selected_request, output=None, key=key + "-new",
                expected_plan_digest=plan["digest"], expected_configuration_digest=config["digest"],
            )
        self.assertEqual(tx_checks, [True])


if __name__ == "__main__":
    unittest.main()

"""Harmless controller tests. Synthetic pipe records and clocks never qualify a provider."""
import copy
from contextlib import contextmanager, redirect_stderr, redirect_stdout
from io import StringIO
import hashlib
import json
import multiprocessing
import os
from pathlib import Path
import unittest
from unittest.mock import patch

import test_local_provider_runtime as runtime_controls
from test_handoff_campaign import fixture
from test_local_provider_adapters import wire
from code_sensei import configured_handoff as handoff, handoff_admission
from code_sensei import local_provider_runtime as owner
from code_sensei.api import RunService
from code_sensei.errors import CodeSenseiError
from code_sensei.process import ProcessReceipt
from code_sensei.validation import canonical_bytes, digest

NOTE = "Use the fixed input.\nPreserve café.\n"


def native(config, prepared, invocation, *, output_chunk, cancelled, spawned):
    provider = prepared["provider"]
    receipt = ProcessReceipt("fixture-" + provider, 100, 100, 101, 100, "e" * 64)
    spawned(receipt)
    proposal = {"bundle_digest": prepared["bundle_digest"], "changes": (
        {"plan.txt": NOTE} if provider == "claude-code" else {"new.py": "answer = 42\n"})}
    if provider == "claude-code":
        common = {"session_id": prepared["attempt_id"], "parent_tool_use_id": None}
        capture = wire(common | {"type": "system", "subtype": "init", "model": "synthetic-model", "tools": []},
                       common | {"type": "result", "subtype": "success", "is_error": False,
                                 "permission_denials": [], "structured_output": proposal})
    else:
        source = json.loads((Path(prepared["control_root"]) / "plan.json").read_bytes())
        assert source["task"].endswith(NOTE)
        assert hashlib.sha256(NOTE.encode()).hexdigest() in source["task"]
        assert "--resume" not in invocation["argv"] and "resume" not in invocation["argv"]
        capture = wire({"type": "thread.started", "thread_id": "consumer-fixture"},
                       {"type": "turn.completed", "usage": {"input_tokens": 3}})
        result = Path(prepared["result_file"])
        result.write_bytes(canonical_bytes(proposal))
        result.chmod(0o600)
    output_chunk("stdout", capture)
    return {"receipt": receipt.to_dict(), "root_exit_code": 0, "root_exit_observed": True,
            "group_termination_confirmed": True, "termination_confirmed": True, "unaccounted_descendants": False,
            "lifetime_backend": "linux-child-subreaper", "observed_output_bytes": len(capture)}


def interrupt_after_native(state, admitted, options):
    real_run = owner.run

    def interrupt(*args, **kwargs):
        real_run(*args, **kwargs)
        os._exit(73)  # terminal native event committed; no campaign receipt yet

    with RunService(state) as service, patch.object(handoff_admission, "admit", return_value=admitted), \
            patch.object(handoff_admission, "mode_evidence", return_value=(admitted[0], {}, admitted[3])), \
            patch.object(owner, "_process", side_effect=native), patch.object(owner, "run", side_effect=interrupt):
        service.configured_handoff(phase="producer", key="first", **options)


@unittest.skipUnless(os.name == "posix", "configured-provider owner needs POSIX")
class ConfiguredHandoffTests(unittest.TestCase):
    def setUp(self):
        self.base = runtime_controls.ProviderOwnerTests()
        self.base.setUp()
        self.addCleanup(self.base.tearDown)
        self.service = self.base.service
        self.store = self.service._store
        self.base.configure("claude-code")
        self.service.configure_provider("codex", self.base.route_configuration())
        campaign, _ = fixture()
        spec = campaign["task_spec"]
        registration = self.service.register_repository(self.base.repo)
        spec["repository"].update(registration_id=registration["registration_id"], base_commit=self.base.base)
        spec["steps"][1]["scope"] = {"files": ["new.py"], "operations": ["add"]}
        campaign["handoff_artifact"] = None
        self.configs = [owner._configuration(self.store, p) for p in ("claude-code", "codex")]
        self.proof = {"as_of": "2026-10-24T12:00:00Z", "trust_policy_digest": "1" * 64,
                      "operator_inputs_digest": "2" * 64}
        self.admitted = campaign, self.configs, {"reference.txt": "Public reference.\n"}, self.proof
        self.options = {"producer": "claude-code", "consumer": "codex", "campaign_sha256": digest(campaign),
                        "destinations": ["fixture-a", "fixture-b"],
                        **{k: str(self.base.root / k) for k in
                           ("manifest", "source", "dist", "producer_context", "consumer_context", "trust_policy")}}

    def phase(self, phase, key, sha=None):
        checked_later = self.proof | {"as_of": "2026-10-24T12:00:01Z"}

        def readmission(store, _options):
            if store.setting("configured-handoff:generated-campaign:" + phase):
                return (*self.admitted[:3], checked_later)
            return self.admitted

        with patch.object(handoff_admission, "admit", side_effect=readmission), \
                patch.object(handoff_admission, "mode_evidence", return_value=(self.admitted[0], {}, checked_later)):
            return self.service.configured_handoff(phase=phase, key=key, artifact_sha256=sha, **self.options)

    def test_fresh_process_resumes_terminal_producer_once_and_consumer_uses_exact_bytes(self):
        process = multiprocessing.get_context("spawn").Process(
            target=interrupt_after_native, args=(str(self.store.root), self.admitted, self.options))
        process.start()
        process.join(20)
        self.assertEqual(process.exitcode, 73)
        original = self.service.configured_handoff_status("generated-campaign")["phases"]["producer"]
        self.assertEqual(original["native_state"], "proposal_ready")
        self.assertIsNone(original["receipt"])
        with patch.object(owner, "_process", side_effect=native) as called:
            producer = self.phase("producer", "first")
            self.assertEqual(producer["run_id"], original["run_id"])
            self.assertEqual(producer["native"]["requested_route"], self.configs[0]["adapter_configuration"]["backend_config"])
            self.assertEqual(producer["native"]["authenticated_account"], "unknown")
            self.assertEqual(self.phase("producer", "first"), producer)
            called.assert_not_called()
            with self.assertRaisesRegex(CodeSenseiError, "evidence") as conflict:
                self.phase("producer", "other")
            self.assertEqual(conflict.exception.code, "operation_key_conflict")
            with self.assertRaises(CodeSenseiError) as mismatch:
                self.phase("consumer", "second", "0" * 64)
            self.assertEqual(mismatch.exception.code, "campaign_artifact_mismatch")
            self.assertEqual(self.base.claims(), 1)
            sha = producer["artifact"]["sha256"]
            self.assertEqual(self.store.get_blob(sha), NOTE.encode())
            consumer = self.phase("consumer", "second", sha)
            self.assertEqual(self.phase("consumer", "second", sha), consumer)
            self.assertEqual(called.call_count, 1)
        with patch.object(self.store, "put_blob", side_effect=AssertionError("status wrote a blob")):
            self.assertEqual(self.service.configured_handoff_status("generated-campaign")["phases"]["consumer"]["receipt"], consumer)
        self.assertEqual(self.base.claims(), 2)
        self.assertEqual(consumer["producer_receipt_digest"], producer["digest"])
        self.assertNotEqual(consumer["native"]["session_digest"], producer["native"]["session_digest"])
        self.assertEqual(consumer["native"]["remote_usage"], "unknown")
        self.assertEqual(consumer["native"]["reported_usage"]["input_tokens"], 3)
        self.assertIsNone(consumer["native"]["reported_model"])
        self.assertEqual(consumer["state"], "blocked")
        self.assertFalse(consumer["independently_accepted"])
        slot = "configured-handoff:generated-campaign:consumer"
        self.assertIsNone(self.store.setting(slot + "-receipt"))
        self.assertEqual(self.store.setting(slot + "-hold"), consumer)
        # A pre-split hold stays readable without rewriting it or dispatching again.
        with self.store.transaction() as db:
            db.execute("UPDATE settings SET name=? WHERE name=?", (slot + "-receipt", slot + "-hold"))
        with patch.object(owner, "run", side_effect=AssertionError("duplicate dispatch")):
            self.assertEqual(self.phase("consumer", "second", sha), consumer)
        self.assertIsNone(self.store.setting(slot + "-hold"))
        self.assertEqual(self.store.setting(slot + "-receipt"), consumer)
        # Contradictory terminal slots must not get selected by read order.
        self.store.set_setting(slot + "-hold", consumer)
        with self.assertRaises(CodeSenseiError) as conflict:
            self.service.configured_handoff_status("generated-campaign")
        self.assertEqual(conflict.exception.code, "campaign_history_changed")

    def test_guarded_redelivery_reads_settled_and_unknown_reservations(self):
        from test_sensei_core_3 import _Screen
        from test_sensei_core_4 import LIMITS, _Adapter

        from code_sensei.outbound_privacy import outbound_privacy
        from code_sensei.provider_contracts import provider_session

        def scopes():
            screen = _Screen()
            return (
                ("outbound_privacy_unsupported", outbound_privacy(screen, require_clean=screen.clean)),
                ("provider_contract_transport_unsupported", provider_session(
                    self.store, run_id="handoff-replay", adapter=_Adapter(), limits=LIMITS,
                )),
            )

        with patch.object(owner, "_process", side_effect=native):
            producer = self.phase("producer", "first")
        artifact = producer["artifact"]["sha256"]

        # In both guarded modes, a fresh phase is refused before preparation
        # or reservation. Reserved phases must be read without either action.
        @contextmanager
        def read_only():
            with (patch.object(owner, "prepare", side_effect=AssertionError("unexpected preparation")),
                  patch.object(owner, "run", side_effect=AssertionError("unexpected dispatch")),
                  patch.object(self.store, "transaction", side_effect=AssertionError("unexpected transaction")),
                  patch.object(self.store, "put_blob", side_effect=AssertionError("unexpected blob write"))):
                yield

        with read_only():
            for expected, scope in scopes():
                with self.subTest(guard=expected, state="new"), scope, self.assertRaises(CodeSenseiError) as exc:
                    self.phase("consumer", "second", artifact)
                self.assertEqual(exc.exception.code, expected)
                self.assertIsNone(self.store.setting("configured-handoff:generated-campaign:consumer"))

        with patch.object(owner, "run", side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
            self.phase("consumer", "second", artifact)
        unknown = self.service.configured_handoff_status("generated-campaign")["phases"]["consumer"]
        self.assertEqual(unknown["native_state"], "unknown")

        with read_only():
            for expected, scope in scopes():
                with self.subTest(guard=expected, state="reserved"), scope:
                    self.assertEqual(self.phase("producer", "first"), producer)
                    held = self.phase("consumer", "second", artifact)
                    self.assertEqual((held["state"], held["run_id"]), ("blocked", unknown["run_id"]))
                    self.assertEqual(held["blockers"], [
                        {"code": "campaign_native_result_unresolved", "effect_outcome": "uncertain"},
                    ])
                    self.assertFalse(held["automatic_retry_allowed"])
                    for key, pin in (("different", artifact), ("second", "0" * 64)):
                        with self.assertRaises(CodeSenseiError) as conflict:
                            self.phase("consumer", key, pin)
                        self.assertEqual(conflict.exception.code, "operation_key_conflict")
        self.assertEqual(self.base.claims(), 1)

    def test_held_producer_is_not_a_predecessor_even_with_intact_artifact(self):
        with patch.object(owner, "_process", side_effect=native):
            producer = self.phase("producer", "producer-key")
        slot = "configured-handoff:generated-campaign:producer-receipt"
        held = producer | {"state": "blocked"}
        held["digest"] = digest(held)
        self.store.set_setting(slot, held)
        with patch.object(owner, "run") as called, self.assertRaises(CodeSenseiError) as unusable:
            self.phase("consumer", "consumer-key", producer["artifact"]["sha256"])
        self.assertEqual(unusable.exception.code, "campaign_history_changed")
        called.assert_not_called()
        self.assertEqual(self.base.claims(), 1)

    def test_expiry_and_conflicting_selection_cannot_start_second_phase(self):
        with patch.object(owner, "_process", side_effect=native):
            producer = self.phase("producer", "first")
        self.options["destinations"] = ["fixture-a", "other"]
        with patch.object(owner, "run") as called, self.assertRaises(CodeSenseiError) as selection:
            self.phase("consumer", "second", producer["artifact"]["sha256"])
        self.assertEqual(selection.exception.code, "campaign_selection_conflict")
        self.options["destinations"] = ["fixture-a", "fixture-b"]
        deadline = self.store.setting("configured-handoff:generated-campaign:selection")["deadline_ms"]
        with patch.object(handoff, "time") as clock, self.assertRaises(CodeSenseiError) as expired:
            clock.time.return_value = (deadline + 1000) / 1000
            self.phase("consumer", "second", producer["artifact"]["sha256"])
        self.assertEqual(expired.exception.code, "campaign_deadline_expired")
        self.assertIsNone(self.store.setting("configured-handoff:generated-campaign:consumer"))
        self.assertEqual(self.base.claims(), 1)
        self.assertEqual(self.service.configured_handoff_status("generated-campaign")["phases"]["producer"]["receipt"], producer)
        called.assert_not_called()

    def test_private_runtime_options_are_bound_and_expired_deadline_refuses_before_work(self):
        from code_sensei.store import identifier
        for options, reason in [
                ({"_admit": lambda *_: None}, "campaign_run_binding_invalid"),
                ({"_run_id": identifier(), "_admit": lambda *_: None, "_deadline_ms": 0}, "campaign_run_binding_invalid"),
                ({"_run_id": identifier(), "_admit": lambda *_: None, "_deadline_ms": 1}, "provider_deadline_expired")]:
            with self.subTest(reason=reason), patch.object(owner, "prepare") as prepare, self.assertRaises(CodeSenseiError) as rejected:
                owner.run(self.store, "codex", request=self.base.request(), **options)
            self.assertEqual(rejected.exception.code, reason)
            prepare.assert_not_called()
        self.assertEqual(self.base.claims(), 0)

    def test_keyed_ordinary_runs_refuse_unavailable_provider_and_conflicting_inflight_output(self):
        request = self.base.request()
        with patch.object(owner, "run") as process, self.assertRaises(CodeSenseiError) as unknown:
            self.service.run_provider("not-configured-here", request=request, operation_key="unknown")
        self.assertEqual(unknown.exception.code, "provider_unavailable")
        self.assertIsNone(self.store.setting("configured-provider-operation:unknown"))
        process.assert_not_called()
        root = self.base.root
        with patch.object(owner, "run", side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
            self.service.run_provider("codex", request=request, operation_key="ordinary", output=root / "first")
        reserved = self.store.setting("configured-provider-operation:ordinary")
        with patch.object(owner, "run") as process, self.assertRaises(CodeSenseiError) as conflict:
            self.service.run_provider("codex", request=request, operation_key="ordinary", output=root / "second")
        self.assertEqual(conflict.exception.code, "operation_key_conflict")
        process.assert_not_called()
        self.assertEqual(self.store.setting("configured-provider-operation:ordinary"), reserved)
        self.assertEqual(self.base.claims(), 0)

    def test_event_requires_exact_predecessor_including_initial_registration(self):
        # No native process is involved; these are two competing local histories.
        identity = "history-fixture"
        initial = {"run_id": identity, "revision": 0}
        first = self.base.root / "event-a"
        second = self.base.root / "event-b"
        first.mkdir(mode=0o700)
        second.mkdir(mode=0o700)
        before = owner._event(self.store, initial, first, "preflight")
        with self.assertRaises(CodeSenseiError) as duplicate:
            owner._event(self.store, initial, second, "preflight")
        self.assertEqual(duplicate.exception.code, "provider_history_conflict")
        self.assertEqual(self.store.setting("provider-run:" + identity), before)
        missing = before | {"run_id": "missing-history"}
        with self.assertRaises(CodeSenseiError) as gap:
            owner._event(self.store, missing, second, "starting")
        self.assertEqual(gap.exception.code, "provider_history_conflict")
        self.assertIsNone(self.store.setting("provider-run:missing-history"))

    def test_handoff_cli_routes_only_contract_fields_and_reports_refusals(self):
        from code_sensei.cli import main
        def cli(*args):
            stdout, stderr = StringIO(), StringIO()
            with redirect_stdout(stdout), redirect_stderr(stderr):
                code = main(["--state-dir", str(self.store.root), *args, "--json"])
            return code, json.loads(stdout.getvalue())
        path = self.base.root / "candidate.json"
        path.write_text('{"fixture":"reference"}')
        with patch("code_sensei.api.RunService", autospec=True) as sessions:
            service = sessions.return_value.__enter__.return_value
            service.candidate_receipt.return_value = {"state": "blocked", "blockers": [{"effect_outcome": "not_sent"}]}
            code, _ = cli("candidate-receipt", "--repository", str(self.base.repo), "--candidate", str(path))
            self.assertEqual(code, 3)
            service.candidate_receipt.assert_called_once_with(repository=str(self.base.repo), candidate={"fixture": "reference"},
                                                             run_id=None, local_review_digest=None)
            service.configured_handoff.return_value = {"state": "blocked", "blockers": [{"effect_outcome": "uncertain"}]}
            flags = [arg for name, value in self.options.items() if name != "destinations"
                     for arg in ("--" + name.replace("_", "-"), value)]
            for dest in self.options["destinations"]:
                flags += ["--allow-destination", dest]
            code, _ = cli("handoff-run", "--phase", "consumer", "--key", "second", "--artifact-sha256", "1" * 64, *flags)
            self.assertEqual(code, 5)
            service.configured_handoff.assert_called_once_with(
                **self.options, phase="consumer", key="second", artifact_sha256="1" * 64, evidence_root=None)
            self.assertEqual(cli("handoff-run", "--phase", "producer")[0], 2)
            self.assertEqual(service.configured_handoff.call_count, 1)
            service.configured_handoff_status.return_value = {"campaign_id": "test", "phases": {}}
            self.assertEqual(cli("handoff-status", "--campaign-id", "test")[0], 0)
            service.configured_handoff_status.assert_called_once_with("test")

    def test_tampered_blob_refuses_before_consumer(self):
        with patch.object(owner, "_process", side_effect=native):
            first = self.phase("producer", "p")
        sha = first["artifact"]["sha256"]
        blob = self.store.blob_root / sha
        blob.chmod(0o600)
        blob.write_bytes(b"changed\n")
        with patch.object(owner, "_process") as called, self.assertRaises(CodeSenseiError):
            self.phase("consumer", "c", sha)
        called.assert_not_called()
        self.assertEqual(self.base.claims(), 1)

    def test_group_exit_alone_never_allows_consumer(self):
        def root_only(*args, **kwargs):
            return native(*args, **kwargs) | {"termination_confirmed": False, "unaccounted_descendants": True}
        with patch.object(owner, "_process", side_effect=root_only) as called:
            first = self.phase("producer", "p")
            self.assertEqual(first["native"]["owned_descendant_cessation"], "unknown")
            with self.assertRaises(CodeSenseiError):
                self.phase("consumer", "c", hashlib.sha256(NOTE.encode()).hexdigest())
            self.assertEqual(called.call_count, 1)

    def test_status_reopens_native_proposal_without_replaying_after_interruption(self):
        with patch.object(owner, "_process", side_effect=native):
            producer = self.phase("producer", "p")
        slot = "configured-handoff:generated-campaign:producer-receipt"
        missing_event = producer | {"native": producer["native"] | {"native_event": None}}
        self.store.set_setting(slot, missing_event | {"digest": digest(missing_event)})
        with (patch.object(self.store, "put_blob", side_effect=AssertionError("status wrote a blob")),
              self.assertRaises(CodeSenseiError) as missing):
            self.service.configured_handoff_status("generated-campaign")
        self.assertEqual(missing.exception.code, "campaign_history_changed")
        self.store.set_setting(slot, producer)
        event = self.store.setting("provider-run:" + producer["run_id"])
        staged = Path(event["proposal_path"])
        staged.chmod(0o600)
        staged.write_bytes(b"changed retained patch")
        with patch.object(owner, "run") as called, self.assertRaises(CodeSenseiError):
            self.service.configured_handoff_status("generated-campaign")
        called.assert_not_called()
        self.assertEqual(self.base.claims(), 1)

    def test_revocation_at_dispatch_boundary_and_uncertain_reservation_do_not_restart(self):
        denied = CodeSenseiError("m9_receipt_revoked", "Fixture proof was revoked.", exit_code=3)
        with patch.object(handoff_admission, "admit", side_effect=[self.admitted, denied]), \
                patch.object(owner, "_process") as native_call, self.assertRaises(CodeSenseiError) as caught:
            self.service.configured_handoff(phase="producer", key="revoked", **self.options)
        self.assertEqual(caught.exception.code, "m9_receipt_revoked")
        native_call.assert_not_called()
        with patch.object(owner, "_process") as native_call:
            held = self.phase("producer", "revoked")
            self.assertEqual(held["blockers"][0]["code"], "campaign_native_result_unresolved")
            native_call.assert_not_called()
        self.assertEqual(self.base.claims(), 0)
        self.assertIsNone(self.store.setting("provider-run:" + held["run_id"]))

    def test_changed_trust_at_readmission_refuses_before_registration(self):
        changed = self.proof | {"trust_policy_digest": "3" * 64, "operator_inputs_digest": "4" * 64}

        def readmission(store, _options):
            if store.setting("configured-handoff:generated-campaign:producer"):
                return (*self.admitted[:3], changed)
            return self.admitted

        with patch.object(handoff_admission, "admit", side_effect=readmission), \
                patch.object(handoff_admission, "mode_evidence", return_value=(self.admitted[0], {}, self.proof)), \
                patch.object(owner, "_process", side_effect=native) as process, self.assertRaises(CodeSenseiError) as rejected:
            self.service.configured_handoff(phase="producer", key="changed-trust", **self.options)
        self.assertEqual(rejected.exception.code, "campaign_dispatch_binding_changed")
        process.assert_not_called()
        status = self.service.configured_handoff_status("generated-campaign")["phases"]["producer"]
        self.assertEqual(status["mode_evidence"], self.proof)
        self.assertEqual(status["native_state"], "unknown")
        self.assertEqual(self.base.claims(), 0)

    def test_final_evidence_read_keeps_target_gate_closed_and_preserves_claim(self):
        later = self.proof | {"as_of": "2026-10-24T12:00:02Z"}
        current = later
        released = []

        def gated_fixture(*args, spawned, **kwargs):
            nonlocal current
            current = later | {"operator_inputs_digest": "5" * 64}

            def release(receipt):
                spawned(receipt)
                released.append(receipt)
            return native(*args, spawned=release, **kwargs)

        with patch.object(handoff_admission, "admit", return_value=self.admitted), \
                patch.object(handoff_admission, "mode_evidence", side_effect=lambda _: (self.admitted[0], {}, current)), \
                patch.object(owner, "_process", side_effect=gated_fixture), self.assertRaises(CodeSenseiError) as rejected:
            self.service.configured_handoff(phase="producer", key="release", **self.options)
        self.assertEqual(rejected.exception.code, "campaign_dispatch_binding_changed")
        self.assertEqual(released, [])
        self.assertEqual(self.base.claims(), 1)
        status = self.service.configured_handoff_status("generated-campaign")["phases"]["producer"]
        self.assertEqual(status["native_state"], "failed")

    def test_pinned_build_unavailable_source_and_missing_lock_are_build_mismatches(self):
        dist = self.base.root / "dist"
        dist.mkdir()
        (dist / "fixture.whl").write_bytes(b"wheel fixture")
        (dist / "fixture.tar.gz").write_bytes(b"sdist fixture")
        for source in (self.base.root, self.base.repo):
            with self.subTest(source=source.name):
                with self.assertRaises(CodeSenseiError) as rejected:
                    handoff_admission.installed_build(source, dist, {"commit": self.base.base})
                self.assertEqual((rejected.exception.code, rejected.exception.exit_code), ("campaign_build_mismatch", 3))
        with patch("code_sensei.workspace.subprocess.run", side_effect=FileNotFoundError), \
                self.assertRaises(CodeSenseiError) as unavailable:
            handoff_admission.installed_build(self.base.repo, dist, {"commit": self.base.base})
        self.assertEqual(unavailable.exception.code, "git_unavailable")

    def test_actual_preparation_rejects_public_synthetic_inputs_before_any_claim(self):
        campaign, blobs = fixture()
        manifest = self.base.root / "campaign.json"
        manifest.write_bytes(canonical_bytes(campaign))
        for ref in campaign["artifacts"]:
            path = manifest.parent / ref["path"]
            path.parent.mkdir(exist_ok=True)
            path.write_bytes(blobs[ref["sha256"]])
        trust = self.base.root / "trust.json"
        trust.write_text(json.dumps({"producers": [], "approvals": [], "revoked_receipt_digests": [],
                                     "revoked_approval_digests": [], "revoked_evidence_digests": []}))
        trust.chmod(0o600)
        options = self.options | {"manifest": str(manifest), "trust_policy": str(trust),
            "campaign_sha256": hashlib.sha256(canonical_bytes(json.loads(manifest.read_bytes()))).hexdigest(),
            "destinations": ["destination-a", "destination-b"]}
        with patch.object(owner, "run") as called, self.assertRaises(CodeSenseiError) as caught:
            self.service.configured_handoff(phase="producer", key="denied", **options)
        self.assertIn(caught.exception.code, {"proof_not_actual_provider", "proof_not_current"})
        called.assert_not_called()
        self.assertEqual(self.service.configured_handoff_status("generated-campaign")["phases"], {})

    def test_route_subject_is_checked_against_config_not_only_m9_declarations(self):
        from code_sensei import __version__
        host = {"os": "linux", "architecture": "x86_64"}
        context = self.base.root / "context.json"
        context.write_bytes(b"synthetic independently supplied context")
        context.chmod(0o600)
        for config, provider, adapter, endpoint in [
                (self.configs[0], "anthropic-account", "claude-local", "https://api.anthropic.com"),
                (self.configs[1], "openai-account", "codex-local", "https://chatgpt.com/backend-api/codex")]:
            name, inner = config["provider"], config["adapter_configuration"]
            spec = {"budget": {"hard_cost_usd": None, "hard_tokens": None,
                               "attempt_seconds": 1440, "attempt_output_bytes": 64 * 1048576}}
            binding = owner._check_native_roots(self.store, config)
            route = {"configuration_digest": config["digest"], "installation": {
                "harness": name, "adapter_id": adapter, "driver_version": __version__,
                "cli_version": inner["executable"]["version"], "executable_digest": inner["executable"]["sha256"],
                "runtime_closure_digest": digest(inner["runtime_closure"]),
                "platform": host | {"backend_id": "linux-child-subreaper"}},
                "provider_profile": {"provider": provider, "endpoint": endpoint, "effort": inner["effort"],
                    "auth": {"mode": "account"}, "model": {"requested": inner["model"]}, "service_tier": None,
                    "auxiliary_routes": [], "allowed_disclosure": "provider-only"},
                "context": {"host_digest": digest(host), "effective_context_digest": digest({
                    "configuration_digest": config["digest"], "native_root_binding": binding,
                    "observation_sha256": hashlib.sha256(context.read_bytes()).hexdigest()})},
                "binding": {"native_resume": None, "budget": {"max_attempts": 1, "wall_seconds": 1440,
                    "hard_token_cap_required": False, "hard_cost_cap_required": False,
                    "max_tokens": None, "max_cost_micro_usd": None}}}
            self.assertEqual(handoff_admission.check_route(self.store, route, name, context, host, spec), config)
            for part, field, wrong in [("installation", "executable_digest", "1" * 64),
                                        ("provider_profile", "endpoint", "https://fixture.invalid"),
                                        ("provider_profile", "model", {"requested": "other"}),
                                        ("context", "effective_context_digest", "3" * 64)]:
                with self.subTest(route=name, field=field):
                    changed = copy.deepcopy(route)
                    changed[part][field] = wrong
                    with self.assertRaises(CodeSenseiError):
                        handoff_admission.check_route(self.store, changed, name, context, host, spec)
            route["binding"]["budget"]["hard_token_cap_required"] = True
            with self.assertRaises(CodeSenseiError):
                handoff_admission.check_route(self.store, route, name, context, host, spec)
        self.assertEqual(self.base.claims(), 0)

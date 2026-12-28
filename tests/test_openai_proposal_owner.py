"""Only temporary Git sources, an isolated Store and an injected in-memory HTTP peer."""
from contextlib import contextmanager
from dataclasses import FrozenInstanceError, replace
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time
import unittest
from unittest.mock import Mock, patch

from code_sensei.errors import CodeSenseiError
from code_sensei.integrations import openai_proposal_owner as owner
from code_sensei.integrations.openai_proposal import BACKEND, PROVIDER, PROFILE_ID
from code_sensei.llm_routing import CodeRouteOverrides, PROPOSAL_ROLE
from code_sensei.local_provider_tasks import prepare_task
from code_sensei.local_sanitizer import current_sanitizer, privacy_task
from code_sensei.store import Store
from code_sensei.validation import digest, loads
from test_openai_proposal import _LEGACY_MODEL, fixture_body, profile


class Reply(io.BytesIO):
    def __init__(self, body, *, status=200):
        super().__init__(body)
        self.status = status
        self.read_sizes = []

    def read(self, n=-1):
        self.read_sizes.append(n)
        return super().read(n)


@unittest.skipUnless(os.name == "posix", "Owned Git observation is POSIX-only")
class ProposalOwnerTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.repo = self.root / "snapshot"
        self.repo.mkdir()
        # Fix the Git fixture instead of sharing a sanitizer across every
        # preview and submission. Varying timestamps can put phone-like
        # digits in the synthetic commit ID and change the projected bytes.
        scope = patch.dict(os.environ, {
            "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_AUTHOR_DATE": "2026-01-01T00:00:00Z", "GIT_COMMITTER_DATE": "2026-01-01T00:00:00Z",
            "GIT_AUTHOR_NAME": "Fixture", "GIT_COMMITTER_NAME": "Fixture",
            "GIT_AUTHOR_EMAIL": "fixture@example.invalid", "GIT_COMMITTER_EMAIL": "fixture@example.invalid",
        })
        scope.start()
        self.addCleanup(scope.stop)
        self.git("init", "-b", "main")
        self.target = self.repo / "target.txt"
        self.target.write_text("old\n")
        self.git("add", "target.txt")
        self.git("-c", "commit.gpgsign=false", "commit", "-m", "Offline proposal baseline")
        self.store = Store(self.root / "state")
        self.addCleanup(self.store.close)
        self.profile = replace(profile(), reasoning_efforts=("medium", "high"))
        self.plan = self.make_plan()
        self.routes = self.route()
        self.inputs = dict(key="operation-1", plan=self.plan, routes=self.routes, profile=self.profile)
        self.subject = owner.preview(self.store, **self.inputs)
        self.binding = digest({"synthetic_slot": "dedicated-proposal"})
        self.grant = owner.ProposalGrant(PROPOSAL_ROLE, self.subject["digest"], self.binding,
                                         int(time.time() * 1000) + 60_000, 10_000)
        self.calls = []
        self.transport = owner.InjectedTransport(PROPOSAL_ROLE, self.binding, self.send)

    def git(self, *args):
        return subprocess.check_output(["git", "-c", "core.hooksPath=" + os.devnull, *args],
                                       cwd=self.repo, timeout=15).decode().strip()

    def route(self, **extra):
        return CodeRouteOverrides.load(environ={
            "SENSEI_PROVIDER": "codex", "SENSEI_MODEL": "unrelated-native",
            "SENSEI_CODE_PROPOSAL_PROVIDER": PROVIDER, "SENSEI_CODE_PROPOSAL_MODEL": self.profile.model,
            "SENSEI_CODE_PROPOSAL_REASONING": "high", **extra,
        })

    def make_plan(self, **updates):
        options = dict(base_commit=self.git("rev-parse", "HEAD"), task="Update the single public line.",
                       writable_paths=["target.txt"], provider=PROVIDER, backend=BACKEND,
                       model=self.profile.model, reasoning_effort="high",
                       context_policy="exclude", artifact_format="unified-diff/1")
        return prepare_task(self.repo, **(options | updates))

    def send(self, request):
        self.calls.append(request)
        return Reply(json.dumps(fixture_body(self.plan)).encode())

    def submit(self, **overrides):
        values = dict(self.inputs, repository=self.repo, authorize=lambda: self.grant, transport=self.transport)
        return owner.run_once(self.store, **(values | overrides))

    def lookup(self, store=None):
        return owner.inspect(store or self.store, key=self.inputs["key"], subject_sha256=self.subject["digest"])

    @contextmanager
    def refused(self, outcome="not_sent"):
        with self.assertRaises(CodeSenseiError) as failure:
            yield
        self.assertEqual(failure.exception.effect_outcome, outcome)
        self.assertFalse(failure.exception.retryable)

    def test_only_approved_exact_request_has_one_bounded_exchange_and_manual_artifact(self):
        self.assertIsNone(self.lookup())
        self.assertEqual(self.subject["route"]["capability_profile"], PROFILE_ID)
        self.assertEqual(self.subject["route"]["model"], self.profile.model)
        self.assertNotIn("old\n", str(self.subject))
        result = self.submit()
        request, = self.calls
        self.assertEqual((request.method, request.url), ("POST", "https://api.openai.com/v1/responses"))
        self.assertEqual(request.credential_binding_sha256, self.binding)
        self.assertFalse(request.follow_redirects or request.trust_env)
        self.assertEqual(request.max_attempts, 1)
        self.assertTrue(0 < request.timeout_ms <= self.grant.timeout_ms)
        self.assertEqual(request.max_response_bytes, self.profile.max_response_bytes)
        self.assertEqual(hashlib.sha256(request.body).hexdigest(), self.subject["request_sha256"])
        wire = loads(request.body)
        self.assertEqual(wire["reasoning"], {"effort": "high"})
        self.assertFalse(wire["store"] or wire["stream"])
        self.assertNotIn("tools", wire)
        self.assertNotIn(self.binding, request.body.decode())
        with self.assertRaises(FrozenInstanceError):
            request.body = b"changed"
        self.assertIn(b"+new\n", result.artifact.patch_bytes)
        self.assertEqual(self.target.read_text(), "old\n")
        self.assertEqual(result.receipt["state"], "proposal_ready")
        self.assertEqual(result.receipt["reported_usage"]["total_tokens"], 100)
        self.assertEqual(result.receipt["proposal_digest"], result.artifact.to_dict()["digest"])
        self.assertEqual(result.receipt["evidence_mode"], "injected-only")
        self.assertTrue(result.artifact.to_dict()["manual_application_required"])
        for flag in ("automatic_retry_allowed", "acceptance_allowed", "production_dispatch_allowed", "execution_allowed"):
            self.assertIs(result.receipt[flag], False)
        self.assertEqual(self.lookup(), result)
        self.assertEqual(self.submit(authorize=None, transport=None), result)
        with Store(self.root / "state") as reopened:
            self.assertEqual(self.lookup(reopened), result)
        self.assertEqual(len(self.calls), 1)

    def test_missing_approval_wrong_role_binding_expiry_and_unavailable_transport_have_no_effect(self):
        for changes in (
            {"authorize": None}, {"authorize": lambda: True}, {"authorize": lambda: None},
            {"authorize": lambda: replace(self.grant, role="autofix-proposal")},
            {"authorize": lambda: replace(self.grant, subject_sha256="0" * 64)},
            {"authorize": lambda: replace(self.grant, expires_at_ms=1)},
            {"authorize": lambda: replace(self.grant, timeout_ms=True)},
            {"authorize": lambda: replace(self.grant, credential_binding_sha256="")},
            {"transport": None}, {"transport": replace(self.transport, role="coder")},
            {"transport": replace(self.transport, credential_binding_sha256="f" * 64)},
            {"transport": replace(self.transport, send=None)},
        ):
            with self.subTest(fields=list(changes)), self.refused():
                self.submit(**changes)
            self.assertIsNone(self.lookup())
        self.assertEqual(self.calls, [])

    def test_unadmitted_options_models_and_missing_profiles_never_reach_transport(self):
        unknown = "explicit-but-unqualified"
        for changes in (
            {"profile": None}, {"profile": {}}, {"profile": replace(self.profile, model=unknown)},
            {"profile": replace(self.profile, max_response_bytes=65535)},
            {"profile": replace(self.profile, reasoning_efforts=("high", "none"))},
            {"routes": CodeRouteOverrides.load(environ={})},
            {"routes": self.route(SENSEI_CODE_PROPOSAL_PROVIDER="openai-compatible")},
            {"routes": self.route(SENSEI_CODE_PROPOSAL_REASONING="low")},
            {"routes": self.route(SENSEI_CODE_PROPOSAL_MODEL=unknown, SENSEI_CODE_PROPOSAL_REASONING=""),
             "profile": replace(self.profile, model=unknown, reasoning_efforts=()),
             "plan": self.make_plan(model=unknown, reasoning_effort="unspecified")},
        ):
            with self.subTest(fields=list(changes)), self.refused():
                self.submit(**changes)
        self.assertEqual(self.calls, [])
        self.assertIsNone(self.lookup())

    def test_omission_and_explicit_off_have_distinct_qualified_wire_intents(self):
        cases = (("", "unspecified", self.profile.model, ()), ("off", "none", _LEGACY_MODEL, ("none",)))
        for reasoning, native, model, allowed in cases:
            with self.subTest(reasoning=reasoning):
                plan = self.make_plan(model=model, reasoning_effort=native)
                args = dict(key="effort-" + native, plan=plan,
                            routes=self.route(SENSEI_CODE_PROPOSAL_MODEL=model, SENSEI_CODE_PROPOSAL_REASONING=reasoning),
                            profile=replace(self.profile, model=model, reasoning_efforts=allowed))
                subject = owner.preview(self.store, **args)
                grant = replace(self.grant, subject_sha256=subject["digest"])

                def send(request):
                    self.calls.append(request)
                    return Reply(json.dumps(fixture_body(plan)).encode())

                result = self.submit(**args, authorize=lambda: grant, transport=replace(self.transport, send=send))
                wire = loads(self.calls[-1].body)
                self.assertEqual(wire["model"], model)
                if reasoning:
                    self.assertEqual(wire["reasoning"], {"effort": "none"})
                else:
                    self.assertNotIn("reasoning", wire)
                self.assertEqual(result.receipt["requested_route"], subject["route"])
        self.assertEqual(len(self.calls), 2)

    def test_proposal_cannot_borrow_autofix_selection_or_an_unapproved_invocation(self):
        other = CodeRouteOverrides.load(environ={
            "SENSEI_CODE_AUTOFIX_PROPOSAL_PROVIDER": PROVIDER,
            "SENSEI_CODE_AUTOFIX_PROPOSAL_MODEL": self.profile.model,
            "SENSEI_CODE_AUTOFIX_PROPOSAL_REASONING": "high",
        })
        with self.refused():
            self.submit(routes=other)
        explicit = {"provider": PROVIDER, "model": self.profile.model, "reasoning": "high",
                    "provider_options": {PROVIDER: {"max_output_tokens": 128}}}
        for invalid in ([], {"endpoint": "other"}, {"provider_options": {PROVIDER: {"tools": True}}},
                        {"provider_options": {PROVIDER: {"max_output_tokens": True}}}, explicit):
            with self.subTest(invocation=invalid), self.refused():
                self.submit(explicit=invalid)
        self.assertEqual(self.calls, [])
        self.assertIsNone(self.lookup())
        subject = owner.preview(self.store, **self.inputs, explicit=explicit)
        self.assertEqual(subject["model_source"], "invocation")
        self.assertNotEqual(subject["digest"], self.subject["digest"])
        grant = replace(self.grant, subject_sha256=subject["digest"])
        result = self.submit(explicit=explicit, authorize=lambda: grant)
        self.assertEqual(result.receipt["requested_route"]["provider_options_source"], "invocation")
        request, = self.calls
        self.assertEqual(loads(request.body)["max_output_tokens"], 128)

    def test_missing_authority_and_changed_limit_cannot_send(self):
        with self.refused():
            self.submit(authorize=Mock(side_effect=OSError("fixture")))
        self.assertIsNone(self.lookup())
        changed = replace(self.grant, timeout_ms=self.grant.timeout_ms + 1)
        with self.refused():
            self.submit(authorize=Mock(side_effect=[self.grant, changed]))
        self.assertEqual(self.lookup().receipt["state"], "not_sent")
        self.assertEqual(self.calls, [])

    def test_unmodified_preview_submits_without_an_ambient_privacy_task(self):
        self.assertIsNone(current_sanitizer())
        self.assertEqual(owner.preview(self.store, **self.inputs), self.subject)
        result = self.submit()
        self.assertIsNone(current_sanitizer())
        self.assertEqual(result.receipt["state"], "proposal_ready")
        request, = self.calls
        self.assertEqual(hashlib.sha256(request.body).hexdigest(), self.subject["request_sha256"])
        self.assertEqual(self.lookup(), result)

    def test_preview_binds_one_private_projection_across_admission(self):
        self.enterContext(privacy_task())
        self.plan = self.make_plan(task="Update the line for reader@example.invalid.")
        self.inputs["plan"] = self.plan
        preview = owner.preview(self.store, **self.inputs)
        self.grant = replace(self.grant, subject_sha256=preview["digest"])
        with privacy_task(), self.refused():
            self.submit()
        self.assertEqual(self.calls, [])
        self.assertIsNone(owner.inspect(self.store, key=self.inputs["key"], subject_sha256=preview["digest"]))
        self.assertEqual(self.submit().receipt["state"], "proposal_ready")
        request, = self.calls
        self.assertNotIn(b"reader@example.invalid", request.body)
        self.assertEqual(hashlib.sha256(request.body).hexdigest(), preview["request_sha256"])

    def test_approval_reader_cannot_replace_the_sealed_input(self):
        original = loads(json.dumps(self.plan))
        def authorize():
            self.plan["task"] = "another task"
            return self.grant
        def send(request):
            self.calls.append(request)
            return Reply(json.dumps(fixture_body(original)).encode())
        result = self.submit(authorize=authorize, transport=replace(self.transport, send=send))
        request, = self.calls
        self.assertEqual(hashlib.sha256(request.body).hexdigest(), self.subject["request_sha256"])
        self.assertNotIn(b"another task", request.body)
        self.assertEqual(result.artifact.to_dict()["plan_digest"], original["digest"])
        self.assertEqual(result.receipt["profile_digest"], self.subject["profile_digest"])
        self.assertEqual(result.receipt["reserved_submissions"], 1)
        self.assertNotIn(self.binding.encode(), result.receipt_json)

    def test_inconsistent_reservation_before_exchange_stays_held(self):
        def authorize():
            if self.lookup() is not None:
                self.store.set_setting(owner._claim_name(self.subject), {"reservation_digest": "0" * 64})
            return self.grant
        with self.refused("uncertain"):
            self.submit(authorize=authorize)
        with self.refused("uncertain"):
            self.submit()
        self.assertEqual(self.calls, [])
        self.assertEqual(list(self.store.blob_root.iterdir()), [])

    def test_replay_rejects_receipt_with_unrecognized_authority_fields(self):
        result = self.submit()
        name = owner._NAMESPACE + self.subject["operation_sha256"] + ":result"
        changed = result.receipt | {"apply_allowed": True}
        changed["digest"] = digest(changed)
        self.store.set_setting(name, changed)
        with self.refused("uncertain"):
            self.submit()
        self.assertEqual(len(self.calls), 1)

    def test_source_change_between_reservation_and_send_is_terminal_without_exchange(self):
        def authorize():
            if self.lookup() is not None:
                self.target.write_text("changed before exchange\n")
            return self.grant
        with self.refused():
            self.submit(authorize=authorize)
        self.target.write_text("old\n")
        with self.refused():
            self.submit()
        self.assertEqual(self.lookup().receipt["state"], "not_sent")
        self.assertEqual(self.calls, [])

    def test_source_change_during_exchange_holds_valid_proposal(self):
        def send(request):
            reply = self.send(request)
            self.target.write_text("changed during exchange\n")
            return reply
        with self.refused("uncertain"):
            self.submit(transport=replace(self.transport, send=send))
        self.assertIsNone(self.lookup().artifact)
        self.assertEqual(list(self.store.blob_root.iterdir()), [])
        self.assertEqual(len(self.calls), 1)

    def test_expiring_authority_caps_transport_and_late_success_is_held(self):
        with patch.object(owner, "time") as clock:
            clock.time_ns.return_value = (self.grant.expires_at_ms - 250) * 1_000_000
            clock.monotonic_ns.side_effect = (0, 250_000_000)
            with self.refused("uncertain"):
                self.submit()
        with self.refused("uncertain"):
            self.submit()
        request, = self.calls
        self.assertEqual(request.timeout_ms, 250)
        self.assertIsNone(self.lookup().artifact)
        self.assertEqual(list(self.store.blob_root.iterdir()), [])

    def test_valid_prefix_cannot_hide_trailing_response_bytes(self):
        raw = json.dumps(fixture_body(self.plan)).encode()

        class ShortRead(Reply):
            def read(self, n=-1):
                return super().read(min(n, len(raw)))

        reply = ShortRead(raw + b"trailing")
        def send(request):
            self.calls.append(request)
            return reply
        with self.refused("uncertain"):
            self.submit(transport=replace(self.transport, send=send))
        self.assertTrue(reply.closed)
        self.assertIsNone(self.lookup().artifact)
        self.assertEqual(len(self.calls), 1)

    def test_missing_settlement_after_submission_remains_uncertain_across_restart(self):
        with patch.object(owner, "_record", side_effect=OSError("fixture")), self.refused("uncertain"):
            self.submit()
        with Store(self.root / "state") as reopened:
            self.assertEqual(self.lookup(reopened).receipt["state"], "uncertain")
            with self.refused("uncertain"):
                owner.run_once(reopened, **self.inputs, repository=self.repo, authorize=lambda: self.grant,
                               transport=self.transport)
        self.assertEqual(len(self.calls), 1)

    def test_approved_source_and_store_identity_are_checked_before_reservation(self):
        with Store(self.root / "other") as other, self.refused():
            owner.run_once(other, **self.inputs, repository=self.repo, authorize=lambda: self.grant,
                           transport=self.transport)
        self.target.write_text("changed after planning\n")
        with self.refused():
            self.submit()
        self.assertIsNone(self.lookup())
        self.assertEqual(self.calls, [])

    def test_revoked_after_reservation_never_sends_or_restarts(self):
        policy = Mock(side_effect=[self.grant, None])
        with self.refused():
            self.submit(authorize=policy)
        self.assertEqual(policy.call_count, 2)
        self.assertEqual(self.lookup().receipt["state"], "not_sent")
        with self.refused():
            self.submit()
        self.assertEqual(self.calls, [])

    def test_changed_operation_conflicts_and_new_key_cannot_reuse_consumed_intent(self):
        result = self.submit()
        with self.refused():
            self.submit(profile=replace(self.profile, max_output_tokens=2048))
        new = self.inputs | {"key": "other-key"}
        second = owner.preview(self.store, **new)
        grant = replace(self.grant, subject_sha256=second["digest"])
        with self.refused("uncertain"):
            self.submit(key=new["key"], authorize=lambda: grant)
        self.assertEqual(len(self.calls), 1)
        self.assertEqual(self.lookup(), result)

    def test_an_inflight_claim_is_visible_to_a_second_owner_before_send_returns(self):
        def exchange(request):
            with Store(self.root / "state") as peer:
                self.assertEqual(self.lookup(peer).receipt["state"], "uncertain")
                with self.refused("uncertain"):
                    owner.run_once(peer, **self.inputs, repository=self.repo,
                                   authorize=lambda: self.grant, transport=self.transport)
            return self.send(request)
        result = self.submit(transport=replace(self.transport, send=exchange))
        self.assertEqual(result.receipt["state"], "proposal_ready")
        self.assertEqual(len(self.calls), 1)

    def test_interruption_keeps_one_consumed_submission(self):
        def interrupt(request):
            self.calls.append(request)
            raise KeyboardInterrupt()
        with self.assertRaises(KeyboardInterrupt):
            self.submit(transport=replace(self.transport, send=interrupt))
        with Store(self.root / "state") as peer:
            self.assertEqual(self.lookup(peer).receipt["state"], "uncertain")
        with self.refused("uncertain"):
            self.submit()
        self.assertEqual(len(self.calls), 1)

    def test_invalid_or_ambiguous_reply_settles_uncertain_without_retaining_raw_material(self):
        body = fixture_body(self.plan)
        def encoded(**changes):
            return Reply(json.dumps(body | changes).encode())
        mismatched = fixture_body(self.plan)
        mismatched["output"][1]["content"][0]["text"] = '{"bundle_digest":"different","patch":"bad"}'
        bad_replies = (
            TimeoutError("private-error-marker"), OSError("private-error-marker"),
            Reply(b"private-error-marker", status=302), Reply(b"private-error-marker", status=503),
            Reply(b"private-error-marker"), Reply(b"x" * (self.profile.max_response_bytes + 1)),
            encoded(status="incomplete"), encoded(model="other"),
            encoded(output=[{"type": "function_call"}]), encoded(usage={"output_tokens": 1}),
            Reply(json.dumps(mismatched).encode()),
        )
        for index, reply in enumerate(bad_replies):
            with self.subTest(case=index), Store(self.root / str(index)) as store:
                subject = owner.preview(store, **self.inputs)
                grant = replace(self.grant, subject_sha256=subject["digest"])
                def send(request):
                    self.calls.append(request)
                    if isinstance(reply, Exception):
                        raise reply
                    return reply
                for _ in range(2):
                    with self.assertRaises(CodeSenseiError) as failure:
                        owner.run_once(store, **self.inputs, repository=self.repo, authorize=lambda: grant,
                                       transport=replace(self.transport, send=send))
                    self.assertEqual(failure.exception.effect_outcome, "uncertain")
                    self.assertFalse(failure.exception.retryable)
                    self.assertNotIn("private-error-marker", str(failure.exception))
                saved = owner.inspect(store, key=self.inputs["key"], subject_sha256=subject["digest"])
                self.assertIsNone(saved.artifact)
                self.assertEqual(saved.receipt["state"], "uncertain")
                self.assertNotIn(b"private-error-marker", saved.receipt_json)
                self.assertEqual(list(store.blob_root.iterdir()), [])
                if isinstance(reply, Reply):
                    self.assertTrue(reply.closed)
                    if reply.status != 200:
                        self.assertEqual(reply.read_sizes, [])
                    else:
                        self.assertIn(reply.read_sizes, ([self.profile.max_response_bytes + 1],
                                                       [self.profile.max_response_bytes + 1, 1]))
                self.assertEqual(len(self.calls), index + 1)

    def test_persistence_failure_never_triggers_redispatch(self):
        with patch.object(self.store, "put_blob", side_effect=OSError("private storage marker")), self.refused("uncertain"):
            self.submit()
        with self.refused("uncertain"):
            self.submit()
        self.assertEqual(len(self.calls), 1)
        self.assertEqual(self.lookup().receipt["state"], "uncertain")

    def test_replay_checks_retained_patch_against_durable_identity(self):
        result = self.submit()
        path = self.store.blob_root / result.artifact.to_dict()["patch_sha256"]
        path.write_bytes(b"damaged fixture")
        with self.refused("uncertain"):
            self.submit()
        self.assertEqual(len(self.calls), 1)

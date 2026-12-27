"""Offline Responses API wire fixtures; never a real HTTP or credential test."""
from dataclasses import FrozenInstanceError
import hashlib
from importlib import resources
import json
from pathlib import Path
import unittest

from code_sensei.integrations.openai_proposal import (
    BACKEND,
    PROVIDER,
    PROFILE_ID,
    FixtureResponse,
    ResponsesProfile,
    run_fixture,
)
from code_sensei.llm_routing import CodeRouteOverrides
from code_sensei.validation import digest, loads
from test_local_provider_artifacts import synthetic_plan
from code_sensei.local_provider_tasks import _intent

_CAPABILITY_BYTES = resources.files("code_sensei.resources").joinpath("llm", "capabilities.json").read_bytes()
_VECTORS_BYTES = (Path(__file__).parent / "fixtures/llm-routing/provider-capability-v1/vectors.json").read_bytes()
_VECTORS = json.loads(_VECTORS_BYTES)
_COMMON_MODEL = next(v["model"] for v in _VECTORS["wire"] if v["id"] == "responses-medium")
_LEGACY_MODEL = next(v["model"] for v in _VECTORS["wire"] if v["id"] == "responses-explicit-off-legacy")


def plan_for(*, effort="high", artifact="unified-diff/1", model=_COMMON_MODEL, backend=BACKEND):
    plan = synthetic_plan(kind=artifact)
    plan.update(provider=PROVIDER, backend=backend, model=model,
                reasoning_effort=effort, context_policy="exclude")
    plan["intent_digest"] = _intent(plan)
    plan["digest"] = digest(plan)
    return plan


def fixture_body(plan):
    raw = {
        "object": "response", "status": "completed", "model": "synthetic-reported-model",
        "error": None, "incomplete_details": None,
        "temperature": 1.0, "top_p": 1.0,  # Documented wire metadata is not local authority JSON.
        "usage": {"input_tokens": 63, "output_tokens": 37, "total_tokens": 100,
                  "output_tokens_details": {"reasoning_tokens": 7}},
        "output": [
            {"type": "reasoning", "summary": []},
            {"type": "message", "role": "assistant", "status": "completed", "content": [
                {"type": "output_text", "text": json.dumps({
                    "bundle_digest": plan["digest"],
                    "patch": "diff --git a/target.txt b/target.txt\n--- a/target.txt\n"
                             "+++ b/target.txt\n@@ -1 +1 @@\n-old\n+new\n",
                })},
            ]},
        ],
    }
    return raw


def route_for(**overrides):
    return CodeRouteOverrides.load(environ={}).resolve(
        "proposal", explicit={"provider": PROVIDER, "model": _COMMON_MODEL} | overrides,
    )


def profile(*, model=_COMMON_MODEL):
    return ResponsesProfile(
        model=model, accepted_reported_models=("synthetic-reported-model",),
        reasoning_efforts=("none", "low", "medium", "high", "xhigh", "max"), max_output_tokens=4000,
        max_request_bytes=65536, max_response_bytes=65536, max_proposal_bytes=32768,
        max_patch_bytes=32768,
    )


class OpenAIProposalFixtureTests(unittest.TestCase):
    def test_strict_responses_wire_freezes_existing_manual_proposal_contract(self):
        plan = plan_for()
        captured = []

        def transport(request):
            captured.append(request)
            return FixtureResponse(200, json.dumps(fixture_body(plan)).encode("utf-8"))

        result = run_fixture(
            plan, selected=route_for(
                reasoning="high", provider_options={PROVIDER: {"max_output_tokens": 1024}},
            ), profile=profile(), transport=transport,
        )
        self.assertEqual(len(captured), 1)
        wire = loads(captured[0])
        self.assertEqual(wire["model"], _COMMON_MODEL)
        self.assertEqual(wire["reasoning"], {"effort": "high"})
        self.assertEqual(wire["max_output_tokens"], 1024)
        self.assertIs(wire["store"], False)
        self.assertIs(wire["stream"], False)
        self.assertNotIn("max_tokens", wire)
        self.assertNotIn("max_completion_tokens", wire)
        self.assertNotIn("temperature", wire)
        self.assertNotIn("tools", wire)
        self.assertNotIn("previous_response_id", wire)
        schema = wire["text"]["format"]
        self.assertEqual(schema["type"], "json_schema")
        self.assertIs(schema["strict"], True)
        self.assertEqual(schema["schema"]["properties"]["bundle_digest"]["enum"], [plan["digest"]])
        self.assertIn("bundle_digest", wire["input"])
        self.assertNotIn(plan["repository_identity"], wire["input"])
        self.assertIn(b"-old\n+new\n", result.artifact.patch_bytes)
        proposal = result.artifact.to_dict()
        self.assertEqual(proposal["format"], "configured-provider-artifact/1")
        self.assertEqual(proposal["plan_digest"], plan["digest"])
        self.assertEqual(proposal["patch_sha256"], hashlib.sha256(result.artifact.patch_bytes).hexdigest())
        self.assertTrue(proposal["manual_application_required"])
        self.assertFalse(proposal["execution_allowed"])
        self.assertFalse(proposal["acceptance_allowed"])
        self.assertFalse(proposal["production_dispatch_allowed"])
        self.assertFalse(proposal["source_truth_verified"])
        self.assertEqual(result.receipt["observed_route"]["model"], "synthetic-reported-model")
        self.assertEqual(result.receipt["reported_usage"]["reasoning_tokens"], 7)
        self.assertEqual(result.receipt["request_sha256"], hashlib.sha256(captured[0]).hexdigest())
        self.assertEqual(result.receipt["proposal_digest"], proposal["digest"])
        self.assertEqual(result.receipt["evidence_mode"], "fixture-only")
        self.assertFalse(result.receipt["automatic_retry_allowed"])
        with self.assertRaises(FrozenInstanceError):
            result.artifact.patch_bytes = b"changed"

    def test_transport_errors_return_fixed_diagnostics_with_no_fallback(self):
        import traceback
        from code_sensei.errors import CodeSenseiError

        plan = plan_for()
        for label, response, expected in (
            ("timeout", TimeoutError("mock-upstream-private-marker"), "openai_proposal_transport_timeout"),
            ("io", OSError("mock-upstream-private-marker"), "openai_proposal_transport_error"),
            ("http", FixtureResponse(429, b'{"message":"mock-upstream-private-marker"}'),
             "openai_proposal_transport_status"),
        ):
            calls = []

            def transport(payload):
                calls.append(payload)
                if isinstance(response, Exception):
                    raise response
                return response

            with self.subTest(label=label), self.assertRaises(CodeSenseiError) as refused:
                run_fixture(plan, selected=route_for(), profile=profile(), transport=transport)
            exc = refused.exception
            self.assertEqual(exc.code, expected)
            self.assertFalse(exc.retryable)
            self.assertEqual(len(calls), 1)
            self.assertNotIn("mock-upstream-private-marker", "".join(traceback.format_exception(exc)))

    def test_nonterminal_tool_or_malformed_output_never_becomes_a_proposal(self):
        from code_sensei.errors import CodeSenseiError

        plan = plan_for()
        for label, mutate, expected in (
            ("incomplete", lambda d: d.update(status="incomplete", incomplete_details={"reason": "max_output_tokens"}),
             "openai_proposal_incomplete"),
            ("failed", lambda d: d.update(status="failed", error={"message": "synthetic-error"}),
             "openai_proposal_response_failed"),
            ("refusal", lambda d: d["output"][-1]["content"].__setitem__(
                0, {"type": "refusal", "refusal": "synthetic-refusal"}), "openai_proposal_refused"),
            ("tool", lambda d: d["output"].append({"type": "function_call", "name": "edit"}),
             "openai_proposal_wire_invalid"),
            ("multiple", lambda d: d["output"].append(d["output"][-1]), "openai_proposal_wire_invalid"),
            ("wrong model", lambda d: d.update(model="unapproved-model"), "openai_proposal_model_mismatch"),
            ("usage ceiling", lambda d: d["usage"].update(output_tokens=4001, total_tokens=4064),
             "openai_proposal_usage_invalid"),
            ("wrong digest", lambda d: d["output"][-1]["content"][0].update(text=json.dumps({
                "bundle_digest": "0" * 64, "patch": "+something",
            })), "openai_proposal_artifact_invalid"),
            ("scope mismatch", lambda d: d["output"][-1]["content"][0].update(
                text=d["output"][-1]["content"][0]["text"].replace("target.txt", "readonly.txt")),
             "openai_proposal_artifact_invalid"),
            ("malformed structured text", lambda d: d["output"][-1]["content"][0].update(text="{not-json"),
             "openai_proposal_artifact_invalid"),
            ("duplicate structured keys", lambda d: d["output"][-1]["content"][0].update(
                text='{"bundle_digest":"duplicate","bundle_digest":"again","patch":"x"}'),
             "openai_proposal_artifact_invalid"),
        ):
            calls = []
            body = fixture_body(plan)
            mutate(body)

            def transport(payload):
                calls.append(payload)
                return FixtureResponse(200, json.dumps(body).encode())

            with self.subTest(label=label), self.assertRaises(CodeSenseiError) as refused:
                run_fixture(plan, selected=route_for(), profile=profile(), transport=transport)
            self.assertEqual(refused.exception.code, expected)
            self.assertEqual(len(calls), 1)

    def test_exact_profile_rejects_pretransport_and_distinguishes_omission_from_off(self):
        from code_sensei.errors import CodeSenseiError

        for label, overrides, task, expected in (
            ("gateway alias", {"provider": "openai-compatible"}, plan_for(), "openai_proposal_route_invalid"),
            ("different model", {"model": "another-model"}, plan_for(), "openai_proposal_route_invalid"),
            ("old artifact", {}, plan_for(artifact="file-replacements/1"), "openai_proposal_scope_unsupported"),
            ("unsupported reasoning", {"reasoning": "off"}, plan_for(effort="none"),
             "openai_proposal_reasoning_unsupported"),
            ("resealed effort changed", {"reasoning": "low"}, plan_for(), "openai_proposal_reasoning_unsupported"),
            ("forbidden native option", {"provider_options": {PROVIDER: {"temperature": 0}}}, plan_for(),
             "openai_proposal_option_unsupported"),
            ("expanded token limit", {"provider_options": {PROVIDER: {"max_output_tokens": 4001}}},
             plan_for(), "openai_proposal_option_unsupported"),
            ("bool token limit", {"provider_options": {PROVIDER: {"max_output_tokens": True}}},
             plan_for(), "openai_proposal_option_unsupported"),
            ("reasoning conflict", {"reasoning": "high", "provider_options": {PROVIDER: {"reasoning_effort": "none"}}},
             plan_for(), "llm_route_incompatible"),
        ):
            def no_transport(_):
                self.fail("Route refusal must happen before the fixture transport.")
            with self.subTest(label=label), self.assertRaises(CodeSenseiError) as refused:
                run_fixture(task, selected=route_for(**overrides), profile=profile(), transport=no_transport)
            self.assertEqual(refused.exception.code, expected)
            self.assertEqual(refused.exception.effect_outcome, "not_sent")

        for level, plan_effort, expected_wire in (
            (None, "unspecified", None), ("off", "none", {"effort": "none"}),
        ):
            model = _LEGACY_MODEL if level else "unlisted-explicit-fixture-model"
            plan, captured = plan_for(effort=plan_effort, model=model), []

            def transport(payload):
                captured.append(loads(payload))
                return FixtureResponse(200, json.dumps(fixture_body(plan)).encode())

            result = run_fixture(
                plan, selected=route_for(model=model, **({"reasoning": level} if level else {})),
                profile=profile(model=model), transport=transport,
            )
            self.assertEqual(captured[0].get("reasoning"), expected_wire)
            self.assertEqual(result.receipt["requested_route"]["reasoning_effort"],
                             None if expected_wire is None else expected_wire["effort"])

    def test_fixture_cannot_enable_an_openai_runtime_or_change_an_offline_command(self):
        import os
        from tempfile import TemporaryDirectory
        from pathlib import Path
        from unittest.mock import patch
        from uuid import uuid4
        from code_sensei.api import RunService
        from code_sensei.errors import CodeSenseiError
        from test_staged_workflow import _task_input

        with TemporaryDirectory() as root, RunService(Path(root) / "state") as svc, patch.dict(os.environ, {
            "SENSEI_CODE_PROPOSAL_PROVIDER": PROVIDER,
            "SENSEI_CODE_PROPOSAL_MODEL": "synthetic-chosen-model",
            "SENSEI_CODE_PROPOSAL_REASONING": "high",
        }):
            self.assertNotIn(PROVIDER, {p["provider"] for p in svc.providers()["providers"]})
            with self.assertRaises(CodeSenseiError) as unregistered:
                svc.run_provider(request={"repository": root, "base_commit": "a" * 40,
                                          "task": "Synthetic", "writable_paths": ["target.txt"]})
            self.assertEqual(unregistered.exception.code, "provider_unavailable")
            self.assertEqual(unregistered.exception.effect_outcome, "not_sent")

            with patch("code_sensei.integrations.openai_proposal.run_fixture") as fixture:
                prepared = svc.prepare_code_task(task_input=_task_input(str(uuid4())),
                                                 operation_key="deterministic-fixture-free")["artifact"]
                result = svc.project_stage_input("ImplementationPlanner", {
                    "prepared_task": prepared, "qualified_skills": [], "source_snippets": [],
                })
            self.assertEqual(result["stage"], "ImplementationPlanner")
            fixture.assert_not_called()


class SharedCapabilityVectors(unittest.TestCase):
    def test_canonical_data_bytes_are_unchanged(self):
        self.assertEqual(hashlib.sha256(_CAPABILITY_BYTES).hexdigest(),
                         "a7242fc947f456945a5566251934fd3379f4e5b0bea9aaaaadbe14203fbf416f")
        self.assertEqual(hashlib.sha256(_VECTORS_BYTES).hexdigest(),
                         "d49e6896b76b09d17744ce65bc9dd88f54b549d54516be0acd12f1e40cdc1935")
        self.assertEqual(len(_VECTORS["wire"]), 18)
        self.assertEqual(len(_VECTORS["resolution"]), 5)

    def test_canonical_responses_vectors_and_held_chat_cases(self):
        from code_sensei.errors import CodeSenseiError

        for vector in _VECTORS["wire"]:
            with self.subTest(vector=vector["id"]):
                model, expected = vector["model"], vector["expect"]
                if model is None:
                    with self.assertRaises(CodeSenseiError) as missing:
                        CodeRouteOverrides.load(environ={}).resolve("proposal", explicit={"provider": PROVIDER})
                    self.assertEqual(missing.exception.code, "llm_route_unconfigured")
                    self.assertEqual(missing.exception.effect_outcome, "not_sent")
                    continue

                calls = []
                reasoning = vector.get("reasoning")
                native = vector.get("native_logical_effort")
                planned = expected.get("wire_value", native or reasoning or "unspecified")
                if planned == "off":
                    planned = "none"
                plan = plan_for(effort=planned, model=model,
                                backend=BACKEND if vector["profile"] == PROFILE_ID else vector["profile"])

                def transport(payload):
                    calls.append(loads(payload))
                    return FixtureResponse(200, json.dumps(fixture_body(plan)).encode())

                def run():
                    options = {}
                    if native:
                        options["reasoning_effort"] = native
                    if "endpoint_origin" in vector:
                        options["endpoint_origin"] = vector["endpoint_origin"]
                    route = route_for(model=model, **({"reasoning": reasoning} if reasoning else {}),
                                      provider_options={PROVIDER: options})
                    return run_fixture(plan, selected=route, profile=profile(model=model), transport=transport)

                if vector["profile"] != PROFILE_ID:
                    with self.assertRaises(CodeSenseiError) as held:
                        run()
                    self.assertEqual(held.exception.effect_outcome, "not_sent")
                    self.assertEqual(len(calls), 0)
                    continue

                if "outcome" in expected:
                    with self.assertRaises(CodeSenseiError) as rejected:
                        run()
                    codes = {
                        "unsupported_option": {"openai_proposal_reasoning_unsupported", "llm_route_invalid"},
                        "option_conflict": {"llm_route_incompatible"},
                        "not_first_party_or_unqualified": {"openai_proposal_option_unsupported"},
                    }
                    self.assertIn(rejected.exception.code, codes[expected["outcome"]])
                    self.assertEqual(len(calls), expected["provider_calls"])
                else:
                    result = run()
                    self.assertEqual(len(calls), 1)
                    wire = calls[0]
                    self.assertEqual(wire["model"], model)
                    self.assertEqual(wire["max_output_tokens"], 4000)
                    self.assertNotIn("max_completion_tokens", wire)
                    self.assertEqual(result.receipt["requested_route"]["capability_profile"], PROFILE_ID)
                    self.assertEqual(result.receipt["requested_route"]["capability_catalog_sha256"],
                                     hashlib.sha256(_CAPABILITY_BYTES).hexdigest())
                    for field in expected.get("omit", ()):
                        item, _, subfield = field.partition(".")
                        if subfield:
                            self.assertNotIn(subfield, wire.get(item, {}))
                        else:
                            self.assertNotIn(item, wire)
                    if "wire_path" in expected:
                        item, subfield = expected["wire_path"].split(".")
                        self.assertEqual(wire[item][subfield], expected["wire_value"])

    def test_canonical_resolution_vectors(self):
        from tempfile import TemporaryDirectory
        import yaml
        from code_sensei.errors import CodeSenseiError

        for vector in _VECTORS["resolution"]:
            with self.subTest(vector=vector["id"]), TemporaryDirectory() as root:
                fixture_path = Path(root) / ".sensei.yml"
                if vector["id"] == "retained-operation":
                    # Actual native replay is tested at the owning state seam
                    # in test_proposal_effort_must_match_existing_profile_and_is_frozen_on_replay.
                    continue
                if vector["id"] == "off-string-vs-false":
                    for yaml_line, expected in zip(vector["inputs"], vector["expect"], strict=True):
                        fixture_path.write_text(
                            "schema: 1\nllm:\n  default:\n    provider: openai\n    model: "
                            + _LEGACY_MODEL + "\n    " + yaml_line + "\n", encoding="utf-8",
                        )
                        if expected == "typed_error_no_calls":
                            with self.assertRaises(CodeSenseiError) as rejected:
                                CodeRouteOverrides.load(root, environ={})
                            self.assertEqual(rejected.exception.effect_outcome, "not_sent")
                        else:
                            selected = CodeRouteOverrides.load(root, environ={}).resolve("proposal")
                            self.assertEqual(selected.reasoning, expected)
                    continue
                env = {}
                for layer in vector["layers_low_to_high"]:
                    source = layer["source"]
                    fields = {k: v for k, v in layer.items() if k != "source"}
                    if source == "shared.global":
                        fixture_path.write_text(yaml.safe_dump({"schema": 1, "llm": {"default": fields}}),
                                                encoding="utf-8")
                    else:
                        prefix = {"env.global": "SENSEI", "env.stage": "SENSEI_CODE_PROPOSAL"}[source]
                        env.update({prefix + "_" + key.upper(): value for key, value in fields.items()})
                selected = CodeRouteOverrides.load(root, environ=env).resolve("proposal")
                self.assertEqual(selected.reasoning, vector["expect"]["reasoning"])
                if "source" in vector["expect"]:
                    self.assertEqual(selected.reasoning_source, vector["expect"]["source"])
                if vector["expect"].get("forbid_native_effort"):
                    self.assertIsNone(selected.explicit_native_effort())

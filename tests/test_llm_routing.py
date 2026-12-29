from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from uuid import uuid4

from code_sensei.errors import CodeSenseiError
from code_sensei.llm_routing import CodeRouteOverrides


class ExplicitRouteTests(unittest.TestCase):
    def setUp(self):
        self.root_dir = TemporaryDirectory()
        self.addCleanup(self.root_dir.cleanup)
        self.repo = Path(self.root_dir.name)
        self.stages = ("coder", "self-reviewer", "advisory-edge-cases")

    def write_routes(self, text):
        (self.repo / ".sensei.yml").write_text(text, encoding="utf-8")

    def resolve(self, stage="coder", *, env=None, native=None, explicit=None):
        routes = CodeRouteOverrides.load(self.repo, environ=env or {}, stages=self.stages)
        return routes.resolve(stage, native=native, explicit=explicit)

    def test_explicit_stage_tool_global_then_shared_file_before_native(self):
        self.write_routes("""schema: 1
llm:
  default: {provider: codex, model: shared}
  tools:
    code:
      default: {provider: codex, model: shared-tool}
      stages:
        coder: {provider: codex, model: shared-coder}
""")
        original = {"provider": "codex", "model": "native-coder"}
        entries = {"SENSEI_MODEL": "global", "SENSEI_CODE_MODEL": "tool", "SENSEI_CODE_CODER_MODEL": "stage"}
        for key, expected in ((None, "stage"), ("SENSEI_CODE_CODER_MODEL", "tool"),
                              ("SENSEI_CODE_MODEL", "global"), ("SENSEI_MODEL", "shared-coder")):
            if key:
                del entries[key]
            self.assertEqual(self.resolve(env=entries, native=original).model, expected)
        self.assertEqual(self.resolve("self-reviewer", native=original).model, "shared-tool")
        self.assertEqual(self.resolve(explicit={"model": "flag"}, native=original).model, "flag")
        (self.repo / ".sensei.yml").unlink()
        self.assertEqual(self.resolve(env={"SENSEI_MODEL": "  "}, native=original).model, "native-coder")

    def test_staged_capabilities_are_nonselecting_and_require_matching_dispatchers(self):
        from importlib.resources import files
        from code_sensei.llm_routing import staged_native_effort
        from code_sensei.staged_runner import _stage_dispatcher
        from code_sensei.validation import loads

        data = loads(files("code_sensei.resources").joinpath("llm/staged-adapters-v1.json").read_bytes())
        self.assertEqual(set(data), {"schema", "reasoning_efforts"})
        self.assertEqual(data["schema"], "sensei.code.staged-adapters/1")
        self.assertEqual(set(data["reasoning_efforts"]), {
            "codex", "claude-code", "cloud-ollama", "gemini", "gemini-cli", "muse", "openrouter", "openai",
        })
        with self.assertRaises(CodeSenseiError) as missing:
            self.resolve()
        self.assertEqual(missing.exception.code, "llm_route_unconfigured")
        for provider, levels in data["reasoning_efforts"].items():
            self.assertTrue(callable(_stage_dispatcher(provider)))
            for level in levels:
                with self.subTest(provider=provider, level=level):
                    first_party_model = "gpt-5.1" if level == "none" else "gpt-6.2-sol"
                    reasoning = "off" if level == "none" else level
                    route = {"provider": provider, "model": first_party_model if provider == "openai" else "user-model"}
                    if provider == "openai" and level in {"xhigh", "max"}:
                        route["provider_options"] = {provider: {"reasoning_effort": level}}
                    else:
                        route["reasoning"] = reasoning
                    selected = self.resolve(native=route)
                    self.assertEqual(staged_native_effort(selected, {"reasoning:" + reasoning}), level)
                    with self.assertRaises(CodeSenseiError) as unqualified:
                        staged_native_effort(selected, set())
                    self.assertEqual(unqualified.exception.code, "llm_route_incompatible")

    def test_native_model_spelling_survives_route_resolution(self):
        for model in ("demo@release", "demo+release", "demo/sub:7"):
            native = {"provider": "codex", "model": model}
            with self.subTest(model=model):
                self.assertEqual(self.resolve(native=native).model, model)
                self.assertEqual(self.resolve(env={"SENSEI_MODEL": model}, native=native).model, model)
        for field in ("SENSEI_CODE_PROVIDER", "SENSEI_CODE_CODER_REASONING"):
            with self.subTest(field=field), self.assertRaises(CodeSenseiError):
                self.resolve(env={field: "invalid+name"}, native=native)

    def test_missing_route_and_conflicting_provider_are_refused(self):
        for env, native in (({}, None), ({"SENSEI_PROVIDER": "codex"}, None),
                            ({"SENSEI_PROVIDER": "openai-compatible"}, {"provider": "codex", "model": "codex-model"})):
            with self.subTest(env=env), self.assertRaises(CodeSenseiError) as caught:
                self.resolve(env=env, native=native)
            self.assertIn(caught.exception.code, {"llm_route_unconfigured", "llm_route_incompatible"})

    def test_extension_scope_is_dynamic_and_collisions_refuse(self):
        env = {"SENSEI_CODE_ADVISORY_EDGE_CASES_MODEL": "adviser"}
        original = {"provider": "codex", "model": "native"}
        self.assertEqual(self.resolve("advisory-edge-cases", env=env, native=original).model, "adviser")
        self.assertEqual(self.resolve("coder", env=env, native=original).model, "native")
        with self.assertRaises(CodeSenseiError) as caught:
            CodeRouteOverrides.load(self.repo, environ=env,
                                    stages=("advisory-edge-cases", "advisory-edge_cases"))
        self.assertEqual(caught.exception.code, "llm_route_invalid")
        with self.assertRaises(CodeSenseiError):
            self.resolve(env={"SENSEI_CODE_ADVISORY_NOT_REGISTERED_MODEL": "unreachable"}, native=original)

    def test_structured_caller_stage_mapping_conflicts_do_not_mask_override(self):
        env = {"SENSEI_STAGE_ROUTES": '{"code":{"coder":{"model":"caller"}}}'}
        original = {"provider": "codex", "model": "native"}
        self.assertEqual(self.resolve(env=env, native=original).model, "caller")
        with self.assertRaises(CodeSenseiError):
            self.resolve(env=env | {"SENSEI_CODE_CODER_MODEL": "different"}, native=original)

    def test_reasoning_precedence_and_options_do_not_cross_model_changes(self):
        self.write_routes("""schema: 1
llm:
  default: {provider: codex, model: model-one, reasoning: low}
  tools:
    code:
      default: {provider: codex, model: model-one, reasoning: low}
      stages:
        coder:
          provider: codex
          model: model-one
          reasoning: medium
          provider_options:
            codex: {reasoning_effort: medium}
""")
        routes = self.resolve(
            env={"SENSEI_REASONING": "high", "SENSEI_CODE_REASONING": "low",
                 "SENSEI_CODE_CODER_REASONING": "xhigh"},
            explicit={"reasoning": "medium"},
        )
        self.assertEqual((routes.reasoning, routes.reasoning_source, routes.explicit_native_effort()),
                         ("medium", "invocation", "medium"))
        selected = self.resolve(env={"SENSEI_CODE_CODER_MODEL": "model-two"})
        self.assertEqual(selected.model, "model-two")
        self.assertIsNone(selected.reasoning)
        self.assertIsNone(selected.provider_options)
        with self.assertRaises(CodeSenseiError) as incompatible:
            self.resolve(env={"SENSEI_CODE_CODER_REASONING": "high"}).explicit_native_effort()
        self.assertEqual(incompatible.exception.code, "llm_route_incompatible")

    def test_reasoning_off_is_not_the_same_as_unset_or_unsupported(self):
        original = {"provider": "codex", "model": "native"}
        self.assertIsNone(self.resolve(native=original).explicit_native_effort())
        turned_off = self.resolve(native=original, env={"SENSEI_REASONING": "off"})
        self.assertEqual(turned_off.explicit_native_effort(), "none")
        turned_off.assert_profile_effort("none")
        self.write_routes("schema: 1\nllm:\n  default: {provider: codex, model: native, reasoning: off}\n")
        self.assertEqual(self.resolve().reasoning, "off")
        with self.assertRaises(CodeSenseiError):
            turned_off.assert_profile_effort(None)

    def test_duplicate_yaml_route_key_is_invalid(self):
        self.write_routes("schema: 1\nllm:\n  default:\n    provider: codex\n    model: old\n    model: new\n")
        with self.assertRaises(CodeSenseiError):
            self.resolve()


class CrossToolRouteConformance(unittest.TestCase):
    def test_conformance_vectors(self):
        import hashlib
        import json
        import yaml
        from code_sensei.staged_workflow import (
            STAGE_CONFIG_SCHEMA, prepare_code_task, project_stage_input, resolve_stage_route, validate_stage_config,
        )
        from code_sensei.store import Store
        from test_staged_workflow import _task_input

        raw = (Path(__file__).parent / "fixtures/llm-routing/route-conformance-v1.json").read_bytes()
        self.assertEqual(hashlib.sha256(raw).hexdigest(),
                         "321582be83102f85af8529f6d4454af630df27fae87c1228720a4206730f7f42")
        self.assertEqual(json.loads(raw)["schema"], "sensei.llm-route-conformance/1")
        for vector in json.loads(raw)["vectors"]:
            name, expected = vector["id"], vector["expect"]
            with self.subTest(name=name), TemporaryDirectory() as temp:
                if name == "deterministic_no_route":
                    # The offline public projection needs a request, never a route.
                    from unittest.mock import patch
                    store = Store(Path(temp) / "state")
                    try:
                        with patch("code_sensei.llm_routing.CodeRouteOverrides.load") as resolve:
                            prepared = prepare_code_task(store, task_input=_task_input(str(uuid4())),
                                                         operation_key="conformance")["artifact"]
                            projected = project_stage_input("ImplementationPlanner", {
                                "prepared_task": prepared, "source_snippets": [], "qualified_skills": [],
                            })
                    finally:
                        store.close()
                    self.assertEqual(projected["stage"], "ImplementationPlanner")
                    resolve.assert_not_called()
                    self.assertEqual(expected, {"status": "not_applicable", "calls": 0})
                    continue
                if name == "replay_retains_original_identity":
                    # See test_full_cycle_with_deliberate_defect_repair_handoff_and_replay
                    # for the full durable staged replay using these changed-env values.
                    continue
                shared = vector.get("shared", {})
                native = vector.get("native", {})
                config = validate_stage_config({
                    "schema": STAGE_CONFIG_SCHEMA,
                    **({"stage_overrides": {"Coder": native["stage"]}} if "stage" in native else {}),
                    **({"default_route": native["tool"]} if "tool" in native else {}),
                })
                if shared:
                    path = Path(temp) / ".sensei.yml"
                    path.write_text(yaml.safe_dump({
                        "schema": 1,
                        "llm": {
                            **({"default": shared["global"]} if "global" in shared else {}),
                            "tools": {"code": {
                                **({"default": shared["tool"]} if "tool" in shared else {}),
                                **({"stages": {"coder": shared["stage"]}} if "stage" in shared else {}),
                            }},
                        },
                    }), encoding="utf-8")
                env = {key.replace("_TOOL_", "_CODE_").replace("_OTHER_STAGE_", "_SELF_REVIEWER_")
                          .replace("_STAGE_", "_CODER_").replace("_ADVICE_", "_ADVISORY_"): value
                       for key, value in vector["env"].items()}
                stages = tuple(f"advisory-{stage}" for stage in vector.get("registeredStageIds", []))

                def select():
                    return CodeRouteOverrides.load(temp, environ=env, stages=stages).resolve(
                        "coder", native=config["stage_overrides"].get("Coder"), native_default=config.get("default_route"),
                        explicit=vector.get("invocation"),
                    )

                if expected.get("error") == "incompatible_model":
                    # Names alone are not capability evidence. The exact
                    # native paired record only supports the configured model.
                    selected = select()
                    self.assertEqual(selected.provider, vector["env"]["SENSEI_PROVIDER"])
                    self.assertEqual(selected.model, vector["env"]["SENSEI_TOOL_STAGE_MODEL"])
                    native = {"schema": STAGE_CONFIG_SCHEMA, "default_route": {
                        "provider": vector["env"]["SENSEI_PROVIDER"],
                        "model": vector["env"]["SENSEI_MODEL"],
                    }}
                    with self.assertRaises(CodeSenseiError) as refused:
                        resolve_stage_route(native, "Coder", routing=CodeRouteOverrides.load(temp, environ=env))
                    self.assertEqual(refused.exception.code, "stage_route_unavailable")
                    self.assertEqual(refused.exception.effect_outcome, "not_sent")
                elif "error" in expected:
                    codes = {
                        "missing_or_incompatible_model": "llm_route_incompatible",
                        "missing_provider": "llm_route_unconfigured",
                        "missing_model": "llm_route_unconfigured",
                        "stage_id_collision": "llm_route_invalid",
                    }
                    with self.assertRaises(CodeSenseiError) as refusal:
                        select()
                    self.assertEqual(refusal.exception.code, codes.get(expected["error"], expected["error"]))
                    self.assertEqual(refusal.exception.effect_outcome, "not_sent")
                else:
                    actual = select()
                    self.assertEqual({key: getattr(actual, key) for key in expected}, expected)


class RepositoryDefaultsTests(unittest.TestCase):
    def test_active_repository_staged_preferences_require_an_exact_qualified_profile(self):
        from code_sensei.staged_workflow import STAGE_CONFIG_SCHEMA, resolve_stage_route
        root = Path(__file__).resolve().parents[1]
        routes = CodeRouteOverrides.load(root, environ={}, stages=())
        native = {"provider": "codex", "model": "explicit-native"}
        for stage in ("implementation-planner", "coder", "self-reviewer"):
            with self.subTest(stage=stage):
                chosen = routes.resolve(stage, native=native)
                self.assertEqual((chosen.provider, chosen.model, chosen.source),
                                 ("codex", "gpt-6.2-sol", "shared.stage"))
        for stage in ("proposal", "autofix-proposal"):
            chosen = routes.resolve(stage, native=native)
            self.assertEqual((chosen.provider, chosen.model, chosen.source),
                             ("codex", "explicit-native", "native.stage"))
            with self.assertRaises(CodeSenseiError) as refusal:
                routes.resolve(stage)
            self.assertEqual(refusal.exception.code, "llm_route_unconfigured")

        config = {"schema": STAGE_CONFIG_SCHEMA}
        availability = {"provider": "codex", "model": "gpt-6.2-sol", "capabilities": ["edit"], "qualified": True}
        for evidence in ([], [availability], [availability | {"profile_id": "mock", "qualified": False}]):
            with self.assertRaises(CodeSenseiError) as refusal:
                resolve_stage_route(config, "Coder", routing=routes, available_routes=evidence,
                                    required_capabilities=("edit",))
            self.assertEqual(refusal.exception.code, "stage_route_unavailable")
            self.assertEqual(refusal.exception.effect_outcome, "not_sent")

        resolved = resolve_stage_route(config, "Coder", routing=routes,
                                       available_routes=[availability | {"profile_id": "declared-native-profile"}],
                                       required_capabilities=("edit",))
        self.assertEqual(resolved["model"], "gpt-6.2-sol")
        self.assertEqual(resolved["requested_route"]["profile_id"], "declared-native-profile")
        self.assertFalse(resolved["fallback_used"])


class StageProfileTests(unittest.TestCase):
    def setUp(self):
        from code_sensei.staged_workflow import STAGE_CONFIG_SCHEMA

        self.root_dir = TemporaryDirectory()
        self.addCleanup(self.root_dir.cleanup)
        self.repo = Path(self.root_dir.name)
        (self.repo / ".sensei.yml").write_text(
            "schema: 1\nllm:\n  default: {provider: codex, model: shared-model}\n",
            encoding="utf-8",
        )
        self.profile = {
            "provider": "codex", "model": "shared-model", "profile_id": "general",
            "qualified": True, "capabilities": ["edit", "plan", "review", "reasoning:medium", "reasoning:high"],
        }
        self.coder = self.profile | {"profile_id": "coder"}
        self.config = {"schema": STAGE_CONFIG_SCHEMA, "default_route": self.profile,
                       "stage_overrides": {"Coder": self.coder}}

    def resolve(self, *, env=None, available=None):
        from code_sensei.staged_workflow import resolve_stage_route

        return resolve_stage_route(
            self.config, "Coder", required_capabilities=("edit",), available_routes=available,
            routing=CodeRouteOverrides.load(self.repo, environ=env or {}),
        )

    def test_explicit_coder_binding_cannot_fall_through_to_general_profile(self):
        self.assertEqual(self.resolve()["requested_route"]["profile_id"], "coder")
        for invalid in (self.coder | {"qualified": False}, self.coder | {"health": "unavailable"},
                        {k: v for k, v in self.coder.items() if k != "qualified"},
                        {k: v for k, v in self.coder.items() if k != "profile_id"}):
            self.config["stage_overrides"]["Coder"] = invalid
            for env in ({}, {"SENSEI_CODE_CODER_MODEL": "shared-model"},
                        {"SENSEI_CODE_PROVIDER": "codex", "SENSEI_CODE_MODEL": "shared-model"}):
                with self.subTest(profile=invalid, env=env):
                    with self.assertRaises(CodeSenseiError) as caught:
                        self.resolve(env=env)
                    self.assertEqual(caught.exception.code, "stage_route_unavailable")
                    self.assertEqual(caught.exception.effect_outcome, "not_sent")

    def test_availability_is_bound_to_the_selected_profile_and_is_order_independent(self):
        other = self.profile | {"capabilities": ["review"]}
        for available in ([other, self.coder], [self.coder, other]):
            with self.subTest(available=available):
                self.assertEqual(self.resolve(available=available)["requested_route"]["profile_id"], "coder")
        self.coder["capabilities"] = []
        for available in ([self.profile], [self.coder | {"capabilities": ["edit"]}, self.coder],
                          [self.profile, self.coder], [self.coder, self.profile]):
            with self.subTest(available=available):
                with self.assertRaises(CodeSenseiError) as caught:
                    self.resolve(available=available)
                self.assertEqual(caught.exception.code, "stage_route_unavailable")
                self.assertEqual(caught.exception.effect_outcome, "not_sent")

    def test_malformed_availability_cannot_qualify_a_selected_profile(self):
        for invalid in ({"qualified": 1}, {"qualified": "false"}, {"health": "unknown"},
                        {"health": []}, {"route_mode": []}):
            with self.subTest(invalid=invalid):
                with self.assertRaises(CodeSenseiError) as caught:
                    self.resolve(available=[self.coder | invalid])
                self.assertIn(caught.exception.code, {"stage_route_invalid", "stage_route_unavailable"})
                self.assertEqual(caught.exception.effect_outcome, "not_sent")
        del self.config["stage_overrides"]
        del self.config["default_route"]
        for key in ("health", "route_mode"):
            with self.subTest(key=key):
                with self.assertRaises(CodeSenseiError) as caught:
                    self.resolve(available=[self.coder | {key: []}])
                self.assertEqual(caught.exception.code, "stage_route_invalid")

    def test_direct_role_resolution_retains_only_the_selected_profiles_intent(self):
        routes = CodeRouteOverrides.load(environ={"SENSEI_CODE_CODER_MODEL": "shared-model"})
        default = self.profile | {"reasoning": "medium", "provider_options": {"codex": {"reasoning_effort": "medium"}}}
        selected = routes.resolve("coder", native=self.coder, native_default=default)
        self.assertEqual(selected.model_source, "env.stage")
        self.assertEqual(selected.provider_source, "native.stage")
        self.assertIsNone(selected.reasoning)
        self.assertIsNone(selected.provider_options)
        selected = routes.resolve("coder", native_default=default)
        self.assertEqual(selected.reasoning_source, "native.tool")
        self.assertEqual(selected.provider_options_source, "native.tool")
        self.assertEqual(selected.explicit_native_effort(), "medium")

    def test_native_options_belong_to_one_profile_even_when_the_pair_is_identical(self):
        self.profile["provider_options"] = {"codex": {"reasoning_effort": "medium"}}
        self.assertNotIn("native_reasoning_effort", self.resolve())
        self.coder["reasoning"] = "high"
        self.assertEqual(self.resolve()["native_reasoning_effort"], "high")
        self.coder["provider_options"] = self.profile["provider_options"]
        with self.assertRaises(CodeSenseiError) as conflict:
            self.resolve()
        self.assertEqual(conflict.exception.code, "llm_route_incompatible")

    def test_selected_named_profile_options_are_honored_and_validated(self):
        for inventory in ("named_routes", "available_routes"):
            with self.subTest(inventory=inventory):
                self.config = {"schema": self.config["schema"]}
                record = self.coder | {"reasoning": "medium"}
                available = None
                if inventory == "named_routes":
                    self.config["named_routes"] = {"chosen": record}
                else:
                    available = [record]
                result = self.resolve(available=available)
                self.assertEqual(result["requested_route"]["native_reasoning_effort"], "medium")
                self.assertEqual(result["source"], "shared.global")
                high = self.resolve(available=available, env={"SENSEI_CODE_REASONING": "high"})
                self.assertEqual(high["native_reasoning_effort"], "high")
                self.assertEqual(high["reasoning_source"], "env.tool")
                record["provider_options"] = {"codex": {"unknown": True}}
                with self.assertRaises(CodeSenseiError) as unsupported:
                    self.resolve(available=available)
                self.assertEqual(unsupported.exception.code, "llm_route_incompatible")

    def test_cli_inventory_accepts_lists_and_wrapped_lists_but_rejects_invalid_inputs(self):
        import json
        from test_staged_workflow import _run_cli

        available = self.repo / "available.json"
        for action in ("resolve-route", "explain"):
            argv = ["staged-workflow", action, "--repository", str(self.repo), "--json",
                    "--available-routes", str(available)]
            if action == "resolve-route":
                argv += ["--stage", "Coder", "--require-capability", "edit"]
            for value in ([self.profile], {"routes": [self.profile]}):
                with self.subTest(action=action, form=type(value).__name__):
                    available.write_text(json.dumps(value), encoding="utf-8")
                    code, result = _run_cli(*argv)
                    self.assertEqual(code, 0, result.get("errors"))
                    self.assertTrue(result["ok"])
            for invalid in ('{"routes": [], "routes": []}', '[{"model": 1.5}]', '{"routes": 42}'):
                with self.subTest(action=action, invalid=invalid):
                    available.write_text(invalid, encoding="utf-8")
                    code, result = _run_cli(*argv)
                    self.assertEqual(code, 2)
                    self.assertEqual(result["errors"][0]["effect_outcome"], "not_sent")


class ProviderCommandTests(unittest.TestCase):
    def test_no_cli_provider_is_synthesized_for_a_missing_argument(self):
        from code_sensei.cli import parser
        cli = parser()
        for argv in (
            ["provider-context", "--output", "out"],
            ["provider-budget", "--request", "task"],
            ["provider-successor-plan", "--predecessor", "run"],
            ["provider-successor", "--predecessor", "run", "--key", "key", "--plan-digest", "digest", "--output", "out"],
            ["provider-result-recovery-plan", "--run-id", "run"],
            ["provider-result-recover", "--run-id", "run", "--key", "key", "--plan-digest", "digest", "--output", "out"],
        ):
            with self.subTest(command=argv[0]):
                self.assertIsNone(cli.parse_args(argv).provider)
                self.assertEqual(cli.parse_args([argv[0], "muse", *argv[1:]]).provider, "muse")

    def test_missing_request_and_history_never_choose_an_adapter(self):
        from unittest.mock import patch
        from code_sensei.api import RunService

        with TemporaryDirectory() as root, RunService(Path(root).resolve() / "state") as service:
            run_id = str(uuid4())
            for command, args in (
                (service.provider_context, {"output": str(Path(root) / "out")}),
                (service.provider_budget, {"request": {"repository": root}}),
                (service.provider_successor_plan, {"predecessor": run_id}),
                (service.provider_result_recovery_plan, {"run_id": run_id}),
            ):
                with self.subTest(command=command.__name__), patch.dict("os.environ", {}, clear=True):
                    with self.assertRaises(CodeSenseiError) as refused:
                        command(**args)
                    self.assertEqual(refused.exception.code, "llm_route_unconfigured")
                    self.assertEqual(refused.exception.effect_outcome, "not_sent")
            self.assertFalse((Path(root) / "out").exists())

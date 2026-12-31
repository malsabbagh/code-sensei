"""Pre-send capacity checks for the minimum selected stage packet."""

from dataclasses import replace
from hashlib import sha256
from types import SimpleNamespace
from unittest import TestCase, mock

from code_sensei.context_contracts import ContextRequest, PinnedFile
from code_sensei.context_preflight import Obligation
from code_sensei.errors import CodeSenseiError
from code_sensei.persona_workflow import ADVISORY_KIND, ADVISORY_OUTPUT_WIRE_SCHEMA
from code_sensei.staged_context import SelectedExecution
from code_sensei.staged_runner import (
    _ckpt_key,
    _format_stage_prompt,
    _packet_budget,
    _render_context_wire,
    run_staged_workflow,
)


class SelectedStageCapacityTest(TestCase):
    def test_later_stage_without_sources_holds_before_planner(self):
        from test_staged_runner import SelectedStageRunnerTest

        fixture = SelectedStageRunnerTest()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        stage = "SelfReviewer"
        approved = len(_format_stage_prompt(stage, {}).encode("utf-8"))
        original = fixture.selection()

        def select(target):
            evidence = original.select(target)
            if target.stage != stage:
                return evidence
            document = evidence.request.to_document()
            del document["digest"]
            document["budget"]["max_input_bytes"] = approved
            document["candidates"] = []
            document["required_reads"] = []
            request = ContextRequest.seal(document)
            return replace(
                evidence, request=request, inventory=replace(evidence.inventory, files={}),
                selection=replace(
                    evidence.selection, request_digest=request.to_document()["digest"],
                    required_paths=(), optional_paths=(), explanations=(),
                ),
                sources=(),
            )

        args = fixture.args()
        with self.assertRaises(CodeSenseiError) as caught:
            run_staged_workflow(
                fixture.store, **args, selected_context=replace(original, select=select),
            )
        error = caught.exception
        self.assertEqual((error.code, error.effect_outcome), ("stage_input_capacity", "not_sent"))
        recovery, = error.recovery
        self.assertEqual((recovery["stage"], recovery["allowed_bytes"], recovery["lower_bound"]),
                         (stage, approved, True))
        self.assertGreater(recovery["required_bytes"], approved)
        self.assertEqual(fixture.wires, {})
        self.assertIsNone(fixture.store.setting(_ckpt_key(args["run_id"])))

    def test_early_obligations_keep_shared_cover_and_hold_known_impossible(self):
        from test_staged_runner import SelectedStageRunnerTest, _git

        fixture = SelectedStageRunnerTest()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        texts = {"src/major.txt": "hint\n", "src/minor.txt": "rule\n", "src/shared.txt": "summary\n"}
        for path, content in texts.items():
            (fixture.repo / path).write_text(content, encoding="utf-8")
        _git(fixture.repo, "add", ".")
        _git(fixture.repo, "commit", "-m", "Pin alternative capacity fixture")
        fixture.base = _git(fixture.repo, "rev-parse", "HEAD")
        sources = tuple(
            {"path": path, "content": content, "sha256": sha256(content.encode()).hexdigest()}
            for path, content in texts.items()
        )
        pins = {row["path"]: PinnedFile(row["sha256"], len(row["content"].encode())) for row in sources}
        obligations = tuple(
            Obligation(str(i) * 64, (f"src/{'major' if i < 4 else 'minor'}.txt", "src/shared.txt"))
            for i in range(1, 5)
        )
        original = fixture.selection()
        ceiling = 7

        def select(target):
            evidence = original.select(target)
            if target.stage != "SelfReviewer":
                return evidence
            document = evidence.request.to_document()
            del document["digest"]
            document["budget"]["max_source_bytes"] = ceiling
            document["candidates"] = list(texts)
            document["required_reads"] = []
            request = ContextRequest.seal(document)
            return replace(
                evidence, request=request, inventory=replace(evidence.inventory, files=pins),
                selection=replace(
                    evidence.selection, request_digest=request.to_document()["digest"],
                    required_paths=(), optional_paths=(), explanations=(),
                ),
                sources=sources, obligations=obligations,
            )

        selected = replace(original, select=select)
        executor = mock.Mock(side_effect=CodeSenseiError("fixture_planner_reached", "Synthetic stop."))
        args = fixture.args(stage_executor=executor)
        with self.assertRaises(CodeSenseiError) as caught:
            run_staged_workflow(fixture.store, **args, selected_context=selected)
        self.assertEqual((caught.exception.code, caught.exception.effect_outcome),
                         ("stage_input_capacity", "not_sent"))
        recovery, = caught.exception.recovery
        self.assertEqual((recovery["field"], recovery["allowed_bytes"], recovery["required_bytes"]),
                         ("max_source_bytes", 7, 8))
        executor.assert_not_called()
        self.assertIsNone(fixture.store.setting(_ckpt_key(args["run_id"])))

        ceiling = 8
        args = fixture.args(stage_executor=executor, operation_key="shared-cover-admitted")
        with self.assertRaises(CodeSenseiError) as caught:
            run_staged_workflow(fixture.store, **args, selected_context=selected)
        self.assertEqual(caught.exception.code, "fixture_planner_reached")
        executor.assert_called_once()
        self.assertEqual(executor.call_args.kwargs["stage"], "ImplementationPlanner")

    def test_known_empty_advisory_floor_uses_native_wire_for_each_transport(self):
        stage = "capacity-advisor"
        instruction = 'Advisory on "quoted" evidence.\n'
        for provider, model in (
            ("openai", "gpt-6.2-sol"),
            ("gemini", "gemini-3.1-pro"),
            ("openrouter", "example/fixture"),
            ("cloud-ollama", "fixture:1"),
            ("codex", "gpt-5.6-luna"),
            ("claude-code", "sonnet"),
        ):
            with self.subTest(provider=provider):
                route = {
                    "provider": provider,
                    "model": model,
                    "budget": {"max_input_bytes": {"effective": 65_536},
                               "max_output_tokens": {"effective": 1024}},
                    "native_reasoning_effort": "medium" if provider == "openai" else None,
                    "api_upstream": "Example" if provider == "openrouter" else None,
                }
                wire_bytes = len(_render_context_wire(
                    stage, route, {}, instruction, ADVISORY_OUTPUT_WIRE_SCHEMA,
                ))
                document = {"budget": {"max_input_bytes": wire_bytes}}
                evidence = SimpleNamespace(request=mock.Mock())
                evidence.request.to_document.return_value = document
                selected = SelectedExecution(
                    mock.Mock(), repository=mock.Mock(), base_commit="", base_tree="", task_input={},
                    task_digest="", writable_outputs=[], write_scopes=(),
                    specifications={stage: {"kind": ADVISORY_KIND}},
                    runtime={stage: {"resolved_route": route, "prompt_text": instruction}},
                    packet_budget=_packet_budget,
                )
                with mock.patch.object(selected, "_evidence", return_value=(evidence, [])):
                    selected.verify_known(existing=None, run_id="empty-wire")
                    document["budget"]["max_input_bytes"] -= 1
                    with self.assertRaises(CodeSenseiError) as caught:
                        selected.verify_known(existing=None, run_id="empty-wire")
                self.assertEqual(caught.exception.code, "stage_input_capacity")
                recovery, = caught.exception.recovery
                self.assertEqual(recovery["required_bytes"], wire_bytes)

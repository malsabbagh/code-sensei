"""Pre-send capacity checks for the minimum selected stage packet."""

from contextlib import nullcontext
from dataclasses import replace
from hashlib import sha256
from io import BytesIO
from types import SimpleNamespace
from unittest import TestCase, mock

from code_sensei import staged_api, staged_runner
from code_sensei.context_contracts import ContextRequest, PinnedFile
from code_sensei.context_preflight import Obligation
from code_sensei.errors import CodeSenseiError
from code_sensei.persona_workflow import ADVISORY_KIND, ADVISORY_OUTPUT_WIRE_SCHEMA
from code_sensei.sanitization import SanitizationSession
from code_sensei.staged_context import SelectedExecution, _CompactSourcePreview
from code_sensei.staged_runner import (
    _ckpt_key,
    _format_stage_prompt,
    _packet_budget,
    run_staged_workflow,
)
from code_sensei.staged_workflow import _build_envelope
from code_sensei.validation import stage_wire_size


class SelectedStageCapacityTest(TestCase):
    def test_selected_repair_reports_the_limiting_budget(self):
        from test_staged_runner import SelectedStageRunnerTest

        fixture = SelectedStageRunnerTest()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()

        def execute(**kwargs):
            output = fixture.fake(**kwargs)
            if kwargs["stage"] == "Coder":
                output["changes"][0]["content"] = "def add(a, b):\n    return a - b + 0\n"
            return output

        cases = (
            ("Coder", 1, "stage_call_capacity"),
            ("SelfReviewer", 1, "stage_call_capacity"),
            ("Coder", 0, "repair_budget_exhausted"),
        )
        for limiting_stage, max_repairs, reason in cases:
            with self.subTest(limiting_stage=limiting_stage, max_repairs=max_repairs):
                limits = {stage: 1 if stage == limiting_stage else 2 for stage in ("Coder", "SelfReviewer")}
                for stage, limit in limits.items():
                    fixture.config["stage_overrides"][stage]["max_calls"] = limit
                fixture.wires.clear()
                executor = mock.Mock(side_effect=execute)
                args = fixture.args(stage_executor=executor, max_repairs=max_repairs,
                                    operation_key=f"selected-repair-capacity-{limiting_stage}-{max_repairs}")
                result = run_staged_workflow(fixture.store, **args, selected_context=fixture.selection())
                self.assertEqual(result["status"], "rejected")
                self.assertEqual((result["effective_max_repairs"], result["repairs_performed"]), (0, 0))
                self.assertEqual(result["repair_blocked_reason"], reason)
                self.assertEqual(result["new_model_calls"], 3)
                self.assertEqual([call.kwargs["stage"] for call in executor.call_args_list],
                                 ["ImplementationPlanner", "Coder", "SelfReviewer"])
                self.assertEqual({
                    call.kwargs["stage"]: call.kwargs["route"]["budget"]["max_calls"]["effective"]
                    for call in executor.call_args_list if call.kwargs["stage"] in limits
                }, {stage: min(limit, 1 + max_repairs) for stage, limit in limits.items()})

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

    def test_alternatives_within_source_budget_can_exceed_the_input_floor(self):
        from test_staged_runner import SelectedStageRunnerTest, _git

        fixture = SelectedStageRunnerTest()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        first, second, small = "src/first.txt", "src/second.txt", "src/small.txt"
        texts = {first: "# first\n" * 800, second: "# next\n" * 800, small: "# small\n"}
        for path, text in texts.items():
            (fixture.repo / path).write_text(text, encoding="utf-8")
        _git(fixture.repo, "add", ".")
        _git(fixture.repo, "commit", "-m", "Pin wire capacity alternatives")
        fixture.base = _git(fixture.repo, "rev-parse", "HEAD")
        sources = tuple(
            {"path": path, "content": text, "sha256": sha256(text.encode()).hexdigest()}
            for path, text in texts.items()
        )
        pins = {row["path"]: PinnedFile(row["sha256"], len(row["content"].encode())) for row in sources}
        source_ceiling = sum(pin.bytes for pin in pins.values())
        input_ceiling = 4096
        alternatives = (first, second)
        original = fixture.selection()

        def select(target):
            evidence = original.select(target)
            if target.stage != "SelfReviewer":
                return evidence
            document = evidence.request.to_document()
            del document["digest"]
            document["budget"].update(max_source_bytes=source_ceiling, max_input_bytes=input_ceiling)
            document["candidates"] = list(texts)
            document["required_reads"] = []
            request = ContextRequest.seal(document)
            return replace(
                evidence, request=request, inventory=replace(evidence.inventory, files=pins),
                selection=replace(
                    evidence.selection, request_digest=request.to_document()["digest"],
                    required_paths=(), optional_paths=(), explanations=(),
                ),
                sources=sources, obligations=(Obligation("a" * 64, alternatives),),
            )

        selected = replace(original, select=select)
        executor = mock.Mock(side_effect=CodeSenseiError("fixture_planner_reached", "Synthetic stop."))
        args = fixture.args(stage_executor=executor)
        with self.assertRaises(CodeSenseiError) as caught:
            run_staged_workflow(fixture.store, **args, selected_context=selected)
        self.assertEqual((caught.exception.code, caught.exception.effect_outcome),
                         ("stage_input_capacity", "not_sent"))
        recovery, = caught.exception.recovery
        self.assertEqual((recovery["stage"], recovery["field"], recovery["allowed_bytes"], recovery["lower_bound"]),
                         ("SelfReviewer", "max_input_bytes", input_ceiling, True))
        self.assertGreater(recovery["required_bytes"], input_ceiling)
        executor.assert_not_called()
        self.assertIsNone(fixture.store.setting(_ckpt_key(args["run_id"])))

        alternatives = (first, small)
        args = fixture.args(stage_executor=executor, operation_key="wire-alternative-admitted")
        with self.assertRaises(CodeSenseiError) as caught:
            run_staged_workflow(fixture.store, **args, selected_context=selected)
        self.assertEqual(caught.exception.code, "fixture_planner_reached")
        executor.assert_called_once()
        self.assertEqual(executor.call_args.kwargs["stage"], "ImplementationPlanner")

    def test_selected_required_directory_stops_at_first_unapproved_file(self):
        from test_staged_runner import SelectedStageRunnerTest

        fixture = SelectedStageRunnerTest()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        original = fixture.selection()

        def select(target):
            evidence = original.select(target)
            document = evidence.request.to_document()
            del document["digest"]
            document["required_reads"] = ["src/"]
            document["budget"]["max_evidence_items"] = 1
            request = ContextRequest.seal(document)
            return replace(evidence, request=request, selection=replace(
                evidence.selection, request_digest=request.to_document()["digest"],
            ))

        row = b"100644 blob " + b"a" * 40 + b"\tsrc/contract.md\0"
        stream = mock.Mock()
        stream.read.side_effect = [row, AssertionError("Read past an unapproved file")]

        def listing(_root, *args, stream_reader, **_kwargs):
            self.assertIn("-r", args)
            stream_reader(None, stream)

        args = fixture.args()
        with mock.patch("code_sensei.staged_evidence._git", side_effect=listing), self.assertRaises(CodeSenseiError) as caught:
            run_staged_workflow(fixture.store, **args, selected_context=replace(original, select=select))
        self.assertEqual((caught.exception.code, caught.exception.effect_outcome),
                         ("selected_context_scope_denied", "not_sent"))
        stream.read.assert_called_once()
        self.assertEqual(fixture.wires, {})
        self.assertIsNone(fixture.store.setting(_ckpt_key(args["run_id"])))

    def test_compact_mandatory_source_counts_unchanged_lines_alongside_redactions(self):
        from test_staged_runner import SelectedStageRunnerTest, _git

        fixture = SelectedStageRunnerTest()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        path = "tests/test_calc.py"
        original = fixture.selection()

        def select(target):
            evidence = original.select(target)
            if target.stage != "Coder":
                return evidence
            document = evidence.request.to_document()
            del document["digest"]
            document["budget"]["max_input_bytes"] = approved
            request = ContextRequest.seal(document)
            return replace(evidence, request=request, selection=replace(
                evidence.selection, request_digest=request.to_document()["digest"],
            ))

        selected = replace(original, select=select)
        for case, approved, too_large, content in (
            ("short-lines", 3000, True, "# café\n" * 500 + "Fixture contact: case@fixture.invalid\n"),
            ("long-lines", 3000, True,
             "# A café fixture comment remains untouched during local source projection.\n" * 500
             + "Fixture contact: case@fixture.invalid\n"),
            ("numeric-lines", 3000, True, "fixture_limit = 17\n" * 500 + "Fixture contact: case@fixture.invalid\n"),
            ("quoted-lines", 3000, True, 'banner = "fixture label"\n' * 500 + "Fixture contact: case@fixture.invalid\n"),
            # This ceiling fits the metadata and the former unchanged-line floor.
            ("single-long-line", 2860, True, 'password = "synthetic secret"\n# ' + "ordinary fixture text " * 250 + "\n"),
            ("fitting-redaction", 3000, False, 'password = "' + "synthetic private fixture text " * 500 + '"\n# small\n'),
        ):
            with self.subTest(case=case):
                (fixture.repo / path).write_text(content, encoding="utf-8")
                _git(fixture.repo, "add", path)
                _git(fixture.repo, "commit", "-m", "Pin mixed mandatory source")
                fixture.base = _git(fixture.repo, "rev-parse", "HEAD")
                executor = mock.Mock(side_effect=CodeSenseiError("fixture_planner_reached", "Synthetic stop."))
                args = fixture.args(stage_executor=executor, operation_key=f"mixed-source-{case}")
                with self.assertRaises(CodeSenseiError) as caught:
                    run_staged_workflow(fixture.store, **args, selected_context=selected)
                if too_large:
                    error = caught.exception
                    self.assertEqual((error.code, error.effect_outcome), ("stage_input_capacity", "not_sent"))
                    recovery, = error.recovery
                    self.assertEqual((recovery["stage"], recovery["allowed_bytes"], recovery["lower_bound"]),
                                     ("Coder", approved, True))
                    self.assertGreater(recovery["required_bytes"], approved)
                    executor.assert_not_called()
                    self.assertIsNone(fixture.store.setting(_ckpt_key(args["run_id"])))
                else:
                    self.assertEqual(caught.exception.code, "fixture_planner_reached")
                    executor.assert_called_once()
                    self.assertEqual(executor.call_args.kwargs["stage"], "ImplementationPlanner")

    def test_compact_source_floor_allows_a_long_line_to_shrink_to_a_known_label(self):
        line = "value_42 = 'A café fixture value can also appear in an earlier projection.'"
        source = (line + "\n") * 50 + "Fixture contact: case@fixture.invalid\n"
        preview = _CompactSourcePreview(task_scope="mixed-source-preview")
        self.assertEqual(preview.sanitize_text(source, path_label="fixture", field_name="content"), "")

        live = SanitizationSession(task_scope="mixed-source-live")
        live.sanitize_text(f'password = "{line}"', path_label="earlier-fixture")
        projected = live.sanitize_text(source, path_label="fixture", field_name="content")
        self.assertNotIn(line, projected)
        self.assertGreater(preview.stable_bytes, 0)
        self.assertLessEqual(preview.stable_bytes, len(projected.encode("utf-8")))
        self.assertLess(len(projected.encode("utf-8")), len(source.encode("utf-8")))

    def test_compact_source_floor_excludes_a_learned_multiline_value(self):
        block = "\n".join(("alpha" * 10, "bravo" * 10, "charlie" * 8))
        source = (f"!{block}!\n" * 30) + "Fixture contact: case@fixture.invalid\n"
        preview = _CompactSourcePreview(task_scope="mixed-multiline-preview")
        self.assertEqual(preview.sanitize_text(source, path_label="fixture", field_name="content"), "")

        live = SanitizationSession(task_scope="mixed-multiline-live")
        live.sanitize_text(block, path_label="earlier-fixture")
        projected = live.sanitize_text(source, path_label="fixture", field_name="content")
        self.assertNotIn(block, projected)
        self.assertLessEqual(preview.stable_bytes, len(projected.encode("utf-8")))

    def test_compact_source_floor_excludes_lines_crossed_by_a_learned_phone_label(self):
        phone = "212\n555\n0100"
        contact = "Fixture contact: case@fixture.invalid\n"
        source = (f"before{phone}after\n" * 30) + contact
        contact_only = _CompactSourcePreview(task_scope="contact-preview")
        contact_only.sanitize_text(contact, path_label="fixture", field_name="content")
        preview = _CompactSourcePreview(task_scope="mixed-phone-preview")
        self.assertEqual(preview.sanitize_text(source, path_label="fixture", field_name="content"), "")
        self.assertGreater(contact_only.stable_bytes, 0)
        self.assertEqual(preview.stable_bytes, contact_only.stable_bytes)

        live = SanitizationSession(task_scope="mixed-phone-live")
        self.assertNotEqual(live.sanitize_text(phone, path_label="earlier-fixture"), phone)
        projected = live.sanitize_text(source, path_label="fixture", field_name="content")
        self.assertNotIn(phone, projected)

    def test_known_empty_advisory_floor_uses_native_wire_for_each_transport(self):
        stage = "capacity-advisor"
        instruction = 'Advisory on "quoted" evidence.\n'
        subject = {"repo": "fixture-repo", "base": "a" * 40, "head": None}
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
                    "api_upstream": "example" if provider == "openrouter" else None,
                }
                framing = self._empty_stage_wire_size(stage, route, instruction) - len(b"{}")
                envelope = _build_envelope(
                    stage=stage, subject=subject, upstream=[], input_version=2, is_advisory=True,
                    payload={"chat_history_included": False, "projected_reads": {}}, sanitizer=None,
                )
                # This is a floor. Quoting the envelope in an API request can add bytes.
                wire_bytes = framing + stage_wire_size(envelope)
                document = {"budget": {"max_input_bytes": wire_bytes}}
                evidence = SimpleNamespace(request=mock.Mock())
                evidence.request.to_document.return_value = document
                selected = SelectedExecution(
                    mock.Mock(), repository=mock.Mock(), base_commit=subject["base"], base_tree="",
                    task_input={"repository": subject["repo"]},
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

    def test_known_advisory_reads_hold_before_planner_without_guessing_plan(self):
        from test_staged_runner import SelectedStageRunnerTest

        fixture = SelectedStageRunnerTest()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        directory, overlay = fixture.advisory_overlay()
        advisory = overlay["add"][0]
        stage = advisory["id"]
        ceiling = 2300
        original = fixture.selection()

        def select(target):
            evidence = original.select(target)
            if target.stage != stage:
                return evidence
            document = evidence.request.to_document()
            del document["digest"]
            document["budget"]["max_input_bytes"] = ceiling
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

        for port, field in (("prepared.task", "non_goals"), ("prepared.acceptance", "acceptance_criteria")):
            with self.subTest(port=port):
                advisory["reads"] = [port, "plan.steps"]
                executor = mock.Mock(side_effect=CodeSenseiError("fixture_planner_reached", "Synthetic stop."))
                args = fixture.args(stage_executor=executor, overlay=overlay, overlay_dir=directory,
                                    operation_key=f"known-advisory-{field}")
                args["task"][field] = [f"Fixture condition {i}." for i in range(125)]
                selected = replace(original, select=select)
                with self.assertRaises(CodeSenseiError) as caught:
                    run_staged_workflow(fixture.store, **args, selected_context=selected)
                error = caught.exception
                self.assertEqual((error.code, error.effect_outcome), ("stage_input_capacity", "not_sent"))
                recovery, = error.recovery
                self.assertEqual((recovery["stage"], recovery["allowed_bytes"], recovery["lower_bound"]),
                                 (stage, ceiling, True))
                self.assertGreater(recovery["required_bytes"], ceiling)
                executor.assert_not_called()
                self.assertIsNone(fixture.store.setting(_ckpt_key(args["run_id"])))

        advisory["reads"] = ["prepared.task", "prepared.acceptance", "prepared.scope", "plan.steps"]
        executor.reset_mock()
        args = fixture.args(stage_executor=executor, overlay=overlay, overlay_dir=directory,
                            operation_key="known-advisory-fits")
        args["task"]["data_restrictions"] = ["Fixture restriction."] * 125
        with self.assertRaises(CodeSenseiError) as caught:
            run_staged_workflow(fixture.store, **args, selected_context=selected)
        self.assertEqual(caught.exception.code, "fixture_planner_reached")
        executor.assert_called_once()
        self.assertEqual(executor.call_args.kwargs["stage"], "ImplementationPlanner")

    def test_mixed_advisory_reads_exceed_capacity_when_each_port_fits(self):
        from test_staged_runner import SelectedStageRunnerTest, _git

        fixture = SelectedStageRunnerTest()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        (fixture.repo / "src/advice.md").write_text("mode safe\n" * 105, encoding="utf-8")
        _git(fixture.repo, "add", "src/advice.md")
        _git(fixture.repo, "commit", "-m", "Pin mandatory advisory source")
        fixture.base = _git(fixture.repo, "rev-parse", "HEAD")
        directory, overlay = fixture.advisory_overlay()
        advisory = overlay["add"][0]
        stage = advisory["id"]
        ceiling = 2700
        original = fixture.selection()

        def select(target):
            evidence = original.select(target)
            if target.stage != stage:
                return evidence
            document = evidence.request.to_document()
            del document["digest"]
            document["budget"]["max_input_bytes"] = ceiling
            has_source = "source.snippets" in advisory["reads"]
            if not has_source:
                document["candidates"] = []
                document["required_reads"] = []
            request = ContextRequest.seal(document)
            selection = replace(evidence.selection, request_digest=request.to_document()["digest"])
            if has_source:
                return replace(evidence, request=request, selection=selection)
            return replace(
                evidence, request=request, inventory=replace(evidence.inventory, files={}), sources=(),
                selection=replace(selection, required_paths=(), optional_paths=(), explanations=()),
            )

        source, acceptance = "source.snippets", "prepared.acceptance"
        for ports in ([source], [acceptance], [source, acceptance]):
            with self.subTest(ports=ports):
                advisory["reads"] = ports
                executor = mock.Mock(side_effect=CodeSenseiError("fixture_planner_reached", "Synthetic stop."))
                args = fixture.args(stage_executor=executor, overlay=overlay, overlay_dir=directory,
                                    operation_key=f"capacity-ports-{'-'.join(ports)}")
                args["task"]["acceptance_criteria"] = [f"Fixture condition {i}." for i in range(55)]
                with self.assertRaises(CodeSenseiError) as caught:
                    run_staged_workflow(fixture.store, **args, selected_context=replace(original, select=select))
                error = caught.exception
                if len(ports) == 1:
                    self.assertEqual(error.code, "fixture_planner_reached", error.to_dict())
                    executor.assert_called_once()
                    self.assertEqual(executor.call_args.kwargs["stage"], "ImplementationPlanner")
                    continue
                self.assertEqual((error.code, error.effect_outcome), ("stage_input_capacity", "not_sent"))
                recovery, = error.recovery
                self.assertEqual((recovery["stage"], recovery["allowed_bytes"], recovery["lower_bound"]),
                                 (stage, ceiling, True))
                self.assertGreater(recovery["required_bytes"], ceiling)
                executor.assert_not_called()
                self.assertIsNone(fixture.store.setting(_ckpt_key(args["run_id"])))

    def _empty_stage_wire_size(self, stage, route, instruction):
        provider = route["provider"]
        schema = ADVISORY_OUTPUT_WIRE_SCHEMA
        ceiling = route["budget"]["max_input_bytes"]["effective"]
        if provider in staged_api.API_ROUTES:
            connection = mock.Mock()
            connection.getresponse.return_value = nullcontext(SimpleNamespace(status=429))

            def observe_worker(*args, stdin, **kwargs):
                streams = SimpleNamespace(stdin=SimpleNamespace(buffer=BytesIO(stdin)),
                                          stdout=SimpleNamespace(buffer=BytesIO()))
                with (mock.patch.object(staged_api, "sys", streams),
                      mock.patch.object(staged_api.http.client, "HTTPSConnection", return_value=connection)):
                    self.assertEqual(staged_api._http_worker(), 0)
                raise RuntimeError("captured transport input")

            prompt = f"{instruction}\n\nSTAGE_INPUT_ENVELOPE_JSON:\n{{}}\n"
            with (mock.patch.object(staged_api, "run_bounded", side_effect=observe_worker),
                  mock.patch.object(staged_api, "_credential", return_value="fixture-credential"),
                  self.assertRaisesRegex(RuntimeError, "captured transport input")):
                staged_api.dispatch_stage_api(
                    provider, route["model"], prompt, schema, timeout_seconds=10, max_input_bytes=ceiling,
                    output_limit=route["budget"]["max_output_tokens"]["effective"],
                    effort=route["native_reasoning_effort"], upstream=route["api_upstream"],
                )
            connection.request.assert_called_once()
            return len(connection.request.call_args.args[2])

        dispatcher = staged_runner._dispatch_codex if provider == "codex" else staged_runner._dispatch_claude_code
        with (mock.patch.object(staged_runner.shutil, "which", return_value="/fixture/cli"),
              mock.patch.object(staged_runner, "run_bounded", side_effect=RuntimeError("captured transport input"))
              as launched, self.assertRaisesRegex(RuntimeError, "captured transport input")):
            dispatcher(stage=stage, model=route["model"], envelope={}, timeout_seconds=10,
                       output_schema=schema, system_instruction=instruction, max_input_bytes=ceiling)
        launched.assert_called_once()
        return len(launched.call_args.kwargs["stdin"])

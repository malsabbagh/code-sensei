"""Synthetic conformance at the configured owner seam, without provider calls."""
import copy
import json
import unittest

from code_sensei.errors import CodeSenseiError
from code_sensei.executors.claude_local import create_adapter
from code_sensei.local_provider_adapters import adapter_invocation, decoder, normalize_configuration
from code_sensei.validation import canonical_bytes
from test_local_provider_adapters import PROPOSAL, binding, configuration, descriptor, wire


class ClaudeFormatterTests(unittest.TestCase):
    """Original synthetic examples at the configured-owner boundary; no model calls."""

    selected = "deepseek-v4.1-flash:cloud"
    assistant_model = "deepseek-v4.1-flash"

    def setUp(self):
        self.cfg = configuration("claude-code", backend="ollama")
        inner = self.cfg["adapter_configuration"]
        inner.update(format="claude-local/2", context="native-only", effort="max", max_turns=64,
                     model=self.selected, expected_reported_model=self.selected)
        inner["backend_config"].update(inference="cloud", saved_model=self.selected)
        inner["executable"]["version"] = "2.1.220 (Claude Code)"
        inner["runtime_closure"] = {
            "kind": "ollama-launch", "claude_on_path": dict(inner["executable"]),
            "path": "/synthetic", "settings_file": descriptor("/synthetic/home/.ollama/config.json", "c"),
            "model_pointer": ["integrations", "claude", "models", 0]}
        self.b = binding("claude-code", "ollama") | {
            "requested_model": self.selected, "context_policy": "native-only", "requested_effort": "max"}
        base = {"session_id": self.b["attempt_id"]}
        self.init = base | {
            "type": "system", "subtype": "init", "uuid": "init-1", "model": self.selected,
            "claude_code_version": "2.1.220", "tools": ["StructuredOutput"], "permissionMode": "dontAsk",
            "mcp_servers": [], "plugins": [], "skills": [], "slash_commands": [],
            "agents": ["claude", "Explore", "general-purpose", "Plan"],
            "capabilities": ["interrupt_receipt_v1", "interrupt_cancel_queued_v1", "msg_lifecycle_v1"]}
        self.tokens = base | {"type": "system", "subtype": "thinking_tokens", "uuid": "counter-1",
                              "estimated_tokens": 12, "estimated_tokens_delta": 2}
        message = {"id": "synthetic-response", "type": "message", "role": "assistant",
                   "model": self.assistant_model, "usage": {"input_tokens": 13, "output_tokens": 8}, "context_management": None}
        envelope = base | {"type": "assistant", "parent_tool_use_id": None, "timestamp": "sample"}
        self.thought = envelope | {"uuid": "thought-1", "message": message | {
            "content": [{"type": "thinking", "thinking": "synthetic", "signature": "synthetic"}]}}
        self.call = envelope | {"uuid": "formatter-1", "message": message | {"content": [
            {"type": "tool_use", "id": "call_synthetic_1", "name": "StructuredOutput", "input": copy.deepcopy(PROPOSAL)}]}}
        ack = "Structured output provided successfully"
        self.ack = envelope | {"type": "user", "uuid": "receipt-1", "tool_use_result": ack, "message": {
            "role": "user", "content": [{"type": "tool_result", "tool_use_id": "call_synthetic_1", "content": ack}]}}
        self.result = base | {"type": "result", "subtype": "success", "uuid": "result-1",
            "is_error": False, "permission_denials": [], "api_error_status": None, "num_turns": 2,
            "terminal_reason": "completed", "stop_reason": "tool_use", "structured_output": copy.deepcopy(PROPOSAL),
            "result": json.dumps(PROPOSAL, indent=2, sort_keys=True),
            "modelUsage": {self.selected: {"canonicalModel": self.selected, "provider": "firstParty",
                "inputTokens": 15, "outputTokens": 9, "cacheReadInputTokens": 3, "cacheCreationInputTokens": 0,
                "webSearchRequests": 0, "costUSD": 0.0001, "contextWindow": 16000, "maxOutputTokens": 2048}},
            "usage": {"output_tokens": 6, "iterations": [], "server_tool_use": {"web_search_requests": 0, "web_fetch_requests": 0}}}
        self.events = [self.init, self.tokens, self.tokens | {"uuid": "counter-2"},
                       self.thought, self.call, self.ack, self.result]

    def observe(self, events, *, cfg=None, exit_code=0, limits=None):
        cfg = self.cfg if cfg is None else cfg
        dec = decoder(cfg, self.b, cfg["limits"] if limits is None else limits)
        raw = wire(*events)
        try:
            for off in range(0, len(raw), 31):
                dec.feed("stdout", raw[off:off+31])
        except CodeSenseiError as exc:
            self.assertEqual(exc.effect_outcome, "uncertain")
        return dec.finish(exit_code)

    def test_four_required_records_match_the_compact_formatter_budget(self):
        # A deletion uses fewer escaped quotes but the path makes it much
        # larger than the empty creation. The two minima cannot be combined.
        self.b["writable_outputs"]["much-longer-existing-filename.txt"] = {"bytes": 4, "content": "old\n"}
        self._check_compact_budget({"new.txt": ""})

    def test_requested_bytes_cannot_extend_a_fixed_size_deletion(self):
        self.b["writable_outputs"] = {"empty.txt": {"bytes": 0, "content": ""}}
        self._check_compact_budget({"empty.txt": "larger\n"}, reserve=True)

    def test_deletion_can_still_be_the_exact_admissible_size(self):
        self.b["writable_outputs"] = {"empty.txt": {"bytes": 0, "content": ""}}
        self._check_compact_budget({"empty.txt": None}, reserve=True)

    def test_two_deletions_may_fit_when_a_replacement_of_that_size_does_not(self):
        self.b["writable_outputs"] = {p: {"bytes": 0, "content": ""} for p in ("a", "b")}
        self._check_compact_budget({"a": None, "b": None}, reserve=True)

    def test_patch_constrained_replacement_accounts_for_escaping_in_the_echo(self):
        from code_sensei.local_provider_artifacts import _replacement_patch_bytes

        path = "large.txt"
        old = "x " * 519999 + "x\n"
        snapshot = {"bytes": len(old), "content": old}
        self.b["writable_outputs"] = {path: snapshot}
        spare = 1048576 - _replacement_patch_bytes(path, snapshot, "\n")
        # At this reservation seven escaped bytes are necessary to fit
        # the patch. The formatter must also fit their second encoding.
        self._check_compact_budget({path: "x" * (spare - 7) + "\t" * 7 + "\n"}, reserve=True)

    def test_impossible_patch_does_not_manufacture_formatter_wire_shortfalls(self):
        from code_sensei.local_provider_adapters import minimum_record_costs
        from code_sensei.local_provider_artifacts import _replacement_patch_bytes
        from code_sensei.local_provider_runtime import _capacity

        path = "large.txt"
        old = "x " * 519999 + "x\n"
        snapshot = {"bytes": len(old), "content": old}
        spare = 1048576 - _replacement_patch_bytes(path, snapshot, "\n")
        # Even an all-tab prefix overflows by one patch byte. Replacing one
        # tab with two ASCII characters saves a byte in the echoed record.
        text = "xx" + "\t" * spare + "\n"
        raw = canonical_bytes({"bundle_digest": self.b["bundle_digest"], "changes": {path: text}})
        size = len(raw)
        echo = len(canonical_bytes(raw.decode())) - size - 2
        plan = {"digest": self.b["bundle_digest"], "artifact_format": "file-replacements/1",
                "writable_outputs": {path: snapshot},
                "task_limits": {"max_file_bytes": len(old), "max_snapshot_bytes": len(old),
                                "min_proposal_bytes": size}}
        costs = minimum_record_costs(self.cfg, plan, None, echo_overhead=echo)
        records = [fixed + copies * size for fixed, copies in costs]
        limits = self.cfg["limits"] | {"max_record_bytes": max(records), "max_output_bytes": sum(records) + 4}
        report = _capacity(None, self.cfg | {"limits": limits}, plan)
        self.assertEqual(report["blocking_limits"], ["patch_limit_bytes"])
        self.assertEqual(report["required_patch_bytes"], report["patch_limit_bytes"] + 2)
        self.assertEqual(report["required_patch_bytes"], _replacement_patch_bytes(path, snapshot, text))
        self.assertEqual(report["required_minimum"]["max_record_bytes"], max(records))
        self.assertEqual(report["required_minimum"]["max_output_bytes"], sum(records) + 4)
        self.assertLess(report["proposal_ceiling_bytes"], size)
        larger = self.cfg | {"limits": limits, "format": "configured-provider-profile/4"}
        self.assertEqual(_capacity(None, larger, plan)["blocking_limits"], [])

    def _check_compact_budget(self, changes, *, reserve=False):
        from code_sensei.local_provider_adapters import minimum_record_costs
        from code_sensei.local_provider_runtime import _capacity

        init, call, ack, result = copy.deepcopy([self.init, self.call, self.ack, self.result])
        proposal = {"bundle_digest": self.b["bundle_digest"], "changes": changes}
        size = len(canonical_bytes(proposal))
        for index, event in enumerate((init, call, ack, result)):
            event["uuid"] = str(index)
        call["timestamp"] = ack["timestamp"] = 0
        call["message"].update(id="a", usage={"input_tokens": 0, "output_tokens": 0})
        call["message"]["content"][0].update(id="call_a", input=proposal)
        ack["message"]["content"][0]["tool_use_id"] = "call_a"
        result.update(structured_output=proposal, result=canonical_bytes(proposal).decode())
        del result["usage"]["output_tokens"]
        usage = result["modelUsage"][self.selected]
        for key in usage.keys() - {"canonicalModel", "provider"}:
            usage[key] = 0
        frames = list(map(canonical_bytes, (init, call, ack, result)))
        echo_overhead = len(canonical_bytes(result["result"])) - size - 2
        costs = minimum_record_costs(self.cfg, self.b, None, echo_overhead=echo_overhead)
        self.assertEqual([fixed + count * size for fixed, count in costs], list(map(len, frames)))
        plan = {"digest": self.b["bundle_digest"], "artifact_format": "file-replacements/1",
                "writable_outputs": self.b["writable_outputs"]}
        if reserve:
            plan["task_limits"] = {"min_proposal_bytes": size}
        total = sum(map(len, frames)) + 4
        cfg = self.cfg | {"limits": self.cfg["limits"] | {"max_output_bytes": total,
                                                        "max_record_bytes": max(map(len, frames))}}
        report = _capacity(None, cfg, plan)
        self.assertEqual(report["required_minimum"]["max_record_bytes"], max(map(len, frames)))
        self.assertEqual(report["required_proposal_bytes"], size)
        self.assertEqual(report["proposal_ceiling_bytes"], size)
        self.assertEqual(report["required_minimum"]["max_output_bytes"], total)
        self.assertEqual(report["blocking_limits"], [])
        for key in ("max_output_bytes", "max_record_bytes"):
            short = cfg | {"limits": cfg["limits"] | {key: cfg["limits"][key] - 1}}
            held = _capacity(None, short, plan)
            self.assertIn(key, held["blocking_limits"])
            self.assertLess(held["proposal_ceiling_bytes"], size)
        native = decoder(self.cfg, self.b, self.cfg["limits"] | {
            "max_record_bytes": max(map(len, frames)), "max_protocol_records": 4,
            "max_output_bytes": sum(map(len, frames)) + 4})
        native.feed("stdout", b"\n".join(frames) + b"\n")
        self.assertEqual(native.finish(0)["structured_result"], proposal)

    def test_one_bound_formatter_proposal_through_owned_projection(self):
        plan = adapter_invocation(self.cfg, self.b, b"synthetic")
        self.assertEqual(plan["argv"][plan["argv"].index("--tools") + 1], "")
        self.assertIn("--safe-mode", plan["argv"])
        observation = self.observe(self.events)
        self.assertEqual(observation["terminal_status"], "completed", observation["protocol_errors"])
        self.assertEqual(observation["structured_result"], PROPOSAL)
        self.assertEqual(observation["reported_model"], self.selected)
        self.assertEqual(observation["reported_usage"]["output_tokens"], 6)
        self.assertIsNone(observation["reported_usage"]["input_tokens"])
        self.assertIsNone(observation["reported_usage"]["financial_settlement"])
        self.assertIsNone(observation["effective_effort"])
        self.assertEqual(observation["diagnostics"], {
            "qualification": "native_unqualified", "reported_schema_formatter": "StructuredOutput"})

    def test_nonextended_adapter_records_the_matched_invocation_and_honors_its_explicit_content_limit(self):
        # Exercise the passive adapter itself, as distinct from the shared owner (outer profile /1).
        cfg = {k: v for k, v in self.cfg["adapter_configuration"].items() if k != "runtime_closure"}
        b = {k: self.b[k] for k in ("backend", "run_id", "attempt_id", "bundle_digest",
                                     "requested_model", "requested_effort")}
        b.update(provider_id="claude-code", expected_reported_model=self.selected, context="native-only",
                 writable_outputs=sorted(self.b["writable_outputs"]))
        make = create_adapter().new_decoder
        native = make(b, self.cfg["limits"], configuration=cfg)
        native.feed("stdout", wire(*self.events))
        tool = self.call["message"]["content"][0]
        self.assertEqual(native.finish(exit_code=0)["tool_observation"], {"reported_tools": ["StructuredOutput"],
            "observed_invocations": [{"name": tool["name"], "call_id": tool["id"], "acknowledged": True}]})
        self.assertNotIn(tool["id"], json.dumps(self.observe(self.events)))
        small = make(b, self.cfg["limits"], configuration=cfg, max_content_bytes=2)
        with self.assertRaises(CodeSenseiError) as caught:
            small.feed("stdout", wire(self.init, self.call))
        self.assertEqual(caught.exception.code, "claude_local_proposal_text_invalid")

    def test_minimum_terminal_model_usage_is_explicit_typed_and_never_substituted_for_settlement(self):
        sample = self.result["modelUsage"][self.selected]
        for key in sample:
            with self.subTest(missing=key):
                self.assert_held([*self.events[:-1], self.result | {"modelUsage": {
                    self.selected: {k: v for k, v in sample.items() if k != key}}}], "claude_local_usage_invalid")
        for key in ("inputTokens", "outputTokens", "cacheReadInputTokens", "cacheCreationInputTokens",
                    "contextWindow", "maxOutputTokens", "costUSD"):
            for invalid in (None, False, -1, "0"):
                with self.subTest(key=key, bad=invalid):
                    self.assert_held([*self.events[:-1], self.result | {"modelUsage": {
                        self.selected: sample | {key: invalid}}}], "claude_local_usage_invalid")
        self.assertGreater(sample["costUSD"], 0)
        reported = self.observe(self.events)["reported_usage"]
        self.assertIsNone(reported["input_tokens"])     # The per-model count cannot fill absent terminal counters.
        self.assertIsNone(reported["cost_micro_usd"])  # No terminal total_cost_usd was supplied.
        self.assertIsNone(reported["financial_settlement"])

    def test_valid_echo_alone_cannot_replace_terminal_structured_output(self):
        for terminal in ({k: v for k, v in self.result.items() if k != "structured_output"},
                         self.result | {"structured_output": None}):
            self.assertEqual(json.loads(terminal["result"]), PROPOSAL)
            self.assert_held([*self.events[:-1], terminal], "claude_local_proposal_binding_mismatch")

    def test_old_profile_never_treats_formatter_as_an_empty_tool_inventory(self):
        cfg = copy.deepcopy(self.cfg)
        cfg["adapter_configuration"]["format"] = "claude-local/1"
        observation = self.observe(self.events, cfg=cfg)
        self.assertEqual(observation["protocol_errors"], ["claude_local_tools_mismatch"])
        self.assertIsNone(observation["structured_result"])

    def assert_held(self, events, expected=None, **kwargs):
        result = self.observe(events, **kwargs)
        self.assertEqual(result["terminal_status"], "failed")
        self.assertIsNone(result["structured_result"])
        self.assertTrue(result["protocol_errors"])
        if expected:
            self.assertEqual(result["protocol_errors"], [expected])
        return result

    def test_opt_in_bound_to_supported_installed_profile_before_dispatch(self):
        inner = self.cfg["adapter_configuration"]
        wrong_cli = inner["executable"] | {"version": "2.1.221 (Claude Code)"}
        other_model = self.assistant_model + ":other"
        for change in (
                {"executable": wrong_cli, "runtime_closure": inner["runtime_closure"] | {"claude_on_path": wrong_cli}},
                {"context": "include"}, {"effort": "high"}, {"effort": None}, {"max_turns": 1}, {"max_turns": 63},
                {"expected_reported_model": self.assistant_model},
                {"model": other_model, "expected_reported_model": other_model,
                 "backend_config": inner["backend_config"] | {"saved_model": other_model}},
                {"backend_config": inner["backend_config"] | {"saved_model": other_model}},
                {"backend_config": inner["backend_config"] | {"inference": "local"}},
                {"runtime_closure": inner["runtime_closure"] | {"claude_on_path": wrong_cli}},
                {"runtime_closure": {"kind": "native"}},
                {"backend": "anthropic", "runtime_closure": {"kind": "native"},
                 "backend_config": configuration("claude-code")["adapter_configuration"]["backend_config"]},
                {"expected_assistant_model": "arbitrary"}):
            with self.subTest(change=change), self.assertRaises(CodeSenseiError) as caught:
                normalize_configuration("claude-code", self.cfg | {"adapter_configuration": inner | change})
            self.assertEqual(caught.exception.effect_outcome, "not_sent")
        # The decoder facade itself revalidates the full closure before projecting the inner protocol config.
        for key, value in (("claude_on_path", wrong_cli), ("model_pointer", ["models", 0]), ("path", "/other")):
            cfg = self.cfg | {"adapter_configuration": inner | {"runtime_closure": inner["runtime_closure"] | {key: value}}}
            with self.subTest(closure=key), self.assertRaises(CodeSenseiError) as caught:
                decoder(cfg, self.b, self.cfg["limits"])
            self.assertEqual(caught.exception.code, "local_provider_runtime_closure_invalid")
            self.assertEqual(caught.exception.effect_outcome, "not_sent")
        with self.assertRaises(CodeSenseiError) as caught:
            decoder(self.cfg, self.b | {"requested_model": self.assistant_model}, self.cfg["limits"])
        self.assertEqual(caught.exception.code, "local_provider_binding_mismatch")

    def test_native_init_is_neither_an_open_tool_catalog_nor_version_autodetection(self):
        for change in ({"tools": []}, {"tools": ["StructuredOutput", "Analyzer"]},
                       {"tools": ["StructuredOutput", "StructuredOutput"]}, {"permissionMode": "default"},
                       {"claude_code_version": "2.1.221"}, {"model": self.assistant_model},
                       {"mcp_servers": [{"name": "other"}]}, {"skills": ["foreign"]}, {"plugins": ["other"]},
                       {"slash_commands": ["other"]}, {"agents": ["custom"]},
                       {"capabilities": self.init["capabilities"] + ["extra"]}, {"unexpected": True}):
            with self.subTest(change=change):
                self.assert_held([self.init | change, *self.events[1:]])
        for field in ("uuid", "permissionMode", "claude_code_version", "tools", "mcp_servers", "plugins", "skills"):
            with self.subTest(missing=field):
                self.assert_held([{k: v for k, v in self.init.items() if k != field}, *self.events[1:]])

    def test_exactly_one_ordered_formatter_and_matching_ack_are_required(self):
        extra_call = self.call | {"uuid": "another-call"}
        extra_ack = self.ack | {"uuid": "another-receipt"}
        for sequence in (
                [self.result], [self.init, self.result], [self.init, self.call, self.result],
                [self.init, self.ack, self.call, self.result], [self.init, self.call, extra_call, self.ack, self.result],
                [self.init, self.call, self.ack, extra_ack, self.result],
                [self.init, self.call, self.ack, extra_call, self.result], [self.init, self.call, self.ack],
                [*self.events, self.result], [self.init, self.init, *self.events[1:]]):
            with self.subTest(sequence=[e["uuid"] for e in sequence]):
                self.assert_held(sequence)
        for change in ({"tool_use_id": "call_other"}, {"content": "different"}, {"is_error": True},
                       {"type": "text"}, {"extra": 1}):
            ack = copy.deepcopy(self.ack)
            ack["message"]["content"][0].update(change)
            self.assert_held([self.init, self.call, ack, self.result], "claude_local_formatter_ack_invalid")
        for change in ({"tool_use_result": "other"}, {"message": {"role": "user", "content": "OK"}},
                       {"parent_tool_use_id": "other"}, {"origin": {"kind": "human"}}, {"unexpected": True}):
            self.assert_held([self.init, self.call, self.ack | change, self.result])

    def test_other_actions_models_and_stream_schemas_never_succeed(self):
        message = self.call["message"]
        original = message["content"][0]
        for block in (original | {"name": "Other"}, original | {"type": "server_tool_use"},
                      original | {"id": ""}, original | {"id": "call_one\n"},
                      original | {"extra": True}, {"type": "text", "text": "extra output"},
                      {"type": "tool_result", "tool_use_id": original["id"]}):
            self.assert_held([self.init, self.call | {"message": message | {"content": [block]}}, self.ack, self.result])
        for change in ({"role": "user"}, {"type": "tool"}, {"model": self.selected},
                       {"model": "other"}, {"stop_reason": "tool_use"}, {"content": []},
                       {"content": [original, original]}, {"context_management": {"call": "other"}},
                       {"usage": {"input_tokens": 4, "output_tokens": 3, "tool": "other"}}):
            self.assert_held([self.init, self.call | {"message": message | change}, self.ack, self.result])
        for e in (self.call | {"subagent": True}, self.call | {"type": "stream_event", "event": original},
                  self.call | {"type": "rate_limit_event", "rate_limit_info": {"status": "allowed"}},
                  self.call | {"type": "future.event"}):
            self.assert_held([self.init, e, *self.events[4:]])

    def test_progress_cannot_smuggle_events_or_become_usage(self):
        for change in ({"estimated_tokens_delta": True}, {"estimated_tokens_delta": -1},
                       {"estimated_tokens": 1.5}, {"estimated_tokens": None}, {"estimated_tokens_delta": 13},
                       {"subtype": "other"}, {"content": self.call["message"]["content"]}):
            self.assert_held([self.init, self.tokens | change, self.call, self.ack, self.result])
        self.assert_held([self.init, self.tokens, self.tokens, self.call, self.ack, self.result],
                         "claude_local_duplicate_event")
        self.assert_held([self.init, self.call, self.ack, self.tokens, self.result])
        subject = self.result | {"usage": {"iterations": [], "server_tool_use": self.result["usage"]["server_tool_use"]}}
        usage = self.observe([*self.events[:-1], subject])["reported_usage"]
        self.assertIsNone(usage["input_tokens"])
        self.assertIsNone(usage["output_tokens"])
        self.assertIsNone(usage["cost_micro_usd"])

    def test_call_input_is_validated_immediately_not_repaired_from_a_later_result(self):
        def call_for(proposal):
            event = copy.deepcopy(self.call)
            event["message"]["content"][0]["input"] = proposal
            return event
        for proposal, expected in (
                (PROPOSAL | {"bundle_digest": "0" * 64}, "claude_local_proposal_binding_mismatch"),
                (PROPOSAL | {"extra": True}, "claude_local_proposal_binding_mismatch"),
                (PROPOSAL | {"changes": {"other": "outside\n"}}, "claude_local_proposal_scope_invalid"),
                (PROPOSAL | {"changes": {"new.txt": "not LF terminated"}}, "claude_local_proposal_text_invalid")):
            self.assert_held([self.init, call_for(proposal)], expected)
        exact = len(canonical_bytes(PROPOSAL))
        self.assert_held([self.init, self.call], "claude_local_proposal_limit",
                         limits=self.cfg["limits"] | {"max_proposal_bytes": exact - 1})
        self.assertEqual(self.observe(self.events, limits=self.cfg["limits"] |
                         {"max_proposal_bytes": exact})["structured_result"], PROPOSAL)
        changed = PROPOSAL | {"changes": {"new.txt": "not the same\n"}}
        self.assert_held([self.init, call_for(changed), self.ack, self.result], "claude_local_formatter_result_mismatch")
        for echo in (None, "other", json.dumps(changed), json.dumps(PROPOSAL) + " extra",
                     json.dumps(PROPOSAL).replace('"changes":', '"changes": {}, "changes":')):
            self.assert_held([*self.events[:-1], self.result | {"result": echo}], "claude_local_formatter_result_mismatch")
        self.assert_held([*self.events[:-1], self.result | {"structured_output": changed, "result": json.dumps(changed)}],
                         "claude_local_formatter_result_mismatch")

    def test_terminal_refuses_denials_auxiliary_usage_interruption_and_unexpected_output(self):
        usage = self.result["usage"]
        model_usage = self.result["modelUsage"][self.selected]
        for change, expected in (
                ({"permission_denials": [{"tool_name": "other"}]}, "claude_local_permission_denied"),
                ({"modelUsage": {self.selected: model_usage, "other": {}}}, "claude_local_model_mismatch"),
                ({"modelUsage": {}}, "claude_local_model_mismatch"),
                ({"modelUsage": {self.selected: model_usage | {"canonicalModel": self.assistant_model}}}, "claude_local_model_mismatch"),
                ({"modelUsage": {self.selected: model_usage | {"provider": "other"}}}, "claude_local_model_mismatch"),
                ({"modelUsage": {self.selected: model_usage | {"webSearchRequests": 1}}}, "claude_local_tool_observed"),
                ({"modelUsage": {self.selected: model_usage | {"futureToolCount": 1}}}, "claude_local_usage_invalid"),
                ({"usage": usage | {"server_tool_use": {"web_search_requests": 0, "web_fetch_requests": 1}}},
                 "claude_local_tool_observed"),
                ({"usage": usage | {"server_tool_use": {"web_search_requests": False, "web_fetch_requests": 0}}},
                 "claude_local_tool_observed"),
                ({"usage": usage | {"iterations": [{"model": "auxiliary"}]}}, "claude_local_usage_invalid"),
                ({"session_id": "11111111-1111-4111-8111-111111111111"}, "claude_local_session_mismatch"),
                ({"api_error_status": 503}, "claude_local_provider_error"),
                ({"is_error": True}, "claude_local_result_failed"), ({"errors": ["failed"]}, "claude_local_result_failed"),
                ({"deferred_tool_use": {}}, "claude_local_result_failed"),
                ({"terminal_reason": "interrupted"}, "claude_local_result_failed"),
                ({"stop_reason": "end_turn"}, "claude_local_formatter_result_mismatch"),
                ({"num_turns": 3}, "claude_local_formatter_result_mismatch"),
                ({"extra_output": "other"}, "claude_local_formatter_result_mismatch")):
            with self.subTest(change=change):
                self.assert_held([*self.events[:-1], self.result | change], expected)
        denied = self.init | {"subtype": "permission_denied", "uuid": "denial"}
        obs = self.assert_held([self.init, denied, self.result], "claude_local_permission_denied")
        self.assertEqual(obs["tool_denials"], [{"code": "reported_permission_denial"}])
        self.assert_held(self.events, "claude_local_exit_failed", exit_code=1)
        self.assert_held(self.events, "claude_local_record_count_limit",
                         limits=self.cfg["limits"] | {"max_protocol_records": len(self.events) - 1})

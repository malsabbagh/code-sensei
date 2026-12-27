"""One closed response-formatting exchange, not a general tool transcript.

The configured owner has already selected and fingerprinted the CLI. Wire
identity/usage are reports, never proof of the serving backend or settlement.
"""
from __future__ import annotations

import re
from decimal import Decimal

from ..errors import CodeSenseiError
from ..provider_wire import loads_wire
from ..validation import canonical_bytes
from .claude_local_config import FORMATTER_ASSISTANT_MODEL, FORMATTER_MODEL, FORMATTER_VERSION

FORMATTER = "StructuredOutput"
_ACK = "Structured output provided successfully"
_ENVELOPE = {"type", "session_id", "uuid"}
_MESSAGE = _ENVELOPE | {"message", "parent_tool_use_id", "timestamp"}
_INIT = _ENVELOPE | {
    "subtype", "cwd", "tools", "mcp_servers", "model", "permissionMode", "slash_commands",
    "apiKeySource", "claude_code_version", "output_style", "agents", "skills", "plugins",
    "capabilities", "analytics_disabled", "product_feedback_disabled", "fast_mode_state", "fast_mode_disabled_reason"}
_AGENTS = {"claude", "Explore", "general-purpose", "Plan"}
_CAPABILITIES = {"interrupt_receipt_v1", "interrupt_cancel_queued_v1", "msg_lifecycle_v1"}
_TERMINAL_USAGE = {"input_tokens", "cache_creation_input_tokens", "cache_read_input_tokens", "output_tokens",
                   "server_tool_use", "service_tier", "cache_creation", "inference_geo", "iterations", "speed"}
_MODEL_COUNTS = {"inputTokens", "outputTokens", "cacheReadInputTokens", "cacheCreationInputTokens",
                 "contextWindow", "maxOutputTokens"}
_MODEL_USAGE = _MODEL_COUNTS | {"webSearchRequests", "costUSD", "canonicalModel", "provider"}
_THINKING = _ENVELOPE | {"subtype", "estimated_tokens", "estimated_tokens_delta"}
_ASSISTANT = {"id", "type", "role", "model", "content", "usage", "context_management"}
_TERMINAL = _ENVELOPE | {
    "subtype", "is_error", "duration_api_ms", "num_turns", "stop_reason", "total_cost_usd", "usage",
    "modelUsage", "permission_denials", "terminal_reason", "fast_mode_state", "fast_mode_disabled_reason",
    "api_error_status", "result", "structured_output", "ttft_ms", "ttft_stream_ms", "time_to_request_ms", "duration_ms"}


def _inventory(value, expected):
    return (type(value) is list and len(value) == len(expected)
            and all(type(item) is str for item in value) and set(value) == expected)


def _count(value):
    return type(value) is int and value >= 0


def minimum_record_costs(init, terminal, outputs):
    """Minimum bytes and proposal copies for the four required formatter records."""
    init = dict(init, uuid="1", claude_code_version=FORMATTER_VERSION,
                tools=[FORMATTER], permissionMode="dontAsk", mcp_servers=[], plugins=[], skills=[],
                slash_commands=[], agents=sorted(_AGENTS), capabilities=sorted(_CAPABILITIES))
    base = {"session_id": init["session_id"], "parent_tool_use_id": None, "timestamp": 0}
    call = dict(base, type="assistant", uuid="2", message={
        "id": "a", "type": "message", "role": "assistant", "model": FORMATTER_ASSISTANT_MODEL,
        "usage": {"input_tokens": 0, "output_tokens": 0}, "context_management": None,
        "content": [{"type": "tool_use", "id": "call_a", "name": FORMATTER, "input": None}]})
    ack = dict(base, type="user", uuid="3", tool_use_result=_ACK, message={"role": "user", "content": [
        {"type": "tool_result", "tool_use_id": "call_a", "content": _ACK}]})
    model_usage = dict.fromkeys(_MODEL_COUNTS, 0)
    model_usage.update(webSearchRequests=0, costUSD=0, canonicalModel=FORMATTER_MODEL, provider="firstParty")
    terminal = dict(terminal, uuid="4", api_error_status=None, terminal_reason="completed",
                    stop_reason="tool_use", num_turns=2, result="", modelUsage={FORMATTER_MODEL: model_usage},
                    usage={"iterations": [], "server_tool_use": {"web_search_requests": 0, "web_fetch_requests": 0}})
    # The result echoes the proposal as a JSON string. At minimum three
    # keys and the digest need quotes. Creating a file also needs a string.
    escapes = 8 if any(s is not None for s in outputs.values()) else 10
    return [(len(canonical_bytes(init)), 0), (len(canonical_bytes(call)) - len(b"null"), 1),
            (len(canonical_bytes(ack)), 0), (len(canonical_bytes(terminal)) - len(b"null") + escapes, 2)]


class SchemaFormatter:
    """Require init → one proposal → one matching acknowledgement → the same terminal result."""

    def __init__(self, fail, validate_proposal, max_record_bytes):
        self.fail = fail
        self.validate_proposal = validate_proposal
        self.max_record_bytes = max_record_bytes
        self.call_id = None
        self.proposal = None
        self.acknowledged = False

    def init(self, event):
        # Never autodetect this dialect from a CLI's claimed tools or version.
        if (set(event) - _INIT or "uuid" not in event
                or event.get("claude_code_version") != FORMATTER_VERSION):
            self.fail("claude_local_formatter_init_mismatch")
        if event.get("tools") != [FORMATTER] or event.get("permissionMode") != "dontAsk":
            self.fail("claude_local_tools_mismatch")
        if (any(event.get(k) != [] for k in ("mcp_servers", "plugins", "skills", "slash_commands"))
                or not _inventory(event.get("agents"), _AGENTS)
                or not _inventory(event.get("capabilities"), _CAPABILITIES)):
            self.fail("claude_local_context_mismatch")

    def observe(self, event):
        kind = event.get("type")
        if kind == "system" and event.get("subtype") == "permission_denied":
            self.fail("claude_local_permission_denied")
        if kind == "system" and event.get("subtype") == "thinking_tokens":
            if (self.call_id is not None or set(event) != _THINKING
                    or not all(_count(event[k]) for k in ("estimated_tokens", "estimated_tokens_delta"))
                    or event["estimated_tokens_delta"] > event["estimated_tokens"]):
                self.fail("claude_local_formatter_progress_invalid")
            return  # Repeated progress metadata is neither an action nor terminal usage.
        if kind not in ("assistant", "user"):
            self.fail("claude_local_event_unsupported")
        fields = _MESSAGE if kind == "assistant" else _MESSAGE | {"tool_use_result"}
        message = event.get("message")
        if (set(event) != fields or type(message) is not dict or message.get("role") != kind
                or type(message.get("content")) is not list or len(message["content"]) != 1
                or type(message["content"][0]) is not dict):
            self.fail("claude_local_formatter_frame_invalid")
        block = message["content"][0]
        if kind == "user":
            if (self.call_id is None or self.acknowledged or set(message) != {"role", "content"}
                    or block != {"type": "tool_result", "tool_use_id": self.call_id, "content": _ACK}
                    or event["tool_use_result"] != _ACK):
                self.fail("claude_local_formatter_ack_invalid")
            self.acknowledged = True
            return
        if message.get("model") != FORMATTER_ASSISTANT_MODEL:
            self.fail("claude_local_model_mismatch")
        if (self.call_id is not None or not _ASSISTANT <= set(message) <= _ASSISTANT | {"stop_reason"}
                or message["type"] != "message" or type(message["id"]) is not str or not 1 <= len(message["id"]) <= 256
                or message["context_management"] is not None or message.get("stop_reason") is not None):
            self.fail("claude_local_formatter_frame_invalid")
        usage = message["usage"]
        if (type(usage) is not dict or set(usage) != {"input_tokens", "output_tokens"}
                or not all(_count(n) for n in usage.values())):
            self.fail("claude_local_usage_invalid")
        if (set(block) == {"type", "thinking", "signature"} and block["type"] == "thinking"
                and type(block["thinking"]) is str and type(block["signature"]) is str):
            return  # Do not retain text or treat it as a proposal.
        if (set(block) != {"type", "id", "name", "input"} or block["type"] != "tool_use"
                or block["name"] != FORMATTER or type(block["id"]) is not str
                or not re.fullmatch(r"call_[A-Za-z0-9_-]{1,128}", block["id"])):
            self.fail("claude_local_tool_observed")
        self.validate_proposal(block["input"])
        self.call_id, self.proposal = block["id"], block["input"]

    def complete(self, event):
        proposal = event.get("structured_output")
        if (not self.acknowledged or set(event) - _TERMINAL or "uuid" not in event
                or event.get("terminal_reason") != "completed" or event.get("stop_reason") != "tool_use"
                or "api_error_status" not in event or self.proposal != proposal
                or type(event.get("result")) is not str
                or type(event.get("num_turns")) is not int or event["num_turns"] != 2):
            self.fail("claude_local_formatter_result_mismatch")
        if type(event.get("modelUsage")) is not dict or set(event["modelUsage"]) != {FORMATTER_MODEL}:
            self.fail("claude_local_model_mismatch")
        model_usage = event["modelUsage"][FORMATTER_MODEL]
        if type(model_usage) is not dict or set(model_usage) != _MODEL_USAGE:
            self.fail("claude_local_usage_invalid")
        if model_usage["canonicalModel"] != FORMATTER_MODEL or model_usage["provider"] != "firstParty":
            self.fail("claude_local_model_mismatch")  # Native labels, not authenticated provenance.
        # Per-model figures are native telemetry only. Never backfill missing terminal counters or cost.
        cost = model_usage["costUSD"]
        if (not all(_count(model_usage[k]) for k in _MODEL_COUNTS)
                or type(cost) not in (int, Decimal) or cost < 0):
            self.fail("claude_local_usage_invalid")
        usage = event.get("usage")
        if type(usage) is not dict or set(usage) - _TERMINAL_USAGE or usage.get("iterations") != []:
            self.fail("claude_local_usage_invalid")
        server = usage.get("server_tool_use")
        if (type(server) is not dict or set(server) != {"web_search_requests", "web_fetch_requests"}
                or not all(type(n) is int and n == 0 for n in [*server.values(), model_usage["webSearchRequests"]])):
            self.fail("claude_local_tool_observed")
        try:
            echo = loads_wire(event["result"], max_bytes=self.max_record_bytes)
        except CodeSenseiError:
            self.fail("claude_local_formatter_result_mismatch")
        if echo != proposal:
            self.fail("claude_local_formatter_result_mismatch")

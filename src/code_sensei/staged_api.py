"""Direct, text-only model API transports for the durable staged runner.

Each request is complete and independent. This module neither writes a worktree
nor grants stage authority; the caller still validates and freezes its artifact.
"""
from __future__ import annotations

import hashlib
import http.client
import json
import os
import re
import ssl
import sys
import tempfile
from dataclasses import dataclass
from decimal import Decimal
from typing import Any, Callable

from .errors import CodeSenseiError
from .outbound_privacy import VerifiedPacket, privacy_enabled, project_packet, verify_packet
from .process import ProcessBoundaryError, minimal_environment, run_bounded
from .provider_contracts import Intent, integration_enabled, reserve, response_cap, timeout_cap
from .validation import MAX_STAGE_WIRE_BYTES, canonical_bytes, loads_stage_wire, screen_sensitive_text


@dataclass(frozen=True)
class ApiRoute:
    profile: str
    host: str
    path: str
    credential: str


API_ROUTES = {
    "cloud-ollama": ApiRoute("ollama.cloud.chat.v1", "ollama.com", "/api/chat", "OLLAMA_API_KEY"),
    "gemini": ApiRoute("gemini.generate-content.v1", "generativelanguage.googleapis.com",
                       "/v1beta/models/{model}:generateContent", "GEMINI_API_KEY"),
    "openrouter": ApiRoute("openrouter.chat.text.v1", "openrouter.ai", "/api/v1/chat/completions", "OPENROUTER_API_KEY"),
    "openai": ApiRoute("openai.responses.text.v1", "api.openai.com", "/v1/responses", "OPENAI_API_KEY"),
}
_MODEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:@+/-]{0,255}\Z")
_GEMINI_MODEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,255}\Z")
_UPSTREAM = re.compile(r"[a-z0-9][a-z0-9._-]*(?:/[a-z0-9][a-z0-9._-]*)?\Z")
# These catalog IDs select another model after receiving the request. Keep
# concrete OpenRouter-owned IDs available; the namespace itself is not a router.
_OPENROUTER_ROUTER_MODELS = frozenset({
    "openrouter/auto", "openrouter/auto-beta", "openrouter/auto-code",
    "openrouter/free", "openrouter/pareto-code", "openrouter/fusion",
    "nvidia/switchyard", "typesafe/jev-router",
})
_OPENROUTER_PROVIDER_NAMES: dict[str, frozenset[str]] = {
    "amazon-bedrock": frozenset({"amazon bedrock", "bedrock"}),
    "anthropic": frozenset({"anthropic"}),
    "azure": frozenset({"azure"}),
    "bedrock": frozenset({"amazon bedrock", "bedrock"}),
    "cerebras": frozenset({"cerebras"}),
    "chutes": frozenset({"chutes"}),
    "deepinfra": frozenset({"deepinfra"}),
    "deepseek": frozenset({"deepseek"}),
    "fireworks": frozenset({"fireworks"}),
    "google-ai-studio": frozenset({"google ai studio"}),
    "google-vertex": frozenset({"google vertex"}),
    "groq": frozenset({"groq"}),
    "meta-llama": frozenset({"meta", "meta-llama"}),
    "mistral": frozenset({"mistral", "mistral ai"}),
    "nebius": frozenset({"nebius", "nebius ai studio"}),
    "novita": frozenset({"novita", "novita ai"}),
    "openai": frozenset({"openai"}),
    "openrouter": frozenset({"openrouter"}),
    "sambanova": frozenset({"sambanova"}),
    "together": frozenset({"together", "together ai"}),
    "xai": frozenset({"xai"}),
}
_JSON_ESCAPES = {"\\": "\\", '"': '"', "/": "/", "b": "\b", "f": "\f",
                 "n": "\n", "r": "\r", "t": "\t"}
_MAX_HTTP_PACKET_BYTES = MAX_STAGE_WIRE_BYTES


class StageApiNotSent(CodeSenseiError):
    """The native API boundary proved that no provider request was sent."""

    def __init__(self, code: str, message: str, *, exit_code: int = 3) -> None:
        super().__init__(code, message, exit_code=exit_code, effect_outcome="not_sent")


def _not_sent(code: str, message: str) -> None:
    raise CodeSenseiError(code, message, exit_code=3, effect_outcome="not_sent")


def _held(message: str, *, code: str = "stage_output_incomplete") -> None:
    raise CodeSenseiError(code, message, exit_code=3, effect_outcome="unknown")


def validate_api_route(provider: str, model: str, options: dict[str, Any]) -> dict[str, str]:
    """Resolve the adapter shape only. Explain does not inspect credentials or connect."""
    adapter = API_ROUTES[provider]
    if not (_GEMINI_MODEL if provider == "gemini" else _MODEL).fullmatch(model):
        _not_sent("stage_route_unavailable", "The selected API model is not a valid exact model name.")
    binding = {"api_profile": adapter.profile}
    if provider == "openrouter":
        # OpenRouter suffixes and presets can change how the request is
        # processed (for example, :online enables web search). Neither is
        # admitted by this text-only staged contract.
        if ":" in model or "@" in model:
            _not_sent("stage_route_unavailable", "OpenRouter model modifiers and presets are not admitted.")
        model_id = model.lower()
        if (model_id in _OPENROUTER_ROUTER_MODELS
                or (model_id.count("/") == 1 and model_id.endswith("/auto"))
                or model_id.startswith("openrouter/fusion-")):
            _not_sent("stage_route_unavailable", "OpenRouter requires one concrete model, not a model router.")
        upstream = options.get("upstream")
        if type(upstream) is not str or len(upstream) > 128 or not _UPSTREAM.fullmatch(upstream):
            _not_sent("stage_route_unavailable", "OpenRouter requires one explicit upstream slug; no fallback is permitted.")
        binding["api_upstream"] = upstream
    return binding


def _credential(provider: str) -> str:
    name = API_ROUTES[provider].credential
    value = os.environ.get(name, "")
    if not value or len(value) > 4096 or any(not 33 <= ord(c) <= 126 for c in value):
        _not_sent("stage_route_unavailable", f"The selected staged API requires a valid {name} environment binding.")
    return value


def preflight_api_route(provider: str, *, check_credential: bool = True) -> None:
    """Check runtime requirements without sending a request."""
    if os.name != "posix":
        _not_sent("stage_route_unavailable", "Direct staged APIs require the owned POSIX process runtime.")
    if check_credential:
        _credential(provider)


def _request(
    provider: str, model: str, prompt: str, schema: dict[str, Any],
    *, output_limit: int | None, effort: str | None, upstream: str | None,
) -> dict[str, Any]:
    if provider == "openai":
        return {
            "model": model, "input": prompt, "store": False, "stream": False,
            "text": {"format": {"type": "json_schema", "name": "code_sensei_stage", "strict": True, "schema": schema}},
            **({"max_output_tokens": output_limit} if output_limit is not None else {}),
            **({"reasoning": {"effort": effort}} if effort is not None else {}),
        }
    if provider == "gemini":
        return {
            "contents": [{"role": "user", "parts": [{"text": prompt}]}],
            "generationConfig": {
                "responseMimeType": "application/json", "responseJsonSchema": schema, "candidateCount": 1,
                **({"maxOutputTokens": output_limit} if output_limit is not None else {}),
            },
        }
    if provider == "openrouter":
        return {
            "model": model, "messages": [{"role": "user", "content": prompt}], "stream": False,
            "provider": {"only": [upstream], "allow_fallbacks": False, "require_parameters": True},
            "response_format": {"type": "json_schema", "json_schema": {
                "name": "code_sensei_stage", "strict": True, "schema": schema,
            }},
            **({"max_tokens": output_limit} if output_limit is not None else {}),
        }
    # Ollama Cloud does not support native JSON Schema. Enforce it locally.
    assert provider == "cloud-ollama"
    prompt += "\nJSON output schema:\n" + canonical_bytes(schema).decode("utf-8") + "\n"
    return {
        "model": model, "messages": [{"role": "user", "content": prompt}], "stream": False,
        **({"options": {"num_predict": output_limit}} if output_limit is not None else {}),
    }


def _encode(value: Any) -> bytes:
    # An API wraps the aggregate stage prompt in one string, which may exceed
    # the v1 per-field limit but must still fit the bounded dispatch packet.
    return json.dumps(value, ensure_ascii=False, allow_nan=False, separators=(",", ":"), sort_keys=True).encode("utf-8")


class _CompleteHTTPResponse(http.client.HTTPResponse):
    """Ensure CPython's bounded reader only returns completely framed chunks."""

    def _get_chunk_left(self) -> int | None:
        if self.chunk_left == 0:
            if self._safe_read(2) != b"\r\n":
                raise http.client.HTTPException("Invalid HTTP data-chunk delimiter.")
            # The delimiter was consumed above, so read the next size.
            self.chunk_left = None
        return super()._get_chunk_left()

    def _read_next_chunk_size(self) -> int:
        limit = 64 * 1024
        line = self.fp.readline(limit + 1)
        if len(line) > limit or not line.endswith(b"\r\n"):
            raise http.client.HTTPException("Incomplete or oversized HTTP chunk size.")
        size = line[:-2].partition(b";")[0]
        if re.fullmatch(rb"[0-9A-Fa-f]+", size) is None:
            raise http.client.HTTPException("Invalid HTTP chunk size.")
        value = int(size, 16)
        if value > MAX_STAGE_WIRE_BYTES:
            raise http.client.HTTPException("Oversized HTTP chunk.")
        return value

    def _read_and_discard_trailer(self) -> None:
        # CPython's chunk parser calls this only after the terminating zero
        # chunk. Its default implementation treats premature EOF as success.
        remaining = 64 * 1024
        for _ in range(100):
            line = self.fp.readline(remaining + 1)
            if len(line) > remaining or not line.endswith(b"\r\n"):
                break
            if line == b"\r\n":
                return
            remaining -= len(line)
        raise http.client.HTTPException("Incomplete or oversized HTTP chunk trailer.")


def _http_worker() -> int:
    """One fixed-destination HTTP exchange, owned by the caller's process deadline."""
    try:
        packet = json.loads(sys.stdin.buffer.read(_MAX_HTTP_PACKET_BYTES + 1))
        provider = packet["provider"]
        adapter = API_ROUTES[provider]
        maximum = packet.get("max_response_bytes", MAX_STAGE_WIRE_BYTES)
        if type(maximum) is not int or not 0 < maximum <= MAX_STAGE_WIRE_BYTES:
            return 1
        connection = http.client.HTTPSConnection(adapter.host, timeout=packet["timeout_seconds"])
        connection.response_class = _CompleteHTTPResponse
        headers = {"Content-Type": "application/json", "Accept": "application/json"}
        credential = packet["credential"]
        if provider == "gemini":
            headers["x-goog-api-key"] = credential
        else:
            headers["Authorization"] = f"Bearer {credential}"
        try:
            # Distinguish a failed TLS handshake, before any authorized POST
            # can be written, from a request with an uncertain outcome.
            try:
                connection.connect()
            except ssl.SSLCertVerificationError:
                return 2
            connection.request("POST", adapter.path.format(model=packet["model"]), _encode(packet["request"]), headers)
            with connection.getresponse() as response:
                # The Python client does not follow redirects or retry this request.
                body = b""
                if response.status == 200:
                    lengths = response.headers.get_all("Content-Length", [])
                    transfers = response.headers.get_all("Transfer-Encoding", [])
                    declared_length = response.length
                    # EOF without explicit framing cannot establish that the
                    # complete response arrived, even if its prefix parses.
                    if not lengths and not transfers:
                        return 1
                    if lengths and (len(lengths) != 1 or re.fullmatch(r"[0-9]+", lengths[0].strip(" \t")) is None
                                    or declared_length is None or declared_length > maximum):
                        return 1
                    if transfers and (lengths or len(transfers) != 1 or transfers[0].strip(" \t").lower() != "chunked"
                                      or not response.chunked):
                        return 1
                    body = response.read(maximum + 1)
                    # A bounded read can return early without an IncompleteRead
                    # even when the peer declared additional bytes.
                    if (len(body) > maximum
                            or (declared_length is not None and len(body) != declared_length)):
                        return 1
                sys.stdout.buffer.write(f"{response.status}\n".encode("ascii"))
                sys.stdout.buffer.write(body)
        finally:
            connection.close()
    except (OSError, http.client.HTTPException, ValueError, KeyError, TypeError):
        # Never echo a key, response, request body, provider error or private path.
        return 1
    return 0


def _request_surface(provider: str, model: str, request: dict[str, Any]) -> dict[str, Any]:
    adapter = API_ROUTES[provider]
    return {"url": "https://" + adapter.host + adapter.path.format(model=model), "method": "POST",
            "headers": {"Content-Type": "application/json", "Accept": "application/json"}, "body": request}


def _api_launch(provider: str, model: str, request: dict, timeout: int, maximum: int) -> dict:
    return {"request": _request_surface(provider, model, request),
            "timeout_seconds": timeout, "max_response_bytes": maximum}


def _exchange(
    provider: str, model: str, request: dict[str, Any], *, credential: str, timeout_seconds: int,
    privacy_seal: VerifiedPacket | None = None, intent: Intent | None = None,
) -> bytes:
    maximum = MAX_STAGE_WIRE_BYTES if intent is None else response_cap(MAX_STAGE_WIRE_BYTES)
    worker = dict(provider=provider, model=model, request=request, credential=credential,
                  timeout_seconds=timeout_seconds)
    if intent is not None:
        worker["max_response_bytes"] = maximum
    packet = _encode(worker)
    if len(packet) > _MAX_HTTP_PACKET_BYTES:
        _not_sent("stage_input_capacity", "The staged API transport packet exceeds the owned process input limit.")
    original_stdout_digest: bytes | None = None

    def capture_output_integrity(stdout: bytes, _stderr: bytes) -> None:
        # Do not retain raw provider output or put it in an exception or
        # artifact. A redaction is not a valid transformation of stage data.
        nonlocal original_stdout_digest
        original_stdout_digest = hashlib.sha256(stdout).digest()

    launch_options = {}

    def confirm_privacy() -> None:
        if privacy_seal is not None:
            privacy_seal.confirm(_request_surface(provider, model, request))

    confirm_privacy()

    def release(_receipt):
        confirm_privacy()
        if intent is not None:
            intent.begin(
                _api_launch(provider, model, request, timeout_seconds, maximum),
                after_claim=confirm_privacy if privacy_seal is not None else None,
            )
            if privacy_seal is not None:
                # The provider resolver can close the privacy scope or revoke
                # the destination grant. Recheck once, then re-verify route
                # approval and both lifetimes without looping.
                privacy_seal.confirm(_request_surface(provider, model, request))
                intent.attempt.require_open(intent.scope)
                intent.scope.approve(intent.route)
                intent.attempt.require_open(intent.scope)
                privacy_seal.require_open()

    if privacy_seal is not None or intent is not None:
        launch_options["on_spawn"] = release

    owner_outcome = None
    try:
        with tempfile.TemporaryDirectory(prefix="cs-staged-api-") as directory:
            env = minimal_environment()
            owner_outcome = "unknown"
            try:
                outcome = run_bounded(
                    [sys.executable, "-I", "-B", "-m", "code_sensei.staged_api"], cwd=directory, stdin=packet,
                    env=env, timeout_seconds=timeout_seconds, max_stdin_bytes=_MAX_HTTP_PACKET_BYTES,
                    max_output_bytes=maximum + 4, secrets=(credential,),
                    _capture_private_output=capture_output_integrity, **launch_options,
                )
            except ProcessBoundaryError as exc:
                if exc.effect_outcome == "not_sent":
                    owner_outcome = "not_sent"
                    if intent is not None:
                        _not_sent(exc.code, "The integrated API request did not pass the owned process gate.")
                    # The process owner can prove a closed gate even for a
                    # standalone request with no optional privacy binding.
                    message = ("Outbound privacy verification refused the operation."
                               if exc.code.startswith("outbound_privacy_") else
                               "The staged API request did not pass the owned process gate.")
                    raise StageApiNotSent(exc.code, message) from None
                _held("The staged API request could not be settled.", code="stage_provider_failed")
            except OSError:
                _held("The staged API request could not be settled.", code="stage_provider_failed")
    except OSError:
        if owner_outcome is None:
            raise StageApiNotSent(
                "stage_provider_staging_failed", "The staged API workspace could not be prepared.",
            ) from None
        raise CodeSenseiError(
            "stage_provider_cleanup_failed", "The staged API workspace could not be cleaned after invoking the process owner.",
            exit_code=3, effect_outcome=owner_outcome,
        ) from None
    if (outcome.timed_out or outcome.cancelled or outcome.output_limited
            or not outcome.termination_confirmed or not outcome.group_termination_confirmed):
        _held("The staged API request did not return a bounded complete response.", code="stage_provider_failed")
    if outcome.exit_code == 2 and not outcome.stdout and not outcome.stderr:
        _not_sent("stage_api_tls_unavailable", "Provider TLS certificate verification failed before dispatch. Check the installed Python trust store.")
    if outcome.exit_code != 0:
        _held("The staged API request could not be settled.", code="stage_provider_failed")
    if original_stdout_digest != hashlib.sha256(outcome.stdout).digest():
        _held("The staged API response was not available unchanged after bounded capture.")
    status, delimiter, body = outcome.stdout.partition(b"\n")
    if not delimiter or len(status) != 3 or not status.isdigit():
        _held("The staged API exchange did not return a verified HTTP outcome.", code="stage_provider_failed")
    if status != b"200":
        _held(f"The staged API returned HTTP {status.decode('ascii')}.", code="stage_provider_failed")
    return body


def _unique_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate provider response key")
        result[key] = value
    return result


def _invalid_constant(_value: str) -> Any:
    raise ValueError("non-JSON number")


def _record(value: Any) -> dict[str, Any]:
    if type(value) is not dict:
        _held("The staged API returned an invalid response record.")
    return value


def _one(value: Any) -> dict[str, Any]:
    if type(value) is not list or len(value) != 1:
        _held("The staged API did not return one completed choice.")
    return _record(value[0])


def _json_unescape_once(value: str) -> tuple[str, bool]:
    """Decode one escape layer for screening, without changing stage data."""
    normalized: list[str] = []
    index = 0
    changed = False
    while index < len(value):
        character = value[index]
        if character == "\\" and index + 1 < len(value):
            next_char = value[index + 1]
            if (next_char == "u" and index + 5 < len(value)
                    and all(c in "0123456789abcdefABCDEF" for c in value[index + 2:index + 6])):
                normalized.append(chr(int(value[index + 2:index + 6], 16)))
                index += 6
                changed = True
                continue
            decoded = _JSON_ESCAPES.get(next_char)
            if decoded is not None:
                normalized.append(decoded)
                index += 2
                changed = True
                continue
        normalized.append(character)
        index += 1
    return "".join(normalized), changed


def _contains_credential(value: Any, credential: str) -> bool:
    pending = [value]
    while pending:
        item = pending.pop()
        if type(item) is str:
            if credential in item:
                return True
            # Test each layer before decoding again. Otherwise a literal
            # backslash in an active key can be consumed as a new escape
            # before the rest of that key has been compared.
            candidate = item
            work = 0
            work_limit = max(65536, 16 * len(item))
            while "\\" in candidate:
                work += len(candidate)
                if work > work_limit:
                    return True  # Complex nested escapes cannot be cleared safely.
                candidate, changed = _json_unescape_once(candidate)
                if not changed:
                    break
                if credential in candidate:
                    return True
        elif type(item) is dict:
            pending.extend(item.keys())
            pending.extend(item.values())
        elif type(item) is list:
            pending.extend(item)
    return False


def _openrouter_provider_matches(upstream: str, observed: Any) -> bool:
    if type(observed) is not str:
        return False
    norm = observed.strip().lower()
    if not norm:
        return False
    slug = upstream.lower()
    allowed = _OPENROUTER_PROVIDER_NAMES.get(slug)
    if allowed is not None:
        return norm in allowed
    if norm == slug:
        return True
    if "/" not in slug:
        return re.sub(r"[^a-z0-9]+", "", norm) == re.sub(r"[^a-z0-9]+", "", slug)
    return False


def _decode(
    provider: str, raw: bytes, *, model: str, credential: str, upstream: str | None = None,
) -> dict[str, Any]:
    if not raw or len(raw) > MAX_STAGE_WIRE_BYTES:
        _held("The staged API returned an empty or oversized response.")
    try:
        response = _record(json.loads(raw, object_pairs_hook=_unique_pairs, parse_float=Decimal,
                                      parse_constant=_invalid_constant))
    except (ValueError, RecursionError, ArithmeticError):
        _held("The staged API response was not valid JSON.")
    if not credential or _contains_credential(response, credential):
        _held("The staged API response cannot be retained safely.")
    if response.get("error") is not None:
        _held("The staged API reported an error.", code="stage_provider_failed")
    observed_model = response.get("model")
    raw_usage = response.get("usage")
    usage_fields = ("input_tokens", "output_tokens", "total_tokens")
    if provider == "openai":
        if response.get("object") != "response" or response.get("status") != "completed" or response.get("incomplete_details") is not None:
            _held("OpenAI Responses did not report a complete response.")
        items = response.get("output")
        if type(items) is not list or not 1 <= len(items) <= 16:
            _held("OpenAI Responses did not return one completed assistant message.")
        message = _one([item for item in items if _record(item).get("type") != "reasoning"])
        content = _one(message.get("content"))
        if (message.get("type"), message.get("role"), message.get("status"), content.get("type")) != (
            "message", "assistant", "completed", "output_text",
        ):
            _held("OpenAI Responses returned non-text or incomplete output.")
        output_text = content.get("text")
    elif provider == "gemini":
        observed_model = response.get("modelVersion")
        candidate = _one(response.get("candidates"))
        content = _record(candidate.get("content"))
        part = _one(content.get("parts"))
        # The Gemini Part wire contract can attach opaque thoughtSignature
        # metadata to final text. Each staged call starts fresh, so discard it.
        if (candidate.get("finishReason") != "STOP" or content.get("role") != "model"
                or "text" not in part or set(part) - {"text", "thoughtSignature"}
                or ("thoughtSignature" in part and type(part["thoughtSignature"]) is not str)):
            _held("Gemini did not return one complete model text response.")
        output_text = part.get("text")
        raw_usage = response.get("usageMetadata")
        usage_fields = ("promptTokenCount", "candidatesTokenCount", "totalTokenCount")
    else:
        if provider == "openrouter":
            if upstream is None or not _openrouter_provider_matches(upstream, response.get("provider")):
                _held("The observed OpenRouter upstream did not match the selected upstream.")
            choice = _one(response.get("choices"))
            stop = choice.get("finish_reason") == "stop"
            message = _record(choice.get("message"))
            usage_fields = ("prompt_tokens", "completion_tokens", "total_tokens")
        else:
            stop = response.get("done") is True and response.get("done_reason") == "stop"
            message = _record(response.get("message"))
            raw_usage = response
            usage_fields = ("prompt_eval_count", "eval_count", None)
        if not stop or message.get("role") != "assistant" or any(message.get(k) for k in ("tool_calls", "function_call", "refusal")):
            _held("The staged API did not report a completed assistant text response.")
        output_text = message.get("content")
    if type(observed_model) is not str or observed_model != model:
        _held("The observed API model did not match the selected model.")
    if type(output_text) is not str:
        _held("The completed staged API request did not contain structured text.")
    try:
        output = loads_stage_wire(output_text.encode("utf-8"))
    except (CodeSenseiError, UnicodeError, RecursionError):
        _held("The completed staged API request did not contain strict stage JSON.")
    if _contains_credential(output, credential):
        _held("The staged API response cannot be retained safely.")
    raw_usage = raw_usage if type(raw_usage) is dict else {}
    usage = {
        target: raw_usage[field]
        for target, field in zip(("input_tokens", "output_tokens", "total_tokens"), usage_fields)
        if field is not None and type(raw_usage.get(field)) is int and 0 <= raw_usage[field] <= 2**53 - 1
    }
    if provider == "gemini":
        for source, target in (("thoughtsTokenCount", "reasoning_tokens"), ("cachedContentTokenCount", "cached_input_tokens")):
            count = raw_usage.get(source)
            if type(count) is int and 0 <= count <= 2**53 - 1:
                usage[target] = count
    if integration_enabled() and provider in {"openai", "openrouter"}:
        details = (("input_tokens_details", "cached_tokens", "cached_input_tokens"),
                   ("output_tokens_details", "reasoning_tokens", "reasoning_tokens")) if provider == "openai" else (
                   ("prompt_tokens_details", "cached_tokens", "cached_input_tokens"),
                   ("completion_tokens_details", "reasoning_tokens", "reasoning_tokens"))
        for field, source, target in details:
            nested = raw_usage.get(field)
            value = nested.get(source) if type(nested) is dict else None
            if type(value) is int and 0 <= value < 2**53:
                usage[target] = value
    cost: str = "unknown"
    amount = raw_usage.get("cost") if provider == "openrouter" else None
    if type(amount) in (int, Decimal):
        value = Decimal(amount)
        if value.is_finite() and 0 <= value <= 10**6 and abs(value.as_tuple().exponent) <= 18:
            cost = format(value, "f")
    return {
        "output": output, "finish_reason": "completed", "calls": 1,
        "observed_route": {"provider": provider, "model": observed_model},
        "usage_cost": {"provider": provider, "usage": usage, "total_cost_usd": cost},
    }


def dispatch_stage_api(
    provider: str, model: str, prompt: str, schema: dict[str, Any], *, timeout_seconds: int, max_input_bytes: int,
    output_limit: int | None = None, effort: str | None = None, upstream: str | None = None,
    privacy_input: dict[str, Any] | None = None, render_input: Callable[[dict], str] | None = None,
    allow_privacy_projection: bool = True, provider_contract: dict | None = None,
    expected_wire_sha256: str | None = None,
) -> dict[str, Any]:
    validate_api_route(provider, model, {"upstream": upstream} if upstream is not None else {})
    integrated = integration_enabled()
    timeout_seconds = timeout_cap(timeout_seconds)
    credential = None if integrated else _credential(provider)
    request = _request(provider, model, prompt, schema, output_limit=output_limit, effort=effort, upstream=upstream)
    original_request = request
    native = API_ROUTES[provider]
    target = native.path.format(model=model)
    if credential is not None and (_contains_credential(request, credential) or _contains_credential(target, credential)):
        _not_sent("sanitization_rejected", "The staged API request cannot be screened safely.")
    launch_options = {}
    if privacy_enabled():
        if (privacy_input is None) != (render_input is None):
            _not_sent("outbound_privacy_unavailable", "The staged API requires a complete structured input and renderer.")
        surface = _request_surface(provider, model, request)
        destination = surface["url"]
        controls = _encode(_request(provider, model, "", schema, output_limit=output_limit, effort=effort,
                                    upstream=upstream))
        projected = project_packet(
            {"prompt": prompt} if privacy_input is None else privacy_input,
            channel="model-request", destination=destination, allow_changes=allow_privacy_projection,
        )
        verify_packet(projected, channel="model-request", destination=destination)
        projected_prompt = projected["prompt"] if render_input is None else render_input(projected)
        if controls != _encode(_request(provider, model, "", schema, output_limit=output_limit, effort=effort,
                                        upstream=upstream)):
            _not_sent("outbound_privacy_changed", "The staged API control fields changed during screening.")
        try:
            screen_sensitive_text(projected_prompt)
        except CodeSenseiError as exc:
            raise StageApiNotSent(exc.code, exc.message, exit_code=exc.exit_code) from None
        request = _request(provider, model, projected_prompt, schema, output_limit=output_limit,
                           effort=effort, upstream=upstream)
        if credential is not None and _contains_credential(request, credential):
            _not_sent("sanitization_rejected", "The staged API request cannot be screened safely.")
    wire = _encode(request)
    # Detach caller-owned mutable structures (such as schema) before any
    # callback in privacy verification or provider reservation can mutate them.
    request = json.loads(wire.decode("utf-8"))
    if expected_wire_sha256 is not None and hashlib.sha256(wire).hexdigest() != expected_wire_sha256:
        _not_sent("context_projection_mismatch", "The final API wire differs from the admitted context packet.")
    if len(wire) > max_input_bytes:
        _not_sent("stage_input_capacity", "The complete staged API request exceeds max_input_bytes. No request was sent.")
    if privacy_enabled():
        surface = _request_surface(provider, model, request)
        if surface["url"] != destination:
            _not_sent("outbound_privacy_changed", "The staged API destination changed during screening.")
        launch_options["privacy_seal"] = verify_packet(surface, channel="model-request", destination=destination)
    intent = None
    if integrated:
        expected = {"provider": provider, "model": model, "mode": "api", "origin": "https://" + native.host,
                    "target": target, "endpoint_profile": native.profile,
                    "options": {"reasoning_effort": effort, "upstream": upstream, "max_output_tokens": output_limit}}
        if provider_contract is None or any(provider_contract.get(key) != value for key, value in expected.items()):
            _not_sent("provider_contract_route_changed", "The integrated API request differs from its approved route.")
        maximum = response_cap(MAX_STAGE_WIRE_BYTES)
        # Credential lookup is deferred. Account for the largest permitted
        # credential and its JSON escaping in the complete supervisor packet.
        worst_case = dict(provider=provider, model=model, request=request, credential='"' * 4096,
                          timeout_seconds=timeout_seconds, max_response_bytes=maximum)
        if len(_encode(worst_case)) > _MAX_HTTP_PACKET_BYTES:
            _not_sent("stage_input_capacity", "The integrated staged API packet exceeds the owned process input limit.")
        intent = reserve(_api_launch(provider, model, request, timeout_seconds, maximum), descriptor=provider_contract,
                         input_bytes=len(_encode(request)), timeout_seconds=timeout_seconds, response_bytes=maximum)
        launch_options["intent"] = intent

    try:
        if credential is None:
            credential = _credential(provider)
            if any(_contains_credential(value, credential) for value in (original_request, request, target)):
                _not_sent("sanitization_rejected", "The staged API request cannot be screened safely.")
        response = _exchange(provider, model, request, credential=credential,
                             timeout_seconds=timeout_seconds, **launch_options)
        result = _decode(provider, response, model=model, credential=credential, upstream=upstream)
    except CodeSenseiError as exc:
        if intent is not None:
            intent.finish("not_sent" if exc.effect_outcome == "not_sent" else "unknown")
        raise

    response_seal = None
    if privacy_enabled():
        try:
            project_packet(result, channel="model-response", destination=destination,
                           allow_changes=False, outcome="unknown")
            response_seal = verify_packet(result, channel="model-response", destination=destination, outcome="unknown")
        except CodeSenseiError as exc:
            if intent is not None:
                # The decoded response confirms delivery. Withhold the result
                # and any usage reported inside it that did not pass screening.
                intent.finish("acknowledged")
                raise CodeSenseiError(
                    exc.code, exc.message, exit_code=exc.exit_code, effect_outcome="known",
                ) from None
            raise
    if intent is not None:
        intent.finish("acknowledged", result["usage_cost"])
        if response_seal is not None:
            try:
                response_seal.confirm(result)
            except CodeSenseiError as exc:
                # Withholding the response does not undo the acknowledged delivery.
                raise CodeSenseiError(exc.code, exc.message, exit_code=exc.exit_code, effect_outcome="known") from None
    return result


if __name__ == "__main__":
    raise SystemExit(_http_worker())

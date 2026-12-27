"""Passive OpenAI Responses proposal codec with a fixture transport seam.

There is intentionally no HTTP client, endpoint override, credential discovery, provider
registration, durable dispatch owner, or CLI entry point in this module.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, replace
import functools
import hashlib
from importlib import resources
import json
import re
from typing import Callable

from ..errors import CodeSenseiError
from ..llm_routing import SelectedRoute
from ..local_provider_artifacts import ProposedArtifact, validate_response
from ..local_provider_tasks import render_prompt, validate_plan
from ..validation import MAX_DOCUMENT_BYTES, canonical_bytes, digest, loads, screen_sensitive

PROVIDER = "openai"
BACKEND = "openai-responses"
PROFILE_ID = "openai.responses.text.v1"
ENDPOINT = "https://api.openai.com/v1/responses"
_CATALOG_SCHEMA = "sensei.provider-capability-catalog/1"
_PORTABLE_EFFORTS = frozenset({"off", "low", "medium", "high"})
_MODEL = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.:-]{0,255}\Z")
_EFFORTS = frozenset({"none", "minimal", "low", "medium", "high", "xhigh", "max"})
_UNSPECIFIED = "unspecified"  # Explicit plan stamp for omission; not a native effort.
_METADATA_DECIMAL = object()


def _refuse(code: str, message: str, *, exchanged: bool = False) -> None:
    raise CodeSenseiError(code, message, exit_code=3, effect_outcome="uncertain" if exchanged else "not_sent") from None


@functools.lru_cache(maxsize=1)
def _catalog() -> tuple[str, dict[str, tuple[frozenset[str], dict[str, str]]]]:
    """Read bundled, non-selecting capability data for this exact protocol."""
    try:
        data = resources.files("code_sensei.resources").joinpath("llm", "capabilities.json").read_bytes()
        value = loads(data, max_bytes=65536)
        profile = value["profiles"][PROFILE_ID]
        if (value["schema"] != _CATALOG_SCHEMA or value["status"] != "documented-contract-not-live-qualified"
                or profile["provider_identity"] != PROVIDER
                or profile["api"] != "responses" or profile["scope"] != "structured text; no tools"
                or profile["endpoint"] != ENDPOINT
                or profile["effort_field"] != "reasoning.effort"
                or profile["output_budget_field"] != "max_output_tokens"):
            raise ValueError("inconsistent Responses catalog profile")
        models = {}
        for row in value["models"]:
            if row["profile"] != PROFILE_ID:
                continue
            model, native, portable = row["model"], row["native_efforts"], row["portable_to_native"]
            if (not _MODEL.fullmatch(model) or model in models
                    or type(native) is not list or any(level not in _EFFORTS for level in native)
                    or len(set(native)) != len(native) or type(portable) is not dict
                    or not portable.keys() <= _PORTABLE_EFFORTS
                    or any(level not in native for level in portable.values())):
                raise ValueError("inconsistent Responses catalog model capability")
            models[model] = (frozenset(native), dict(portable))
        if not models:
            raise ValueError("empty Responses catalog")
    except (OSError, CodeSenseiError, TypeError, ValueError, KeyError):
        _refuse("openai_proposal_catalog_invalid", "The bundled Responses capability catalog is unavailable or invalid.")
    return hashlib.sha256(data).hexdigest(), models


@dataclass(frozen=True, slots=True)
class ResponsesProfile:
    """Explicit per-model fixture capability and finite exchange ceilings."""

    model: str
    accepted_reported_models: tuple[str, ...]
    reasoning_efforts: tuple[str, ...]
    max_output_tokens: int
    max_request_bytes: int
    max_response_bytes: int
    max_proposal_bytes: int
    max_patch_bytes: int

    def __post_init__(self) -> None:
        names = self.accepted_reported_models
        efforts = self.reasoning_efforts
        if (type(self.model) is not str or not _MODEL.fullmatch(self.model)
                or type(names) is not tuple or not 1 <= len(names) <= 16
                or any(type(name) is not str or not _MODEL.fullmatch(name) for name in names)
                or len(set(names)) != len(names)
                or type(efforts) is not tuple or any(type(level) is not str or level not in _EFFORTS for level in efforts)
                or len(set(efforts)) != len(efforts)
                or any(type(value) is not int or not low <= value <= high for value, low, high in (
                    (self.max_output_tokens, 16, 2**31 - 1),
                    (self.max_request_bytes, 1, MAX_DOCUMENT_BYTES),
                    (self.max_response_bytes, 1, MAX_DOCUMENT_BYTES),
                    (self.max_proposal_bytes, 1, self.max_response_bytes),
                    (self.max_patch_bytes, 1, 4 * MAX_DOCUMENT_BYTES),
                ))):
            _refuse("openai_proposal_profile_invalid", "An exact Responses fixture profile with finite limits is required.")


@dataclass(frozen=True, slots=True)
class FixtureResponse:
    """Raw response bytes from an injected in-process fixture, not an HTTP owner."""

    status_code: int
    body: bytes


@dataclass(frozen=True, slots=True)
class FixtureProposal:
    artifact: ProposedArtifact
    receipt_json: bytes

    @property
    def receipt(self) -> dict:
        return loads(self.receipt_json)


def _prepare(plan: dict, selected: SelectedRoute, profile: ResponsesProfile) -> tuple[bytes, dict]:
    validate_plan(plan)
    if type(profile) is not ResponsesProfile or type(selected) is not SelectedRoute:
        _refuse("openai_proposal_route_invalid", "Select a resolved Code route and explicit Responses fixture profile.")
    if (selected.provider != PROVIDER or plan["provider"] != PROVIDER or plan["backend"] != BACKEND
            or selected.model != profile.model or plan["model"] != profile.model):
        _refuse("openai_proposal_route_invalid", "Plan, route and fixture profile must name the same first-party model.")
    if plan["artifact_format"] != "unified-diff/1" or plan["context_policy"] != "exclude":
        _refuse("openai_proposal_scope_unsupported", "This fixture requires a unified-diff proposal without native account context.")

    options = selected.provider_options or {}
    if type(options) is not dict or not set(options) <= {"reasoning_effort", "max_output_tokens"}:
        _refuse("openai_proposal_option_unsupported", "The Responses fixture received an unsupported provider option.")
    reasoning_options = {k: options[k] for k in ("reasoning_effort",) if k in options}
    requested_effort = replace(selected, provider_options=reasoning_options).explicit_native_effort()
    catalog_sha, capabilities = _catalog()
    supported, portable = capabilities.get(profile.model, (frozenset(), {}))
    if selected.reasoning in _PORTABLE_EFFORTS and portable.get(selected.reasoning) != requested_effort:
        _refuse("openai_proposal_reasoning_unsupported", "The selected Responses model does not support this portable reasoning intent.")
    bound_effort = plan["reasoning_effort"]
    if requested_effort is None and bound_effort == _UNSPECIFIED:
        effort = None
    elif (bound_effort in supported and bound_effort in profile.reasoning_efforts
          and requested_effort in (None, bound_effort)):
        effort = bound_effort
    else:
        _refuse("openai_proposal_reasoning_unsupported", "The reasoning intent is not bound and supported by this exact model.")
    max_output = options.get("max_output_tokens", profile.max_output_tokens)
    if type(max_output) is not int or not 16 <= max_output <= profile.max_output_tokens:
        _refuse("openai_proposal_option_unsupported", "Responses output tokens must remain within the explicit profile limit.")

    request = {
        "model": profile.model,
        "input": render_prompt(plan).decode("utf-8"),
        "store": False,
        "stream": False,
        "max_output_tokens": max_output,
        "text": {"format": {"type": "json_schema", "name": "code_proposal", "strict": True, "schema": {
            "type": "object", "additionalProperties": False, "required": ["bundle_digest", "patch"],
            "properties": {"bundle_digest": {"type": "string", "enum": [plan["digest"]]}, "patch": {"type": "string"}},
        }}},
    }
    if effort is not None:
        request["reasoning"] = {"effort": effort}
    screen_sensitive(request)
    payload = canonical_bytes(request)
    if len(payload) > profile.max_request_bytes:
        _refuse("openai_proposal_request_limit", "The rendered proposal request exceeds its explicit byte limit.")
    route = {"provider": PROVIDER, "backend": BACKEND, "model": profile.model,
             "capability_profile": PROFILE_ID, "capability_catalog_schema": _CATALOG_SCHEMA,
             "capability_catalog_sha256": catalog_sha,
             "reasoning": selected.reasoning, "reasoning_effort": effort,
             "reasoning_source": selected.reasoning_source or ("plan" if effort else None),
             "provider_options_source": selected.provider_options_source, "max_output_tokens": max_output}
    return payload, route


def _envelope(data: bytes, max_bytes: int) -> dict:
    if type(data) is not bytes or not 1 <= len(data) <= max_bytes:
        _refuse("openai_proposal_response_limit", "The Responses fixture body exceeds its explicit byte limit.", exchanged=True)

    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError("duplicate key")
            result[key] = value
        return result

    def non_json(_):
        raise ValueError("non-JSON numeric constant")

    try:
        # Responses may echo float sampling metadata. Do not round it, apply
        # it, or copy it to the local authority JSON; only exact integers are
        # read from the explicit usage fields below.
        value = json.loads(data.decode("utf-8"), object_pairs_hook=pairs,
                           parse_float=lambda _: _METADATA_DECIMAL, parse_constant=non_json)
    except (ValueError, RecursionError):
        _refuse("openai_proposal_wire_invalid", "The Responses fixture envelope is not valid JSON.", exchanged=True)
    if type(value) is not dict or value.get("object") != "response":
        _refuse("openai_proposal_wire_invalid", "Expected one Responses fixture envelope.", exchanged=True)
    return value


def _proposal_text(response: dict) -> str:
    output = response.get("output")
    if type(output) is not list or not 1 <= len(output) <= 16:
        _refuse("openai_proposal_wire_invalid", "Expected bounded Responses output items.", exchanged=True)
    texts = []
    for item in output:
        if type(item) is not dict:
            _refuse("openai_proposal_wire_invalid", "Unexpected Responses output item.", exchanged=True)
        if item.get("type") == "reasoning":
            continue  # Never retain reasoning summaries, contents, or identifiers.
        contents = item.get("content")
        if (item.get("type") != "message" or item.get("role") != "assistant"
                or item.get("status") != "completed" or type(contents) is not list or not 1 <= len(contents) <= 4):
            _refuse("openai_proposal_wire_invalid", "Expected a completed assistant proposal message, not a tool call.", exchanged=True)
        for content in contents:
            if type(content) is dict and content.get("type") == "refusal":
                _refuse("openai_proposal_refused", "The Responses fixture refused the proposal.", exchanged=True)
            if type(content) is not dict or content.get("type") != "output_text" or type(content.get("text")) is not str:
                _refuse("openai_proposal_wire_invalid", "Expected one structured proposal text item.", exchanged=True)
            texts.append(content["text"])
    if len(texts) != 1:
        _refuse("openai_proposal_wire_invalid", "Exactly one structured proposal text item is required.", exchanged=True)
    return texts[0]


def _usage(response: dict, max_output: int) -> dict | None:
    raw = response.get("usage")
    if raw is None:
        return None
    if type(raw) is not dict:
        _refuse("openai_proposal_usage_invalid", "Invalid Responses usage observation.", exchanged=True)
    keys = ("input_tokens", "output_tokens", "total_tokens")
    usage = {k: raw.get(k) for k in keys}
    if (any(type(usage[k]) is not int or not 0 <= usage[k] <= 2**53 - 1 for k in keys)
            or usage["total_tokens"] != usage["input_tokens"] + usage["output_tokens"]
            or usage["output_tokens"] > max_output):
        _refuse("openai_proposal_usage_invalid", "Responses token counts disagree with the bounded observation.", exchanged=True)
    details = raw.get("output_tokens_details")
    if details is not None:
        reasoning = details.get("reasoning_tokens") if type(details) is dict else None
        if type(reasoning) is not int or not 0 <= reasoning <= usage["output_tokens"]:
            _refuse("openai_proposal_usage_invalid", "Invalid Responses reasoning token observation.", exchanged=True)
        usage["reasoning_tokens"] = reasoning
    return usage


def _profile_digest(profile: ResponsesProfile, request_route: dict) -> str:
    return digest(asdict(profile) | {
        "format": "openai-responses-fixture-profile/1", "provider": PROVIDER, "backend": BACKEND,
        "capability_profile": PROFILE_ID, "capability_catalog_sha256": request_route["capability_catalog_sha256"],
        "accepted_reported_models": sorted(profile.accepted_reported_models),
        "reasoning_efforts": sorted(profile.reasoning_efforts),
    })


def _decode(protected_plan: dict, profile: ResponsesProfile, request_route: dict,
            reply: FixtureResponse) -> tuple[ProposedArtifact, str, dict | None]:
    """Validate one bounded reply independently of dispatch authority or storage."""
    if type(reply) is not FixtureResponse or type(reply.status_code) is not int or reply.status_code != 200:
        _refuse("openai_proposal_transport_status", "The Responses fixture did not return a successful exchange.", exchanged=True)
    response = _envelope(reply.body, profile.max_response_bytes)
    if response.get("status") == "incomplete":
        _refuse("openai_proposal_incomplete", "The Responses proposal is incomplete.", exchanged=True)
    if (response.get("status") != "completed" or response.get("error") is not None
            or response.get("incomplete_details") is not None):
        _refuse("openai_proposal_response_failed", "The Responses fixture did not complete normally.", exchanged=True)
    model = response.get("model")
    if type(model) is not str or model not in profile.accepted_reported_models:
        _refuse("openai_proposal_model_mismatch", "The reported Responses model is not bound to the selected profile.", exchanged=True)

    text = _proposal_text(response)
    try:
        proposal = loads(text, max_bytes=profile.max_proposal_bytes)
        screen_sensitive(proposal)
        artifact = validate_response(protected_plan, proposal, max_proposal_bytes=profile.max_proposal_bytes,
                                     max_patch_bytes=profile.max_patch_bytes)
    except CodeSenseiError:
        _refuse("openai_proposal_artifact_invalid", "The structured proposal failed its exact Code plan validation.", exchanged=True)
    return artifact, model, _usage(response, request_route["max_output_tokens"])


def run_fixture(plan: dict, *, selected: SelectedRoute, profile: ResponsesProfile,
                transport: Callable[[bytes], FixtureResponse]) -> FixtureProposal:
    """Run one passive fixture exchange and return frozen manual proposal bytes.

    The callable must be supplied by a test/helper as an in-process fixture.
    This seam does not own real dispatch, prove source truth, or stage evidence
    as a native configured-provider run.
    """
    if not callable(transport):
        _refuse("openai_proposal_transport_required", "Supply an explicit in-process Responses fixture.")
    protected_plan = loads(canonical_bytes(plan))
    payload, request_route = _prepare(protected_plan, selected, profile)
    profile_digest = _profile_digest(profile, request_route)
    try:
        reply = transport(payload)
    except TimeoutError:
        _refuse("openai_proposal_transport_timeout", "The Responses fixture did not complete.", exchanged=True)
    except Exception:
        _refuse("openai_proposal_transport_error", "The Responses fixture transport failed.", exchanged=True)
    artifact, model, usage = _decode(protected_plan, profile, request_route, reply)
    observed = {"provider": PROVIDER, "backend": BACKEND, "model": model,
                "effective_reasoning_effort": None}
    receipt = {"format": "openai-proposal-fixture-receipt/1", "evidence_mode": "fixture-only",
               "profile_digest": profile_digest, "plan_digest": protected_plan["digest"],
               "request_sha256": hashlib.sha256(payload).hexdigest(),
               "response_envelope_sha256": hashlib.sha256(reply.body).hexdigest(),
               "proposal_digest": artifact.to_dict()["digest"], "requested_route": request_route,
               "observed_route": observed, "reported_usage": usage,
               "controller_fixture_exchanges": 1, "production_dispatch_allowed": False,
               "execution_allowed": False, "acceptance_allowed": False, "automatic_retry_allowed": False}
    return FixtureProposal(artifact, canonical_bytes({**receipt, "digest": digest(receipt)}))

"""Resolve explicit Code model routes before native capability/admission checks.

Route inputs are data, not adapter configuration, permission, activation, or
credentials. Resolve once at admission; runners retain the result, not the
environment or repository file.
"""
from __future__ import annotations

import os
import re
import stat
from collections.abc import Mapping
from dataclasses import dataclass, field, replace
from functools import cache
from importlib import resources
from pathlib import Path
from typing import Any

import yaml

from .errors import CodeSenseiError
from .validation import loads

STAGED_ROLE_IDS = {
    "ImplementationPlanner": "implementation-planner",
    "Coder": "coder",
    "SelfReviewer": "self-reviewer",
}
PROPOSAL_ROLE = "proposal"
AUTOFIX_ROLE = "autofix-proposal"
STATIC_ROLE_IDS = (*STAGED_ROLE_IDS.values(), PROPOSAL_ROLE, AUTOFIX_ROLE)
_MAX_ROUTE_BYTES = 64 * 1024
_TOOL_IDS = {"code", "manager", "qa", "review"}
_FIELDS = ("provider", "model", "reasoning")
OPERATION_FIELDS = ("timeout_seconds", "max_input_bytes", "max_source_bytes",
                    "max_output_tokens", "max_calls", "max_retries")
_ROUTE_KEYS = {*_FIELDS, *OPERATION_FIELDS, "provider_options"}
_ENV_FIELDS = tuple(key.upper() for key in (*_FIELDS, *OPERATION_FIELDS))
_LEVELS = frozenset({"off", "low", "medium", "high", "none", "minimal", "xhigh", "max", "ultra"})
_LABEL = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:/-]{0,255}$")
# Native adapter model names may include a revision or build suffix.
_MODEL_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:/@+-]{0,255}$")
_STAGE_ID = re.compile(r"^[a-z][a-z0-9_-]{0,79}$")


def is_model_id(value: object) -> bool:
    """Check the shared model ID syntax without selecting a model."""
    return type(value) is str and _MODEL_ID.fullmatch(value) is not None


def _invalid(message: str, *, code: str = "llm_route_invalid") -> None:
    raise CodeSenseiError(code, message, exit_code=2, effect_outcome="not_sent")


def _object(value: Any, label: str, keys: set[str] | None = None) -> dict[str, Any]:
    if type(value) is not dict or any(type(k) is not str for k in value) or (
        keys is not None and not set(value) <= keys
    ):
        _invalid(f"{label} must be an object with documented keys.")
    return value


def route_fields(value: dict[str, Any], label: str) -> dict[str, Any]:
    out = {}
    for name in OPERATION_FIELDS:
        if name not in value:
            continue
        number = value[name]
        minimum = 0 if name in ("max_calls", "max_retries") else 1
        if type(number) is not int or not minimum <= number <= 2**53 - 1:
            _invalid(f"{label}.{name} must be an integer in its documented range.")
        out[name] = number
    for field in _FIELDS:
        if field not in value:
            continue
        field_value = value[field]
        valid = (is_model_id(field_value) if field == "model"
                 else type(field_value) is str and _LABEL.fullmatch(field_value) is not None)
        if not valid:
            _invalid(f"{label}.{field} must be an explicit nonempty route identifier.")
        if field == "reasoning" and field_value not in _LEVELS:
            _invalid(f"{label}.reasoning must be a documented portable or provider-native level.")
        out[field] = field_value
    if "provider_options" in value:
        options = _object(value["provider_options"], "provider_options")
        if len(options) > 16:
            _invalid("Too many provider option blocks.")
        clean = {}
        for provider, block in options.items():
            entries = _object(block, "provider option block")
            if (not _LABEL.fullmatch(provider) or len(entries) > 16
                    or any(not _LABEL.fullmatch(k) or type(v) not in (str, int, bool)
                           or type(v) is str and not _LABEL.fullmatch(v) for k, v in entries.items())):
                _invalid("Provider options must be bounded named scalars.")
            clean[provider] = dict(entries)
        out["provider_options"] = clean
    return out


def _stage_map(value: Any, label: str, *, with_options: bool = False) -> dict[str, dict[str, Any]]:
    entries = _object(value, label)
    if len(entries) > 128:
        _invalid(f"{label} exceeds the configured stage-map limit.")
    routes = {}
    for stage, route in entries.items():
        if not _STAGE_ID.fullmatch(stage):
            _invalid(f"{label} contains an invalid stage identifier.")
        keys = _ROUTE_KEYS if with_options else {*_FIELDS, *OPERATION_FIELDS}
        routes[stage] = route_fields(_object(route, "stage route", keys), "stage route")
    return routes


class _RoutingLoader(yaml.SafeLoader):
    def construct_mapping(self, node, deep=False):
        mapping = super().construct_mapping(node, deep)
        if len(mapping) != len(node.value):
            raise yaml.YAMLError("Duplicate mapping key.")
        return mapping


# YAML's legacy boolean spellings include "off", which is an explicit routing
# intent here. Keep normal true/false YAML booleans but parse off as a string.
_RoutingLoader.yaml_implicit_resolvers = {
    first: [(tag, pattern) for tag, pattern in entries if tag != "tag:yaml.org,2002:bool"]
    for first, entries in yaml.SafeLoader.yaml_implicit_resolvers.items()
}
_RoutingLoader.add_implicit_resolver(
    "tag:yaml.org,2002:bool", re.compile(r"^(?:true|false)$", re.IGNORECASE), list("tTfF"),
)


def _read_shared(repository: str | Path | None) -> dict[str, Any]:
    if repository is None:
        return {}
    with_file = Path(repository) / ".sensei.yml"
    try:
        if not stat.S_ISREG(with_file.lstat().st_mode):
            _invalid(".sensei.yml must be a regular file at the selected repository root.")
        fd = os.open(with_file, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
        with os.fdopen(fd, "rb") as stream:
            if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                _invalid(".sensei.yml is not a regular repository configuration.")
            raw = stream.read(_MAX_ROUTE_BYTES + 1)
    except FileNotFoundError:
        return {}
    except OSError:
        _invalid("The selected repository's .sensei.yml could not be read.")
    if len(raw) > _MAX_ROUTE_BYTES:
        _invalid(".sensei.yml exceeds the routing configuration size limit.")
    try:
        document = yaml.load(raw, Loader=_RoutingLoader)
    except (yaml.YAMLError, UnicodeError, RecursionError):
        _invalid(".sensei.yml is not a valid routing configuration.")
    doc = _object(document, ".sensei.yml", {"schema", "llm"})
    if type(doc.get("schema")) is not int or doc["schema"] != 1:
        _invalid(".sensei.yml requires schema: 1.")
    llm = _object(doc.get("llm", {}), "llm", {"default", "tools"})
    tools = _object(llm.get("tools", {}), "llm.tools", _TOOL_IDS)
    code = _object(tools.get("code", {}), "llm.tools.code", {"default", "stages"})
    return {
        "global": route_fields(_object(llm.get("default", {}), "llm.default", _ROUTE_KEYS), "llm.default"),
        "tool": route_fields(_object(code.get("default", {}), "llm.tools.code.default", _ROUTE_KEYS), "llm.tools.code.default"),
        "stages": _stage_map(code.get("stages", {}), "llm.tools.code.stages", with_options=True),
    }


def _normalize_stage(stage: str) -> str:
    return re.sub(r"[^a-zA-Z0-9]", "_", stage).upper()


@dataclass(frozen=True)
class SelectedRoute:
    provider: str
    model: str
    provider_source: str
    model_source: str
    reasoning: str | None = None
    reasoning_source: str | None = None
    provider_options: dict[str, Any] | None = None
    provider_options_source: str | None = None
    operational: dict[str, tuple[int, str]] = field(default_factory=dict)

    def with_options(self, source: str, route: dict[str, Any]) -> SelectedRoute:
        """Fill unbound intent from a compatible layer, preserving pair provenance."""
        if route.get("provider", self.provider) != self.provider or route.get("model", self.model) != self.model:
            return self
        result = self
        defaults = {name: (route[name], source) for name in OPERATION_FIELDS if name in route}
        if defaults:
            result = replace(result, operational=defaults | self.operational)
        if self.reasoning is None and "reasoning" in route:
            result = replace(result, reasoning=route["reasoning"], reasoning_source=source)
        if self.provider_options is None and self.provider in route.get("provider_options", {}):
            result = replace(result, provider_options=route["provider_options"][self.provider],
                             provider_options_source=source)
        return result

    def explicit_native_effort(self) -> str | None:
        """Translate only declared aliases; never silently downgrade intent."""
        options = self.provider_options or {}
        if not set(options) <= {"reasoning_effort"}:
            _invalid("The selected Code adapter does not support a configured provider option.",
                     code="llm_route_incompatible")
        native = options.get("reasoning_effort")
        if native is not None and (type(native) is not str or native not in _LEVELS - {"off"}):
            _invalid("The selected native reasoning effort is unsupported.", code="llm_route_incompatible")
        intended = "none" if self.reasoning == "off" else self.reasoning
        if intended is not None and native is not None and intended != native:
            _invalid("Portable reasoning conflicts with the selected native effort.", code="llm_route_incompatible")
        return intended if intended is not None else native

    def assert_profile_effort(self, effort: str | None) -> None:
        target = self.explicit_native_effort()
        if target is not None and target != effort:
            _invalid("The selected reasoning intent requires an exact configured native effort.",
                     code="llm_route_incompatible")

    @property
    def source(self) -> str:
        if self.provider_source == self.model_source:
            return self.provider_source
        return f"provider:{self.provider_source};model:{self.model_source}"


@dataclass(frozen=True)
class CodeRouteOverrides:
    shared: dict[str, Any]
    environment: dict[str, str]
    stage_environment: dict[str, dict[str, Any]]
    invocation: dict[str, int] = field(default_factory=dict)

    @classmethod
    def load(
        cls,
        repository: str | Path | None = None,
        *,
        environ: Mapping[str, str] | None = None,
        stages: tuple[str, ...] | None = None,
    ) -> CodeRouteOverrides:
        # Snapshot only documented non-secret knobs. On Windows os.environ
        # presents canonical uppercase names; don't forward any of this map.
        supplied = os.environ if environ is None else environ
        relevant = {f"SENSEI_{name}" for name in _ENV_FIELDS} | {"SENSEI_STAGE_ROUTES"}
        environment = {
            key: value.strip()
            for key, value in supplied.items()
            if (key in relevant or (
                key.startswith("SENSEI_CODE_") and key.endswith(tuple("_" + field for field in _ENV_FIELDS))
            )) and value.strip()
        }
        shared = _read_shared(repository)
        structured = environment.pop("SENSEI_STAGE_ROUTES", None)
        if structured is None:
            stage_environment = {}
        else:
            try:
                stage_document = loads(structured, max_bytes=_MAX_ROUTE_BYTES)
            except (CodeSenseiError, RecursionError):
                _invalid("SENSEI_STAGE_ROUTES must be a documented non-secret tool/stage JSON map.")
            stage_tools = _object(stage_document, "SENSEI_STAGE_ROUTES", _TOOL_IDS)
            stage_environment = _stage_map(stage_tools.get("code", {}), "SENSEI_STAGE_ROUTES.code")

        # Calls can coexist in one environment. An independently invoked
        # proposal doesn't know the later staged workflow's advisory inventory;
        # the full staged resolver supplies that inventory and checks it.
        registered = set(STATIC_ROLE_IDS) | set(stages or ())
        by_env: dict[str, str] = {}
        for stage in registered:
            stage_key = _normalize_stage(stage)
            if stage_key in by_env and by_env[stage_key] != stage:
                _invalid("Two registered Code stages normalize to the same override name.")
            by_env[stage_key] = stage
        closed_inventory = stages is not None
        for stage in shared.get("stages", {}).keys() | stage_environment.keys():
            if stage not in registered and (closed_inventory or not stage.startswith("advisory-")):
                _invalid("Configuration names an unregistered Code stage.")
        for key in environment:
            if key.startswith("SENSEI_CODE_") and key not in {f"SENSEI_CODE_{field}" for field in _ENV_FIELDS}:
                suffix = next(key[len("SENSEI_CODE_"):-len(name)-1] for name in _ENV_FIELDS
                              if key.endswith("_" + name))
                if suffix not in by_env and (closed_inventory or not suffix.startswith("ADVISORY_")):
                    _invalid("Environment names an unregistered Code stage.")
        return cls(shared, environment, stage_environment)

    def with_limits(self, values: dict[str, int] | None) -> CodeRouteOverrides:
        if values is None:
            return self
        supplied = _object(values, "invocation", set(OPERATION_FIELDS))
        return replace(self, invocation=route_fields(supplied, "invocation"))

    def _env(self, prefix: str) -> dict[str, Any]:
        values: dict[str, Any] = {}
        for name in (*_FIELDS, *OPERATION_FIELDS):
            key = f"{prefix}_{name.upper()}"
            if key not in self.environment:
                continue
            text = self.environment[key]
            if name in OPERATION_FIELDS:
                if not re.fullmatch(r"[0-9]{1,19}", text):
                    _invalid(f"{key} must be a decimal integer.")
                values[name] = int(text)
            else:
                values[name] = text
        return route_fields(values, prefix)

    def _layers(
        self,
        stage: str,
        *,
        native: dict[str, Any] | None,
        native_default: dict[str, Any] | None,
        explicit: dict[str, Any] | None,
    ) -> tuple[tuple[str, dict[str, Any]], ...]:
        env_stage = self._env(f"SENSEI_CODE_{_normalize_stage(stage)}")
        structured = self.stage_environment.get(stage, {})
        if any(field in structured and structured[field] != value for field, value in env_stage.items()):
            _invalid("Conflicting named and structured Code stage overrides.")
        return (
            ("invocation", self.invocation | route_fields(explicit or {}, "invocation")),
            ("env.stage", structured | env_stage),
            ("env.tool", self._env("SENSEI_CODE")),
            ("env.global", self._env("SENSEI")),
            ("shared.stage", self.shared.get("stages", {}).get(stage, {})),
            ("shared.tool", self.shared.get("tool", {})),
            ("shared.global", self.shared.get("global", {})),
            ("native.stage", route_fields(native or {}, "native stage route")),
            ("native.tool", route_fields(native_default or {}, "native route")),
        )

    def select_provider(self, stage: str, *, explicit: dict[str, Any] | None = None) -> str:
        """Select a provider before looking up its independently configured native profile."""
        for _, route in self._layers(stage, native=None, native_default=None, explicit=explicit):
            if "provider" in route:
                return route["provider"]
        _invalid("Configure an explicit Code LLM provider for this stage.", code="llm_route_unconfigured")
        raise AssertionError("unreachable")

    def resolve(
        self,
        stage: str,
        *,
        native: dict[str, Any] | None = None,
        native_default: dict[str, Any] | None = None,
        explicit: dict[str, Any] | None = None,
    ) -> SelectedRoute:
        layers = self._layers(stage, native=native, native_default=native_default, explicit=explicit)
        provider_index = next((index for index, (_, route) in enumerate(layers) if "provider" in route), None)
        model_index = next((index for index, (_, route) in enumerate(layers) if "model" in route), None)
        if provider_index is None or model_index is None:
            _invalid("Configure an explicit provider and model for this Code LLM stage.", code="llm_route_unconfigured")
        assert provider_index is not None and model_index is not None
        provider_source, provider_route = layers[provider_index]
        model_source, model_route = layers[model_index]
        provider, model = provider_route["provider"], model_route["model"]
        if model_index > provider_index:
            # A higher provider choice can inherit a model only from an
            # explicitly associated config for that same provider.
            compatible_provider = next((route["provider"] for _, route in layers[model_index:]
                                        if "provider" in route), None)
            if compatible_provider != provider:
                _invalid("A changed provider requires an explicitly compatible model.", code="llm_route_incompatible")
        # These are independent operational constraints. Neither selecting a
        # new model nor binding its options may erase a caller's budget.
        operational = {name: (route[name], source) for source, route in reversed(layers)
                       for name in OPERATION_FIELDS if name in route}
        if operational and stage in (PROPOSAL_ROLE, AUTOFIX_ROLE):
            _invalid("This proposal adapter requires a bound native budget profile.",
                     code="llm_route_incompatible")
        selected = SelectedRoute(provider, model, provider_source, model_source, operational=operational)
        for source, route in layers:
            selected = selected.with_options(source, route)
            # The selected native role owns all its options. A general
            # profile on the same pair cannot supply missing intent.
            if source == "native.stage" and (route.get("provider"), route.get("model")) == (provider, model):
                break
        return selected


@cache
def _staged_adapters() -> dict[str, frozenset[str]]:
    """Read packaged adapter limits. This file contains no models or preferences."""
    try:
        raw = resources.files("code_sensei.resources").joinpath("llm/staged-adapters-v1.json").read_bytes()
        doc = loads(raw, max_bytes=_MAX_ROUTE_BYTES)
    except (OSError, CodeSenseiError) as exc:
        raise CodeSenseiError("llm_route_invalid", "Cannot read the staged adapter manifest.") from exc
    if set(doc) != {"schema", "reasoning_efforts"} or doc["schema"] != "sensei.code.staged-adapters/1":
        _invalid("The staged adapter manifest has an unsupported schema.")
    adapters = _object(doc["reasoning_efforts"], "reasoning_efforts")
    for provider, levels in adapters.items():
        if (not _LABEL.fullmatch(provider) or type(levels) is not list
                or any(type(level) is not str or level not in _LEVELS - {"off"} for level in levels)
                or len(set(levels)) != len(levels)):
            _invalid("The staged adapter manifest contains an invalid entry.")
    return {provider: frozenset(levels) for provider, levels in adapters.items()}


def staged_adapter_efforts(provider: str) -> frozenset[str]:
    """Native effort values declared by the staged transport manifest."""
    return _staged_adapters().get(provider, frozenset())


def require_staged_adapter(provider: str) -> None:
    if provider not in _staged_adapters():
        raise CodeSenseiError("stage_route_unavailable", "The selected provider has no staged adapter.", exit_code=3)


def staged_native_effort(selected: SelectedRoute, capabilities: set[str]) -> str | None:
    """Return explicit native effort only when this exact route qualifies it."""
    adapter_option = {"claude-code": "max_turns", "openrouter": "upstream"}.get(selected.provider)
    if adapter_option and adapter_option in (selected.provider_options or {}):
        selected = replace(selected, provider_options={
            k: v for k, v in (selected.provider_options or {}).items() if k != adapter_option
        })
    effort = selected.explicit_native_effort()
    if effort is None:
        return None
    if (effort not in staged_adapter_efforts(selected.provider)
            or f"reasoning:{selected.reasoning or effort}" not in capabilities):
        _invalid("The exact staged provider and model do not qualify this reasoning level.",
                 code="llm_route_incompatible")
    if selected.provider == "openai":
        from .integrations.openai_proposal import _catalog
        _, model_caps = _catalog()
        native, portable = model_caps.get(selected.model, (frozenset(), {}))
        if effort not in native or (selected.reasoning is not None and portable.get(selected.reasoning) != effort):
            _invalid("The first-party Responses profile does not declare this exact model effort.",
                     code="llm_route_incompatible")
    return effort



def provider_resolution_request(
    route: dict[str, Any], *, transport: str, endpoint_profile: str, origin: str,
    target: str, options: dict[str, Any],
) -> dict[str, Any]:
    """Describe the exact native route; an adapter can only approve this selection."""
    return {
        "version": 1, "product": "code-sensei", "stage": route["stage"],
        "provider": route["provider"], "model": route["model"], "mode": transport,
        "endpoint_profile": endpoint_profile, "origin": origin, "target": target,
        "profile": route["requested_route"].get("profile_id"), "selection_source": route["source"],
        "capabilities": {"schemas": True, "tools": False, "native": route["capabilities"]},
        "options": options, "limits": {key: row["effective"] for key, row in route["budget"].items()},
    }

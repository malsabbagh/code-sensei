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
from dataclasses import dataclass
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
_ROUTE_KEYS = {*_FIELDS, "provider_options"}
_ENV_FIELDS = tuple(field.upper() for field in _FIELDS)
_LEVELS = frozenset({"off", "low", "medium", "high", "none", "minimal", "xhigh", "max", "ultra"})
_STAGE_NATIVE_EFFORTS = {
    "codex": frozenset({"low", "medium", "high", "xhigh"}),
    "claude-code": frozenset({"low", "medium", "high", "xhigh", "max"}),
}
_LABEL = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:/-]{0,255}$")
_STAGE_ID = re.compile(r"^[a-z][a-z0-9_-]{0,79}$")
_EXPLICIT_OPENAI_MODEL = re.compile(r"^(gpt-[1-9]|o[1-9](?:-|$))")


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
    for field in _FIELDS:
        if field not in value:
            continue
        field_value = value[field]
        if type(field_value) is not str or not _LABEL.fullmatch(field_value):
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
        routes[stage] = route_fields(_object(route, "stage route", _ROUTE_KEYS if with_options else set(_FIELDS)), "stage route")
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
    stage_environment: dict[str, dict[str, str]]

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
        relevant = {"SENSEI_PROVIDER", "SENSEI_MODEL", "SENSEI_REASONING", "SENSEI_STAGE_ROUTES"}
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
                suffix = key[len("SENSEI_CODE_"):].rsplit("_", 1)[0]
                if suffix not in by_env and (closed_inventory or not suffix.startswith("ADVISORY_")):
                    _invalid("Environment names an unregistered Code stage.")
        return cls(shared, environment, stage_environment)

    def _env(self, prefix: str) -> dict[str, Any]:
        return route_fields(
            {f: self.environment[f"{prefix}_{f.upper()}"] for f in _FIELDS
             if f"{prefix}_{f.upper()}" in self.environment},
            prefix,
        )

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
            ("invocation", route_fields(explicit or {}, "invocation")),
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
        if provider in {"cloud-ollama", "local-ollama"} and _EXPLICIT_OPENAI_MODEL.match(model):
            _invalid("The selected model is incompatible with the selected provider.", code="llm_route_incompatible")
        reasoning, reasoning_source, options, options_source = None, None, None, None
        for source, route in layers:
            # Explicit options attached to a different pair never leak. An
            # unbound portable intent is allowed, but must still qualify for
            # the exact model in the selected native adapter.
            if route.get("provider", provider) != provider or route.get("model", model) != model:
                continue
            if reasoning is None and "reasoning" in route:
                reasoning, reasoning_source = route["reasoning"], source
            if options is None and provider in route.get("provider_options", {}):
                options, options_source = route["provider_options"][provider], source
        return SelectedRoute(provider, model, provider_source, model_source,
                             reasoning, reasoning_source, options, options_source)


def staged_native_effort(selected: SelectedRoute, capabilities: set[str]) -> str | None:
    """Return explicit native effort only when this exact route qualifies it."""
    effort = selected.explicit_native_effort()
    if effort is None:
        return None
    if (effort not in _STAGE_NATIVE_EFFORTS.get(selected.provider, ())
            or f"reasoning:{selected.reasoning or effort}" not in capabilities):
        _invalid("The exact staged provider and model do not qualify this reasoning level.",
                 code="llm_route_incompatible")
    return effort

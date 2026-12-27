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
_FIELDS = ("provider", "model")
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


def _pair(value: dict[str, Any], label: str) -> dict[str, str]:
    out = {}
    for field in _FIELDS:
        if field not in value:
            continue
        field_value = value[field]
        if type(field_value) is not str or not _LABEL.fullmatch(field_value):
            _invalid(f"{label}.{field} must be an explicit nonempty route identifier.")
        out[field] = field_value
    return out


def _stage_map(value: Any, label: str) -> dict[str, dict[str, str]]:
    entries = _object(value, label)
    if len(entries) > 128:
        _invalid(f"{label} exceeds the configured stage-map limit.")
    routes = {}
    for stage, route in entries.items():
        if not _STAGE_ID.fullmatch(stage):
            _invalid(f"{label} contains an invalid stage identifier.")
        routes[stage] = _pair(_object(route, "stage route", set(_FIELDS)), "stage route")
    return routes


class _RoutingLoader(yaml.SafeLoader):
    def construct_mapping(self, node, deep=False):
        mapping = super().construct_mapping(node, deep)
        if len(mapping) != len(node.value):
            raise yaml.YAMLError("Duplicate mapping key.")
        return mapping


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
        "global": _pair(_object(llm.get("default", {}), "llm.default", set(_FIELDS)), "llm.default"),
        "tool": _pair(_object(code.get("default", {}), "llm.tools.code.default", set(_FIELDS)), "llm.tools.code.default"),
        "stages": _stage_map(code.get("stages", {}), "llm.tools.code.stages"),
    }


def _normalize_stage(stage: str) -> str:
    return re.sub(r"[^a-zA-Z0-9]", "_", stage).upper()


@dataclass(frozen=True)
class SelectedRoute:
    provider: str
    model: str
    provider_source: str
    model_source: str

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
        relevant = {"SENSEI_PROVIDER", "SENSEI_MODEL", "SENSEI_STAGE_ROUTES"}
        environment = {
            key: value.strip()
            for key, value in supplied.items()
            if (key in relevant or (
                key.startswith("SENSEI_CODE_") and key.endswith(("_PROVIDER", "_MODEL"))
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
            if key.startswith("SENSEI_CODE_") and key not in {"SENSEI_CODE_PROVIDER", "SENSEI_CODE_MODEL"}:
                suffix = key[len("SENSEI_CODE_"):].rsplit("_", 1)[0]
                if suffix not in by_env and (closed_inventory or not suffix.startswith("ADVISORY_")):
                    _invalid("Environment names an unregistered Code stage.")
        return cls(shared, environment, stage_environment)

    def _env(self, prefix: str) -> dict[str, str]:
        return _pair(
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
    ) -> tuple[tuple[str, dict[str, str]], ...]:
        env_stage = self._env(f"SENSEI_CODE_{_normalize_stage(stage)}")
        structured = self.stage_environment.get(stage, {})
        if any(field in structured and structured[field] != value for field, value in env_stage.items()):
            _invalid("Conflicting named and structured Code stage overrides.")
        return (
            ("invocation", _pair(explicit or {}, "invocation")),
            ("env.stage", structured | env_stage),
            ("env.tool", self._env("SENSEI_CODE")),
            ("env.global", self._env("SENSEI")),
            ("shared.stage", self.shared.get("stages", {}).get(stage, {})),
            ("shared.tool", self.shared.get("tool", {})),
            ("shared.global", self.shared.get("global", {})),
            ("native.stage", _pair(native or {}, "native stage route")),
            ("native.tool", _pair(native_default or {}, "native route")),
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
        return SelectedRoute(provider, model, provider_source, model_source)

"""A direct local adapter to the one configured-provider owner.

Only propose may reserve a submission. Inspection and recovery always use the
original native operation. No review, test, application or publication occurs.
"""
from __future__ import annotations

from dataclasses import dataclass
import os
from pathlib import Path
import sqlite3
import sys

from . import __version__, local_provider_runtime as owner
from .artifact_io import read_regular, stage_regular
from .autofix_contract import RESULT, request_digest, require_fresh, validate_request
from .autofix_source import check_plan, repository_path, source, task
from .errors import CodeSenseiError
from .local_provider_tasks import render_prompt, verify_task
from .outbound_privacy import refuse_opaque_outbound
from .provider_contracts import refuse_unintegrated_provider
from .provider_evidence import lifetime_observation, validated_proposal
from .sanitization import SanitizationSession, sanitize_outbound_call
from .validation import canonical_bytes, digest, screen_sensitive
from .workspace import isolated_git

_OPERATION = "configured-provider-operation:"
_SUBJECT = "autofix-subject:"
# An incomplete retained document may lack a key or have the wrong shape.
# I/O failures are reported separately and must never authorize another run.
_DOCUMENT_ERRORS = (ValueError, TypeError, AttributeError, KeyError, RecursionError)
_STORAGE_ERRORS = (OSError, sqlite3.Error)


def _fail(code, *, uncertain=False):
    raise CodeSenseiError(code, "Preserve the original autofix request, State and native evidence.",
                         exit_code=5 if uncertain else 3, effect_outcome="uncertain" if uncertain else "not_sent")


def _backend(config):
    inner = config["adapter_configuration"]
    if inner.get("backend") == "ollama":
        return "ollama-" + inner["backend_config"]["inference"]
    return config.get("route", {}).get("backend", inner.get("backend"))


def _available(store, config):
    if not store.blob_root.is_dir():
        _fail("store_missing")
    if sys.platform not in {"darwin", "linux"}:
        _fail("provider_platform_unsupported")
    # Python equality conflates JSON booleans with integer limits.
    if canonical_bytes(store.setting("provider-config:" + config["digest"])) != canonical_bytes(config):
        _fail("provider_configuration_changed")
    inner = config["adapter_configuration"]
    if not inner.get("effort"):
        _fail("autofix_effort_unsupported")
    if store.root.resolve() != store.root:
        _fail("autofix_state_path_unsupported")
    # The normalized Node entrypoint is a descriptor for a readable script.
    # Its launcher and the separate native binary both need execute access.
    closure = inner["runtime_closure"]
    script = closure["entrypoint"]["path"] if closure["kind"] == "node" else None
    for item in owner._adapters().executable_descriptors(owner._passive(config)):
        if not os.access(item["path"], os.R_OK if item["path"] == script else os.X_OK):
            _fail("provider_executable_unavailable")
    owner._check_executables(config)
    owner._check_native_roots(store, config)


def capabilities(store):
    """Observe declared profiles without executing a tool or discovering credentials."""
    profiles = []
    for provider in sorted(owner.PROVIDERS):
        if store.setting("provider:" + provider) is None:
            continue
        config = owner._configuration(store, provider)
        inner = config["adapter_configuration"]
        reason = None
        try:
            _available(store, config)
        except CodeSenseiError as exc:
            reason = exc.code
        profiles.append({"provider": provider, "model": inner["model"], "effort": inner.get("effort"),
                         "context": inner["context"], "backend": _backend(config), "keyed": True,
                         "configuration_sha256": config["digest"], "available": reason is None, "reason": reason})
    result = {"schema": "sensei.autofix-capabilities/1", "version": __version__, "platform": sys.platform,
              "default_provider": None, "profiles": profiles}
    screen_sensitive(result)
    return result


def resolve_route(store, *, repository, provider=None, model=None, reasoning=None, provider_options=None):
    """Preview an exact available binding for a new sealed request; no calls."""
    from .llm_routing import AUTOFIX_ROLE, CodeRouteOverrides

    explicit = {k: v for k, v in (("provider", provider), ("model", model), ("reasoning", reasoning),
                                  ("provider_options", provider_options)) if v is not None}
    routing = CodeRouteOverrides.load(repository)
    selected_provider = routing.select_provider(AUTOFIX_ROLE, explicit=explicit)
    profile = next((profile for profile in capabilities(store)["profiles"]
                    if profile["provider"] == selected_provider), None)
    if profile is None or not profile["available"]:
        raise CodeSenseiError("llm_route_incompatible", "No available native AutoFix profile matches the selected provider.",
                              exit_code=2, effect_outcome="not_sent")
    native = {key: profile[key] for key in ("provider", "model")}
    selected = routing.resolve(AUTOFIX_ROLE, native_default=native, explicit=explicit)
    if selected.model != profile["model"]:
        raise CodeSenseiError("llm_route_incompatible", "Configure an exact native AutoFix profile for the requested model.",
                              exit_code=2, effect_outcome="not_sent")
    selected.assert_profile_effort(profile["effort"])
    return {**profile, "source": selected.source,
            **({"reasoning": selected.reasoning, "reasoning_source": selected.reasoning_source}
               if selected.reasoning is not None else {})}


@dataclass(frozen=True)
class _Binding:
    request: dict
    repository: str
    request_sha256: str

    def subject(self, store, reservation):
        value = {"format": "autofix-subject/1", "store_uuid": store.store_uuid, "repository": self.repository,
                 "request_sha256": self.request_sha256, "reservation_sha256": reservation["digest"]}
        return {**value, "digest": digest(value)}

    def reserve(self, store, db, reservation, plan):
        """Pin the subject in the same transaction as the one native reservation."""
        key = self.request["operation_key"]
        require_fresh(self.request)
        check_plan(self.request, plan)
        if (reservation["operation_key"] != key or reservation["autofix_digest"] != request_digest(self.request)
                or reservation["configuration_digest"] != self.request["configuration_sha256"]
                or store.setting(_SUBJECT + key) is not None
                or store.setting("configured-provider-claim:" + plan["intent_digest"]) is not None):
            _fail("autofix_history_conflict", uncertain=True)
        db.execute("INSERT INTO settings VALUES (?,?)",
                   (_SUBJECT + key, canonical_bytes(self.subject(store, reservation)).decode()))

    def admit(self, store, reservation, plan):
        """Recheck before the native claim and while the target gate is still closed."""
        key = self.request["operation_key"]
        if (store.setting(_OPERATION + key) != reservation
                or store.setting(_SUBJECT + key) != self.subject(store, reservation)
                or self.request_sha256 != request_digest(self.request)):
            _fail("autofix_history_conflict", uncertain=True)
        check_plan(self.request, plan)
        source(store, self.request, self.repository)
        require_fresh(self.request)


def _original_config(store, request):
    # Recovery is intentionally independent of the currently selected profile.
    sha = request["configuration_sha256"]
    config = store.setting("provider-config:" + sha)
    if (not config or config.get("digest") != sha or digest(config) != sha
            or owner._adapters().normalize_configuration(request["provider"], owner._passive(config))
            != owner._passive(config) or config["adapter_configuration"]["model"] != request["model"]):
        _fail("autofix_configuration_mismatch", uncertain=True)
    return config


def _native(store, request, repository):
    key = request["operation_key"]
    subject = store.setting(_SUBJECT + key)
    reservation = store.setting(_OPERATION + key)
    if reservation is None:
        _fail("provider_operation_unobserved", uncertain=True)
    if subject is None:
        _fail("provider_autofix_mismatch", uncertain=True)
    original = repository_path(subject["repository"])
    binding = _Binding(request, original, request_digest(request))
    if (repository is not None and original != repository_path(repository)
            or subject != binding.subject(store, reservation)):
        _fail("autofix_history_conflict", uncertain=True)
    record, observed = owner.read_operation(store, request["provider"], request=task(request, original),
        output=None, key=key, expected_plan_digest=reservation["plan_digest"],
        expected_configuration_digest=request["configuration_sha256"],
        _autofix_digest=binding.request_sha256, include_reservation=True)
    if observed != reservation:
        _fail("autofix_history_conflict", uncertain=True)
    return record, observed, _original_config(store, request)


def _verified(store, request, record, config):
    if record["state"] != "proposal_ready":
        _fail("provider_operation_unresolved", uncertain=True)
    observed, plan, response = validated_proposal(store, record["run_id"])
    check_plan(request, plan)
    inner = config["adapter_configuration"]
    route = inner["backend_config"] if inner.get("backend") == "anthropic" else config.get("route")
    if (observed != record or plan["backend"] != inner.get("backend")
            or plan["context_policy"] != inner["context"] or plan["reasoning_effort"] != inner["effort"]
            or record.get("requested_route") != route or record["limits"] != config["limits"]
            or record["output"] != str(store.root / "provider-output" / record["run_id"])):
        _fail("autofix_history_conflict", uncertain=True)
    observation = record["observation"]
    if (observation["reported_model"] not in (None, inner.get("expected_reported_model", inner["model"]))
            or observation["effective_effort"] not in (None, inner["effort"])):
        _fail("autofix_reported_route_mismatch", uncertain=True)
    if any(item["before"] is None or item["after"] is None for item in record["proposal"]["files"]):
        _fail("autofix_scope_change")
    return record, plan, response


def retained(store, request):
    """Inspect historical evidence. Callers must check freshness before any new work."""
    validate_request(request)
    try:
        record, _, config = _native(store, request, None)
        return _verified(store, request, record, config)
    except _STORAGE_ERRORS as exc:
        raise CodeSenseiError("autofix_evidence_unavailable", "Check access to the original State.", exit_code=5,
                              effect_outcome="uncertain") from exc
    except _DOCUMENT_ERRORS as exc:
        raise CodeSenseiError("autofix_history_conflict", "Preserve the original evidence.", exit_code=5,
                              effect_outcome="uncertain") from exc


def _counter(value):
    return value if type(value) is int and 0 <= value < 2**53 else None


def _result(request, state, reason, *, reservation=None, record=None, config=None):
    provenance = {"version": __version__, "provider": request["provider"], "model": request["model"],
                  "effort": None, "backend": None, "reported_model": None, "effective_effort": None,
                  "input_tokens": None, "output_tokens": None, "controller_submissions": None,
                  "owned_descendant_cessation": "unknown"}
    if config is not None:
        inner = config["adapter_configuration"]
        provenance.update(effort=inner["effort"], backend=_backend(config))
    if record is not None:
        provenance["controller_submissions"] = record.get("controller_submissions")
        if record["state"] == "proposal_ready":
            observation = record["observation"]
            usage = observation["reported_usage"]
            provenance.update(reported_model=observation["reported_model"], effective_effort=observation["effective_effort"],
                              input_tokens=_counter(usage.get("input_tokens")),
                              output_tokens=_counter(usage.get("output_tokens")),
                              owned_descendant_cessation=lifetime_observation(record)[1])
    # Native usage survives a refusal or scope change. Only the returned
    # decision can expose an applicable patch, even for a finished native run.
    patch_sha256 = proposal_sha256 = None
    if state == "proposal_ready":
        patch_sha256 = record["proposal"]["patch_sha256"]
        proposal_sha256 = record["proposal"]["digest"]
    return {"schema": RESULT, "state": state, "reason": reason, "operation_key": request["operation_key"],
            "request_sha256": request_digest(request), "configuration_sha256": request["configuration_sha256"],
            "run_id": reservation["run_id"] if reservation else None,
            "plan_sha256": reservation["plan_digest"] if reservation else None, "provenance": provenance,
            "patch_sha256": patch_sha256, "proposal_sha256": proposal_sha256}


def _export(store, repository, request, record, plan, output):
    refuse_opaque_outbound()
    target = Path(output)
    if not target.is_absolute() or ".." in target.parts or not target.name:
        _fail("autofix_export_unsafe")
    patch = record["proposal"]
    data = read_regular(record["output"], "proposed.patch", max_bytes=4 * 1048576, private=True,
                        expected_bytes=patch["patch_bytes"], expected_mode=0o400,
                        expected_sha256=patch["patch_sha256"])
    # Validate the selected source after reading the authenticated bytes.
    # This is the exact record matched to validated_proposal by _verified.
    with isolated_git():
        source(store, request, repository)
        verify_task(plan, repository=repository)
    require_fresh(request)
    # Containment uses the same held directory chain as exclusive
    # O_EXCL | O_NOFOLLOW creation. A failed evidence read above stays held.
    try:
        stage_regular(target.parent, target.name, data, expected_sha256=patch["patch_sha256"],
                      excluded_roots=(store.root, repository))
    except CodeSenseiError as exc:
        if exc.effect_outcome == "not_sent":
            _fail("autofix_export_unsafe")
        raise


def read(store, request, *, repository, patch_output=None):
    """Recover the same operation. Never prepare, repair, switch or redispatch."""
    validate_request(request)
    try:
        record, reservation, config = _native(store, request, repository_path(repository))
        identity = {"reservation": reservation, "record": record, "config": config}
        if record["state"] != "proposal_ready":
            return _result(request, "held", "provider_operation_unresolved", **identity)
        try:
            _, plan, _ = _verified(store, request, record, config)
        except CodeSenseiError as exc:
            if exc.code == "autofix_scope_change":
                return _result(request, "needs_planning", exc.code, **identity)
            raise
        # Only after authenticating the retained run can we distinguish a
        # refused observation/export from missing or conflicting evidence.
        try:
            require_fresh(request)
            result = _result(request, "proposal_ready", None, **identity)
            if patch_output is not None:
                _export(store, repository, request, record, plan, patch_output)
            return result
        except CodeSenseiError as exc:
            if exc.code in {"autofix_expired", "autofix_export_unsafe"} and exc.effect_outcome == "not_sent":
                return _result(request, "refused", exc.code, **identity)
            return _result(request, "held", exc.code, **identity)
        except _STORAGE_ERRORS:
            return _result(request, "held", "autofix_evidence_unavailable", **identity)
    except CodeSenseiError as exc:
        return _result(request, "held", exc.code)
    except _STORAGE_ERRORS:
        return _result(request, "held", "autofix_evidence_unavailable")
    except _DOCUMENT_ERRORS:
        return _result(request, "held", "autofix_history_conflict")


def sanitize_repair_context(context, *, task_scope, session=None, backend=None, restriction_hook=None):
    """Sanitize outbound autofix repair context without mutating source trees."""
    active = session or SanitizationSession(
        task_scope=task_scope,
        backend=backend,
        restriction_hook=restriction_hook,
    )
    return sanitize_outbound_call(context, session=active, call_label="autofix-repair")


def propose(store, request, *, repository):
    """Reserve the original plan once. All duplicate or uncertain paths only read."""
    validate_request(request)
    key = request["operation_key"]
    repository = repository_path(repository)
    try:
        recorded = store.setting(_OPERATION + key) is not None or store.setting(_SUBJECT + key) is not None
    except CodeSenseiError:
        return read(store, request, repository=repository)
    except _STORAGE_ERRORS:
        return _result(request, "held", "autofix_evidence_unavailable")
    except _DOCUMENT_ERRORS:
        return _result(request, "held", "autofix_history_conflict")
    if recorded:
        return read(store, request, repository=repository)
    refuse_unintegrated_provider()
    refuse_opaque_outbound()
    preflight = True
    try:
        require_fresh(request)
        provider = request["provider"]
        config = owner._configuration(store, provider)
        if (config["digest"] != request["configuration_sha256"]
                or config["adapter_configuration"]["model"] != request["model"]):
            _fail("autofix_configuration_mismatch")
        _available(store, config)
        if any(Path(item["path"]).resolve().is_relative_to(repository)
               for item in owner._adapters().executable_descriptors(owner._passive(config))):
            _fail("autofix_untrusted_runtime")
        with isolated_git():
            source(store, request, repository)
            native = task(request, repository)
            if any(len(path) > 1024 for path in native["writable_paths"]):
                _fail("autofix_native_path_unsupported")
            session = SanitizationSession(task_scope=f"autofix:{key}")
            plan = owner.prepare(
                store,
                provider,
                request=native,
                _sanitization_session=session,
                _sanitization_mode="sanitize-and-continue",
            )
            check_plan(request, plan)
            if len(render_prompt(plan)) > 1048576:
                _fail("provider_prompt_too_large")
            # The owner may already have committed its reservation when a
            # later admission fails. Only readback can establish the effect.
            preflight = False
            owner.run_once(store, provider, request=native, key=key, output=None,
                           expected_plan_digest=plan["digest"], expected_configuration_digest=config["digest"],
                           _autofix=_Binding(request, repository, request_digest(request)),
                           _sanitization_session=session,
                           _sanitization_mode="sanitize-and-continue")
    except CodeSenseiError as exc:
        if preflight and exc.effect_outcome == "not_sent":
            return _result(request, "refused", exc.code)
    except _STORAGE_ERRORS:
        return _result(request, "held", "autofix_evidence_unavailable")
    except _DOCUMENT_ERRORS:
        return _result(request, "held", "autofix_history_conflict")
    return read(store, request, repository=repository)

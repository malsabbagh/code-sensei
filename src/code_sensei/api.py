"""The provider-neutral local facade used by CLI and orchestrators."""
from __future__ import annotations

import os
from pathlib import Path
import shutil
import sqlite3

from .context_index import context_index_maintenance, context_index_status
from .context_incremental import refresh_context_selection
from .context_operations import (
    ContextExplanation, ContextPlanManifest, ContextPlanResult, ContextTask, ContextValidation,
    context_explain, context_plan, context_validate,
)
from .errors import CodeSenseiError
from .paths import default_state_dir
from .store import Store, identifier
from .validation import canonical_bytes, digest, seal_versioned, validate, validate_versioned
from .workflow import Workflow


class RunService:
    """Trusted operating-system control plane. Worker JSON is never a command.

    The single-user facade trusts its caller's operating-system identity; it does
    not authenticate a human from a name or claim. Injected synthetic transports
    are operator configuration, never portable task permissions.
    """
    def __init__(self, state_dir=None, *, _lookup_only=False, _inspect_only=False, _existing_only=False):
        try:
            self._store = Store(state_dir or default_state_dir(), _lookup_only=_lookup_only or _inspect_only,
                                _existing_only=_existing_only)
        except CodeSenseiError as exc:
            if not _lookup_only:
                raise
            if exc.code == "store_missing":
                raise CodeSenseiError("provider_operation_unobserved", "Select the original configured State.",
                                      exit_code=4, effect_outcome="uncertain") from exc
            raise CodeSenseiError(exc.code, exc.message, exit_code=exc.exit_code, effect_outcome="uncertain") from exc
        except (OSError, sqlite3.Error) as exc:
            if _existing_only:
                missing = isinstance(exc, FileNotFoundError)
                raise CodeSenseiError("store_missing" if missing else "store_unavailable",
                                      "Preserve the complete original State for recovery.",
                                      exit_code=4 if missing else 5, effect_outcome="uncertain") from exc
            if _inspect_only:
                raise CodeSenseiError("store_unavailable", "The selected State could not be inspected.",
                                      exit_code=5) from exc
            if not _lookup_only:
                raise
            raise CodeSenseiError("provider_operation_unresolved", "The original State could not be read.",
                                  exit_code=5, effect_outcome="uncertain") from exc
        self._workflow = Workflow(self._store)

    def close(self):
        self._store.close()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

    def register_repository(self, path, workspace_root=None):
        return self._workflow.register_repository(path, workspace_root)

    def register_profile(self, profile):
        return self._workflow.register_profile(profile)

    def configure_provider(self, provider, configuration):
        """Local configuration enables the provider's experimental task route."""
        if provider != "muse":
            from .local_provider_runtime import configure
            return configure(self._store, provider, configuration)
        from .muse_experimental import configure
        return configure(self._store, configuration)

    def providers(self):
        from .muse_experimental import providers
        from .local_provider_runtime import providers as configured
        return {"providers": providers(self._store)["providers"] + configured(self._store)}

    def prepare_provider_task(self, provider, *, request):
        from .local_provider_runtime import prepare
        return prepare(self._store, provider, request=request)

    def sanitize_context(self, payload, *, task_scope=None, path_label="cli-context",
                         backend=None, restriction_hook=None):
        """Locally sanitize outbound model context and return ``{sanitized, report}``.

        ``backend`` and ``restriction_hook`` execute trusted in-process Python
        code and must come from operator configuration, never untrusted task or
        worker inputs.
        """
        from .sanitization import sanitize_context_payload
        return sanitize_context_payload(
            payload,
            task_scope=task_scope,
            path_label=path_label,
            backend=backend,
            restriction_hook=restriction_hook,
        )

    def autofix_capabilities(self):
        from .autofix import capabilities
        return capabilities(self._store)

    def resolve_autofix_route(self, *, repository, provider=None, model=None, reasoning=None, provider_options=None):
        from .autofix import resolve_route
        return resolve_route(self._store, repository=repository, provider=provider, model=model,
                             reasoning=reasoning, provider_options=provider_options)

    def autofix_propose(self, *, request, repository):
        from .autofix import propose
        return propose(self._store, request, repository=repository)

    def autofix_baseline(self, *, request, repository, oracle, read_only=False):
        from .autofix_verify import baseline
        return baseline(self._store, request, repository=repository, oracle=oracle, read_only=read_only)

    def autofix_verify(self, *, request, repository, oracle, read_only=False):
        from .autofix_verify import verify
        return verify(self._store, request, repository=repository, oracle=oracle, read_only=read_only)

    def autofix_read(self, *, request, repository, patch_output=None):
        from .autofix import read
        return read(self._store, request, repository=repository, patch_output=patch_output)

    def provider_context(self, provider=None, *, output):
        """Private local-only startup snapshot, without a remote model request."""
        if provider is None:
            raise CodeSenseiError("llm_route_unconfigured", "Select a provider for the context snapshot.")
        if provider != "muse":
            raise CodeSenseiError("provider_unavailable", "This provider has no implemented local task adapter.", exit_code=3)
        from .muse_experimental import context_snapshot
        return context_snapshot(self._store, output=output)

    def provider_budget(self, provider=None, *, request):
        """Measure the explicit task's native echo lower bound without dispatch."""
        if provider is None and type(request) is dict and "files" in request:
            provider = request.get("provider")
        if not isinstance(provider, str) or not provider:
            raise CodeSenseiError("llm_route_unconfigured", "Select a budget provider or supply a bound task.")
        if provider != "muse":
            from .local_provider_runtime import budget
            return budget(self._store, provider, request=request)
        from .muse_experimental import budget
        return budget(self._store, request=request)

    def run_provider(self, provider=None, *, model=None, reasoning=None, provider_options=None,
                     bundle=None, request=None, output=None, operation_key=None,
                     expected_plan_digest=None, expected_configuration_digest=None, handoff_digest=None):
        from . import local_provider_runtime as owner
        from .llm_routing import CodeRouteOverrides, PROPOSAL_ROLE
        from .store import key_check

        explicit = {k: v for k, v in (("provider", provider), ("model", model), ("reasoning", reasoning),
                                      ("provider_options", provider_options)) if v is not None}

        def verify_bound_effort(bound_provider, bound_model, bound_effort):
            if reasoning is None and provider_options is None:
                return
            bound = CodeRouteOverrides.load(environ={}).resolve(
                PROPOSAL_ROLE, explicit=explicit,
                native_default={"provider": bound_provider, "model": bound_model},
            )
            bound.assert_profile_effort(bound_effort)

        if (bundle is None) == (request is None):
            raise CodeSenseiError("provider_task_invalid", "Choose one prepared bundle or request.", exit_code=3)
        if operation_key is not None:
            key_check(operation_key)
            previous = self._store.setting("configured-provider-operation:" + operation_key)
            if previous is not None:
                # A route change is never a reason to resubmit a reserved task.
                # Use only the profile retained by the original native owner.
                configuration_digest = previous.get("configuration_digest") if isinstance(previous, dict) else None
                configuration = self._store.setting("provider-config:" + configuration_digest) \
                    if isinstance(configuration_digest, str) else None
                if (not isinstance(configuration, dict) or configuration.get("digest") != configuration_digest
                        or configuration_digest != digest(configuration)
                        or configuration.get("provider") not in owner.PROVIDERS
                        or not isinstance(configuration.get("adapter_configuration"), dict)
                        or not isinstance(configuration["adapter_configuration"].get("model"), str)):
                    raise CodeSenseiError("provider_history_conflict", "Preserve the original configured operation.",
                                          exit_code=5, effect_outcome="uncertain")
                admitted_provider = configuration["provider"]
                admitted_model = configuration["adapter_configuration"]["model"]
                if provider not in (None, admitted_provider) or model not in (None, admitted_model):
                    raise CodeSenseiError("operation_key_conflict", "Use the originally admitted provider and model.",
                                          exit_code=3)
                verify_bound_effort(admitted_provider, admitted_model, configuration["adapter_configuration"].get("effort"))
                return owner.read_operation(
                    self._store, admitted_provider, request=request, output=output, key=operation_key,
                    expected_plan_digest=expected_plan_digest,
                    expected_configuration_digest=expected_configuration_digest, handoff_digest=handoff_digest,
                )

        # Recognize the supervised request family before requiring its full
        # valid shape. The strict validator still owns the exact route; neither
        # command options nor ambient settings can fill a missing request field.
        if (provider == "muse" or bundle is not None
                or type(request) is dict and ("files" in request or request.get("provider") == "muse")):
            from . import muse_experimental as muse
            from .supervised_pilot import _bundle, _request
            bound = _bundle(bundle)[1]["request"] if bundle is not None else _request(request)
            if bound["provider"] != "muse":
                raise CodeSenseiError("provider_unavailable", "This supervised bundle has no matching adapter.",
                                      exit_code=3, effect_outcome="not_sent")
            if provider not in (None, bound["provider"]) or model not in (None, bound["model"]):
                raise CodeSenseiError("llm_route_incompatible", "Use the model route sealed by the supervised request.",
                                      exit_code=2, effect_outcome="not_sent")
            if any(v is not None for v in (expected_plan_digest, expected_configuration_digest, handoff_digest)):
                raise CodeSenseiError("provider_approval_mismatch", "Approval digests require a keyed configured run.",
                                      exit_code=3)
            if operation_key is not None:
                raise CodeSenseiError("provider_keyed_run_unsupported", "Muse retains its separate one-use run history.",
                                      exit_code=3)
            verify_bound_effort(bound["provider"], bound["model"], bound["reasoning_effort"])
            return muse.run(self._store, bundle=bundle, request=request, output=output)

        if type(request) is not dict:
            raise CodeSenseiError("provider_task_invalid", "Use a scoped repository request for this provider.", exit_code=3)
        if operation_key is None and any(v is not None for v in (
                expected_plan_digest, expected_configuration_digest, handoff_digest)):
            raise CodeSenseiError("provider_approval_mismatch", "Approval digests require a keyed configured run.",
                                  exit_code=3)
        repository = request.get("repository")
        # Repository input must be the same selected worktree root the native
        # owner uses, not a config search through parent or personal paths.
        routing = CodeRouteOverrides.load(repository if isinstance(repository, (str, Path)) else None)
        provider = routing.select_provider(PROPOSAL_ROLE, explicit=explicit)
        config = owner._configuration(self._store, provider)
        native_model = config["adapter_configuration"]["model"]
        native_effort = config["adapter_configuration"].get("effort")
        native_pair = {"provider": provider, "model": native_model}
        if expected_configuration_digest is not None and config["digest"] == expected_configuration_digest:
            pinned = {"reasoning": native_effort} if native_effort is not None else {}
            explicit = native_pair | pinned | explicit
        selected = routing.resolve(PROPOSAL_ROLE, native_default=native_pair, explicit=explicit)
        if selected.model != native_model:
            raise CodeSenseiError("llm_route_incompatible", "Configure an exact native profile for the requested model.",
                                  exit_code=2, effect_outcome="not_sent")
        selected.assert_profile_effort(native_effort)
        if operation_key is not None:
            return owner.run_once(self._store, provider, request=request, output=output, key=operation_key,
                                  expected_plan_digest=expected_plan_digest,
                                  expected_configuration_digest=expected_configuration_digest,
                                  handoff_digest=handoff_digest, _route_configuration_digest=config["digest"])
        return owner.run(self._store, provider, request=request, output=output,
                         _route_configuration_digest=config["digest"])

    def provider_operation(self, provider, *, request, operation_key, output=None,
                           expected_plan_digest=None, expected_configuration_digest=None, handoff_digest=None,
                           include_reservation=False):
        """Read the existing result, or (result, reservation) for a bound Manager operation."""
        from .local_provider_runtime import read_operation
        return read_operation(self._store, provider, request=request, output=output, key=operation_key,
                              expected_plan_digest=expected_plan_digest,
                              expected_configuration_digest=expected_configuration_digest,
                              handoff_digest=handoff_digest, include_reservation=include_reservation)

    def _retained_provider(self, run_id):
        # A history command can select only the provider on the original run.
        # The owning adapter still validates the complete history and receipt.
        record = self._store.setting("provider-run:" + run_id) if type(run_id) is str else None
        if (type(record) is not dict or record.get("run_id") != run_id
                or type(record.get("provider")) is not str or not record["provider"]):
            raise CodeSenseiError("llm_route_unconfigured", "Supply the provider or select an existing provider run.")
        return record["provider"]

    def provider_successor_plan(self, provider=None, *, predecessor, reason="timeout"):
        if provider is None:
            provider = self._retained_provider(predecessor)
        if provider != "muse":
            raise CodeSenseiError("provider_unavailable", "This provider has no implemented local task adapter.", exit_code=3)
        from .muse_successor import plan
        return plan(self._store, predecessor=predecessor, reason=reason)

    def provider_successor(self, provider=None, *, predecessor, key, plan_digest, output, reason="timeout"):
        if provider is None:
            provider = self._retained_provider(predecessor)
        if provider != "muse":
            raise CodeSenseiError("provider_unavailable", "This provider has no implemented local task adapter.", exit_code=3)
        from .muse_successor import execute
        return execute(self._store, predecessor=predecessor, key=key, plan_digest=plan_digest, output=output, reason=reason)

    def provider_result_recovery_plan(self, provider=None, *, run_id):
        """Inspect sealed completion evidence without dispatch or staging."""
        if provider is None:
            provider = self._retained_provider(run_id)
        if provider != "muse":
            raise CodeSenseiError("provider_unavailable", "This provider has no implemented complete-result recovery adapter.", exit_code=3)
        from .muse_result_recovery import plan
        return plan(self._store, run_id=run_id)

    def recover_provider_result(self, provider=None, *, run_id, key, plan_digest, output):
        """Stage a separately recorded recovered proposal; never run a model."""
        if provider is None:
            provider = self._retained_provider(run_id)
        if provider != "muse":
            raise CodeSenseiError("provider_unavailable", "This provider has no implemented complete-result recovery adapter.", exit_code=3)
        from .muse_result_recovery import recover
        return recover(self._store, run_id=run_id, key=key, plan_digest=plan_digest, output=output)

    def configure_muse(self, configuration):
        """Register production intent only; never qualify or launch Muse."""
        from .muse_production import configure
        return configure(self._store, configuration)

    def muse_readiness(self, profile_id, configuration_digest):
        from .muse_production import readiness
        return readiness(self._store, profile_id, configuration_digest)

    def prepare_muse(self, spec, *, inputs):
        """Retain measured production inputs without granting runtime authority."""
        from .muse_preparation import prepare
        return prepare(self._store, spec, inputs=inputs)

    def muse_preparation(self, preparation_digest):
        from .muse_preparation import observe
        return observe(self._store, preparation_digest)

    def configure_muse_driver(self, configuration):
        from .muse_lifecycle import configure
        return configure(self._store, configuration)

    def configure_muse_capture(self, configuration):
        """Trusted original synthetic Muse registration, not a live capability grant."""
        from .muse_handoff import configure
        return configure(self._store, configuration)

    def configure_execution(self, **configuration):
        """Trusted operator fixture registration; task/worker JSON cannot call it."""
        from .admission import configure_execution
        return configure_execution(self._store, **configuration)

    def register_trial_document(self, document, *, operation_key):
        """Trusted offline history only; no registration can enable E1 dispatch."""
        from .trial_control import register_trial_document
        return register_trial_document(self._store, document, operation_key=operation_key)

    def configure_review(self, config_path, *, fixture_response=None, executable=None, python_executable=None):
        return self._workflow.configure_review(config_path, fixture_response=fixture_response, executable=executable, python_executable=python_executable)

    def configure_command_sandbox(self, executable_path):
        return self._workflow.configure_command_sandbox(executable_path)

    def configure_publication(self, gh_path, git_remote, *, qualification="synthetic"):
        return self._workflow.configure_publication(gh_path, git_remote, qualification=qualification)

    def authorize(self, run_id, *, decision_digest, scope, qualification=None):
        return self._workflow.authorize(run_id, decision_digest=decision_digest, scope=scope, qualification=qualification)

    def submit(self, spec, *, operation_key):
        return self._workflow.submit(spec, operation_key=operation_key)

    def validate_task(self, spec):
        return self._workflow.validate_task(spec)

    def advance(self, run_id, *, expected_step_id, predecessor_digest, operation_key, expected_revision,
                authority_id=None, expected_artifact_sha256=None):
        return self._workflow.start(run_id, mode="advance", expected_step_id=expected_step_id,
            predecessor_digest=predecessor_digest, operation_key=operation_key, expected_revision=expected_revision,
            authority_id=authority_id, expected_artifact_sha256=expected_artifact_sha256)

    def retry(self, run_id, *, expected_step_id, operation_key, expected_revision):
        return self._workflow.start(run_id, mode="retry", expected_step_id=expected_step_id,
            operation_key=operation_key, expected_revision=expected_revision)

    def start(self, run_id, *, operation_key, expected_revision, authority_id=None):
        return self._workflow.start(run_id, operation_key=operation_key, expected_revision=expected_revision, authority_id=authority_id)

    def muse_exposure(self):
        from .muse_exposure import view
        return view(self._store)

    def inspect(self, run_id):
        from .local_provider_runtime import inspect as configured
        current = configured(self._store, run_id)
        if current is not None:
            return current
        from .muse_experimental import inspect as provider_run
        experimental = provider_run(self._store, run_id)
        if experimental is not None:
            return experimental
        run = self._store.run(run_id)
        if run["schema_version"] in {"2.7", "2.10"}:
            from .steps import view
            summary = view(self._store, run)
            return run | {"next_actions":summary["next_actions"], "stop_reason":summary["stop_reason"]}
        return run

    def capabilities(self, run_id, *, mode="start"):
        """Current read-only scoped assessment, never dispatch authorization."""
        if type(mode) is not str or mode not in {"start", "restart", "native_resume", "observe", "cancel", "result"}:
            raise CodeSenseiError("execution_mode_unsupported", "Select an explicit supported observation mode.")
        run = self._store.run(run_id)
        spec = self._store.spec(run)
        if spec["schema_version"] == "2.12":
            from .muse_lifecycle import capabilities_view
            return capabilities_view(self._store, run, spec, mode)
        if spec["schema_version"] == "2.9":
            from .muse_handoff import capabilities_view
            return capabilities_view(self._store, run, spec, mode)
        binding, satisfied, decision, reasons = None, None, None, ["v1_runtime_unqualified"]
        if spec["schema_version"] in {"2.2", "2.3", "2.4", "2.5", "2.6"}:
            binding = spec["execution"]["binding_digest"]
            try:
                if mode not in {"start", "restart"}:
                    raise CodeSenseiError("execution_mode_unsupported", "This projection has no qualification for the selected mode.")
                from .admission import resolve
                snapshot, _, _ = resolve(self._store, spec, mode=mode)
                satisfied, decision, reasons = True, snapshot["decision"]["digest"], []
            except CodeSenseiError as exc:
                satisfied, reasons = False, [exc.code]
        return seal_versioned("capabilities-view", {"run_id": run_id, "revision": run["revision"], "mode": mode,
            "binding_digest": binding, "requirements_satisfied": satisfied, "decision_digest": decision,
            "reason_codes": reasons, "production_dispatch_allowed": False}, version="2.2")

    def result(self, run_id):
        """Read persisted outcomes/immutable references; never reconcile or launch.

        A completed worker remains distinct from independent acceptance. Raw
        Legacy worker views exclude raw bodies, runtime paths and logs. Configured
        provider views include private capture paths for local review; do not publish
        those records as public artifacts.
        """
        from .local_provider_runtime import inspect as configured
        current = configured(self._store, run_id)
        if current is not None:
            return current
        from .muse_experimental import inspect as provider_run
        experimental = provider_run(self._store, run_id)
        if experimental is not None:
            return experimental
        run = self._store.run(run_id)
        if run["schema_version"] in {"2.7", "2.10"}:
            from .steps import view
            return view(self._store, run)
        if self._store.spec(run)["schema_version"] == "2.12":
            from .muse_lifecycle import result_view
            return result_view(self._store, run)
        if self._store.spec(run)["schema_version"] == "2.9":
            from .muse_handoff import result_view
            return result_view(self._store, run)
        attempt = self._store.detail("attempts", run["attempts"][-1]["attempt_id"]) if run["attempts"] else None
        from .executors.observed_capture import validate_completed_run
        validate_completed_run(self._store, run)
        acceptance = self._store.detail("acceptances", run["acceptance_id"]) if run["acceptance_id"] else None
        if acceptance is not None:
            acceptance = validate("acceptance", acceptance)
            if (acceptance["run_id"] != run_id or acceptance["spec_digest"] != run["spec_digest"]
                    or acceptance["candidate"] != run["candidate"] or acceptance["qualification"] != run["qualification"]):
                raise CodeSenseiError("store_integrity", "The stored acceptance belongs to different immutable inputs.", exit_code=70)
        accepted = bool(acceptance and acceptance["decision"] == "accepted" and run["state"] in {"accepted", "publishing", "draft_published"})
        if run["state"] == "cancelled":
            outcome = "cancelled"
        elif accepted:
            outcome = "accepted"
        elif run["active_attempt_id"] or run["pending_effect_ids"]:
            outcome = "unknown" if run["state"] == "blocked" else "pending"
        elif attempt and attempt["status"] == "completed" and attempt.get("termination_confirmed"):
            outcome = "worker_completed"
        elif run["state"] == "failed":
            outcome = "failed"
        elif run["state"] == "blocked":
            outcome = "unknown"
        else:
            outcome = "pending"
        artifacts = []
        for evidence_id in run["evidence_ids"]:
            record = self._store.detail("evidence", evidence_id)
            artifacts.extend(record["artifacts"])
        if attempt:
            artifacts.extend(attempt.get("canonical_evidence_refs", []))
            if attempt.get("result_artifact"):
                artifacts.append(attempt["result_artifact"])
        unique = {item["sha256"]:item for item in artifacts}
        for key in unique:
            self._store.get_blob(key)
        packet_digest = None
        if attempt and attempt.get("canonical_packet"):
            version = attempt["canonical_packet"].get("schema_version")
            if version not in {"2.2", "2.3", "2.4", "2.5", "2.6"}:
                raise CodeSenseiError("store_integrity", "The stored packet version is unsupported.", exit_code=70)
            packet = validate_versioned("worker-packet", attempt["canonical_packet"], expected_version=version)
            mapping = validate_versioned("packet-projection", attempt["packet_projection"], expected_version=version)
            if mapping["canonical_packet_digest"] != packet["digest"] or mapping["wire_packet_digest"] != attempt["packet"]["digest"]:
                raise CodeSenseiError("store_integrity", "The stored canonical/wire packet identities disagree.", exit_code=70)
            if version in {"2.3", "2.4"}:
                spec = self._store.spec(run)
                if spec["schema_version"] != version:
                    raise CodeSenseiError("store_integrity", "The stored driver packet belongs to another task format.", exit_code=70)
                wire = validate_versioned("worker-packet", attempt["packet"], expected_version=version)
                dispatch = attempt["dispatch_admission"]
                expected = {"driver_config_digest":spec["execution"]["driver_config_digest"],
                            "provider_profile_digest":dispatch["provider"]["digest"]}
                if (digest(dispatch) != dispatch["digest"]
                        or packet["admission_digest"] != dispatch["digest"]
                        or mapping["projection_digest"] != dispatch["projection"]["digest"]
                        or packet["binding_digest"] != spec["execution"]["binding_digest"]
                        or packet["spec_digest"] != run["spec_digest"] or packet["run_id"] != run_id
                        or packet["attempt_id"] != attempt["attempt_id"] or packet["session_id"] != attempt["attempt_id"]
                        or canonical_bytes(packet) != canonical_bytes(wire)
                        or any(packet["bindings"][key] != value or mapping[key] != value for key,value in expected.items())
                        or mapping["session_id"] != packet["session_id"]
                        or any(mapping[key] != packet[key] for key in ("run_id","attempt_id","spec_digest","admission_digest"))):
                    raise CodeSenseiError("store_integrity", "The stored driver packet/context identities disagree.", exit_code=70)
            packet_digest = packet["digest"]
        return seal_versioned("result-view", {"run_id":run_id, "revision":run["revision"], "state":run["state"],
            "outcome":outcome, "independently_accepted":accepted, "acceptance_digest":digest(acceptance) if acceptance else None,
            "worker_result_digest":attempt["result_artifact"]["sha256"] if attempt and attempt.get("result_artifact") else None,
            "canonical_packet_digest":packet_digest, "evidence_artifacts": [unique[key] for key in sorted(unique)],
            "production_dispatch_allowed":False}, version="2.2")

    def handoff_rehearse(self, run_id, *, phase, spec_digest, authority_id, operation_key,
                         expected_revision, artifact_sha256=None):
        """Run one explicit synthetic campaign phase through the normal lifecycle."""
        from .artifact_handoff import campaign_spec, require_artifact_sha256, require_distinct_campaign_harnesses

        run = self._store.run(run_id)
        if (run["qualification"] != "synthetic" or type(authority_id) is not str or not authority_id
                or phase not in ("producer", "consumer")
                or (phase == "producer" and artifact_sha256 is not None)):
            raise CodeSenseiError("handoff_rehearsal_invalid", "Select a synthetic campaign phase and its existing authority.")
        spec = campaign_spec(self._store, run, spec_digest)
        require_distinct_campaign_harnesses(self._store, spec)
        if phase == "producer":
            return self.start(run_id, operation_key=operation_key, expected_revision=expected_revision,
                              authority_id=authority_id)
        require_artifact_sha256(artifact_sha256)
        predecessor = run["steps"][0]["receipt_digest"]
        if predecessor is None:
            raise CodeSenseiError("advance_not_ready", "The producer must complete before the consumer starts.", exit_code=3)
        return self.advance(run_id, expected_step_id=spec["steps"][1]["step_id"], predecessor_digest=predecessor,
                            operation_key=operation_key, expected_revision=expected_revision, authority_id=authority_id,
                            expected_artifact_sha256=artifact_sha256)

    def configured_handoff(self, **selection):
        from .configured_handoff import execute
        return execute(self._store, **selection)

    def configured_handoff_status(self, campaign_id):
        from .configured_handoff import status
        return status(self._store, campaign_id)

    def manager_handoff(self, phase, *, run_id, journal=None, operation_id=None):
        """Freeze, settle or read an offline keyed Manager handoff, never dispatch."""
        from .manager_handoff import handoff
        return handoff(self._store, phase, run_id=run_id, journal=journal, operation_id=operation_id)

    def manager_handoff_live(self, phase, *, run_id, live_profile=None, freeze_packet=None, settle_packet=None):
        """Freeze, settle or read an explicit qualified live-profile Manager handoff (#83)."""
        from .manager_handoff import live_handoff
        return live_handoff(
            self._store,
            phase,
            run_id=run_id,
            live_profile=live_profile,
            freeze_packet=freeze_packet,
            settle_packet=settle_packet,
        )

    def import_review_envelope(
        self,
        *,
        request_envelope,
        result_envelope,
        raw_diff,
        result_bytes,
        outcome_bytes,
        wheel_sha256,
        capabilities=None,
        expected_candidate=None,
        expected_policy_sha256=None,
        expected_route=None,
        allow_legacy_fixture=False,
        require_accepted=True,
        import_key=None,
        request_envelope_bytes=None,
        result_envelope_bytes=None,
    ):
        """Validate and optionally persist a #772 sensei.review/1.0 envelope with zero review reruns."""
        from .integrations.review_envelope_import import (
            import_review_envelope as _import_envelope,
            persist_and_replay_review_import,
        )
        if (request_envelope_bytes is None) != (result_envelope_bytes is None):
            raise CodeSenseiError("invalid_request", "Supply both original Review envelopes together or omit both.")
        receipt = _import_envelope(
            request_envelope=request_envelope,
            result_envelope=result_envelope,
            raw_diff=raw_diff,
            result_bytes=result_bytes,
            outcome_bytes=outcome_bytes,
            wheel_sha256=wheel_sha256,
            capabilities=capabilities,
            expected_candidate=expected_candidate,
            expected_policy_sha256=expected_policy_sha256,
            expected_route=expected_route,
            allow_legacy_fixture=allow_legacy_fixture,
            require_accepted=require_accepted,
        )
        if import_key is not None:
            # Historical dict-only callers supplied no wrapper file bytes. Keep their projection
            # readable without inventing originals or authorizing a settlement from it.
            originals = None
            if request_envelope_bytes is not None:
                originals = {"request_envelope": request_envelope_bytes, "result_envelope": result_envelope_bytes,
                             "diff": raw_diff, "result": result_bytes, "outcome": outcome_bytes}
            return persist_and_replay_review_import(self._store, import_key=import_key, receipt=receipt, originals=originals)
        return receipt

    def protocol_projection(
        self,
        provider,
        *,
        request,
        operation_key,
        subject,
        criteria_ids,
        policy_sha256,
        context_sha256,
        producer_revision,
        route_mode="fixture",
        excluded_providers=None,
        output=None,
        expected_plan_digest=None,
        expected_configuration_digest=None,
        handoff_digest=None,
        candidate_receipt=None,
        settled_receipt=None,
    ):
        """Project a keyed provider operation into closed sensei.task/1.0 and sensei.result/1.0 (#75)."""
        from .manager_handoff import _load, _load_live
        from .protocol_projections import project_provider_checkpoint, select_qualified_route
        configured = {row["provider"] for row in self.providers()["providers"]}
        route = select_qualified_route(
            provider,
            mode=route_mode,
            configured_providers=configured,
            excluded_providers=set(excluded_providers or ()),
        )
        try:
            operation = self.provider_operation(
                provider,
                request=request,
                operation_key=operation_key,
                output=output,
                expected_plan_digest=expected_plan_digest,
                expected_configuration_digest=expected_configuration_digest,
                handoff_digest=handoff_digest,
            )
        except CodeSenseiError as exc:
            if exc.code == "provider_operation_unresolved" or exc.effect_outcome == "uncertain":
                operation = {
                    "state": "blocked",
                    "provider": provider,
                    "native_state": "unknown",
                    "blockers": [{"code": exc.code, "effect_outcome": exc.effect_outcome}],
                }
            else:
                raise
        run_id = operation.get("run_id")
        store_verified_settled = False
        if settled_receipt is not None:
            stored_settled = None
            if run_id:
                stored_settled = _load_live(self._store, run_id, "settle") or _load(self._store, run_id, "settle")
            if stored_settled is None or canonical_bytes(stored_settled) != canonical_bytes(settled_receipt):
                raise CodeSenseiError(
                    "projection_receipt_unverified",
                    "Supplied settled receipt does not match an immutable Store settlement for this run.",
                    exit_code=3,
                    effect_outcome="not_sent",
                )
            settled_receipt = stored_settled
            store_verified_settled = True
        return project_provider_checkpoint(
            operation,
            subject=subject,
            base_commit=request["base_commit"],
            criteria_ids=criteria_ids,
            policy_sha256=policy_sha256,
            context_sha256=context_sha256,
            producer_revision=producer_revision,
            candidate_receipt=candidate_receipt,
            settled_receipt=settled_receipt,
            route_selection=route,
            store_verified_settled=store_verified_settled,
        )

    def requirement_handoff(self, phase, *, request=None, run_id=None):
        """Admit, freeze, settle, or read an opt-in requirement-driven story handoff (Code #101)."""
        from .requirement_handoff import handoff
        return handoff(self._store, phase, request=request, run_id=run_id)

    def story_routing(self, phase, *, request=None, run_id=None):
        """Select, execute, reconcile, freeze, or read a bounded story routing run (Code #99)."""
        from .story_routing import route_story
        return route_story(self._store, phase, request=request, run_id=run_id)

    def prepare_code_task(self, *, task_input, operation_key):
        """Record PreparedTask/v1 metadata offline (no worktree mutation or live dispatch).

        Matches ``story_routing`` and ``requirement_handoff``: trust is bounded by
        OS access to ``--state-dir`` and grants no execution, review, QA, or
        publication authority.
        """
        from .staged_workflow import prepare_code_task
        return prepare_code_task(self._store, task_input=task_input, operation_key=operation_key)

    def resolve_stage_route(self, config, stage, *, available_routes=None, required_capabilities=(), repository=None):
        """Resolve an exact stage route offline without hidden fallback or dispatch authority."""
        from .llm_routing import CodeRouteOverrides
        from .staged_workflow import STAGE_CONFIG_SCHEMA, resolve_stage_route
        return resolve_stage_route(
            config if config is not None else {"schema": STAGE_CONFIG_SCHEMA},
            stage,
            available_routes=available_routes,
            required_capabilities=required_capabilities,
            routing=CodeRouteOverrides.load(repository or Path.cwd()),
        )

    def project_stage_input(self, stage, request, *, sanitizer=None, input_version=1):
        """Project allowlisted fields into an offline outbound envelope (no live dispatch)."""
        from .staged_workflow import project_stage_input
        return project_stage_input(stage, request, sanitizer=sanitizer, input_version=input_version)

    def record_implementation_plan(self, **kwargs):
        """Record offline ImplementationPlan/v1 contract metadata (no worktree edit or authority)."""
        from .staged_workflow import record_implementation_plan
        return record_implementation_plan(self._store, **kwargs)

    def record_coder_proposal(self, **kwargs):
        """Record offline WorkerProposal/v1 contract metadata (claims are never evidence)."""
        from .staged_workflow import record_coder_proposal
        return record_coder_proposal(self._store, **kwargs)

    def record_self_review_findings(self, **kwargs):
        """Record offline RepairFindings/v1 metadata (never replaces ReviewSensei or QASensei)."""
        from .staged_workflow import record_self_review_findings
        return record_self_review_findings(self._store, **kwargs)

    def invalidate_staged_dependents(self, *, run_id, revised_stage, reason):
        """Invalidate dependent offline stage receipts after an upstream revision."""
        from .staged_workflow import invalidate_dependents
        return invalidate_dependents(self._store, run_id=run_id, revised_stage=revised_stage, reason=reason)

    def staged_workflow_status(self, *, run_id):
        """Inspect offline staged workflow receipts and invariants without mutating state."""
        from .staged_workflow import inspect_staged_workflow
        return inspect_staged_workflow(self._store, run_id=run_id)

    def explain_staged_workflow(self, config, *, overlay=None, overlay_dir=None, available_routes=None,
                                repository=None, invocation=None, max_repairs=1, workflow_version=1):
        """Inspect the resolved effective staged workflow offline (zero calls, zero writes)."""
        from .persona_workflow import explain_staged_workflow as _explain
        from .staged_workflow import STAGE_CONFIG_SCHEMA
        return _explain(
            config if config is not None else {"schema": STAGE_CONFIG_SCHEMA},
            overlay=overlay,
            overlay_dir=overlay_dir,
            available_routes=available_routes,
            repository=repository or Path.cwd(),
            invocation=invocation, max_repairs=max_repairs,
            workflow_version=workflow_version,
        )

    def run_staged_workflow(
        self,
        *,
        repository,
        base_commit,
        config,
        task,
        run_id,
        operation_key,
        max_repairs=1,
        worktree_output=None,
        stage_executor=None,
        available_routes=None,
        sanitization_mode="sanitize-and-continue",
        timeout_seconds=None,
        invocation=None,
        overlay=None,
        overlay_dir=None,
        base_run_id=None,
        build_receipt=None,
        authority_digest=None,
        sensei_dir=None,
        workspace_run_namespace=None,
        selected_context=None,
    ):
        """Execute the staged ImplementationPlanner -> Coder -> SelfReviewer workflow."""
        from .staged_runner import run_staged_workflow as _run
        return _run(
            self._store,
            repository=repository,
            base_commit=base_commit,
            config=config,
            task=task,
            run_id=run_id,
            operation_key=operation_key,
            max_repairs=max_repairs,
            worktree_output=worktree_output,
            stage_executor=stage_executor,
            available_routes=available_routes,
            sanitization_mode=sanitization_mode,
            timeout_seconds=timeout_seconds,
            invocation=invocation,
            overlay=overlay,
            overlay_dir=overlay_dir,
            base_run_id=base_run_id,
            build_receipt=build_receipt,
            authority_digest=authority_digest,
            sensei_dir=sensei_dir,
            workspace_run_namespace=workspace_run_namespace,
            selected_context=selected_context,
        )

    def replay_staged_workflow(self, *, run_id):
        """Replay a frozen staged workflow CandidateHandoff/v1 with zero new model calls."""
        from .staged_runner import replay_staged_workflow as _replay
        return _replay(self._store, run_id=run_id)

    def reconcile_staged_workflow(
        self,
        *,
        run_id,
        repository,
        base_commit,
        config,
        task,
        operation_key,
        max_repairs=1,
        worktree_output=None,
        stage_executor=None,
        original_status_probe=None,
        available_routes=None,
        sanitization_mode="sanitize-and-continue",
        timeout_seconds=None,
        invocation=None,
        overlay=None,
        overlay_dir=None,
        build_receipt=None,
        authority_digest=None,
        sensei_dir=None,
        workspace_run_namespace=None,
        selected_context=None,
    ):
        """Reconcile an interrupted staged workflow without blind redispatch."""
        from .staged_runner import reconcile_staged_workflow as _reconcile
        return _reconcile(
            self._store,
            run_id=run_id,
            repository=repository,
            base_commit=base_commit,
            config=config,
            task=task,
            operation_key=operation_key,
            max_repairs=max_repairs,
            worktree_output=worktree_output,
            stage_executor=stage_executor,
            original_status_probe=original_status_probe,
            available_routes=available_routes,
            sanitization_mode=sanitization_mode,
            timeout_seconds=timeout_seconds,
            invocation=invocation,
            overlay=overlay,
            overlay_dir=overlay_dir,
            build_receipt=build_receipt,
            authority_digest=authority_digest,
            sensei_dir=sensei_dir,
            workspace_run_namespace=workspace_run_namespace,
            selected_context=selected_context,
        )

    def workspace_capabilities(self):
        """Return CodeSensei's normative sensei.workspace.capabilities/1.0 matrix."""
        from .workspace_checkpoint import code_capability_matrix
        return code_capability_matrix()

    def export_workspace_run(self, *, sensei_dir, run_namespace, correlation_id=None, rebuild_status=True):
        """Export redacted immutable checkpoints/events/artifacts into Code's workspace run dir."""
        from .workspace_checkpoint import export_code_run_to_workspace
        return export_code_run_to_workspace(
            sensei_dir,
            run_namespace=run_namespace,
            store=self._store,
            correlation_id=correlation_id,
            rebuild_status=rebuild_status,
        )

    def inspect_workspace_run(self, *, sensei_dir, run_namespace):
        """Read-only inspection of a Code workspace run and verified exports."""
        from .workspace_checkpoint import inspect_code_workspace_run
        return inspect_code_workspace_run(sensei_dir, run_namespace=run_namespace)

    def candidate_receipt(self, *, repository, candidate, run_id=None, local_review_digest=None):
        from .candidate_receipt import receipt
        return receipt(self._store, repository=repository, candidate=candidate, run_id=run_id,
                       local_review_digest=local_review_digest)

    def record_build_receipt(self, request):
        """Verify source and persist an immutable sensei.code.build-receipt/1.0 record."""
        from .build_receipt import record_build_receipt as _record
        return _record(self._store, request)

    def read_build_receipt(self, *, operation_id=None, receipt_id=None):
        """Recover a persisted build receipt and attestation without rebuilding."""
        from .build_receipt import read_build_receipt as _read
        return _read(self._store, operation_id=operation_id, receipt_id=receipt_id)

    def verify_build_receipt(self, receipt, observation, *, expected=None, attestation=None):
        """Verify a build receipt against an observed artifact without mutating State."""
        from .build_receipt import verify_build_receipt as _verify
        return _verify(receipt, observation, expected=expected, attestation=attestation)

    def reconcile_delivery_integrity(
        self,
        *,
        contract,
        candidate,
        observed_operations,
        observed_checks,
        claims,
        operation_key,
        repository,
        build_receipt=None,
        candidate_receipt=None,
    ):
        """Reconcile a delivery contract against trusted Git inventories and observations (#135)."""
        from .delivery_integrity import reconcile_delivery_integrity as _reconcile
        return _reconcile(
            self._store,
            contract=contract,
            candidate=candidate,
            observed_operations=observed_operations,
            observed_checks=observed_checks,
            claims=claims,
            operation_key=operation_key,
            repository=repository,
            build_receipt=build_receipt,
            candidate_receipt=candidate_receipt,
        )

    def inspect_delivery_integrity(self, *, operation_key):
        """Read a retained IntegrityReceipt/v1 without re-running Git (#135)."""
        from .delivery_integrity import inspect_delivery_integrity as _inspect
        return _inspect(self._store, operation_key=operation_key)

    def verify_delivery_integrity(self, receipt, *, expected_contract=None):
        """Pure offline verification of an IntegrityReceipt/v1 with zero subprocesses (#135)."""
        from .delivery_integrity import verify_delivery_integrity_receipt as _verify
        return _verify(receipt, expected_contract=expected_contract)

    def build_candidate_handoff(
        self,
        *,
        integrity_receipt,
        task_revision,
        plan_revision=None,
        build_receipt=None,
        outstanding_gaps=(),
    ):
        """Build and persist a closed CandidateHandoff/v1 from a verified IntegrityReceipt/v1 (#135)."""
        from .delivery_integrity import build_candidate_handoff as _handoff
        return _handoff(
            self._store,
            integrity_receipt=integrity_receipt,
            task_revision=task_revision,
            plan_revision=plan_revision,
            build_receipt=build_receipt,
            outstanding_gaps=outstanding_gaps,
        )

    def inspect_candidate_handoff(self, *, handoff_digest):
        """Read and verify a retained CandidateHandoff/v1 by digest (#135)."""
        from .delivery_integrity import inspect_candidate_handoff as _inspect_handoff
        return _inspect_handoff(self._store, handoff_digest=handoff_digest)

    def handoff_proof(self, run_id, *, spec_digest, artifact_sha256=None):
        """Read back a stopped handoff with the expected task and artifact identities."""
        from .artifact_handoff import handoff_proof
        return handoff_proof(self._store, self._store.run(run_id), spec_digest=spec_digest,
                             artifact_sha256=artifact_sha256)

    def events(self, run_id, *, after_seq=0, limit=1000):
        return self._store.events(run_id, after_seq, limit)

    def cancel(self, run_id, *, operation_key, expected_revision):
        if self._store.setting("provider-run:" + run_id) is not None:
            from .local_provider_controls import request_cancel
            return request_cancel(self._store, run_id, operation_key=operation_key, expected_revision=expected_revision)
        return self._workflow.cancel(run_id, operation_key=operation_key, expected_revision=expected_revision)

    def retire_workspace(self, run_id, *, operation_key, expected_revision):
        return self._workflow.retire_workspace(run_id, operation_key=operation_key, expected_revision=expected_revision)

    def reconcile(self, run_id, *, operation_key, expected_revision, evidence=None):
        if self._store.setting("provider-run:" + run_id) is not None:
            if evidence is not None:
                raise CodeSenseiError("reconcile_evidence_unsupported", "Provider runs use their own reconcile controls.", exit_code=3)
            from .local_provider_controls import reconcile
            return reconcile(self._store, run_id, operation_key=operation_key, expected_revision=expected_revision)
        return self._workflow.reconcile(run_id, operation_key=operation_key, expected_revision=expected_revision, evidence=evidence)

    def resume(self, run_id, *, mode, operation_key, expected_revision, authority_id=None):
        return self._workflow.start(run_id, operation_key=operation_key, expected_revision=expected_revision, authority_id=authority_id, mode=mode)

    def verify(self, run_id, *, operation_key, expected_revision):
        return self._workflow.verify(run_id, operation_key=operation_key, expected_revision=expected_revision)

    def publish_intent(self, run_id):
        return self._workflow.publish_intent(run_id)

    def publish(self, run_id, *, intent_digest, operation_key, expected_revision):
        return self._workflow.publish(run_id, intent_digest=intent_digest, operation_key=operation_key, expected_revision=expected_revision)

    def export(self, run_id, *, output):
        run = self._store.run(run_id)
        # Never include private spec/task prose, profiles, sessions, process identities,
        # authority details, blob bytes, configured paths or command output.
        evidence = [self._store.detail("evidence", eid) for eid in run["evidence_ids"]]
        for record in evidence:
            for artifact in record["artifacts"]:
                self._store.get_blob(artifact["sha256"])
        events, cursor = [], 0
        while True:
            page = self._store.events(run_id, cursor)
            events.extend(page)
            if len(page) < 1000:
                break
            cursor = page[-1]["seq"]
        manifest = {"kind": "run_export", "schema_version": "1.0", "run": run, "events": events,
                    "evidence": [{key: record[key] for key in ("evidence_id", "type", "subject", "inputs", "result", "artifacts", "qualification")} for record in evidence], "raw_content_included": False}
        target = Path(output).absolute()
        for part in [target, *target.parents]:
            if part.is_symlink():
                raise CodeSenseiError("unsafe_export_path", "Export cannot traverse symbolic links.", exit_code=3)
        if target.exists():
            raise CodeSenseiError("export_exists", "Export destination must be new.")
        target.mkdir(mode=0o700, parents=True)
        destination = target / "manifest.json"
        fd = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as stream:
            stream.write(canonical_bytes(manifest))
        return {"run_id": run_id, "raw_content_included": False, "file": "manifest.json"}

    def doctor(self, *, profile_id=None, workspace=None, git_common_dir=None):
        from .executors.registry import default_runtime_requirements, executor_for
        if profile_id is None:
            return {**default_runtime_requirements(), "package_version": "0.1.0a1",
                    "tools": {name: bool(shutil.which(name)) for name in ("git", "codex", "gh", "review-sensei")},
                    "production_dispatch_qualified": False, "live_inference": False,
                    "diagnostic_scope": "Tool presence and static unmet requirements only; no runtime or provider was invoked."}
        profile = self._store.profile(profile_id)
        if workspace is None or git_common_dir is None:
            raise CodeSenseiError("doctor_workspace_required", "Model-free probes require an explicit disposable workspace and Git control path.")
        return executor_for(profile).doctor(workspace=workspace, control_dir=self._store.root, git_common_dir=git_common_dir)

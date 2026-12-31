"""Configured-provider selection and offline visibility conformance."""

from __future__ import annotations

import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from hashlib import sha256
from time import time
from typing import Protocol

from .context_contracts import ContextRequest, PinnedFile, PinnedInventory, SelectionManifest, _closed
from .errors import CodeSenseiError
from .validation import canonical_bytes, digest, loads

SELECTION = "configured-provider-selection/1"
BINDING = "configured-provider-selection-binding/1"
BINDING_V2 = "configured-provider-selection-binding/2"
PLAN_FORMAT = "configured-provider-task-plan/3"


def refuse(code: str, message: str) -> None:
    raise CodeSenseiError(code, message, exit_code=3, effect_outcome="not_sent")


@dataclass(frozen=True)
class ObservedSelection:
    """The approved context contracts and their intersection with native file roles."""

    subject: ContextRequest
    manifest: bytes
    reads: tuple[str, ...]
    creates: frozenset[str]
    native_scopes: str

    def bind(self, *, identity, commit, tree, read_context, writable_outputs) -> dict:
        subject = self.subject.to_document()
        if (subject["repo"], subject["base_commit"], subject["base_tree"]) != (identity, commit, tree):
            refuse("provider_selection_subject_changed", "The context subject differs from the observed repository base.")
        actual_creates = {path for path, value in writable_outputs.items() if value is None}
        if actual_creates != self.creates:
            refuse("provider_selection_baseline_changed", "The selected output baseline or required absence differs.")
        observed = {
            path: PinnedFile(value["sha256"], value["bytes"])
            for group in (read_context, writable_outputs) for path, value in group.items() if value is not None
        }
        manifest = SelectionManifest(
            loads(self.manifest), request=self.subject, inventory=PinnedInventory(identity, commit, tree, observed),
        )
        manifest.require_ready()
        if {row["path"] for row in manifest.to_document()["evidence"] if row["disposition"] == "selected"} != set(observed):
            refuse("provider_selection_scope_denied", "The selected source does not cover the complete native output baselines.")
        return {
            "format": BINDING_V2,
            "request_digest": subject["digest"],
            "task_digest": subject["task_digest"],
            "selection_digest": manifest.to_document()["digest"],
            "native_scope_digest": self.native_scopes,
            "max_input_bytes": subject["budget"]["max_input_bytes"],
            "edit_operations": {row["path"]: row["operation"] for row in subject["edit_targets"]},
        }


def observe_selection(value: dict, *, task: str, reads: list[str], writes: list[str]) -> ObservedSelection:
    """Validate scopes before fetching any source, including excluded candidates."""
    canonical_bytes(value)
    if type(value) is not dict or set(value) != {"format", "context_request", "selection_manifest"} or value["format"] != SELECTION:
        refuse("provider_selection_invalid", "Supply an explicit versioned context request and manifest.")
    context = ContextRequest(value["context_request"])
    subject = context.to_document()
    manifest = _closed("selection-manifest", value["selection_manifest"])
    selected = {row["path"] for row in manifest["evidence"] if row["disposition"] == "selected"}
    targets = {row["path"]: row["operation"] for row in subject["edit_targets"]}
    creates = frozenset(path for path, operation in targets.items() if operation == "create")
    native_reads, native_writes = set(reads), set(writes)
    baselines = native_writes - creates
    native_scope = digest({"read_paths": reads, "writable_paths": writes})
    if (subject["mode"], subject["stage"], subject["attempt"], subject["allow_partial"]) != ("selected", "proposal", 1, False) or (
        subject["input_refs"] or any(path.endswith("/") for path in subject["required_reads"])
    ):
        refuse("provider_selection_unsupported", "Configured selection requires one complete first-attempt plan with literal mandatory reads.")
    if subject["task_digest"] != digest({"task": task}) or manifest["request_digest"] != subject["digest"]:
        refuse("provider_selection_subject_changed", "The context request or manifest is for a different task.")
    if (subject["policy"]["scope_digest"] != native_scope
            or set(targets) != native_writes or not set(subject["required_reads"]) <= native_reads
            or not set(subject["candidates"]) <= native_reads | baselines
            or not baselines <= selected or not selected <= native_reads | baselines):
        refuse("provider_selection_scope_denied", "The selection differs from the authorized read or output roles.")
    return ObservedSelection(context, canonical_bytes(manifest), tuple(sorted(selected - baselines)),
                             creates, native_scope)


def validate_selection_binding(binding: object, writable_outputs: dict) -> None:
    from .local_provider_controls import _sha

    fields = {
        "format", "request_digest", "task_digest", "selection_digest", "native_scope_digest", "max_input_bytes",
    }
    if (type(binding) is not dict or not (
            binding.get("format") == BINDING and set(binding) == fields
            or binding.get("format") == BINDING_V2 and set(binding) == fields | {"edit_operations"})
        or not all(_sha(binding[key]) for key in ("request_digest", "task_digest", "selection_digest", "native_scope_digest"))
        or type(binding["max_input_bytes"]) is not int or not 1 <= binding["max_input_bytes"] <= 8 * 1048576):
        refuse("provider_selection_invalid", "The task plan requires a sealed configured selection binding.")
    if binding["format"] == BINDING_V2:
        operations = binding["edit_operations"]
        if type(operations) is not dict or set(operations) != set(writable_outputs) or any(
            operation not in ("modify", "delete", "create")
            or (operation == "create") != (writable_outputs[path] is None)
            for path, operation in operations.items()
        ):
            refuse("provider_selection_invalid", "Each writable baseline must match its bound edit operation.")


def prompt_request(plan: dict) -> dict:
    request = {key: plan[key] for key in (
        "base_commit", "base_tree", "task", "provider", "backend", "model", "reasoning_effort",
        "context_policy", "artifact_format", "read_context", "writable_outputs",
    )}
    if plan["format"] == PLAN_FORMAT and plan["selection"]["format"] == BINDING_V2:
        request["edit_operations"] = plan["selection"]["edit_operations"]
    return request


def check_projected_prompt(plan: dict, prompt: bytes) -> None:
    """Require one identical file projection for the prompt and local snapshot."""
    if len(prompt) > plan["selection"]["max_input_bytes"]:
        refuse("provider_capacity_insufficient", "The assembled sanitized prompt exceeds the selected input allowance.")
    _, separator, payload = prompt.partition(b"\n")
    if not separator or not payload.endswith(b"\n"):
        refuse("provider_selection_projection_changed", "The selected prompt framing changed.")
    decoded = loads(payload)
    if (type(decoded) is not dict or set(decoded) != {"bundle_digest", "request"}
            or decoded["bundle_digest"] != plan["digest"]
            or decoded.get("request") != prompt_request(plan)):
        refuse("provider_selection_projection_changed", "Prompt and disposable workspace must use the same screened snapshots.")


def _validate_response(plan, response, **limits):
    from .local_provider_artifacts import validate_response

    artifact = validate_response(plan, response, **limits)
    # Historical bindings remain readable. Fresh preparation always binds operations.
    if plan["selection"]["format"] == BINDING_V2:
        operations = plan["selection"]["edit_operations"]
        for file in artifact.to_dict()["files"]:
            operation = "create" if file["before"] is None else "delete" if file["after"] is None else "modify"
            if operations[file["path"]] != operation:
                refuse("provider_selection_operation_denied", "The proposal differs from an approved edit operation.")
    return artifact


class FixtureExchange(Protocol):
    """Trusted synchronous test double. Bound local waits to ``fixture_deadline_ms()``."""

    def __call__(self, prompt: bytes, *, max_response_bytes: int) -> bytes: ...


@dataclass(frozen=True)
class _Fixture:
    exchange: FixtureExchange
    plan_digest: str
    configuration_digest: str


_fixture: ContextVar[_Fixture | None] = ContextVar("configured_selection_fixture", default=None)
_fixture_deadline: ContextVar[int | None] = ContextVar("configured_selection_fixture_deadline", default=None)


def fixture_deadline_ms() -> int | None:
    """Return the reserved Unix-ms cutoff during an exchange, or None outside it."""
    return _fixture_deadline.get()


@contextmanager
def selection_fixture(
    exchange: FixtureExchange, *, plan_digest: str, configuration_digest: str,
) -> Iterator[None]:
    """Explicit local conformance seam. Never qualifies or launches a native provider."""
    if _fixture.get() is not None or not callable(exchange):
        refuse("provider_selection_unsupported", "Use one explicitly bound offline exchange per task.")
    token = _fixture.set(_Fixture(exchange, plan_digest, configuration_digest))
    try:
        yield
    finally:
        _fixture.reset(token)


def require_fixture(config, plan, *, independent: bool) -> FixtureExchange:
    fixture = _fixture.get()
    if (fixture is None or not independent or config["provider"] != "codex"
            or config["format"] != "configured-provider-profile/1"
            or config["adapter_configuration"]["runtime_closure"]["kind"] != "native"
            or plan["context_policy"] != "native-only"
            or (fixture.plan_digest, fixture.configuration_digest) != (plan["digest"], config["digest"])):
        refuse("provider_selection_transport_unsupported",
               "Selected native dispatch requires independently proven tool visibility. Only the bound offline fixture is supported.")
    return fixture.exchange


def content_sha(raw: bytes) -> str:
    return sha256(raw).hexdigest()


def _fixture_claim(record):
    return {
        "format": "configured-provider-claim/1", "run_id": record["run_id"],
        "plan_digest": record["request_digest"], "intent_digest": record["intent_digest"],
        "configuration_digest": record["configuration_digest"], "reserved_controller_submissions": 1,
        "remote_usage": "not_sent", "automatic_retry_allowed": False,
    }


def run_fixture(store, config, plan, prompt, *, request, output, run_id, deadline_ms, admit, mode, exchange):
    """Exercise the configured owner without launching a native client or tools."""
    from tempfile import TemporaryDirectory

    from . import local_provider_runtime as owner
    from .artifact_io import read_regular
    from .local_provider_controls import _read_run
    from .local_provider_tasks import verify_task
    from .local_provider_workspace import prepare_owned_workspace, verify_owned_workspace
    from .supervised_pilot import _destination, _write
    from .validation import screen_sensitive

    def remaining():
        seconds = (deadline_ms - time() * 1000) / 1000
        if seconds <= 0:
            refuse("provider_deadline_expired", "The selected fixture deadline expired.")
        return seconds

    verify_task(plan, repository=request["repository"], sanitization_mode=mode, selection_request=request)
    remaining()
    if output is None:
        parent = store.root / "provider-output"
        parent.mkdir(mode=0o700, exist_ok=True)
        output = str(parent / run_id)
    root = _destination(output)
    root.mkdir(mode=0o700)
    control = root / "control"
    control.mkdir(mode=0o700)
    _write(control, "plan.json", canonical_bytes(plan))
    _write(control, "prompt.txt", prompt)
    record = owner._event(store, {
        "format": "configured-provider-run/1", "provider": plan["provider"], "backend": plan["backend"],
        "run_id": run_id, "revision": 0, "request_digest": plan["digest"], "intent_digest": plan["intent_digest"],
        "configuration_digest": config["digest"], "output": str(root), "control_root": str(control),
        "controller_submissions": 0, "remote_usage": "not_sent", "automatic_retry_allowed": False,
        "patch_applied": False, "acceptance_allowed": False, "production_dispatch_allowed": False,
        "fixture_only": True, "limits": config["limits"],
    }, root, "preflight")
    claimed = False

    def record_stop(state=None, **details):
        try:
            # A failed event write can leave a newer event file or SQLite revision.
            current = _read_run(store, run_id, required_format="configured-provider-run/1")
            if current is None or current[0] != record:
                raise ValueError("Fixture revision changed.")
            claim = store.setting("configured-provider-claim:" + record["intent_digest"])
            reserved = claim is not None and canonical_bytes(claim) == canonical_bytes(_fixture_claim(record))
            if not reserved and (claimed or claim is not None and (
                type(claim) is not dict or not owner._reserved_id(claim.get("run_id")) or claim["run_id"] == run_id
            )):
                raise ValueError("Fixture claim could not be verified.")
            owner._event(store, record, root, state or ("failed" if reserved else "blocked"),
                         controller_submissions=claim["reserved_controller_submissions"] if reserved else 0,
                         **details)
        except (CodeSenseiError, OSError, ValueError, sqlite3.Error):
            raise CodeSenseiError(
                "provider_history_conflict", "The selected fixture history could not be verified; preserve it.",
                exit_code=4, effect_outcome="uncertain",
            ) from None

    try:
        # The fixture adapter receives only bytes. The product separately
        # stages, inventories and removes the disposable repository.
        with TemporaryDirectory(prefix=".selected-workspace-", dir=root) as workspace:
            receipt = prepare_owned_workspace(plan, workspace=workspace, control_root=control,
                                              remaining_seconds=remaining())
            receipt_bytes = canonical_bytes(receipt)
            _write(control, "workspace.json", receipt_bytes)
            visibility = {
                "selection_digest": plan["selection"]["selection_digest"],
                "workspace_receipt_sha256": content_sha(receipt_bytes),
                "prompt_sha256": content_sha(prompt),
                "staged_files": sum(item["snapshot"] is not None for item in receipt["files"].values()),
                "git_head": receipt["head"], "git_tree": receipt["tree"],
                "model_tools": "none", "native_containment": "unqualified",
            }
            admit(config, plan)
            verify_task(plan, repository=request["repository"], sanitization_mode=mode, selection_request=request)
            verify_owned_workspace(plan, workspace=workspace, receipt=receipt, remaining_seconds=remaining())
            check_projected_prompt(plan, prompt)
            read_regular(control, "prompt.txt", max_bytes=len(prompt), expected_sha256=visibility["prompt_sha256"],
                         private=True, expected_mode=0o400)
            read_regular(control, "workspace.json", max_bytes=len(receipt_bytes),
                         expected_sha256=visibility["workspace_receipt_sha256"], private=True, expected_mode=0o400)
            if owner._cancelled(store, record, control):
                refuse("cancel_pending", "The selected fixture is cancelled.")
            remaining()
            owner._claim(store, record, plan, task=request["task"])
            claimed = True
            record = owner._event(store, record, root, "starting", controller_submissions=1,
                                  workspace_visibility=visibility)
            limit = min(config["limits"][key] for key in ("max_output_bytes", "max_record_bytes", "max_proposal_bytes"))
            remaining()
            deadline_token = _fixture_deadline.set(deadline_ms)
            try:
                response_bytes = exchange(prompt, max_response_bytes=limit)
            except Exception:
                remaining()
                refuse("provider_selection_fixture_failed", "The offline fixture exchange stopped.")
            finally:
                _fixture_deadline.reset(deadline_token)
            remaining()
            if type(response_bytes) is not bytes or not 0 < len(response_bytes) <= limit:
                refuse("provider_capacity_insufficient", "The offline fixture response exceeds the configured allowance.")
            response = loads(response_bytes, max_bytes=limit)
            screen_sensitive(response)
            verify_owned_workspace(plan, workspace=workspace, receipt=receipt, remaining_seconds=remaining())
            verify_task(plan, repository=request["repository"], sanitization_mode=mode, selection_request=request)
            if owner._cancelled(store, record, control):
                refuse("cancel_pending", "The selected fixture is cancelled.")
            artifact = _validate_response(plan, response, max_proposal_bytes=limit,
                                          max_patch_bytes=owner._adapters().patch_limit(config["format"]))
            remaining()
        _write(root, "response.json", canonical_bytes(response))
        _write(root, "proposed.patch", artifact.patch_bytes)
        _write(root, "proposal.json", artifact.manifest_json)
        return owner._event(store, record, root, "fixture_proposal_ready",
                            proposal=artifact.to_dict(), proposal_path=str(root / "proposed.patch"),
                            workspace_retired=True)
    except (CodeSenseiError, OSError, sqlite3.Error) as exc:
        code = getattr(exc, "code", "provider_local_io")
        record_stop(error=code)
        refuse(code, "The selected fixture stopped; inspect the retained local attempt.")
    except KeyboardInterrupt:
        record_stop("interrupted")
        raise


def verify_fixture_result(store, result: dict) -> None:
    """Authenticate retained synthetic evidence for replay without another exchange."""
    from pathlib import Path

    from .artifact_io import read_regular
    from .local_provider_tasks import validate_plan
    from .validation import MAX_DOCUMENT_BYTES, screen_sensitive

    root, control = Path(result["output"]), Path(result["control_root"])

    def read(directory, filename, maximum=MAX_DOCUMENT_BYTES, expected=None):
        return read_regular(directory, filename, max_bytes=maximum, expected_sha256=expected,
                            private=True, expected_mode=0o400)

    if result.get("fixture_only") is not True or result.get("workspace_retired") is not True:
        refuse("provider_history_conflict", "The offline fixture record is incomplete.")
    plan_raw = read(control, "plan.json")
    plan = validate_plan(loads(plan_raw))
    claim = store.setting("configured-provider-claim:" + result["intent_digest"])
    if claim != _fixture_claim(result) or (plan["format"] != PLAN_FORMAT or plan["digest"] != result["request_digest"]
          or canonical_bytes(plan) != plan_raw):
        refuse("provider_history_conflict", "The retained fixture claim or task plan changed.")
    visibility = result["workspace_visibility"]
    receipt = loads(read(control, "workspace.json", expected=visibility["workspace_receipt_sha256"]))
    prompt = read(control, "prompt.txt", expected=visibility["prompt_sha256"])
    check_projected_prompt(plan, prompt)
    if (plan["selection"]["selection_digest"] != visibility["selection_digest"]
            or receipt["plan_digest"] != plan["digest"] or receipt["digest"] != digest(receipt)
            or (receipt["head"], receipt["tree"]) != (visibility["git_head"], visibility["git_tree"])
            or visibility["model_tools"] != "none" or visibility["native_containment"] != "unqualified"):
        refuse("provider_history_conflict", "Retained fixture visibility does not bind to the proposal.")
    bounds = result["limits"]
    limit = min(bounds[key] for key in ("max_output_bytes", "max_record_bytes", "max_proposal_bytes"))
    proposal = result["proposal"]
    response = loads(read(root, "response.json", maximum=limit, expected=proposal["response_sha256"]))
    screen_sensitive(response)
    artifact = _validate_response(plan, response, max_proposal_bytes=limit)
    if (artifact.to_dict() != proposal or artifact.manifest_json != read(root, "proposal.json")
            or artifact.patch_bytes != read(root, "proposed.patch", expected=proposal["patch_sha256"])):
        refuse("provider_history_conflict", "Retained fixture proposal changed.")

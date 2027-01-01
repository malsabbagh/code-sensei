"""Private context receipts for the native staged checkpoint journal."""
from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path

from .context_contracts import (
    ContextRequest,
    PinnedFile,
    PinnedInventory,
    SelectionManifest,
    path_in_scope,
)
from .context_enrichment import OVERLAY_PORT
from .context_preflight import FinalPacket, Preflight, _verify_pages
from .errors import CodeSenseiError
from .staged_evidence import (
    capacity_error,
    pinned_context_entries,
    read_exact_pinned_sources,
)
from .validation import (
    canonical_bytes,
    digest,
    loads,
    screen_sensitive,
    stage_projection_digest,
)

_LEGACY_SCHEMA = "sensei.code.context-checkpoint/1"
_SCHEMA = "sensei.code.context-checkpoint/2"
_REF = "context_binding_sha256"
_INDEX = "context_stage_refs"
_AUTHORITY = "context_authority"
_SHA = re.compile(r"[0-9a-f]{64}")
_PROVIDER_STAGES = {"plan": "ImplementationPlanner", "attempt": "Coder", "self-review": "SelfReviewer"}


def _refuse(code="context_checkpoint_invalid"):
    raise CodeSenseiError(
        code, "The admitted context could not be verified against its native checkpoint.",
        exit_code=4, recovery=[{"action": "preserve_and_reconcile_original_context"}],
    )


def _sha(value):
    return type(value) is str and _SHA.fullmatch(value) is not None


@dataclass(frozen=True)
class ContextAuthority:
    """Product-observed authority for the current grant, policy and optional hints."""

    policy_digest: str
    scope_digest: str
    overlay_digest: str | None = None

    def document(self):
        if (not _sha(self.policy_digest) or not _sha(self.scope_digest)
                or self.overlay_digest is not None and not _sha(self.overlay_digest)):
            _refuse("context_authority_invalid")
        return {"policy_digest": self.policy_digest, "scope_digest": self.scope_digest,
                "overlay_digest": self.overlay_digest}


@dataclass(frozen=True, repr=False)
class StageContextInput:
    """The native stage after normal packet assembly. Keep bytes in process."""

    stage: str
    attempt: int
    task_digest: str
    base_tree: str
    route: str
    schema_digest: str
    read_scopes: tuple[str, ...]
    write_scopes: tuple[str, ...]
    envelope: dict
    wire: bytes


@dataclass(frozen=True, repr=False)
class ContextAdmission:
    """The trusted product's ready preview and live final packet for this stage."""

    request: ContextRequest
    preview: Preflight
    final: FinalPacket


@dataclass(frozen=True, repr=False)
class ContextCheckpoint:
    """Opt-in native adapter. Admit runs only for stages without an original intent."""

    authority: ContextAuthority
    admit: Callable[[StageContextInput], ContextAdmission] | None = None
    verify_overlay: Callable[[str], bool] | None = None


def authority_document(context):
    if context is None:
        return None
    if (type(context) is not ContextCheckpoint or type(context.authority) is not ContextAuthority
            or context.admit is not None and not callable(context.admit)
            or context.verify_overlay is not None and not callable(context.verify_overlay)):
        _refuse("context_authority_invalid")
    return context.authority.document()


def require_authority(record, current):
    if record.get(_AUTHORITY) != current:
        _refuse("context_authority_changed")


def _stage_identity(stage_key):
    role, _, suffix = stage_key.partition(":")
    if stage_key == "plan":
        return _PROVIDER_STAGES[role], 1
    if role == "advisory":
        stage, separator, suffix = suffix.rpartition(":")
        if separator and stage and suffix.isascii() and suffix.isdecimal() and len(suffix) <= 16:
            return stage, int(suffix) + 1
    if role in ("attempt", "self-review") and suffix.isascii() and suffix.isdecimal() and len(suffix) <= 16:
        return _PROVIDER_STAGES[role], int(suffix) + 1
    return None


def _check_subject(subject, journal, stage_key, base_tree):
    authority = journal[_AUTHORITY]
    expected = (journal["repo"], journal["base_commit"], base_tree, journal["task_digest"],
                _stage_identity(stage_key), authority["policy_digest"], authority["scope_digest"])
    observed = (subject["repo"], subject["base_commit"], subject["base_tree"], subject["task_digest"],
                (subject["stage"], subject["attempt"]), subject["policy"]["digest"],
                subject["policy"]["scope_digest"])
    if expected != observed:
        _refuse("context_subject_changed")
    overlay = _overlay_ref(subject)
    if overlay is not None and overlay != authority["overlay_digest"]:
        _refuse("context_overlay_binding_mismatch")


def _overlay_ref(subject):
    return next((ref["digest"] for ref in subject["input_refs"] if ref["port"] == OVERLAY_PORT), None)


def _require_overlay(checkpoint, address):
    try:
        verified = (checkpoint is not None and checkpoint.verify_overlay is not None
                    and checkpoint.verify_overlay(address))
    except (CodeSenseiError, OSError, ImportError, TypeError, ValueError):
        _refuse("context_overlay_frozen_unavailable")
    if verified is not True:
        _refuse("context_overlay_frozen_unavailable")


def _within_native_scope(requested, permitted):
    return all(any(path_in_scope(scope, grant) for grant in permitted) for scope in requested)


def _inventory(root, subject, manifest):
    """Reobserve only metadata and the frozen complete source, never the index."""
    scopes = set(subject["required_reads"])
    rows = manifest["evidence"]
    candidates = set(subject["candidates"])
    approved = candidates
    if subject["mode"] == "full":
        scopes.update(subject["read_scopes"] + subject["write_scopes"])
        approved = {row["path"] for row in rows}
    directories = {scope for scope in scopes if scope.endswith("/")}
    paths = (scopes - directories) | candidates
    targets = {entry["path"] for entry in subject["edit_targets"] if entry["operation"] == "create"}
    source_items = subject["budget"]["max_evidence_items"] - len(targets)
    if len(rows) > source_items:
        _refuse()
    parents = {parent.as_posix() for path in targets for parent in Path(path).parents} - {"."}
    try:
        entries = pinned_context_entries(root, subject["base_tree"], paths=paths | targets | parents,
                                         required_dirs=directories, approved_paths=approved, max_entries=source_items)
    except CodeSenseiError as exc:
        if exc.code == "stage_required_source_missing":
            _refuse("context_source_changed")
        raise
    if targets.intersection(entries) or any(entries.get(path, b"tree") != b"tree" for path in parents):
        _refuse("context_source_changed")
    occupied = {path: None for path, kind in entries.items() if kind != b"tree"}
    selected = {row["path"] for row in rows if row["disposition"] == "selected"}
    if not selected <= occupied.keys():
        _refuse("context_source_changed")
    sources = read_exact_pinned_sources(root, subject["base_tree"], selected,
                                        max_source_bytes=subject["budget"]["max_source_bytes"],
                                        expected_blobs={})
    occupied.update((row["path"], PinnedFile(row["sha256"], len(row["content"].encode())))
                    for row in sources)
    return PinnedInventory(subject["repo"], subject["base_commit"], subject["base_tree"], occupied), sources


def _manifest(request, document, root):
    inventory, sources = _inventory(root, request.to_document(), document)
    manifest = SelectionManifest(document, request=request, inventory=inventory)
    manifest.require_ready()
    return sources


def _native_pins(journal, stage_key, operation_id, fingerprint):
    return {
        "run_id": journal["run_id"],
        "operation_id": operation_id,
        "stage_key": stage_key,
        "task_digest": journal["task_digest"],
        "input_fingerprint": fingerprint,
        "workflow_digest": journal["effective_workflow_digest"],
        "workflow_overlay_digest": journal["overlay_sha256"],
        "native_authority_digest": journal["authority_digest"],
        "context_authority": journal[_AUTHORITY],
    }


def _load(store, journal, stage_key, entry, *, checkout=None, base_tree=None):
    address = entry.get(_REF)
    if not _sha(address):
        _refuse("context_checkpoint_missing")
    try:
        raw = store.get_blob(address)
        record = loads(raw)
        if type(record) is not dict:
            _refuse()
        schema = record.get("schema")
        fields = {"schema", "native", "request", "manifest", "input", "selection_digest"}
        if schema == _SCHEMA:
            fields.add("selector_digest")
        if (sha256(raw).hexdigest() != address or canonical_bytes(record) != raw
                or set(record) != fields or schema not in (_LEGACY_SCHEMA, _SCHEMA)
                or not _sha(record["selection_digest"])
                or (schema == _SCHEMA and not _sha(record["selector_digest"]))
                or not _sha(entry.get("input_fingerprint"))
                or record["native"] != _native_pins(journal, stage_key, entry["native_operation_id"],
                                                    entry["input_fingerprint"])):
            _refuse()
        inputs = record["input"]
        if (type(inputs) is not dict or set(inputs) != {
            "envelope_digest", "wire_digest", "wire_bytes", "schema_digest",
        }
                or not all(_sha(inputs[key]) for key in ("envelope_digest", "wire_digest", "schema_digest"))
                or type(inputs["wire_bytes"]) is not int or inputs["wire_bytes"] < 1):
            _refuse()
        request = ContextRequest(record["request"])
        subject = request.to_document()
        if schema == _SCHEMA and inputs["wire_bytes"] > subject["budget"]["max_input_bytes"]:
            _refuse()
        _check_subject(subject, journal, stage_key, base_tree or subject["base_tree"])
        manifest = record["manifest"]
        # Version 1 kept only the selector plan digest, whose inputs are not retained.
        # Version 2 binds the admitted selection to the manifest of complete-file evidence.
        if (type(manifest) is not dict or manifest.get("request_digest") != subject["digest"]
                or manifest.get("digest") != digest(manifest) or manifest.get("outcome") != "ready"
                or (schema == _SCHEMA and record["selection_digest"] != manifest["digest"])):
            _refuse()
        if checkout is not None:
            _manifest(request, manifest, checkout)
        return record
    except (CodeSenseiError, KeyError, TypeError, ValueError, OSError) as exc:
        if getattr(exc, "code", "") in {"blob_missing", "context_checkpoint_missing"}:
            _refuse("context_checkpoint_missing")
        _refuse()


def stage_refs(journal):
    return {key: entry.get(_REF) for key, entry in journal.get("stages", {}).items()
            if _stage_identity(key) is not None}


def verify_history(store, journal, *, checkout=None, base_tree=None, checkpoint=None):
    """Verify each bound intent before recovery probes or terminal replay."""
    if _AUTHORITY not in journal:
        if any(_REF in entry for entry in journal.get("stages", {}).values()):
            _refuse()
        return
    refs = stage_refs(journal)
    if type(journal[_AUTHORITY]) is not dict or journal.get(_INDEX, {}) != refs:
        _refuse("context_checkpoint_missing" if None in refs.values() else "context_checkpoint_invalid")
    overlays = set()
    for stage_key in refs:
        record = _load(store, journal, stage_key, journal["stages"][stage_key],
                       checkout=checkout, base_tree=base_tree)
        overlay = _overlay_ref(record["request"])
        if overlay is not None:
            overlays.add(overlay)
    if checkout is not None:
        for overlay in overlays:
            _require_overlay(checkpoint, overlay)


def record_stage_ref(journal, stage_key, entry):
    """Commit the intent and its reference together in the native journal."""
    if _AUTHORITY not in journal or _stage_identity(stage_key) is None:
        return
    prior = journal.get("stages", {}).get(stage_key)
    if (entry.get("acknowledgment_state") == "intent_committed" and prior is not None
            and prior.get("acknowledgment_state") not in {"intent_committed", "not_sent"}):
        _refuse("context_reconcile_required")
    address = entry.get(_REF)
    if not _sha(address):
        _refuse("context_checkpoint_missing")
    refs = journal.setdefault(_INDEX, {})
    if refs.setdefault(stage_key, address) != address:
        _refuse()


def require_dispatch_intent(store, journal, stage_key):
    """Only a recorded original stage intent can advance to a possible send."""
    if _AUTHORITY not in journal:
        return
    entry = journal.get("stages", {}).get(stage_key)
    if (type(entry) is not dict or entry.get("acknowledgment_state") != "intent_committed"
            or entry.get("dispatched") is not False
            or entry.get(_REF) != journal.get(_INDEX, {}).get(stage_key)):
        _refuse("context_checkpoint_missing")
    _load(store, journal, stage_key, entry)


def bind_stage(store, journal, checkpoint, *, checkout, stage_key, operation_id, fingerprint, stage_input):
    """Write the immutable blob before the caller commits its original native intent."""
    entry = journal["stages"].get(stage_key)
    inputs = {"envelope_digest": stage_projection_digest(stage_input.envelope),
              "wire_digest": sha256(stage_input.wire).hexdigest(), "wire_bytes": len(stage_input.wire),
              "schema_digest": stage_input.schema_digest}
    if entry is not None:
        record = _load(store, journal, stage_key, entry, base_tree=stage_input.base_tree)
        if (entry["native_operation_id"] != operation_id or entry["input_fingerprint"] != fingerprint
                or record["input"] != inputs):
            _refuse("context_input_changed")
        return {_REF: entry[_REF], "input_fingerprint": fingerprint}

    if checkpoint.admit is None:
        _refuse("context_admission_required")
    admission = checkpoint.admit(stage_input)
    if type(admission) is not ContextAdmission:
        _refuse()
    request, preview, final = admission.request, admission.preview, admission.final
    if type(request) is not ContextRequest or type(preview) is not Preflight or type(final) is not FinalPacket:
        _refuse()
    subject = request.to_document()
    _check_subject(subject, journal, stage_key, stage_input.base_tree)
    if (not _within_native_scope(subject["read_scopes"], stage_input.read_scopes)
            or not _within_native_scope(subject["write_scopes"], stage_input.write_scopes)):
        _refuse("context_authority_changed")
    if (
        (preview.status, preview.request_digest, preview.stage, preview.route, preview.wire_digest)
        != ("ready", subject["digest"], stage_input.stage, stage_input.route, inputs["wire_digest"])
        or type(preview.manifest) is not SelectionManifest
        or not _sha(preview.selection_digest) or not _sha(preview.selector_digest)
        or final.wire != stage_input.wire
        or stage_projection_digest(final.envelope) != inputs["envelope_digest"]
        or stage_projection_digest(stage_input.envelope) != inputs["envelope_digest"]
    ):
        _refuse("context_input_changed")
    manifest = preview.manifest.to_document()
    if preview.selection_digest != manifest["digest"]:
        _refuse("context_input_changed")
    context_limit = subject["budget"]["max_input_bytes"]
    if inputs["wire_bytes"] > context_limit:
        raise capacity_error("max_input_bytes", inputs["wire_bytes"], context_limit, stage=stage_input.stage)
    selected = sorted((row for row in manifest["evidence"] if row["disposition"] == "selected"),
                      key=lambda row: row["path"])
    _verify_pages(final.envelope, selected, subject, stage_key.startswith("advisory:"))
    _manifest(request, manifest, checkout)
    overlay = _overlay_ref(subject)
    if overlay is not None:
        _require_overlay(checkpoint, overlay)
    record = {"schema": _SCHEMA, "native": _native_pins(journal, stage_key, operation_id, fingerprint),
              "request": subject, "manifest": manifest, "input": inputs,
              "selection_digest": manifest["digest"], "selector_digest": preview.selector_digest}
    screen_sensitive(record)
    address = store.put_blob(canonical_bytes(record))["sha256"]
    return {_REF: address, "input_fingerprint": fingerprint}


def verify_frozen(store, journal, frozen):
    """Check that the terminal record names every original, acknowledged input."""
    expected = frozen.get("context_checkpoints")
    if expected is None and _AUTHORITY not in journal:
        verify_history(store, journal)
        return
    if (type(expected) is not dict or expected.get("authority") != journal.get(_AUTHORITY)
            or expected.get("stages") != stage_refs(journal)):
        _refuse()
    verify_history(store, journal)
    for key in expected["stages"]:
        entry = journal["stages"][key]
        completion = frozen.get("stage_completions", {}).get(key, {})
        if entry.get("input_fingerprint") != completion.get("input_fingerprint"):
            _refuse()

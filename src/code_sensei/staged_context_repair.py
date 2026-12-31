"""Bind selected-stage repair to local observations and immutable source grants."""
from __future__ import annotations

from dataclasses import asdict
from hashlib import sha256
from pathlib import PurePosixPath

from .context_repair import (
    EvidenceLink,
    FailureSubject,
    PeerReference,
    RepairDecision,
    native_failure,
    peer_failure,
    plan_repair,
    source_links,
)
from .errors import CodeSenseiError
from .validation import canonical_bytes, loads


_REQUIRED_PATHS_REF = "repair_required_paths_sha256"
_REQUIRED_PATHS_SCHEMA = "sensei.code.repair-required-paths/1"


def repair_outcome_evidence_id(outcome_id: str) -> str:
    """Address a host-verified repair obligation for a frozen task outcome."""
    return sha256(canonical_bytes({"schema": "sensei.code.repair-outcome/1", "outcome_id": outcome_id})).hexdigest()


def _selected_paths(manifest):
    return {row["path"] for row in manifest["evidence"] if row["disposition"] == "selected"}


def _frozen_required_paths(store, entry, manifest):
    present = _selected_paths(manifest)
    if _REQUIRED_PATHS_REF not in entry:
        # Earlier checkpoints cannot distinguish host obligations from selected options.
        return present

    try:
        address = entry[_REQUIRED_PATHS_REF]
        raw = store.get_blob(address)
        record = loads(raw)
        paths = record["paths"]
        if (
            sha256(raw).hexdigest() != address
            or canonical_bytes(record) != raw
            or record.keys() != {"schema", "context_sha256", "paths"}
            or record["schema"] != _REQUIRED_PATHS_SCHEMA
            or record["context_sha256"] != entry["context_binding_sha256"]
            or type(paths) is not list or any(type(path) is not str for path in paths)
            or paths != sorted(set(paths)) or not set(paths) <= present
        ):
            raise ValueError
        return set(paths)
    except (KeyError, ValueError, TypeError, CodeSenseiError):
        raise CodeSenseiError("repair_frozen_input_changed", "The original repair evidence could not be verified.",
                              effect_outcome="not_sent") from None


def _manifest_entry(store, selected, attempt):
    """Read the original frozen selection for this attempt from native storage."""
    from .context_checkpoint import _load

    stage_key = f"attempt:{attempt}"
    entry = selected.journal["stages"].get(stage_key)
    if entry:
        record = _load(store, selected.journal, stage_key, entry, base_tree=selected.base_tree)
        manifest = record["manifest"]
        return record["request"], manifest, _frozen_required_paths(store, entry, manifest)
    current = selected.admissions.get(("Coder", attempt))
    if current is not None:
        evidence, mandatory = selected.evidence[("Coder", attempt)]
        return evidence.request.to_document(), current.preview.manifest.to_document(), {
            row["path"] for row in mandatory
        }
    raise CodeSenseiError("repair_original_evidence_unavailable", "The failed attempt has no retained selection.")


def freeze_repair_required_paths(store, selected, attempt, context_sha256):
    """Prepare a private reference for the same native intent as the Coder context."""
    _, manifest, required = _manifest_entry(store, selected, attempt)
    if not required <= _selected_paths(manifest):
        raise CodeSenseiError("repair_required_evidence_unavailable", "The Coder packet omitted mandatory evidence.",
                              effect_outcome="not_sent")
    raw = canonical_bytes({
        "schema": _REQUIRED_PATHS_SCHEMA, "context_sha256": context_sha256, "paths": sorted(required),
    })
    return {_REQUIRED_PATHS_REF: store.put_blob(raw, media_type="application/json")["sha256"]}


def _check_path(check, allowed):
    command = check.get("command", ())
    candidates = set()
    for value in command[1:]:
        if value in allowed:
            candidates.add(value)
        else:
            path = value.replace(".", "/") + ".py"
            candidates.update(candidate for candidate in allowed if candidate == path)
    if len(candidates) == 1:
        return next(iter(candidates))
    # A unique frozen discovery target avoids trusting an absolute traceback path.
    search = [value.removeprefix("./").rstrip("/") for value in command if not value.startswith("-")]
    tests = {path for path in allowed if PurePosixPath(path).name.startswith("test_")
             and any(path.startswith(scope + "/") for scope in search)}
    return next(iter(tests)) if len(tests) == 1 else None



def _binding(selected, subject, attempt, observations, check_meta, references, previous):
    from .context_checkpoint import stage_refs

    return {
        "schema": "sensei.code.selected-repair/1",
        "subject": asdict(subject), "attempt": attempt,
        "base_tree": selected.base_tree, "task_digest": selected.task_digest,
        "authority": selected.context.authority.document(), "previous": previous,
        "prior_context": stage_refs(selected.journal)[f"attempt:{attempt}"],
        "checks": sorted([check["check_id"], check["evidence_digest"],
                          check_meta[check["check_id"]]["diagnostic_sha256"]] for check in observations),
        "peers": sorted([ref.producer, ref.identifier, ref.observation_digest] for ref in references),
    }


def _restore(store, key, binding):
    ref = store.setting(key)
    if ref is None:
        return None
    try:
        address = ref["sha256"]
        raw = store.get_blob(address)
        record = loads(raw)
        if (sha256(raw).hexdigest() != address or record["binding"] != binding
                or record["decision"]["status"] != "ready"):
            raise ValueError
        decision = record["decision"]
        decision["priority_paths"] = tuple(decision["priority_paths"])
        decision["anchor_paths"] = tuple(decision["anchor_paths"])
        return RepairDecision(**decision)
    except (KeyError, ValueError, TypeError, CodeSenseiError):
        return RepairDecision("hold", "repair_frozen_input_changed")


def _freeze(store, key, binding, decision, prior_paths, required_paths):
    record = asdict(decision)
    record["priority_paths"] = list(decision.priority_paths)
    record["anchor_paths"] = list(decision.anchor_paths)
    raw = canonical_bytes({"binding": binding, "decision": record, "prior_paths": list(prior_paths),
                           "required_paths": sorted(required_paths)})
    address = store.put_blob(raw, media_type="application/json")["sha256"]
    reference = canonical_bytes({"sha256": address}).decode()
    with store.transaction() as db:
        db.execute("INSERT OR IGNORE INTO settings VALUES (?,?)", (key, reference))
        current = db.execute("SELECT document FROM settings WHERE name=?", (key,)).fetchone()
        if current is None or loads(current[0]) != {"sha256": address}:
            return RepairDecision("hold", "repair_frozen_input_changed")
    return decision


def validate_repair_selection(store, selected, subject, attempt, decision):
    """Require an exact packed anchor before dispatch and report the actual delta."""
    _request, manifest, _required = _manifest_entry(store, selected, attempt)
    present = _selected_paths(manifest)
    key = f"selected-repair-v1:{subject.run_id}:{attempt - 1}"
    try:
        address = store.setting(key)["sha256"]
        raw = store.get_blob(address)
        record = loads(raw)
        if sha256(raw).hexdigest() != address or record["decision"]["evidence_identity"] != decision.evidence_identity:
            raise ValueError
        required = set(record["required_paths"]) | set(decision.anchor_paths)
        prior = set(record["prior_paths"])
    except (KeyError, ValueError, TypeError, CodeSenseiError):
        raise CodeSenseiError("repair_frozen_input_changed", "The repair admission could not be verified.",
                              effect_outcome="not_sent") from None
    if not required <= present:
        raise CodeSenseiError("repair_required_evidence_unavailable", "The repair packet omitted verified failure evidence.",
                              effect_outcome="not_sent")
    return {"added": len(present - prior), "removed": len(prior - present), "retained": len(prior & present)}


def prepare_selected_repair(
    store, selected, subject: FailureSubject, *, attempt, observations, check_meta, checks,
    remaining, effect_certainty, previous_signature, peer_references: tuple[PeerReference, ...] = (),
):
    """Fit a proposed repair to the original and next stage's verified native inputs."""
    if effect_certainty != "confirmed":
        return RepairDecision("hold", "repair_effect_unknown")
    if remaining <= 0:
        return RepairDecision("hold", "repair_budget_exhausted")
    if not observations and not peer_references:
        return RepairDecision("hold", "repair_failure_unverified")
    try:
        binding = _binding(selected, subject, attempt, observations, check_meta, peer_references, previous_signature)
        key = f"selected-repair-v1:{subject.run_id}:{attempt}"
        saved = _restore(store, key, binding)
        if saved is not None:
            return saved
        if selected.journal["stages"].get(f"attempt:{attempt + 1}") is not None:
            return RepairDecision("hold", "repair_frozen_input_changed")
        prior_request, prior_manifest, required = _manifest_entry(store, selected, attempt)
        proposed, mandatory = selected._evidence("Coder", attempt + 1)
        requested = proposed.request.to_document()
        if not required <= {row["path"] for row in mandatory}:
            return RepairDecision("hold", "repair_original_evidence_unavailable")
        eligible = set(prior_request["candidates"]) & set(requested["candidates"])
        sources = {row["path"]: row for row in proposed.sources if row["path"] in eligible}
        allowed = {
            path: row["sha256"] for path, row in sources.items()
            if (pinned := proposed.inventory.files.get(path)) is not None
            and pinned.sha256 == row["sha256"] == sha256(row["content"].encode()).hexdigest()
        }
        check_specs = {check["check_id"]: check for check in checks}
        failures = tuple(native_failure(
            subject, check, diagnostic_sha256=check_meta[check["check_id"]]["diagnostic_sha256"],
            diagnostic_kind=check_meta[check["check_id"]]["reason"], read_blob=store.get_blob,
            fallback_path=_check_path(check_specs[check["check_id"]], allowed),
        ) for check in observations)
        failures += tuple(peer_failure(store, subject, reference) for reference in peer_references)
        paths_by_outcome = {}
        for observation, failure in zip(observations, failures):
            for outcome in observation["outcome_ids"]:
                if failure.path is not None:
                    paths_by_outcome.setdefault(repair_outcome_evidence_id(outcome), set()).add(failure.path)
        declarations = tuple(
            EvidenceLink(source, target, "contract")
            for obligation in proposed.obligations if obligation.quality == "verified"
            for source in sorted(paths_by_outcome.get(obligation.id, ()))
            for target in obligation.paths
            if source != target and target in allowed
        )
        pinned_links = source_links(tuple(sources[path] for path in sorted(allowed)))
        prior_paths = tuple(row["path"] for row in prior_manifest["evidence"] if row["disposition"] == "selected")
        decision = plan_repair(
            subject, failures=failures, base_tree=selected.base_tree, allowed=allowed,
            required_paths=tuple(sorted(required)), prior_paths=prior_paths, links=(*pinned_links, *declarations),
            repairs_remaining=remaining, calls_remaining=remaining, effect_certainty=effect_certainty,
            previous_signature=previous_signature,
        )
        return _freeze(store, key, binding, decision, prior_paths, required) if decision.status == "ready" else decision
    except KeyError:
        return RepairDecision("hold", "repair_receipt_missing")
    except CodeSenseiError as failure:
        reason = failure.code if failure.code.startswith("repair_") else "repair_evidence_unavailable"
        return RepairDecision("hold", reason)


def repair_diagnostic(decision, native, check_meta):
    """Preserve only admitted structured assertion evidence in the Coder diagnostic."""
    structured = [] if native is None else [
        item for item in native.get("failures", ())
        if check_meta[item["check_id"]]["reason"] == "assertion_report"
    ]
    diagnostic = decision.diagnostic()
    if structured:
        diagnostic["failures"] = structured
    return diagnostic

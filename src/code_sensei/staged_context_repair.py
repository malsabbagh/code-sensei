"""Bind selected-stage repair to local observations and immutable source grants."""
from __future__ import annotations

from dataclasses import asdict, replace
from hashlib import sha256
import re
from pathlib import PurePosixPath

from .context_preflight import Obligation
from .context_repair import (
    _MAX_LINKS,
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
from .validation import canonical_bytes, digest, loads


_REQUIRED_PATHS_REF = "repair_required_paths_sha256"
_REQUIRED_PATHS_SCHEMA = "sensei.code.repair-required-paths/1"
_REQUIRED_PATHS_SCHEMA_V2 = "sensei.code.repair-required-paths/2"


def repair_outcome_evidence_id(outcome_id: str) -> str:
    """Address a host-verified repair obligation for a frozen task outcome."""
    return sha256(canonical_bytes({"schema": "sensei.code.repair-outcome/1", "outcome_id": outcome_id})).hexdigest()


def _selected_paths(manifest):
    return {row["path"] for row in manifest["evidence"] if row["disposition"] == "selected"}


def _obligation_paths(bindings, manifest):
    selected = {digest({"path": row["path"], "sha256": row["sha256"]}): row["path"]
                for row in manifest["evidence"] if row["disposition"] == "selected"}
    if type(bindings) is not dict or any(
        type(key) is not str or re.fullmatch("[0-9a-f]{64}", key) is None
        or type(address) is not str or address not in selected
        for key, address in bindings.items()
    ):
        raise CodeSenseiError("repair_frozen_input_changed", "The original obligation evidence could not be verified.",
                              effect_outcome="not_sent")
    return {key: selected[address] for key, address in bindings.items()}


def _frozen_required_paths(store, entry, manifest):
    present = _selected_paths(manifest)
    if _REQUIRED_PATHS_REF not in entry:
        # Earlier checkpoints cannot distinguish host obligations from selected options.
        return present, {}

    try:
        address = entry[_REQUIRED_PATHS_REF]
        raw = store.get_blob(address)
        record = loads(raw)
        paths = record["paths"]
        schema = record["schema"]
        fields = {"schema", "context_sha256", "paths"}
        if schema == _REQUIRED_PATHS_SCHEMA_V2:
            fields.add("obligations")
        if (
            sha256(raw).hexdigest() != address
            or canonical_bytes(record) != raw
            or record.keys() != fields
            or schema not in (_REQUIRED_PATHS_SCHEMA, _REQUIRED_PATHS_SCHEMA_V2)
            or record["context_sha256"] != entry["context_binding_sha256"]
            or type(paths) is not list or any(type(path) is not str for path in paths)
            or paths != sorted(set(paths)) or not set(paths) <= present
        ):
            raise ValueError
        obligations = record.get("obligations", {})
        _obligation_paths(obligations, manifest)
        return set(paths), obligations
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
        required, obligations = _frozen_required_paths(store, entry, manifest)
        return record["request"], manifest, required, obligations
    current = selected.admissions.get(("Coder", attempt))
    if current is not None:
        evidence, mandatory = selected.evidence[("Coder", attempt)]
        manifest = current.preview.manifest.to_document()
        coverage = current.preview.coverage
        obligations = {row.id: row.evidence_id for row in coverage if row.quality == "verified"}
        if len(obligations) != len(coverage):
            raise CodeSenseiError("repair_required_evidence_unavailable", "The Coder packet lacks verified obligation evidence.",
                                  effect_outcome="not_sent")
        _obligation_paths(obligations, manifest)
        return evidence.request.to_document(), manifest, {row["path"] for row in mandatory}, obligations
    raise CodeSenseiError("repair_original_evidence_unavailable", "The failed attempt has no retained selection.")


def freeze_repair_required_paths(store, selected, attempt, context_sha256):
    """Prepare a private reference for the same native intent as the Coder context."""
    _, manifest, required, obligations = _manifest_entry(store, selected, attempt)
    if not required <= _selected_paths(manifest):
        raise CodeSenseiError("repair_required_evidence_unavailable", "The Coder packet omitted mandatory evidence.",
                              effect_outcome="not_sent")
    raw = canonical_bytes({
        "schema": _REQUIRED_PATHS_SCHEMA_V2, "context_sha256": context_sha256,
        "paths": sorted(required), "obligations": obligations,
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


def _fit_source_links(links, remaining, focus):
    """Prefer complete import relationships near failure and contract paths."""
    if len(links) <= remaining:
        return links

    # Keep every direction of a source relationship together when trimming.
    pairs = {}
    for link in links:
        pair = tuple(sorted((link.source, link.target)))
        pairs.setdefault(pair, []).append(link)

    retained = []
    for pair in sorted(pairs, key=lambda pair: (focus.isdisjoint(pair), pair)):
        group = pairs[pair]
        if len(group) <= remaining:
            retained.extend(group)
            remaining -= len(group)
    return tuple(retained)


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
    _request, manifest, _required, obligations = _manifest_entry(store, selected, attempt)
    _, _, _, original_obligations = _manifest_entry(store, selected, attempt - 1)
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
    if not required <= present or any(obligations.get(key) != address for key, address in original_obligations.items()):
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
        if saved is not None and saved.status != "ready":
            return saved
        if selected.journal["stages"].get(f"attempt:{attempt + 1}") is not None:
            return saved or RepairDecision("hold", "repair_frozen_input_changed")
        prior_request, prior_manifest, required, obligations = _manifest_entry(store, selected, attempt)
        proposed, mandatory = selected._evidence("Coder", attempt + 1)
        requested = proposed.request.to_document()
        eligible = set(prior_request["candidates"]) & set(requested["candidates"])
        sources = {row["path"]: row for row in proposed.sources if row["path"] in eligible}
        allowed = {
            path: row["sha256"] for path, row in sources.items()
            if (pinned := proposed.inventory.files.get(path)) is not None
            and pinned.sha256 == row["sha256"] == sha256(row["content"].encode()).hexdigest()
        }
        resolved = _obligation_paths(obligations, prior_manifest)
        if any(path not in allowed or digest({"path": path, "sha256": allowed[path]}) != obligations[key]
               for key, path in resolved.items()):
            return RepairDecision("hold", "repair_original_evidence_unavailable")
        retained = {key: Obligation(key, (path,)) for key, path in resolved.items()}
        if any(row.id in retained and retained[row.id].paths[0] not in row.paths for row in proposed.obligations):
            return RepairDecision("hold", "repair_original_evidence_unavailable")
        required.update(resolved.values())
        original_sources = {row["path"]: (row["sha256"], row["bytes"]) for row in prior_manifest["evidence"]
                            if row["disposition"] == "selected"}
        if any(path not in allowed or (allowed[path], proposed.inventory.files[path].bytes) != original_sources.get(path)
               for path in required):
            return RepairDecision("hold", "repair_original_evidence_unavailable")
        mandatory_paths = {row["path"] for row in mandatory}
        forced = required - mandatory_paths
        mandatory_bytes = sum(proposed.inventory.files[path].bytes for path in mandatory_paths | required)
        if mandatory_bytes > requested["budget"]["max_source_bytes"]:
            return RepairDecision("hold", "repair_original_evidence_unavailable")
        selection = proposed.selection
        if forced:
            selection = replace(selection, required_paths=tuple(sorted(set(selection.required_paths) | forced)))
            mandatory = sorted([*mandatory, *(sources[path] for path in forced)], key=lambda row: row["path"])
        # The next native pack must satisfy the original host-verified bindings,
        # even if the selector ceases to request them or prefers another file.
        pinned_proposal = replace(proposed, selection=selection, obligations=(
            *(retained.get(row.id, row) for row in proposed.obligations),
            *(retained[key] for key in sorted(retained.keys() - {row.id for row in proposed.obligations})),
        ))
        def fit_anchors(decision):
            anchors = set(decision.anchor_paths)
            if any(path not in allowed for path in anchors):
                return None
            if sum(proposed.inventory.files[path].bytes for path in mandatory_paths | required | anchors) > requested["budget"]["max_source_bytes"]:
                return None
            extra = anchors - mandatory_paths - forced
            if not extra:
                return pinned_proposal, mandatory
            return (
                replace(
                    pinned_proposal,
                    selection=replace(
                        selection,
                        required_paths=tuple(sorted(set(selection.required_paths) | extra)),
                        optional_paths=tuple(path for path in selection.optional_paths if path not in extra),
                    ),
                ),
                sorted([*mandatory, *(sources[path] for path in extra)], key=lambda row: row["path"]),
            )

        if saved is not None:
            fitted = fit_anchors(saved)
            if fitted is None:
                return RepairDecision("hold", "repair_original_evidence_unavailable")
            selected.evidence[("Coder", attempt + 1)] = fitted
            return saved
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
        declarations = (
            EvidenceLink(source, target, "contract")
            for obligation in proposed.obligations if obligation.quality == "verified"
            for source in sorted(paths_by_outcome.get(obligation.id, ()))
            for target in obligation.paths
            if source != target and target in allowed
        )
        contracts = set()
        for link in declarations:
            contracts.add(link)
            if len(contracts) > _MAX_LINKS:
                return RepairDecision("hold", "repair_evidence_unavailable")
        links = tuple(sorted(contracts, key=lambda link: (link.source, link.target)))
        source_slots = _MAX_LINKS - len(links)
        if source_slots:
            focus = {failure.path for failure in failures} | {link.target for link in contracts}
            pinned_links = source_links(tuple(sources[path] for path in sorted(allowed)))
            links += _fit_source_links(pinned_links, source_slots, focus)
        prior_paths = tuple(row["path"] for row in prior_manifest["evidence"] if row["disposition"] == "selected")
        decision = plan_repair(
            subject, failures=failures, base_tree=selected.base_tree, allowed=allowed,
            required_paths=tuple(sorted(required)), prior_paths=prior_paths, links=links,
            repairs_remaining=remaining, calls_remaining=remaining, effect_certainty=effect_certainty,
            previous_signature=previous_signature,
        )
        if decision.status == "ready":
            fitted = fit_anchors(decision)
            if fitted is None:
                return RepairDecision("hold", "repair_original_evidence_unavailable")
            decision = _freeze(store, key, binding, decision, prior_paths, required)
            if decision.status == "ready":
                selected.evidence[("Coder", attempt + 1)] = fitted
        return decision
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

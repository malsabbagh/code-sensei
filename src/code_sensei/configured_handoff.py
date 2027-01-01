"""One explicit fresh configured-provider invocation per campaign phase."""
import hashlib
from pathlib import Path
import re
import time

from .outbound_privacy import privacy_enabled, refuse_opaque_outbound
from .provider_contracts import integration_enabled, refuse_unintegrated_provider
from . import handoff_admission, local_provider_runtime as owner
from .provider_evidence import refuse, retained_proposal
from .store import identifier, key_check, now
from .validation import canonical_bytes, digest


def _slot(campaign_id, phase):
    if not isinstance(campaign_id, str) or not re.fullmatch("[a-z][a-z0-9_.-]{0,63}", campaign_id):
        refuse("campaign_id_invalid")
    return "configured-handoff:" + campaign_id + ":" + phase


def _get(store, name):
    record = store.setting(name)
    if record is not None and (type(record) is not dict or record.get("digest") != digest(record)):
        refuse("campaign_history_changed", uncertain=True)
    return record


def _insert(db, name, value):
    value = {**value, "digest": digest(value)}
    db.execute("INSERT INTO settings VALUES (?,?)", (name, canonical_bytes(value).decode()))
    return value


def _reserve(store, campaign, selection, intent, proof):
    # The intent and native handle commit together before the owner can start.
    # A crash in the gap before native registration leaves one held intent.
    phase = intent["phase"]
    name = _slot(campaign["campaign_id"], phase)
    campaign_name = _slot(campaign["campaign_id"], "selection")
    manifest = store.put_blob(canonical_bytes(campaign))
    with store.transaction() as db:
        header = _get(store, campaign_name)
        if header is None:
            if phase != "producer":
                refuse("campaign_producer_missing")
            header = _insert(db, campaign_name, {"selection": selection, "started_at": now(),
                "deadline_ms": int(time.time() * 1000) + 1000 * campaign["limits"]["wall_seconds"]})
        elif header["selection"] != selection:
            refuse("campaign_selection_conflict")
        previous = _get(store, name)
        if previous is not None:
            if previous["intent"] != intent:
                refuse("operation_key_conflict")
            return previous, False
        if time.time() * 1000 >= header["deadline_ms"]:
            refuse("campaign_deadline_expired")
        return _insert(db, name, {"intent": intent, "run_id": identifier(), "reserved_at": now(),
                                  "manifest": manifest, "mode_evidence": proof,
                                  "deadline_ms": header["deadline_ms"]}), True


def _held(run_id, phase, reason, state=None):
    return {"state": "blocked", "phase": phase, "run_id": run_id, "native_state": state,
            "blockers": [{"code": reason, "effect_outcome": "uncertain"}],
            "automatic_retry_allowed": False}


def _terminal(store, campaign_id, phase):
    receipt = _get(store, _slot(campaign_id, phase + "-receipt"))
    hold = _get(store, _slot(campaign_id, phase + "-hold"))
    # Older consumers stored a model hold in the receipt slot. Preserve those
    # immutable originals for replay, but never treat a hold as a checkpoint.
    if hold is not None:
        if receipt is not None or phase != "consumer" or hold.get("phase") != phase or hold.get("state") != "blocked":
            refuse("campaign_history_changed", uncertain=True)
        return hold
    receipt_states = ("checkpointed", "blocked") if phase == "consumer" else ("checkpointed",)
    if receipt is not None and (receipt.get("phase") != phase or receipt.get("state") not in receipt_states):
        refuse("campaign_history_changed", uncertain=True)
    return receipt


def _checkpoint(store, campaign, phase, reservation, config):
    run_id = reservation["run_id"]
    native = store.setting("provider-run:" + run_id)
    if not native or native.get("state") != "proposal_ready":
        held = _held(run_id, phase, "campaign_native_result_unresolved", native.get("state") if native else None)
        if native:
            held.update(controller_submissions=native["controller_submissions"], remote_usage=native["remote_usage"])
            if native.get("state") == "blocked" and native["controller_submissions"] == 0:
                held["blockers"][0] = {"code": native.get("error", "campaign_native_blocked"), "effect_outcome": "not_sent"}
        return held
    campaign_id = campaign["campaign_id"]
    previous = _terminal(store, campaign_id, phase)
    if previous and phase == "producer":
        store.get_blob(previous["artifact"]["sha256"])
    record, plan, response, summary = retained_proposal(store, run_id,
        native_event=previous["native"]["native_event"] if previous else None)
    if (plan["digest"] != reservation["intent"]["plan_digest"] or config["digest"] != record["configuration_digest"]
            or record["provider"] != config["provider"]):
        refuse("campaign_native_binding_mismatch", uncertain=True)
    if summary["owned_descendant_cessation"] != "observed":
        return _held(run_id, phase, "campaign_cessation_unknown", record["state"]) | {"native": summary}
    if not summary["session_digest"] or record["observation"]["tool_denials"]:
        return _held(run_id, phase, "campaign_session_or_tools_unverified", record["state"]) | {"native": summary}
    model = config["adapter_configuration"]
    expected_model = model.get("expected_reported_model", model["model"])
    if summary["reported_model"] != expected_model and phase == "producer":
        return _held(run_id, phase, "campaign_observed_model_unverified", record["state"]) | {"native": summary}
    step = campaign["task_spec"]["steps"][0 if phase == "producer" else 1]
    changed = record["proposal"]["files"]
    if len(changed) != 1 or changed[0]["path"] != step["scope"]["files"][0]:
        refuse("campaign_output_scope_mismatch", uncertain=True)
    operation = "add" if changed[0]["before"] is None else "delete" if changed[0]["after"] is None else "modify"
    if operation not in step["scope"]["operations"]:
        refuse("campaign_output_scope_mismatch", uncertain=True)
    receipt = {"state": "checkpointed", "phase": phase, "run_id": run_id, "native": summary,
               "reservation_digest": reservation["digest"], "campaign_digest": reservation["intent"]["campaign_digest"],
               "independently_accepted": False, "native_resume": "unsupported",
               "production_dispatch_allowed": False}
    if phase == "producer":
        output = step["outputs"][0]
        text = response["changes"].get(output["path"])
        if not isinstance(text, str) or not text:
            refuse("campaign_artifact_missing", uncertain=True)
        raw = text.encode("utf-8")
        pin = campaign["handoff_artifact"]
        selectors = [i for i in campaign["task_spec"]["steps"][1]["inputs"] if i.get("kind") == "step_output"]
        if len(selectors) != 1:
            refuse("campaign_selection_invalid", uncertain=True)
        selector = selectors[0]
        if (len(raw) > min(output["max_bytes"], selector["max_bytes"], campaign["limits"]["artifact_bytes"])
                or pin and (pin["size_bytes"] != len(raw) or pin["sha256"] != hashlib.sha256(raw).hexdigest())):
            refuse("campaign_artifact_mismatch", uncertain=True)
        receipt["artifact"] = store.put_blob(raw, media_type="text/plain")
    else:
        predecessor = _terminal(store, campaign_id, "producer")
        if (not predecessor or predecessor["artifact"]["sha256"] != reservation["intent"]["artifact_sha256"]
                or not predecessor["native"].get("session_digest")
                or summary["session_digest"] == predecessor["native"]["session_digest"]):
            refuse("campaign_fresh_session_mismatch", uncertain=True)
        receipt.update(artifact=predecessor["artifact"], producer_receipt_digest=predecessor["digest"])
        if summary["reported_model"] != expected_model:
            receipt.update(_held(run_id, phase, "campaign_observed_model_unverified", record["state"]))
    with store.transaction() as db:
        existing = _terminal(store, campaign_id, phase)
        if existing is None:
            suffix = "-receipt" if receipt["state"] == "checkpointed" else "-hold"
            return _insert(db, _slot(campaign_id, phase + suffix), receipt)
        if existing != {**receipt, "digest": digest(receipt)}:
            refuse("campaign_history_changed", uncertain=True)
        return existing


def _producer_bytes(store, campaign, config, sha):
    first = _get(store, _slot(campaign["campaign_id"], "producer"))
    if not first:
        refuse("campaign_producer_missing")
    checkpoint = _checkpoint(store, campaign, "producer", first, config)
    if checkpoint["state"] != "checkpointed":
        refuse("campaign_producer_unresolved")
    if checkpoint["artifact"]["sha256"] != sha:
        refuse("campaign_artifact_mismatch")
    return store.get_blob(sha)


def _request(store, campaign, phase, artifact):
    spec = campaign["task_spec"]
    step = spec["steps"][0 if phase == "producer" else 1]
    writes = step["scope"]["files"]
    reads = [i["path"] for i in step["inputs"] if "path" in i and i["path"] not in writes]
    task = step["goal"]
    if artifact is not None:
        task += "\n\nProducer artifact (UTF-8, SHA-256 " + hashlib.sha256(artifact).hexdigest() + "):\n"
        task += artifact.decode("utf-8")
    return {"repository": store.repository(spec["repository"]["registration_id"])["path"],
            "base_commit": spec["repository"]["base_commit"], "task": task,
            "read_paths": reads, "writable_paths": writes}


def _snapshot_matches(plan, fixture):
    for path, snapshot in (plan["read_context"] | plan["writable_outputs"]).items():
        if (snapshot is None) != (path not in fixture) or snapshot and snapshot["content"] != fixture[path]:
            refuse("campaign_source_mismatch")


def _require_reserved_evidence(reserved, observed):
    # Each read checks validity at its own as_of time. The independently
    # supplied policy and authorized operator inputs must retain their identity.
    if any(observed[field] != reserved[field] for field in ("trust_policy_digest", "operator_inputs_digest")):
        refuse("campaign_dispatch_binding_changed")


def execute(store, *, phase, key, artifact_sha256=None, **options):
    key_check(key)
    required = {"manifest", "trust_policy", "producer_context", "consumer_context", "source", "dist",
                "producer", "consumer", "destinations", "campaign_sha256"}
    if not required <= options.keys() <= required | {"evidence_root"} or type(options["destinations"]) not in (list, tuple):
        refuse("campaign_selection_invalid")
    if (phase not in ("producer", "consumer") or phase == "producer" and artifact_sha256 is not None
            or phase == "consumer" and (type(artifact_sha256) is not str or not re.fullmatch("[a-f0-9]{64}", artifact_sha256))):
        refuse("campaign_phase_invalid")
    campaign, configs, fixture, proof = handoff_admission.admit(store, options)
    index = 0 if phase == "producer" else 1
    selection = {k: str(Path(options[k]).absolute()) for k in
                 ("trust_policy", "producer_context", "consumer_context", "source", "dist")}
    selection.update(campaign_sha256=options["campaign_sha256"], producer=options["producer"],
                     consumer=options["consumer"], destinations=sorted(set(options["destinations"])))
    campaign_id = campaign["campaign_id"]
    header = _get(store, _slot(campaign_id, "selection"))
    if header and header["selection"] != selection:
        refuse("campaign_selection_conflict")
    intent = {"phase": phase, "operation_key": key, "selection_digest": digest(selection),
              "campaign_digest": selection["campaign_sha256"], "artifact_sha256": artifact_sha256}

    if integration_enabled() or privacy_enabled():
        previous = _get(store, _slot(campaign_id, phase))
        if previous is not None:
            saved = previous.get("intent")
            plan_digest = saved.get("plan_digest") if type(saved) is dict else None
            if header is None or type(plan_digest) is not str or not re.fullmatch("[a-f0-9]{64}", plan_digest):
                refuse("campaign_history_changed", uncertain=True)
            if saved != {**intent, "plan_digest": plan_digest}:
                refuse("operation_key_conflict")
            # Reopen native evidence without rendering a prompt or finalizing
            # a missing campaign checkpoint in a mode that holds this route.
            retained = status(store, campaign_id)["phases"][phase]
            if retained["receipt"] is not None:
                return retained["receipt"]
            native_state = retained["native_state"]
            return _held(retained["run_id"], phase, "campaign_native_result_unresolved",
                         None if native_state == "unknown" else native_state)

    refuse_unintegrated_provider()
    refuse_opaque_outbound()
    artifact = None if index == 0 else _producer_bytes(store, campaign, configs[0], artifact_sha256)
    request = _request(store, campaign, phase, artifact)
    provider = options[phase]
    plan = owner.prepare(store, provider, request=request)
    _snapshot_matches(plan, fixture)
    reservation, dispatch = _reserve(store, campaign, selection, {**intent, "plan_digest": plan["digest"]}, proof)

    def admit_native(config, current_plan):
        if index and _producer_bytes(store, campaign, configs[0], artifact_sha256) != artifact:
            refuse("campaign_artifact_mismatch")
        _, current, _, current_proof = handoff_admission.admit(store, options)
        _require_reserved_evidence(reservation["mode_evidence"], current_proof)
        if (current[index]["digest"] != config["digest"] or config["digest"] != configs[index]["digest"]
                or current_plan["digest"] != plan["digest"] or time.time() * 1000 >= reservation["deadline_ms"]):
            refuse("campaign_dispatch_binding_changed")
        # Re-read independent policy after the potentially slower installed
        # artifact, host and repository checks, immediately before release.
        _, _, release_proof = handoff_admission.mode_evidence(options)
        _require_reserved_evidence(reservation["mode_evidence"], release_proof)

    if dispatch:
        owner.run(store, provider, request=request, _run_id=reservation["run_id"],
                  _admit=admit_native, _deadline_ms=reservation["deadline_ms"])
    return _checkpoint(store, campaign, phase, reservation, configs[index])


def status(store, campaign_id):
    """Read the retained handles, even when admission has expired. Never dispatch."""
    phases = {}
    for phase in ("producer", "consumer"):
        intent = _get(store, _slot(campaign_id, phase))
        if intent:
            if intent["manifest"]["sha256"] != intent["intent"]["campaign_digest"]:
                refuse("campaign_history_changed", uncertain=True)
            store.get_blob(intent["manifest"]["sha256"])
            receipt = _terminal(store, campaign_id, phase)
            if receipt:
                if phase == "consumer":
                    producer = phases.get("producer", {}).get("receipt")
                    if (not producer or receipt.get("producer_receipt_digest") != producer["digest"]
                            or receipt.get("artifact") != producer.get("artifact")):
                        refuse("campaign_history_changed", uncertain=True)
                store.get_blob(receipt["artifact"]["sha256"])
                native = receipt.get("native")
                native_event = native.get("native_event") if type(native) is dict else None
                if type(native_event) is not dict:
                    refuse("campaign_history_changed", uncertain=True)
                record, plan, _, native = retained_proposal(store, intent["run_id"], native_event=native_event)
                if (receipt["reservation_digest"] != intent["digest"] or native != receipt["native"]
                        or plan["digest"] != intent["intent"]["plan_digest"]):
                    refuse("campaign_history_changed", uncertain=True)
                native_state = record["state"]
            else:
                from .local_provider_controls import inspect_run
                observed = inspect_run(store, intent["run_id"])
                native_state = observed["stored_state"] if observed else "unknown"
            phases[phase] = {"run_id": intent["run_id"], "operation_key": intent["intent"]["operation_key"],
                             "native_state": native_state,
                             "manifest": intent["manifest"], "mode_evidence": intent["mode_evidence"], "receipt": receipt}
    return {"campaign_id": campaign_id, "phases": phases, "automatic_retry_allowed": False}

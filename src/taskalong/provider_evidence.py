"""Reopen the configured owner's originals before attributing bytes to a run."""
from pathlib import Path

from . import local_provider_controls
from .artifact_io import read_regular
from .errors import TaskAlongError
from .local_provider_artifacts import validate_response
from .validation import canonical_bytes, digest, loads


def refuse(code, *, uncertain=False):
    raise TaskAlongError(code, "The retained evidence does not support this operation.",
                         exit_code=5 if uncertain else 3,
                         effect_outcome="uncertain" if uncertain else "not_sent")


def retained_proposal(store, run_id, *, native_event=None):
    """Return the native event, plan, response and a small disclosure-safe reference."""
    record = store.setting("provider-run:" + run_id)
    if not record or record.get("format") != "configured-provider-run/1":
        refuse("configured_run_unavailable")
    native = local_provider_controls.inspect_run(store, run_id)
    if (record["state"] != "proposal_ready" or record["controller_submissions"] != 1
            or native["revision"] != record["revision"] or native["capture"]["status"] != "closed"
            or native["local_termination"] != "observed"):
        refuse("provider_result_incomplete", uncertain=True)
    claim = store.setting("configured-provider-claim:" + record["intent_digest"])
    if (not claim or claim["run_id"] != run_id or claim["plan_digest"] != record["request_digest"]
            or claim["configuration_digest"] != record["configuration_digest"]):
        refuse("provider_claim_mismatch", uncertain=True)
    root = Path(record["output"])
    plan = loads(read_regular(root / "control", "plan.json", max_bytes=1048576,
                              private=True, expected_mode=0o400))
    observation = record["observation"]
    reference = observation.get("structured_result_reference")
    response = (loads(read_regular(root, "response.json", max_bytes=reference["bytes"],
                                   expected_sha256=reference["sha256"], private=True, expected_mode=0o400))
                if reference else observation["structured_result"])
    if (plan["digest"] != record["request_digest"] or plan["intent_digest"] != record["intent_digest"]
            or plan["provider"] != record["provider"] or observation["provider"] != record["provider"]
            or observation["terminal_status"] != "completed" or observation["protocol_errors"]):
        refuse("provider_result_mismatch", uncertain=True)
    proposal = validate_response(plan, response, max_proposal_bytes=record["limits"]["max_proposal_bytes"],
                                 max_patch_bytes=4 * 1048576)
    if (record["proposal"] != proposal.to_dict()
            or read_regular(root, "proposal.json", max_bytes=1048576, private=True, expected_mode=0o400)
            != proposal.manifest_json):
        refuse("provider_proposal_mismatch", uncertain=True)
    patch = record["proposal"]
    read_regular(root, "proposed.patch", max_bytes=len(proposal.patch_bytes), expected_bytes=patch["patch_bytes"],
                 expected_sha256=patch["patch_sha256"], private=True, expected_mode=0o400)
    # A root exit, a process group alone, or the Darwin foreground experiment
    # cannot supply this positive Linux kernel lifetime observation.
    proc = record["process"]
    root_exit = proc.get("root_exit_observed") is True and type(proc.get("root_exit_code")) is int
    ceased = (proc.get("lifetime_backend") == "linux-child-subreaper"
              and proc.get("termination_confirmed") is True and proc.get("group_termination_confirmed") is True
              and proc.get("unaccounted_descendants") is False and proc.get("protocol_error") is None
              and not proc.get("boundary_failures") and root_exit and proc["root_exit_code"] == 0)
    original = canonical_bytes(record)
    if native_event is None:
        native_event = store.put_blob(original, redaction_version="private-v1")
    elif native_event["bytes"] != len(original) or store.get_blob(native_event["sha256"]) != original:
        refuse("provider_event_mismatch", uncertain=True)
    summary = {"run_id": run_id, "revision": record["revision"], "provider": record["provider"],
               "backend": record["backend"], "configuration_digest": record["configuration_digest"],
               "request_digest": plan["digest"],
               "native_event": native_event,
               "proposal_digest": patch["digest"], "patch_sha256": patch["patch_sha256"],
               "requested_model": observation["requested_model"], "reported_model": observation["reported_model"],
               "requested_effort": observation["requested_effort"], "effective_effort": observation["effective_effort"],
               "session_digest": digest({"session_id": observation["session_id"]}) if observation["session_id"] else None,
               "requested_route": record.get("requested_route"), "authenticated_account": "unknown",
               "root_exit_observed": root_exit, "lifetime_backend": proc.get("lifetime_backend"),
               "owned_descendant_cessation": "observed" if ceased else "unknown",
               "controller_submissions": record["controller_submissions"], "reported_usage": observation["reported_usage"],
               "remote_usage": record["remote_usage"], "native_internal_retries": record["native_internal_retries"]}
    return record, plan, response, summary

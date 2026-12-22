"""Reopen the configured owner's originals before attributing bytes to a run."""
import hashlib

from . import local_provider_controls
from .artifact_io import read_regular
from .errors import CodeSenseiError
from .local_provider_artifacts import validate_response
from .local_provider_contract import ProviderLimits
from .validation import canonical_bytes, digest, loads


def refuse(code, *, uncertain=False):
    raise CodeSenseiError(code, "The retained evidence does not support this operation.",
                         exit_code=5 if uncertain else 3,
                         effect_outcome="uncertain" if uncertain else "not_sent")


def validated_proposal(store, run_id):
    """Read and validate the original proposal without retaining a new blob."""
    selected = local_provider_controls._observed_run(store, run_id, required_format="configured-provider-run/1")
    if selected is None:
        refuse("configured_run_unavailable")
    record, root, native = selected
    if (record["state"] != "proposal_ready" or record["controller_submissions"] != 1
            or native["capture"]["status"] != "closed" or native["local_termination"] != "observed"
            or type(record.get("process")) is not dict or not local_provider_controls._sha(record.get("request_digest"))
            or not {"backend", "native_internal_retries"} <= record.keys()):
        refuse("provider_result_incomplete", uncertain=True)
    if (record.get("control_root") != str(root / "control")
            or record.get("proposal_path") != str(root / "proposed.patch")):
        refuse("provider_event_mismatch", uncertain=True)
    intent = record.get("intent_digest")
    if not local_provider_controls._sha(intent):
        refuse("provider_claim_mismatch", uncertain=True)
    claim = store.setting("configured-provider-claim:" + intent)
    if (type(claim) is not dict or claim.get("format") != "configured-provider-claim/1"
            or claim.get("run_id") != run_id or claim.get("intent_digest") != intent
            or claim.get("plan_digest") != record["request_digest"]
            or claim.get("configuration_digest") != record["configuration_digest"]
            or type(claim.get("reserved_controller_submissions")) is not int
            or claim["reserved_controller_submissions"] != 1 or claim.get("automatic_retry_allowed") is not False):
        refuse("provider_claim_mismatch", uncertain=True)
    plan = loads(read_regular(root / "control", "plan.json", max_bytes=1048576,
                              private=True, expected_mode=0o400))
    observation = record.get("observation")
    if (type(observation) is not dict or not {"requested_model", "reported_model", "requested_effort",
            "effective_effort", "session_id", "reported_usage", "tool_denials"} <= observation.keys()):
        refuse("provider_result_incomplete", uncertain=True)
    if (plan.get("digest") != record["request_digest"] or plan.get("intent_digest") != intent
            or plan.get("provider") != record["provider"] or observation.get("provider") != record["provider"]
            or plan.get("backend") != record["backend"] or observation["requested_model"] != plan.get("model")
            or observation["requested_effort"] != plan.get("reasoning_effort")
            or observation.get("terminal_status") != "completed" or observation.get("protocol_errors") != []):
        refuse("provider_result_mismatch", uncertain=True)
    reference = observation.get("structured_result_reference")
    response = observation.get("structured_result")
    if reference is not None:  # Already shape- and plan-checked by the owner observer.
        response = loads(read_regular(root, "response.json", max_bytes=reference["bytes"],
                                      expected_bytes=reference["bytes"], expected_sha256=reference["sha256"],
                                      private=True, expected_mode=0o400))
    if response is None:
        refuse("provider_result_incomplete", uncertain=True)
    # Both representations take the same canonical size, plan-digest and content checks.
    limits = ProviderLimits.from_dict(record.get("limits"))
    proposal = validate_response(plan, response, max_proposal_bytes=limits.max_proposal_bytes,
                                 max_patch_bytes=4 * 1048576)
    patch = proposal.to_dict()
    if (record.get("proposal") != patch
            or read_regular(root, "proposal.json", max_bytes=1048576, private=True, expected_mode=0o400)
            != proposal.manifest_json):
        refuse("provider_proposal_mismatch", uncertain=True)
    read_regular(root, "proposed.patch", max_bytes=len(proposal.patch_bytes), expected_bytes=patch["patch_bytes"],
                 expected_sha256=patch["patch_sha256"], private=True, expected_mode=0o400)
    return record, plan, response


def lifetime_observation(record):
    """Project only the owned process facts a validated event can establish."""
    # A root exit, a process group alone, or the Darwin foreground experiment
    # cannot supply this positive Linux kernel lifetime observation.
    proc = record["process"]
    root_exit = proc.get("root_exit_observed") is True and type(proc.get("root_exit_code")) is int
    ceased = (proc.get("lifetime_backend") == "linux-child-subreaper"
              and proc.get("termination_confirmed") is True and proc.get("group_termination_confirmed") is True
              and proc.get("unaccounted_descendants") is False and proc.get("protocol_error") is None
              and not proc.get("boundary_failures") and root_exit and proc["root_exit_code"] == 0)
    return root_exit, "observed" if ceased else "unknown"


def retained_proposal(store, run_id, *, native_event=None):
    """Return the native event, plan, response and a small disclosure-safe reference."""
    record, plan, response = validated_proposal(store, run_id)
    observation, patch = record["observation"], record["proposal"]
    proc = record["process"]
    root_exit, cessation = lifetime_observation(record)
    original = canonical_bytes(record)
    if native_event is None:
        native_event = store.put_blob(original, redaction_version="private-v1")
    else:
        expected = {"sha256": hashlib.sha256(original).hexdigest(), "bytes": len(original),
                    "media_type": "application/json", "redaction_version": "private-v1"}
        if (type(native_event) is not dict or native_event != expected
                or store.get_blob(expected["sha256"]) != original):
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
               "owned_descendant_cessation": cessation,
               "controller_submissions": record["controller_submissions"], "reported_usage": observation["reported_usage"],
               "remote_usage": record["remote_usage"], "native_internal_retries": record["native_internal_retries"]}
    return record, plan, response, summary

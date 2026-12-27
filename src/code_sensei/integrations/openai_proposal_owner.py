"""One-use, proposal-only Responses admission with an injected HTTP boundary.

Only the trusted controller supplies the authority reader and the synthetic
transport. No HTTP client, credential resolver or provider registration lives
here. A profile, repository route, fixture result or preview grants no effect.
"""
from __future__ import annotations

from contextlib import closing
from dataclasses import asdict, dataclass, field
from hashlib import sha256
import re
import time
from typing import Callable, Protocol

from ..errors import CodeSenseiError
from ..llm_routing import CodeRouteOverrides, PROPOSAL_ROLE
from ..local_provider_artifacts import ProposedArtifact
from ..local_provider_tasks import verify_task
from ..store import Store, key_check
from ..validation import canonical_bytes, digest, loads
from . import openai_proposal as codec

_NAMESPACE = "openai-responses-proposal/1:"
_SHA = re.compile(r"[0-9a-f]{64}")
_LIMIT_MS = 1_440_000  # Same outer attempt ceiling as ProviderLimits.
_FLAGS = {
    "automatic_retry_allowed": False, "production_dispatch_allowed": False,
    "execution_allowed": False, "acceptance_allowed": False,
}


@dataclass(frozen=True, slots=True)
class ProposalGrant:
    """Trusted operator decision. The binding identifies a slot, never the value."""

    role: str
    subject_sha256: str
    credential_binding_sha256: str
    expires_at_ms: int
    timeout_ms: int


@dataclass(frozen=True, slots=True)
class ProposalRequest:
    body: bytes = field(repr=False)
    credential_binding_sha256: str
    timeout_ms: int
    max_response_bytes: int
    method: str = field(default="POST", init=False)
    url: str = field(default=codec.ENDPOINT, init=False)
    content_type: str = field(default="application/json", init=False)
    follow_redirects: bool = field(default=False, init=False)
    trust_env: bool = field(default=False, init=False)
    max_attempts: int = field(default=1, init=False)


class Response(Protocol):
    status: int

    def read(self, size: int) -> bytes: ...
    def close(self) -> None: ...


@dataclass(frozen=True, slots=True)
class InjectedTransport:
    """The test peer must honor the deadline and read to the given size or EOF."""

    role: str
    credential_binding_sha256: str
    send: Callable[[ProposalRequest], Response] = field(repr=False)


@dataclass(frozen=True, slots=True)
class Settlement:
    receipt_json: bytes
    artifact: ProposedArtifact | None

    @property
    def receipt(self) -> dict:
        return loads(self.receipt_json)


def _stop(code: str, *, uncertain: bool = False):
    raise CodeSenseiError(code, "Responses proposal held. Inspect the original operation before proceeding.",
                          exit_code=4 if uncertain else 3,
                          effect_outcome="uncertain" if uncertain else "not_sent") from None


def _key(key: str) -> str:
    key_check(key)
    return digest({"operation_key": key})


def _prepare(store, key, plan, routes, profile, explicit):
    if type(routes) is not CodeRouteOverrides or type(profile) is not codec.ResponsesProfile:
        _stop("responses_profile_required")
    # Resolve the proposal role here. A caller cannot relabel another stage's SelectedRoute.
    if explicit is not None and (type(explicit) is not dict or
                                 not set(explicit) <= {"provider", "model", "reasoning", "provider_options"}):
        _stop("responses_invocation_invalid")
    selected = routes.resolve(PROPOSAL_ROLE, explicit=explicit)
    _, models = codec._catalog()
    if profile.model not in models or not set(profile.reasoning_efforts) <= models[profile.model][0]:
        _stop("responses_profile_unqualified")
    snapshot = loads(canonical_bytes(plan))
    payload, route = codec._prepare(snapshot, selected, profile)
    subject = {
        "format": "openai-proposal-subject/1", "store_uuid": store.store_uuid,
        "operation_sha256": _key(key), "role": PROPOSAL_ROLE, "endpoint": codec.ENDPOINT,
        "plan_digest": snapshot["digest"], "intent_digest": snapshot["intent_digest"],
        "request_sha256": sha256(payload).hexdigest(), "profile_digest": codec._profile_digest(profile, route),
        "provider_source": selected.provider_source, "model_source": selected.model_source, "route": route,
    }
    return snapshot, payload, {**subject, "digest": digest(subject)}


def preview(store: Store, *, key: str, plan: dict, routes: CodeRouteOverrides,
            profile: codec.ResponsesProfile, explicit: dict | None = None) -> dict:
    """Return the exact non-secret subject for review without reserving or sending."""
    return _prepare(store, key, plan, routes, profile, explicit)[2]


def _now_ms():
    return time.time_ns() // 1_000_000


def _admit(authorize, transport, subject):
    if (type(transport) is not InjectedTransport or type(transport.role) is not str or transport.role != PROPOSAL_ROLE
            or type(transport.credential_binding_sha256) is not str
            or not callable(transport.send) or not callable(authorize)):
        _stop("responses_binding_required")
    try:
        grant = authorize()
    except Exception:
        _stop("responses_authority_unavailable")
    if (type(grant) is not ProposalGrant or type(grant.role) is not str or grant.role != PROPOSAL_ROLE
            or type(grant.subject_sha256) is not str or grant.subject_sha256 != subject["digest"]
            or type(grant.credential_binding_sha256) is not str
            or not _SHA.fullmatch(grant.credential_binding_sha256)
            or transport.credential_binding_sha256 != grant.credential_binding_sha256
            or type(grant.expires_at_ms) is not int or not _now_ms() < grant.expires_at_ms <= 2**53 - 1
            or type(grant.timeout_ms) is not int or not 1 <= grant.timeout_ms <= _LIMIT_MS):
        _stop("responses_admission_refused")
    return grant


def _insert(db, name, document):
    db.execute("INSERT INTO settings VALUES (?,?)", (name, canonical_bytes(document).decode()))


def _claim_name(subject):
    return _NAMESPACE + "claim:" + subject["intent_digest"]


def _reserve(store, subject, grant):
    name = _NAMESPACE + subject["operation_sha256"]
    with store.transaction() as db:
        if store.setting(name) is not None:
            return None  # A competing writer won. Only read its original result.
        claim = _claim_name(subject)
        if store.setting(claim) is not None or store.setting(name + ":result") is not None:
            _stop("responses_intent_consumed", uncertain=True)
        reservation = {"format": "openai-proposal-reservation/1", "subject": subject,
                       "grant_digest": digest(asdict(grant)), "reserved_submissions": 1}
        reservation["digest"] = digest(reservation)
        _insert(db, name, reservation)
        _insert(db, claim, {"reservation_digest": reservation["digest"]})
    return reservation


def _receipt(reservation, state, **observations):
    subject = reservation["subject"]
    document = {
        "format": "openai-proposal-settlement/1", "evidence_mode": "injected-only",
        "reservation_digest": reservation["digest"], "subject_sha256": subject["digest"],
        "profile_digest": subject["profile_digest"], "grant_digest": reservation["grant_digest"],
        "reserved_submissions": reservation["reserved_submissions"],
        "request_sha256": subject["request_sha256"], "requested_route": subject["route"],
        "state": state, **_FLAGS, **observations,
    }
    return {**document, "digest": digest(document)}


def _pending(store, reservation):
    subject = reservation["subject"]
    name = _NAMESPACE + subject["operation_sha256"]
    if (store.setting(name) != reservation or store.setting(name + ":result") is not None
            or store.setting(_claim_name(subject)) != {"reservation_digest": reservation["digest"]}):
        _stop("responses_reservation_changed", uncertain=True)
    return name


def _record(store, reservation, document):
    with store.transaction() as db:
        _insert(db, _pending(store, reservation) + ":result", document)


def _read(store, operation, subject_sha256):
    name = _NAMESPACE + operation
    reservation = store.setting(name)
    if reservation is None:
        if store.setting(name + ":result") is not None:
            _stop("responses_reservation_missing", uncertain=True)
        return None
    subject = reservation["subject"]
    if (reservation["format"] != "openai-proposal-reservation/1" or reservation["digest"] != digest(reservation)
            or type(reservation["reserved_submissions"]) is not int or reservation["reserved_submissions"] != 1
            or subject["digest"] != digest(subject) or subject["operation_sha256"] != operation
            or subject["store_uuid"] != store.store_uuid or subject["role"] != PROPOSAL_ROLE
            or store.setting(_claim_name(subject)) != {"reservation_digest": reservation["digest"]}):
        _stop("responses_reservation_changed", uncertain=True)
    if subject["digest"] != subject_sha256:
        _stop("operation_key_conflict")
    doc = store.setting(name + ":result")
    if doc is None:
        # In flight or interrupted. Never infer that a missing receipt permits a retry.
        return Settlement(canonical_bytes(_receipt(reservation, "uncertain")), None)
    if doc["state"] in ("uncertain", "not_sent"):
        if doc != _receipt(reservation, doc["state"]):
            _stop("responses_settlement_changed", uncertain=True)
        return Settlement(canonical_bytes(doc), None)

    observations = {k: doc[k] for k in ("manifest_sha256", "proposal_digest", "response_envelope_sha256",
                                        "observed_model", "reported_usage")}
    expected = _receipt(reservation, "proposal_ready", **observations)
    if canonical_bytes(doc) != canonical_bytes(expected):
        _stop("responses_settlement_changed", uncertain=True)
    manifest_json = store.get_blob(doc["manifest_sha256"])
    manifest = loads(manifest_json)
    if (manifest["format"] != "configured-provider-artifact/1" or manifest["artifact_format"] != "unified-diff/1"
            or manifest["digest"] != digest(manifest) or manifest["digest"] != doc["proposal_digest"]
            or manifest["plan_digest"] != subject["plan_digest"] or manifest["intent_digest"] != subject["intent_digest"]
            or manifest["manual_application_required"] is not True or manifest["human_review_required"] is not True
            or any(manifest[flag] is not False for flag in _FLAGS)):
        _stop("responses_artifact_changed", uncertain=True)
    patch = store.get_blob(manifest["patch_sha256"])
    if len(patch) != manifest["patch_bytes"]:
        _stop("responses_artifact_changed", uncertain=True)
    return Settlement(canonical_bytes(doc), ProposedArtifact(patch, manifest_json))


def inspect(store: Store, *, key: str, subject_sha256: str) -> Settlement | None:
    """Reopen only the approved operation. No grant, checkout or transport lookup."""
    operation = _key(key)
    try:
        return _read(store, operation, subject_sha256)
    except CodeSenseiError as exc:
        if exc.code == "operation_key_conflict":
            raise
        _stop("responses_evidence_unavailable", uncertain=True)
    except Exception:
        _stop("responses_evidence_unavailable", uncertain=True)


def _replay(result):
    if result is None or result.receipt["state"] == "uncertain":
        _stop("responses_effect_uncertain", uncertain=True)
    if result.artifact is None:
        _stop("responses_submission_held")
    return result


def _exchange(request, transport, profile, snapshot, subject, grant):
    deadline = time.monotonic_ns() + request.timeout_ms * 1_000_000
    with closing(transport.send(request)) as response:
        if type(response.status) is not int or response.status != 200:
            _stop("responses_http_status", uncertain=True)
        body = response.read(request.max_response_bytes + 1)
        # Reject an oversized body or a short read that concealed trailing bytes.
        if type(body) is not bytes or not 0 < len(body) <= request.max_response_bytes:
            _stop("responses_body_invalid", uncertain=True)
        tail = response.read(1)
        if type(tail) is not bytes or tail:
            _stop("responses_body_incomplete", uncertain=True)
    if time.monotonic_ns() >= deadline or _now_ms() >= grant.expires_at_ms:
        _stop("responses_timeout", uncertain=True)
    artifact, reported, usage = codec._decode(snapshot, profile, subject["route"], codec.FixtureResponse(200, body))
    return artifact, reported, usage, sha256(body).hexdigest()


def run_once(store: Store, *, key: str, repository, plan: dict, routes: CodeRouteOverrides,
             profile: codec.ResponsesProfile, authorize: Callable[[], ProposalGrant],
             transport: InjectedTransport, explicit: dict | None = None) -> Settlement:
    """Reserve once, recheck authority and source, then settle one synthetic POST."""
    snapshot, payload, subject = _prepare(store, key, plan, routes, profile, explicit)
    previous = inspect(store, key=key, subject_sha256=subject["digest"])
    if previous is not None:
        return _replay(previous)
    grant = _admit(authorize, transport, subject)
    verify_task(snapshot, repository=repository)
    reservation = _reserve(store, subject, grant)
    if reservation is None:
        return _replay(inspect(store, key=key, subject_sha256=subject["digest"]))

    sent = False
    try:
        if _admit(authorize, transport, subject) != grant:
            _stop("responses_authority_changed")
        verify_task(snapshot, repository=repository)
        _pending(store, reservation)
        remaining = min(grant.timeout_ms, grant.expires_at_ms - _now_ms())
        if remaining <= 0:
            _stop("responses_grant_expired")
        request = ProposalRequest(payload, grant.credential_binding_sha256, remaining, profile.max_response_bytes)
        sent = True  # From this point even a transport exception can have an effect.
        artifact, reported, usage, envelope_sha = _exchange(request, transport, profile, snapshot, subject, grant)
        verify_task(snapshot, repository=repository)
        store.put_blob(artifact.patch_bytes, media_type="text/x-diff")
        manifest = store.put_blob(artifact.manifest_json)
        document = _receipt(reservation, "proposal_ready", manifest_sha256=manifest["sha256"],
                            proposal_digest=artifact.to_dict()["digest"], response_envelope_sha256=envelope_sha,
                            observed_model=reported, reported_usage=usage)
    except Exception:
        document = _receipt(reservation, "uncertain" if sent else "not_sent")
    try:
        _record(store, reservation, document)
    except Exception:
        # The reservation remains authoritative even if the terminal write failed.
        _stop("responses_settlement_unavailable", uncertain=True)
    return _replay(inspect(store, key=key, subject_sha256=subject["digest"]))

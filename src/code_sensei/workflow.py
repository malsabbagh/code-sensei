"""One bounded development workflow, independent of provider routing."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import os
from pathlib import Path
import secrets
import subprocess
import sys
import time

from .outbound_privacy import refuse_opaque_outbound
from .provider_contracts import refuse_unintegrated_provider
from .errors import CodeSenseiError
from .integrations.review_install import RELEASE, installed_review, require_current_review
from .executors.registry import capture_for_version
from .store import Store, encode, identifier, now
from .validation import canonical_bytes, digest, load_json, seal, validate, validate_versioned, screen_sensitive
from .workspace import WorkspaceManager, inspect_repository, repository_guard

EFFECTS = {"execute", "verify", "commit_candidate", "push_branch", "create_draft_pr"}
TERMINAL = {"cancelled", "failed", "draft_published"}


def _worker_identity_key(spec):
    if spec["schema_version"] == "2.10":
        return "configuration_digest"
    return "driver_config_digest" if spec["schema_version"] in {"2.3", "2.4", "2.5", "2.6", "2.9", "2.12"} else "profile_digest"


def _internal_key(prefix, value):
    return prefix + ":" + hashlib.sha256(value.encode()).hexdigest()


def _effect(db, run, kind, operation_key, request):
    effect = {"effect_id": identifier(), "run_id": run["run_id"], "kind": kind, "operation_key": operation_key, "request_digest": digest(request), "request": request, "phase": "prepared", "response": None}
    db.execute("INSERT INTO effects VALUES (?,?,?,?,?,?,?)", (effect["effect_id"], run["run_id"], operation_key, kind, effect["request_digest"], "prepared", encode(effect)))
    run["pending_effect_ids"].append(effect["effect_id"])
    return effect


def _observe_effect(store, run_id, effect_id, response, *, phase="observed"):
    def change(run, db):
        effect = store.detail("effects", effect_id)
        effect.update(phase=phase, response=response)
        db.execute("UPDATE effects SET phase=?,document=? WHERE effect_id=?", (phase, encode(effect), effect_id))
        if phase == "observed":
            run["pending_effect_ids"] = [v for v in run["pending_effect_ids"] if v != effect_id]
    return store.mutate(run_id, "effect." + phase, effect_id, None, {"effect_id": effect_id, "response": response}, change, events=[("effect." + phase, {"effect_id": effect_id})])


class _TerminalRunObserved(Exception):
    """Roll back a stale internal blocker without emitting a terminal event."""


def _block(store, run_id, code, *, phase=None, uncertain=False, effect_outcome=None):
    outcome = "uncertain" if uncertain else effect_outcome or "not_sent"
    if outcome not in {"not_sent", "known", "uncertain"}:
        raise ValueError("Invalid internal effect outcome")
    current = store.run(run_id)
    if current["state"] in TERMINAL:
        return current
    def change(run, db):
        if run["state"] in TERMINAL:
            raise _TerminalRunObserved
        run["blocked_from"] = phase or (run["blocked_from"] if run["state"] == "blocked" else run["state"])
        run["state"] = "cancel_pending" if run["schema_version"] == "2.10" and run.get("cancellation_requested") else "blocked"
        run["acceptance_id"] = None if run.get("acceptance_id") and phase != "publishing" else run.get("acceptance_id")
        run["blockers"] = [{"code": code, "message": "This boundary requires explicit reconciliation.", "recovery": [{"action": "inspect_and_reconcile"}], "effect_outcome": outcome}]
    try:
        return store.mutate(run_id, "block", identifier(), None, {"code": code, "phase": phase, "uncertain": uncertain, "effect_outcome": outcome}, change, events=[("run.blocked", {"code": code, "effect_outcome": outcome})])
    except _TerminalRunObserved:
        return store.run(run_id)


RECONCILE_EVIDENCE_SCHEMA = "sensei.reconcile.evidence/1.0"
RECONCILE_ENVELOPE_SCHEMA = "sensei.reconcile.envelope/1.0"
_RECONCILE_HMAC_DOMAIN = b"code-sensei:reconcile-evidence/1\x00"
_RECONCILE_KEY_FILENAME = "reconcile.key"
_RECONCILE_EVIDENCE_REQUIRED = frozenset({
    "schema",
    "run_id",
    "attempt_id",
    "operation_key",
    "subject_ref",
    "store_uuid_sha256",
    "lease_generation",
    "termination_confirmed",
    "outcome",
})
_RECONCILE_EVIDENCE_OPTIONAL = frozenset({
    "process_receipt",
    "effect_receipt",
    "effect_receipts",
    "reason",
    "evidence_source",
    "recorded_at",
})
_RECONCILE_OUTCOMES = frozenset({"failed", "cancelled", "not_sent", "completed", "observed"})
_RECONCILE_EFFECT_OUTCOMES = frozenset({"failed", "cancelled", "not_sent", "observed"})


def _reconcile_key_path(store_root: str | Path) -> Path:
    return Path(store_root) / _RECONCILE_KEY_FILENAME


def _load_or_create_reconcile_key(store_root: str | Path) -> bytes:
    from .store import _private
    root = Path(store_root).absolute()
    _private(root, directory=True)
    key_path = _reconcile_key_path(root)
    if key_path.exists() or key_path.is_symlink():
        _private(key_path, directory=False)
        raw = key_path.read_bytes()
        if len(raw) != 32:
            raise CodeSenseiError("reconcile_evidence_unauthenticated", "Store reconcile key is corrupt; preserve state.", exit_code=3)
        return raw
    key = secrets.token_bytes(32)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(key_path, flags, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(key)
            fh.flush()
            os.fsync(fh.fileno())
        return key
    except FileExistsError:
        _private(key_path, directory=False)
        raw = key_path.read_bytes()
        if len(raw) != 32:
            raise CodeSenseiError("reconcile_evidence_unauthenticated", "Store reconcile key is corrupt; preserve state.", exit_code=3)
        return raw


def _load_reconcile_key(store_root: str | Path) -> bytes:
    from .store import _private
    key_path = _reconcile_key_path(Path(store_root).absolute())
    if not (key_path.exists() or key_path.is_symlink()):
        raise CodeSenseiError(
            "reconcile_evidence_unauthenticated",
            "Store reconcile key is missing; cannot authenticate reconciliation evidence.",
            exit_code=3,
        )
    _private(key_path, directory=False)
    raw = key_path.read_bytes()
    if len(raw) != 32:
        raise CodeSenseiError(
            "reconcile_evidence_unauthenticated",
            "Store reconcile key is corrupt; cannot authenticate reconciliation evidence.",
            exit_code=3,
        )
    return raw


def seal_reconcile_evidence(store_root: str | Path, body: dict) -> dict:
    """Authenticate a held-operation reconciliation body with the store-private HMAC-SHA256 key."""
    validate_reconcile_evidence_document(body)
    key = _load_or_create_reconcile_key(store_root)
    mac = hmac.new(key, _RECONCILE_HMAC_DOMAIN + canonical_bytes(body), hashlib.sha256).hexdigest()
    return {"schema": RECONCILE_ENVELOPE_SCHEMA, "body": dict(body), "mac": mac}


def verify_reconcile_evidence(store_root: str | Path, evidence) -> dict:
    """Verify store-private HMAC-SHA256 envelope authentication and closed body schema.

    Refuses unsigned raw bodies, tampered payloads, missing keys, or wrong-key MACs
    with ``reconcile_evidence_unauthenticated`` (exit code 3).
    """
    if type(evidence) is not dict:
        raise CodeSenseiError("reconcile_evidence_invalid", "Reconciliation evidence must be a JSON object.", exit_code=2)
    if set(evidence.keys()) != {"schema", "body", "mac"} or evidence.get("schema") != RECONCILE_ENVELOPE_SCHEMA:
        raise CodeSenseiError(
            "reconcile_evidence_unauthenticated",
            "Reconciliation evidence must be wrapped in a store-authenticated HMAC-SHA256 envelope.",
            exit_code=3,
        )
    body = evidence["body"]
    mac = evidence["mac"]
    if type(body) is not dict or not _is_hex64(mac):
        raise CodeSenseiError(
            "reconcile_evidence_unauthenticated",
            "Reconciliation evidence envelope is malformed or missing a valid HMAC-SHA256 tag.",
            exit_code=3,
        )
    key = _load_reconcile_key(store_root)
    expected_mac = hmac.new(key, _RECONCILE_HMAC_DOMAIN + canonical_bytes(body), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected_mac, mac):
        raise CodeSenseiError(
            "reconcile_evidence_unauthenticated",
            "Reconciliation evidence HMAC verification failed.",
            exit_code=3,
        )
    return validate_reconcile_evidence_document(body)


def _is_hex64(value) -> bool:
    return type(value) is str and len(value) == 64 and all(c in "0123456789abcdef" for c in value)


def _validate_effect_receipt_entry(entry, where: str) -> dict:
    if type(entry) is not dict:
        raise CodeSenseiError("reconcile_evidence_invalid", f"{where} must be a JSON object.", exit_code=2)
    allowed = {"effect_id", "operation_key", "outcome", "termination_confirmed", "receipt_ref", "recorded_at"}
    required = {"effect_id", "operation_key", "outcome"}
    missing = required - set(entry)
    extra = set(entry) - allowed
    if missing or extra:
        raise CodeSenseiError(
            "reconcile_evidence_invalid",
            f"{where} has invalid fields (missing={sorted(missing)}, extra={sorted(extra)}).",
            exit_code=2,
        )
    if type(entry["effect_id"]) is not str or not entry["effect_id"].strip():
        raise CodeSenseiError("reconcile_evidence_invalid", f"{where}.effect_id must be a nonempty string.", exit_code=2)
    if type(entry["operation_key"]) is not str or not 1 <= len(entry["operation_key"]) <= 128 or not all(c.isprintable() for c in entry["operation_key"]):
        raise CodeSenseiError("reconcile_evidence_invalid", f"{where}.operation_key must be 1–128 printable characters.", exit_code=2)
    if entry["outcome"] not in _RECONCILE_EFFECT_OUTCOMES:
        raise CodeSenseiError(
            "reconcile_evidence_ambiguous",
            f"{where}.outcome must be a definitive terminal outcome.",
            exit_code=5,
            effect_outcome="uncertain",
        )
    if "termination_confirmed" in entry and type(entry["termination_confirmed"]) is not bool:
        raise CodeSenseiError("reconcile_evidence_invalid", f"{where}.termination_confirmed must be boolean.", exit_code=2)
    return entry


def validate_reconcile_evidence_document(evidence) -> dict:
    """Strictly validate the closed schema of a held-operation reconciliation evidence payload."""
    if type(evidence) is not dict:
        raise CodeSenseiError("reconcile_evidence_invalid", "Reconciliation evidence must be a JSON object.", exit_code=2)
    missing = _RECONCILE_EVIDENCE_REQUIRED - set(evidence)
    extra = set(evidence) - (_RECONCILE_EVIDENCE_REQUIRED | _RECONCILE_EVIDENCE_OPTIONAL)
    if missing or extra:
        raise CodeSenseiError(
            "reconcile_evidence_invalid",
            f"Reconciliation evidence has invalid fields (missing={sorted(missing)}, extra={sorted(extra)}).",
            exit_code=2,
        )
    if evidence["schema"] != RECONCILE_EVIDENCE_SCHEMA:
        raise CodeSenseiError(
            "reconcile_evidence_invalid",
            f"Unsupported reconciliation evidence schema: {evidence['schema']!r}.",
            exit_code=2,
        )
    if type(evidence["run_id"]) is not str or not evidence["run_id"].strip() or len(evidence["run_id"]) > 128:
        raise CodeSenseiError("reconcile_evidence_invalid", "Evidence run_id must be a nonempty string.", exit_code=2)
    if evidence["attempt_id"] is not None and (type(evidence["attempt_id"]) is not str or not evidence["attempt_id"].strip() or len(evidence["attempt_id"]) > 128):
        raise CodeSenseiError("reconcile_evidence_invalid", "Evidence attempt_id must be a nonempty string or null.", exit_code=2)
    op_key = evidence["operation_key"]
    if type(op_key) is not str or not 1 <= len(op_key) <= 128 or not all(c.isprintable() for c in op_key):
        raise CodeSenseiError("reconcile_evidence_invalid", "Evidence operation_key must be 1–128 printable characters.", exit_code=2)
    if not _is_hex64(evidence["subject_ref"]):
        raise CodeSenseiError("reconcile_evidence_invalid", "Evidence subject_ref must be 64 lowercase hex characters.", exit_code=2)
    if not _is_hex64(evidence["store_uuid_sha256"]):
        raise CodeSenseiError("reconcile_evidence_invalid", "Evidence store_uuid_sha256 must be 64 lowercase hex characters.", exit_code=2)
    if type(evidence["lease_generation"]) is not int or evidence["lease_generation"] < 0:
        raise CodeSenseiError("reconcile_evidence_invalid", "Evidence lease_generation must be a non-negative integer.", exit_code=2)
    if evidence["outcome"] not in _RECONCILE_OUTCOMES:
        raise CodeSenseiError(
            "reconcile_evidence_ambiguous",
            "Reconciliation evidence outcome is ambiguous or non-terminal; hold preserved.",
            exit_code=5,
            effect_outcome="uncertain",
        )
    if evidence["termination_confirmed"] is not True:
        raise CodeSenseiError(
            "cancellation_unconfirmed",
            "Definitive cessation requires termination_confirmed=true; hold preserved.",
            exit_code=5,
            effect_outcome="uncertain",
        )
    if "process_receipt" in evidence and evidence["process_receipt"] is not None and type(evidence["process_receipt"]) is not dict:
        raise CodeSenseiError("reconcile_evidence_invalid", "Evidence process_receipt must be a JSON object or null.", exit_code=2)
    if "effect_receipt" in evidence and evidence["effect_receipt"] is not None:
        _validate_effect_receipt_entry(evidence["effect_receipt"], "effect_receipt")
    if "effect_receipts" in evidence and evidence["effect_receipts"] is not None:
        if type(evidence["effect_receipts"]) is not list:
            raise CodeSenseiError("reconcile_evidence_invalid", "Evidence effect_receipts must be a list.", exit_code=2)
        for idx, item in enumerate(evidence["effect_receipts"]):
            _validate_effect_receipt_entry(item, f"effect_receipts[{idx}]")
    if "reason" in evidence and evidence["reason"] is not None and (type(evidence["reason"]) is not str or len(evidence["reason"]) > 512):
        raise CodeSenseiError("reconcile_evidence_invalid", "Evidence reason must be a string <= 512 chars.", exit_code=2)
    return evidence


def _collect_held_operation_keys(store: Store, run: dict) -> set[str]:
    from .validation import loads
    keys: set[str] = set()
    for eid in run.get("pending_effect_ids") or ():
        eff = store.detail("effects", eid)
        if eff.get("operation_key"):
            keys.add(eff["operation_key"])
    active_attempt = run.get("active_attempt_id")
    if active_attempt:
        keys.add(active_attempt)
        rows = store.db.execute(
            "SELECT operation_key, response FROM operations WHERE run_id=? AND command IN ('start','resume','advance','retry')",
            (run["run_id"],),
        ).fetchall()
        for op_key, resp_raw in rows:
            if loads(resp_raw).get("active_attempt_id") == active_attempt:
                keys.add(op_key)
    elif not keys and run.get("blocked_from") in {"verifying", "publishing"}:
        cmd = "verify" if run.get("blocked_from") == "verifying" else "publish"
        row = store.db.execute(
            "SELECT operation_key FROM operations WHERE run_id=? AND command=? ORDER BY rowid DESC LIMIT 1",
            (run["run_id"], cmd),
        ).fetchone()
        if row is not None:
            keys.add(row[0])
    elif not keys and run.get("attempts"):
        last_id = run["attempts"][-1]["attempt_id"]
        keys.add(last_id)
        rows = store.db.execute(
            "SELECT operation_key, response FROM operations WHERE run_id=? AND command IN ('start','resume','advance','retry')",
            (run["run_id"],),
        ).fetchall()
        for op_key, resp_raw in rows:
            if loads(resp_raw).get("active_attempt_id") == last_id:
                keys.add(op_key)
    return keys


class Workflow:
    def __init__(self, store: Store):
        self.store = store

    def _refuse_trial_run(self, run_id):
        # Read the immutable subject before even idempotency replay or a guard
        # file can route a manually inserted E1 run through old fixture logic.
        if self.store.spec(self.store.run(run_id))["schema_version"] == "2.8":
            raise CodeSenseiError("trial_runtime_unqualified", "The E1 trial runtime is not qualified or enabled.", exit_code=3)

    def register_repository(self, path, workspace_root=None):
        info = inspect_repository(path)
        root = Path(workspace_root).absolute() if workspace_root else Path(info["path"]).parent / ".code-sensei-workspaces" / hashlib.sha256(info["identity"].encode()).hexdigest()[:16]
        for protected in (Path(info["path"]), self.store.root):
            if root == protected or protected in root.parents or root in protected.parents:
                raise CodeSenseiError("unsafe_workspace_root", "Workspace storage must be separate from primary and control storage.", exit_code=3)
        with repository_guard(info["common_dir"], self.store.store_uuid):
            return self.store.register_repository({**info, "registration_id": identifier(), "store_uuid": self.store.store_uuid, "workspace_root": str(root)})

    def register_profile(self, profile):
        if type(profile) is dict and profile.get("schema_version") == "2.11":
            from .muse_production import register_profile
            return register_profile(self.store, profile)
        profile = seal("runtime-profile", profile)
        return self.store.register_profile(profile)

    def configure_review(self, config_path, *, fixture_response=None, executable=None, python_executable=None):
        import shutil
        selected = executable or shutil.which("review-sensei")
        config_path = Path(config_path).absolute()
        if not config_path.is_file() or config_path.is_symlink():
            raise CodeSenseiError("review_config_missing", "Review config must be an existing operator-selected file.", exit_code=3)
        if not selected or not Path(selected).is_file() or not os.access(selected, os.X_OK):
            raise CodeSenseiError("review_executable_missing", "The independent reviewer executable is unavailable; activate its environment or select its executable explicitly.",
                               exit_code=3, recovery=[{"action": "select_installed_reviewer", "option": "--executable", "expected_version": RELEASE}])
        executable = str(Path(selected).absolute())
        setting = {"config_path": str(config_path), "config_digest": hashlib.sha256(config_path.read_bytes()).hexdigest(), "fixture_response": str(Path(fixture_response).absolute()) if fixture_response else None, "executable": executable, "executable_sha256": hashlib.sha256(Path(executable).read_bytes()).hexdigest(), "python_executable": python_executable or str(Path(executable).parent / "python")}
        installed_review(executable, setting["python_executable"], setting["executable_sha256"])
        self.store.set_setting("review", setting)
        return {"config_digest": setting["config_digest"], "fixture": bool(fixture_response)}

    def _preflight_review(self, spec):
        require_current_review(spec)
        review = self.store.setting("review")
        if review is not None:
            # Preserve the core-only workflow: no configured reviewer blocks
            # at verification. A configured but substituted one cannot reserve
            # attempts, verification passes, or spend another review capture.
            installed_review(review["executable"], review["python_executable"], review["executable_sha256"])

    def configure_command_sandbox(self, executable_path):
        path = Path(executable_path).absolute()
        if not path.is_file() or path.is_symlink():
            raise CodeSenseiError("sandbox_missing", "Synthetic command launcher must be an existing executable.", exit_code=3)
        setting = {"qualification": "synthetic", "executable": str(path), "sha256": hashlib.sha256(path.read_bytes()).hexdigest()}
        self.store.set_setting("command_sandbox", setting)
        return {"qualification": "synthetic", "sha256": setting["sha256"]}

    def configure_publication(self, gh_path, git_remote, *, qualification="synthetic"):
        if qualification != "synthetic":
            raise CodeSenseiError("publication_configuration_unsupported", "Production publication requires a separately qualified repository transport.", exit_code=3)
        path = Path(gh_path).absolute()
        remote = Path(git_remote).absolute()
        if not path.is_file() or not remote.is_dir():
            raise CodeSenseiError("transport_missing", "Synthetic publication needs an external fake executable and local bare remote.", exit_code=3)
        value = {"qualification": qualification, "gh_path": str(path), "gh_sha256": hashlib.sha256(path.read_bytes()).hexdigest(), "git_remote": str(remote)}
        self.store.set_setting("publication_transport", value)
        return {"qualification": qualification}

    def validate_task(self, spec):
        return self.submit(spec, operation_key=None, _validate_only=True)

    def submit(self, spec, *, operation_key, _validate_only=False):
        if type(spec) is not dict:
            raise CodeSenseiError("invalid_document", "A task specification must be a JSON object.")
        screen_sensitive(spec)
        if spec.get("schema_version") == "2.11":
            from .muse_production import assess_task
            result = assess_task(self.store, spec)
            if _validate_only:
                return result
            raise CodeSenseiError("muse_runtime_unqualified", "Muse production execution is not qualified; inspect muse-readiness.", exit_code=3)
        if spec.get("schema_version") == "2.12" and _validate_only:
            from .muse_lifecycle import assess
            return assess(self.store, spec)
        if spec.get("schema_version") == "2.8":
            from .trial import TrialTaskSpec
            TrialTaskSpec.from_dict(spec)
            raise CodeSenseiError("trial_runtime_unqualified", "The E1 trial runtime is not qualified or enabled.", exit_code=3)
        # Select only the newly supported version explicitly. All other input
        # retains the original v1 CLI admission/error boundary.
        if spec.get("schema_version") in ("2.7", "2.10"):
            from .steps import OrderedTaskSpec, preflight
            if spec["schema_version"] == "2.10":
                from .artifact_handoff import ArtifactTaskSpec
                spec = ArtifactTaskSpec.from_dict(spec).to_dict()
            else:
                spec = OrderedTaskSpec.from_dict(spec).to_dict()
            if not _validate_only:
                prior = self.store.operation("submit", "", operation_key, spec)
                if prior is not None:
                    return prior
            if self.store.format_version < (11 if spec["schema_version"] == "2.10" else 10):
                raise CodeSenseiError("store_upgrade_required", "Ordered tasks require explicit format-10 maintenance.", exit_code=3)
            preflight(self, spec)
        elif spec.get("schema_version") not in ("2.2", "2.3", "2.4", "2.5", "2.6", "2.9", "2.12"):
            spec = seal("task-spec", spec)
            # A local, exact key + request replay reads the original receipt
            # only. It neither admits new work nor bypasses dispatch preflight.
            if not _validate_only:
                prior = self.store.operation("submit", "", operation_key, spec)
                if prior is not None:
                    return prior
        else:
            from .execution import read_task_spec
            spec = read_task_spec(spec).to_dict()
            if not _validate_only:
                prior = self.store.operation("submit", "", operation_key, spec)
                if prior is not None:
                    return prior
            from .admission import resolve
            resolve(self.store, spec)
        # An archived task cannot carry its old registration to another
        # owner. Keep that refusal ahead of reviewer-policy migration.
        repository = self.store.repository(spec["repository"]["registration_id"])
        require_current_review(spec)
        info = inspect_repository(repository["path"])
        if info["identity"] != repository["identity"]:
            raise CodeSenseiError("repository_identity_changed", "Registered Git identity has changed.", exit_code=3)
        profile = self._profile(spec)
        destination = profile.get("inference_destination_id")
        if spec["schema_version"] in {"2.3", "2.4", "2.5", "2.6"}:
            from .admission import worker_contract
            _, provider = worker_contract(self.store, spec, profile)
            destination = provider["profile_id"]
        if spec["schema_version"] != "2.10" and (profile["qualification"] != spec["qualification"] or destination != spec["permissions"]["inference_destination_id"]):
            raise CodeSenseiError("runtime_profile_mismatch", "The task must bind the exact registered profile and inference destination.", exit_code=3)
        # Resolve/validate only an existing commit; no fetch and no ref-dependent authority.
        from .workspace import git
        resolved = git(repository["path"], "rev-parse", "--verify", spec["repository"]["base_commit"] + "^{commit}").strip()
        if isinstance(resolved, bytes):
            resolved = resolved.decode()
        if resolved != spec["repository"]["base_commit"]:
            raise CodeSenseiError("base_commit_mismatch", "Task base must be a full existing SHA-1 commit.")
        if _validate_only:
            return {"valid": True, "spec_digest": spec["digest"], "schema_version": spec["schema_version"], "step_count": len(spec.get("steps", []))}
        return self.store.create_run(spec, operation_key)

    def authorize(self, run_id, *, decision_digest, scope, qualification=None):
        self._refuse_trial_run(run_id)
        run = self.store.run(run_id)
        spec = self.store.spec(run)
        scope = sorted(set(scope))
        if not scope or not set(scope) <= EFFECTS or not set(scope) <= set(spec["permissions"]["allowed_effects"]):
            raise CodeSenseiError("authority_scope_invalid", "Authority scope must fit the immutable task's effect limits.", exit_code=3)
        if qualification is not None and qualification != run["qualification"]:
            raise CodeSenseiError("authority_qualification_mismatch", "Synthetic and production authority cannot be exchanged.", exit_code=3)
        if set(scope) & {"execute", "verify", "commit_candidate"} and decision_digest != spec["digest"]:
            raise CodeSenseiError("authority_intent_mismatch", "Execution authority must bind the exact submitted task digest.", exit_code=3)
        expiry = (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat(timespec="seconds").replace("+00:00", "Z")
        record = seal("authority", {"authority_id": identifier(), "run_id": run_id, "source": "local_operator", "principal": str(os.getuid()), "decision": "authorized", "scope": scope, "intent_digest": decision_digest, "issued_at": now(), "expires_at": expiry, "human_decision_observed": False, "qualification": run["qualification"]})
        return self.store.add_authority(run_id, record)

    def _manager(self, run):
        repository = self.store.repository(run["repository_registration_id"])
        return WorkspaceManager(repository["path"], self.store.store_uuid)

    def _profile(self, spec, step_index=0):
        if spec["schema_version"] == "2.10":
            from .artifact_handoff import admit
            return admit(self.store, spec, step_index)[1]
        if spec["schema_version"] == "2.12":
            from .muse_lifecycle import configuration
            return configuration(self.store, spec["execution"]["driver_config_digest"])
        if spec["schema_version"] == "2.9":
            from .muse_handoff import configuration
            return configuration(self.store, spec["execution"]["driver_config_digest"])
        if spec["schema_version"] in {"2.3", "2.4", "2.5", "2.6"}:
            from .admission import registered_driver_config
            return registered_driver_config(self.store, spec["execution"]["binding_digest"])[0]
        if spec["schema_version"] == "2.2":
            from .admission import registered_profile
            return registered_profile(self.store, spec["execution"]["binding_digest"])[0]
        profile = self.store.profile(spec["execution"]["profile_id"])
        if profile["digest"] != spec["execution"]["profile_digest"]:
            raise CodeSenseiError("runtime_profile_mismatch", "Runtime policy changed after submission.", exit_code=3)
        return profile

    def _executor(self, spec, configuration):
        from .admission import worker_contract
        contract, provider = worker_contract(self.store, spec, configuration)
        return contract.factory(configuration, provider)

    def retire_workspace(self, run_id, *, operation_key, expected_revision):
        """Explicitly release repository exclusivity after a terminal run.

        All retained data remains owned by its original run. The OS operator's
        invocation authorizes this local control-plane change, not cleanup,
        workspace reuse, process signaling or another execution.
        """
        self._refuse_trial_run(run_id)
        prior = self.store.operation("retire-workspace", run_id, operation_key, {})
        if prior:
            return prior
        run = self.store.run(run_id)
        if type(expected_revision) is not int or run["revision"] != expected_revision:
            raise CodeSenseiError("revision_conflict", "Inspect the terminal run before retiring its workspace.", exit_code=4)
        if run["state"] not in TERMINAL | {"accepted"}:
            raise CodeSenseiError("retirement_not_terminal", "Only a completed or accepted quiescent run can retire its workspace.", exit_code=3)
        from contextlib import ExitStack
        from ._supervisor import run_guard
        with ExitStack() as guards:
            for purpose in ("dispatch", "verify", "publish"):
                guards.enter_context(self.store.guard(run_id, purpose))
            guards.enter_context(run_guard(self.store.root, run_id))
            # A duplicate that committed while we acquired guards returns the
            # original receipt before inspecting the now-revoked fence.
            prior = self.store.operation("retire-workspace", run_id, operation_key, {})
            if prior:
                return prior
            run = self.store.run(run_id)
            self.store.require_fence(run, run["lease_generation"])
            lease = self.store.lease(run)
            manager = self._manager(run)
            if run["state"] == "accepted":
                if run["candidate"] is None:
                    raise CodeSenseiError("candidate_missing", "Accepted workspace retirement requires its exact preserved candidate.", exit_code=3)
                manager.assert_candidate(lease["workspace"], run["candidate"], self.store.spec(run)["scope"])
            subject = manager.retirement_subject(lease["workspace"], run["lease_generation"])
            return self.store.retire_lease(run_id, operation_key=operation_key,
                                          expected_revision=expected_revision, workspace_subject=subject)

    def start(self, run_id, *, operation_key, expected_revision, authority_id=None, mode="start",
              expected_step_id=None, predecessor_digest=None, expected_artifact_sha256=None):
        self._refuse_trial_run(run_id)
        with self.store.guard(run_id, "dispatch"):
            return self._start(run_id, operation_key=operation_key, expected_revision=expected_revision,
                               authority_id=authority_id, mode=mode, expected_step_id=expected_step_id,
                               predecessor_digest=predecessor_digest, expected_artifact_sha256=expected_artifact_sha256)

    def _start(self, run_id, *, operation_key, expected_revision, authority_id=None, mode="start",
               expected_step_id=None, predecessor_digest=None, expected_artifact_sha256=None):
        command = mode if mode in {"advance", "retry"} else "start" if mode == "start" else "resume"
        if mode == "retry":
            retained = self.store.run(run_id)
            index = next((i for i,s in enumerate(retained.get("steps", [])) if s["step_id"] == expected_step_id), 0)
            predecessor_digest = retained["steps"][index-1]["receipt_digest"] if index else None
        request = {"mode": mode, "authority_id": authority_id}
        if mode in {"advance", "retry"}:
            request.update(expected_step_id=expected_step_id, predecessor_digest=predecessor_digest)
        if expected_artifact_sha256 is not None:
            from .artifact_handoff import require_artifact_sha256
            require_artifact_sha256(expected_artifact_sha256)
            if mode != "advance":
                raise CodeSenseiError("handoff_pin_unsupported", "Only handoff advance accepts an expected artifact.", exit_code=3)
            request["expected_artifact_sha256"] = expected_artifact_sha256
        prior = self.store.operation(command, run_id, operation_key, request)
        if prior:
            return prior
        refuse_opaque_outbound()
        refuse_unintegrated_provider()
        run = self.store.run(run_id)
        if run["revision"] != expected_revision:
            raise CodeSenseiError("revision_conflict", "Inspect the current revision before starting.", exit_code=4)
        spec = self.store.spec(run)
        if expected_artifact_sha256 is not None and spec["schema_version"] != "2.10":
            raise CodeSenseiError("handoff_pin_unsupported", "The ordered task must have a handoff artifact.", exit_code=3)
        if spec["schema_version"] == "2.10" and run["cancellation_requested"]:
            raise CodeSenseiError("cancel_pending", "Cancellation prevents another handoff attempt.", exit_code=6)
        if spec["schema_version"] in {"2.7", "2.10"}:
            from .steps import preflight
            preflight(self, spec)
        authority = self.store.authority(run, {"execute", "verify", "commit_candidate"}, spec["digest"], authority_id)
        admission = None
        if spec["schema_version"] in {"2.2", "2.3", "2.4", "2.5", "2.6", "2.9", "2.12"}:
            from .admission import resolve
            admission, _, _ = resolve(self.store, spec, mode=mode, authority_id=authority["authority_id"])
        if not spec["permissions"]["local_edit"] or not spec["permissions"]["local_commit"] or not {"execute", "verify", "commit_candidate"} <= set(spec["permissions"]["allowed_effects"]):
            raise CodeSenseiError("task_effect_forbidden", "This task does not permit the required local effects.", exit_code=3)
        from .executors.registry import executor_for
        route_index = (run["current_step_index"] + (1 if mode == "advance" else 0)) if spec["schema_version"] == "2.10" else 0
        if spec["schema_version"] == "2.10" and not 0 <= route_index < len(spec["steps"]):
            raise CodeSenseiError("advance_not_ready", "There is no pending ordered target step.", exit_code=3)
        profile = self._profile(spec, route_index)
        if spec["schema_version"] == "2.10":
            from .artifact_handoff import admit
            admission, _, _ = admit(self.store, spec, route_index, authority_id=authority["authority_id"])
        executor = self._executor(spec, profile)
        executor.preflight(qualification=run["qualification"], budget=spec["budget"])
        self._preflight_review(spec)
        if mode == "start" and run["state"] != "created":
            raise CodeSenseiError("invalid_run_state", "Start requires a newly created run; reconcile interrupted work explicitly.", exit_code=3)
        ordered = spec["schema_version"] in {"2.7", "2.10"}
        target_index = run.get("current_step_index", 0)
        if ordered:
            from .steps import validate_chain, inputs
            validate_chain(self.store, run, live=bool(run["attempts"]))
            if mode not in {"start", "advance", "retry"}:
                raise CodeSenseiError("ordered_mode_unsupported", "Use explicit advance or retry for ordered tasks.", exit_code=3)
            if mode != "start":
                if run["active_attempt_id"] or run["pending_effect_ids"] or run["candidate"] or run["state"] not in {"ready", "blocked"}:
                    raise CodeSenseiError("step_not_settled", "Continuation requires settled worker effects and an exact checkpoint.", exit_code=3)
                last = self.store.detail("attempts", run["attempts"][-1]["attempt_id"])
                if not last.get("termination_confirmed"):
                    raise CodeSenseiError("cancellation_unconfirmed", "Previous cessation remains uncertain.", exit_code=5)
                if mode == "advance":
                    if run["steps"][target_index]["status"] != "completed" or target_index+1 >= len(spec["steps"]):
                        raise CodeSenseiError("advance_not_ready", "Advance requires a completed predecessor and a pending next step.", exit_code=3)
                    if predecessor_digest != run["steps"][target_index]["receipt_digest"]:
                        raise CodeSenseiError("predecessor_changed", "Advance must name the exact completed predecessor receipt.", exit_code=3)
                    target_index += 1
                elif run["steps"][target_index]["status"] != "failed":
                    raise CodeSenseiError("retry_not_ready", "Retry requires the current safely settled failed step.", exit_code=3)
                if expected_step_id != spec["steps"][target_index]["step_id"]:
                    raise CodeSenseiError("step_identity_mismatch", "The requested step is not the valid next ordered step.", exit_code=3)
                inputs(spec, self.store.lease(run)["workspace"]["path"], target_index)
        if mode != "start" and not ordered:
            if mode not in {"native", "restart"} or run["state"] != "blocked" or run["active_attempt_id"] is not None or run["pending_effect_ids"]:
                raise CodeSenseiError("resume_not_reconciled", "Resume needs a stopped, reconciled nonterminal run and an explicit mode.", exit_code=3)
            last = self.store.detail("attempts", run["attempts"][-1]["attempt_id"])
            if not last.get("termination_confirmed"):
                raise CodeSenseiError("cancellation_unconfirmed", "Previous worker cessation is not confirmed; workspace remains quarantined.", exit_code=5, effect_outcome="uncertain")
            if mode == "native" and not last.get("thread_id"):
                raise CodeSenseiError("native_resume_unavailable", "No observed exact runtime thread can be resumed.", exit_code=3)
            if run["candidate"]:
                raise CodeSenseiError("resume_candidate_unsupported", "A frozen candidate requires verification, not another worker attempt.", exit_code=3)
            if spec["schema_version"] in {"2.5", "2.6"} and last["status"] == "completed":
                from .executors.observed_capture import validate_handoff
                validate_handoff(self.store, run, spec, last)
            checkpoint = last.get("checkpoint") or {}
            current_workspace = self.store.lease(run)["workspace"]
            snapshot = self._manager(run).snapshot(current_workspace, spec["scope"], expected_head=spec["repository"]["base_commit"])
            if (checkpoint.get("content_digest") != snapshot["content_digest"] or checkpoint.get("spec_digest") != spec["digest"] or checkpoint.get(_worker_identity_key(spec)) != profile["digest"]):
                raise CodeSenseiError("checkpoint_stale", "The stopped checkpoint no longer matches workspace, task and runtime policy.", exit_code=3)
        budget = spec["budget"]
        used = run["budget_consumed"]
        if used["attempts"] >= budget["max_attempts"] or used["active_seconds"] + budget["attempt_seconds"] > budget["total_active_seconds"] or budget["max_output_bytes"] - used["output_bytes"] < 1024:
            raise CodeSenseiError("budget_exhausted", "Persisted execution budget cannot fund another bounded attempt.", exit_code=3)
        registration = self.store.repository(run["repository_registration_id"])
        manager = self._manager(run)
        generation = self.store.next_lease_generation(run)
        if mode == "start":
            workspace_intent = manager.prepare(run_id, Path(registration["workspace_root"]) / run_id, spec["repository"]["base_commit"], generation=generation)
        else:
            workspace_intent = self.store.lease(run)["workspace"]
        attempt_id = identifier()
        attempt = {"attempt_id": attempt_id, "run_id": run_id, "ordinal": len(run["attempts"]) + 1, "mode": "start" if mode == "start" else ("native_resume" if mode == "native" else "restart"), "lease_generation": generation, "status": "prepared", "spawn_phase": "not_dispatched", "process_receipt": None, "created_at": now(), "deadline": (datetime.now(timezone.utc) + timedelta(seconds=budget["attempt_seconds"])).isoformat(timespec="seconds").replace("+00:00", "Z"), "thread_id": last.get("thread_id") if mode == "native" else None, "termination_confirmed": False, "packet": None, "workspace": workspace_intent}
        attempt[_worker_identity_key(spec)] = profile["digest"]
        if ordered:
            attempt.update(step_index=target_index, step_id=spec["steps"][target_index]["step_id"])
        def prepare(current, db):
            if current["state"] in TERMINAL:
                raise CodeSenseiError("terminal_run", "Terminal runs require a separately authorized successor.", exit_code=3)
            if current["state"] == "cancel_pending":
                raise CodeSenseiError("cancel_pending", "Cancellation prevents a new attempt.", exit_code=6)
            if admission is not None:
                # Resolve again inside the same SQLite transaction that owns the
                # lease, reservation, immutable snapshots and effect intent.
                self.store.authority(current, {"execute", "verify", "commit_candidate"}, spec["digest"], authority["authority_id"])
                fresh, _, _ = (admit(self.store, spec, target_index, authority_id=authority["authority_id"]) if spec["schema_version"] == "2.10" else resolve(self.store, spec, mode=mode, authority_id=authority["authority_id"]))
                attempt["admission"] = fresh
            if ordered:
                from .steps import reserve
                if expected_artifact_sha256 is not None:
                    from .artifact_handoff import require_expected_artifact
                    require_expected_artifact(self.store, current, spec, target_index, expected_artifact_sha256)
                    attempt["expected_artifact_sha256"] = expected_artifact_sha256
                current["current_step_index"] = target_index
                attempt["reservation"] = reserve(current, spec, reservation_id=identifier(), kind="worker", owner_id=attempt_id)
                step = current["steps"][target_index]
                step["status"] = "running"
                step["attempt_ids"].append(attempt_id)
            self.store.acquire_lease(db, current, workspace_intent)
            current["state"] = "ready"
            current["blocked_from"] = None
            current["blockers"] = []
            current["active_attempt_id"] = attempt_id
            current["attempts"].append({"attempt_id": attempt_id, "ordinal": attempt["ordinal"], "mode": attempt["mode"], "status": "prepared"})
            # Reserve the full deadline before dispatch; loss cannot refund unobserved work.
            current["budget_consumed"]["attempts"] += 1
            current["budget_consumed"]["active_seconds"] += budget["attempt_seconds"]
            db.execute("INSERT INTO attempts VALUES (?,?,?,?,?)", (attempt_id, run_id, attempt["ordinal"], 1, encode(attempt)))
            if spec["schema_version"] == "2.12":
                from .muse_exposure import reserve as reserve_exposure
                reserve_exposure(self.store, db, attempt)
            effect = _effect(db, current, "workspace.create" if mode == "start" else "workspace.reacquire", operation_key, workspace_intent)
            attempt["workspace_effect_id"] = effect["effect_id"]
            db.execute("UPDATE attempts SET document=? WHERE attempt_id=?", (encode(attempt), attempt_id))
        prepared = self.store.mutate(run_id, command, operation_key, expected_revision, request, prepare, events=[("run.ready", {}), ("attempt.prepared" if mode == "start" else "attempt.resumed", {"attempt_id": attempt_id})])
        try:
            workspace = manager.create(workspace_intent) if mode == "start" else manager.advance_generation(workspace_intent, generation - 1, generation)
            self._workspace_ready(prepared, attempt, workspace)
            self._launch_supervisor(run_id, attempt_id)
        except CodeSenseiError as exc:
            _block(self.store, run_id, exc.code, phase="ready", uncertain=exc.effect_outcome == "uncertain")
            raise
        return prepared if admission is not None or ordered else self.store.run(run_id)

    def _workspace_ready(self, run, attempt, workspace):
        def change(current, db):
            lease = self.store.lease(current)
            lease["workspace"] = workspace
            db.execute("UPDATE leases SET document=? WHERE repository_id=?", (encode(lease), current["repository_registration_id"]))
            item = self.store.detail("attempts", attempt["attempt_id"])
            item["workspace"] = workspace
            db.execute("UPDATE attempts SET document=? WHERE attempt_id=?", (encode(item), item["attempt_id"]))
        self.store.mutate(run["run_id"], "workspace.ready", attempt["attempt_id"], None, {"workspace_id": workspace["workspace_id"]}, change, events=[("effect.observed", {"effect_id": attempt["workspace_effect_id"]})], fence=run["lease_generation"])
        _observe_effect(self.store, run["run_id"], attempt["workspace_effect_id"], {"workspace_id": workspace["workspace_id"]})

    def _launch_supervisor(self, run_id, attempt_id):
        # Persist the uncertain outer launch window before Popen. A duplicate start never spawns.
        item = self.store.detail("attempts", attempt_id)
        ordinal = item.get("supervisor_launch_tries", 0) + 1
        if ordinal > 2:
            raise CodeSenseiError("supervisor_retry_exhausted", "Repeated pre-dispatch supervisor failures require a new operator plan.", exit_code=3)
        dispatch_key = attempt_id + ":" + str(ordinal)
        def change(run, db):
            item = self.store.detail("attempts", attempt_id)
            item["supervisor_launch"] = "dispatching"
            item["supervisor_launch_tries"] = ordinal
            db.execute("UPDATE attempts SET document=? WHERE attempt_id=?", (encode(item), attempt_id))
        self.store.mutate(run_id, "supervisor.prepare", dispatch_key, None, {"attempt_id": attempt_id, "dispatch_ordinal": ordinal}, change, events=[("effect.prepared", {"kind": "supervisor.launch"})])
        environment = {k: v for k, v in os.environ.items() if k in {"PATH", "HOME", "USER", "LOGNAME", "LANG", "LC_ALL", "TMPDIR", "SYSTEMROOT", "PYTHONPATH", "GIT_CONFIG_GLOBAL", "GIT_CONFIG_NOSYSTEM"}}
        try:
            process = subprocess.Popen([sys.executable, "-m", "code_sensei._supervisor", "--state-dir", str(self.store.root), "--run-id", run_id, "--attempt-id", attempt_id], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, cwd=self.store.root, env=environment, start_new_session=True, close_fds=True)
        except OSError as exc:
            def not_sent(run, db):
                item = self.store.detail("attempts", attempt_id)
                item["supervisor_launch"] = None
                db.execute("UPDATE attempts SET document=? WHERE attempt_id=?", (encode(item), attempt_id))
            self.store.mutate(run_id, "supervisor.not_sent", dispatch_key, None, {}, not_sent, events=[("recovery.blocked", {"code": "supervisor_not_started"})])
            raise CodeSenseiError("supervisor_not_started", "The supervisor could not start; explicit reconciliation may retry the proven no-dispatch boundary.", exit_code=3) from exc
        # Reap only the child we own. This thread does not signal or hold authority
        # over the supervisor's own worker; client exit leaves it independent.
        import threading
        threading.Thread(target=process.wait, daemon=True, name="code-sensei-supervisor-reaper").start()

    def cancel(self, run_id, *, operation_key, expected_revision):
        self._refuse_trial_run(run_id)
        def change(run, db):
            if run["state"] in TERMINAL or run["state"] in {"accepted", "publishing"}:
                raise CodeSenseiError("cancel_not_applicable", "This run has no cancellable local worker phase.", exit_code=3)
            run["state"] = "cancel_pending"
            if run["schema_version"] == "2.10":
                run["cancellation_requested"] = True
        return self.store.mutate(run_id, "cancel", operation_key, expected_revision, {}, change, events=[("cancel.requested", {})], actor="operator")

    def reconcile(self, run_id, *, operation_key, expected_revision, evidence=None):
        self._refuse_trial_run(run_id)
        with self.store.guard(run_id, "dispatch"):
            if evidence is not None:
                return self._reconcile_with_evidence(run_id, operation_key=operation_key, expected_revision=expected_revision, evidence=evidence)
            return self._reconcile(run_id, operation_key=operation_key, expected_revision=expected_revision)

    def _reconcile_with_evidence(self, run_id, *, operation_key, expected_revision, evidence):
        from .process import receipt_is_alive
        from .validation import loads
        # RS-6FF65D: Verify store-private HMAC-SHA256 authentication before trusting any claim.
        body = verify_reconcile_evidence(self.store.root, evidence)
        ev_digest = digest(evidence)
        request = {"evidence_digest": ev_digest}
        prior = self.store.operation("reconcile", run_id, operation_key, request)
        if prior:
            return prior
        evidence = body
        run = self.store.run(run_id)
        from .executors.observed_capture import validate_completed_run
        validate_completed_run(self.store, run)
        if type(expected_revision) is not int or run["revision"] != expected_revision:
            raise CodeSenseiError("revision_conflict", "Inspect the current revision before reconciliation.", exit_code=4)
        # Strict immutable identity binding against the held run and store.
        if evidence["run_id"] != run["run_id"]:
            raise CodeSenseiError("reconcile_identity_mismatch", "Evidence run_id does not match the held run.", exit_code=4)
        actual_store_uuid_sha = hashlib.sha256(self.store.store_uuid.encode("utf-8")).hexdigest()
        if evidence["store_uuid_sha256"] != actual_store_uuid_sha:
            raise CodeSenseiError("store_identity_mismatch", "Evidence store_uuid_sha256 does not match this store.", exit_code=4)
        if evidence["subject_ref"] != run["spec_digest"]:
            raise CodeSenseiError("subject_mismatch", "Evidence subject_ref does not match the held run's immutable spec_digest.", exit_code=4)
        if evidence["lease_generation"] != run["lease_generation"]:
            raise CodeSenseiError("lease_conflict", "Evidence lease_generation does not match the held run.", exit_code=4)
        lrow = self.store.db.execute(
            "SELECT run_id, generation, state, document FROM leases WHERE repository_id=?",
            (run["repository_registration_id"],),
        ).fetchone()
        if lrow is not None:
            if lrow["run_id"] != run["run_id"] or lrow["generation"] != evidence["lease_generation"]:
                raise CodeSenseiError("lease_conflict", "Repository lease does not match the held run generation.", exit_code=4)
            if lrow["state"] == "retired":
                raise CodeSenseiError("lease_retired", "A retired lease cannot be reconciled.", exit_code=3)
        quarantined = lrow is not None and lrow["state"] == "quarantined"
        if run["state"] in TERMINAL:
            raise CodeSenseiError("terminal_run", "Run is already terminal; reconciliation is idempotent only with its original operation_key.", exit_code=3)
        has_uncertain_blocker = any(
            b.get("effect_outcome") == "uncertain" or b.get("code") in {"start_unreconciled", "effect_unreconciled"}
            for b in (run.get("blockers") or ())
        )
        if not (
            run["state"] == "cancel_pending"
            or (run["state"] == "blocked" and has_uncertain_blocker)
            or run["pending_effect_ids"]
            or quarantined
        ):
            raise CodeSenseiError("reconcile_not_held", "Run is not in a held or reconcilable state.", exit_code=3)
        active_attempt_id = run.get("active_attempt_id")
        if active_attempt_id is not None:
            if evidence["attempt_id"] != active_attempt_id:
                raise CodeSenseiError("reconcile_identity_mismatch", "Evidence attempt_id does not match the active held attempt.", exit_code=4)
        elif run.get("attempts"):
            if evidence["attempt_id"] != run["attempts"][-1]["attempt_id"]:
                raise CodeSenseiError("reconcile_identity_mismatch", "Evidence attempt_id does not match the latest attempt.", exit_code=4)
        elif evidence["attempt_id"] is not None:
            raise CodeSenseiError("reconcile_identity_mismatch", "Evidence attempt_id must be null when no attempt exists.", exit_code=4)
        allowed_keys = _collect_held_operation_keys(self.store, run)
        if evidence["operation_key"] not in allowed_keys:
            raise CodeSenseiError("reconcile_identity_mismatch", "Evidence operation_key does not match the original held operation.", exit_code=4)
        outcome = evidence["outcome"]
        # Parse supplied effect receipts up front so RS-1BFF8F and RS-CA59EF share one authoritative map.
        supplied: dict[str, dict] = {}
        if evidence.get("effect_receipt") is not None:
            er = evidence["effect_receipt"]
            supplied[er["effect_id"]] = er
        for er in evidence.get("effect_receipts") or ():
            if er["effect_id"] in supplied and supplied[er["effect_id"]] != er:
                raise CodeSenseiError("reconcile_evidence_invalid", "Conflicting duplicate effect_receipt entries supplied.", exit_code=2)
            supplied[er["effect_id"]] = er
        if active_attempt_id is not None:
            item = self.store.detail("attempts", active_attempt_id)
            if outcome in {"completed", "observed"} and not item.get("result_artifact"):
                raise CodeSenseiError(
                    "reconcile_evidence_ambiguous",
                    "Cannot mark an active held attempt completed without a verified result artifact; supply a terminal cessation outcome.",
                    exit_code=5,
                    effect_outcome="uncertain",
                )
            recorded_proc = item.get("process_receipt")
            if recorded_proc is not None:
                if receipt_is_alive(recorded_proc):
                    raise CodeSenseiError(
                        "process_identity_unreconciled",
                        "The recorded process or group is live or ambiguous; refusing reconciliation.",
                        exit_code=5,
                        effect_outcome="uncertain",
                    )
                if evidence.get("process_receipt") is not None:
                    ev_proc = evidence["process_receipt"]
                    for field in ("invocation_id", "pid", "pgid", "supervisor_pid", "started_unix_ms", "executable_sha256"):
                        if field in recorded_proc and (field not in ev_proc or ev_proc.get(field) != recorded_proc[field]):
                            raise CodeSenseiError(
                                "reconcile_identity_mismatch",
                                f"Evidence process_receipt.{field} does not match the recorded process receipt.",
                                exit_code=4,
                            )
            else:
                # RS-1BFF8F: Store recorded no process_receipt — reject caller-supplied process_receipt
                # and require either outcome == "not_sent" or a confirmed pending effect_receipt.
                if evidence.get("process_receipt") is not None:
                    raise CodeSenseiError(
                        "reconcile_identity_mismatch",
                        "Evidence supplied a process_receipt for an attempt with no recorded process receipt.",
                        exit_code=4,
                    )
                has_confirmed_pending = any(
                    eid in supplied and supplied[eid].get("termination_confirmed") is True
                    for eid in run["pending_effect_ids"]
                )
                if outcome != "not_sent" and not has_confirmed_pending:
                    raise CodeSenseiError(
                        "cancellation_unconfirmed",
                        "No recorded process receipt exists; cessation requires outcome='not_sent' or a confirmed pending effect_receipt.",
                        exit_code=5,
                        effect_outcome="uncertain",
                    )
        elif evidence.get("process_receipt") is not None and receipt_is_alive(evidence["process_receipt"]):
            raise CodeSenseiError(
                "process_identity_unreconciled",
                "Evidence process_receipt indicates a live or ambiguous process; refusing reconciliation.",
                exit_code=5,
                effect_outcome="uncertain",
            )
        # Validate coverage of ALL pending effects (including executor.start) — RS-CA59EF.
        effect_outcomes: dict[str, str] = {}
        for eid in run["pending_effect_ids"]:
            eff = self.store.detail("effects", eid)
            er = supplied.get(eid)
            if er is None:
                raise CodeSenseiError(
                    "reconcile_evidence_incomplete",
                    f"Definitive effect_receipt is missing for pending effect {eid} ({eff['kind']}).",
                    exit_code=5,
                    effect_outcome="uncertain",
                )
            if er["operation_key"] != eff["operation_key"]:
                raise CodeSenseiError("reconcile_identity_mismatch", f"effect_receipt operation_key does not match pending effect {eid}.", exit_code=4)
            if eff["kind"] in {"executor.start", "verifier.capture"} and er.get("termination_confirmed") is not True:
                raise CodeSenseiError("cancellation_unconfirmed", f"Pending effect {eid} requires termination_confirmed=true.", exit_code=5, effect_outcome="uncertain")
            effect_outcomes[eid] = er["outcome"]
        missing_outcomes = [eid for eid in run["pending_effect_ids"] if eid not in effect_outcomes]
        if missing_outcomes:
            raise CodeSenseiError(
                "reconcile_evidence_incomplete",
                f"Definitive outcome missing for pending effect(s): {', '.join(missing_outcomes)}.",
                exit_code=5,
                effect_outcome="uncertain",
            )

        expected_gen = run["lease_generation"]
        events_to_emit = [("effect.observed", {
            "kind": "held_operation_reconciled",
            "outcome": outcome,
            "evidence_digest": ev_digest,
            "termination_confirmed": True,
        })]
        if run["state"] == "cancel_pending" or outcome in {"cancelled", "not_sent"}:
            events_to_emit.append(("cancel.confirmed", {"local_cessation": True, "evidence_digest": ev_digest}))

        def settle(current, db):
            row = db.execute(
                "SELECT run_id, generation, state, document FROM leases WHERE repository_id=?",
                (current["repository_registration_id"],),
            ).fetchone()
            if row is not None:
                if row["run_id"] != current["run_id"] or row["generation"] != expected_gen:
                    raise CodeSenseiError("lease_conflict", "The workspace generation no longer matches this held run.", exit_code=4)
                if row["state"] == "retired":
                    raise CodeSenseiError("lease_retired", "A retired lease cannot be reconciled.", exit_code=3)
                if row["state"] == "quarantined":
                    lease_doc = loads(row["document"])
                    lease_doc["state"] = "held"
                    lease_doc["unquarantined_at"] = now()
                    lease_doc["reconciled_evidence_digest"] = ev_digest
                    db.execute("UPDATE leases SET state='held', document=? WHERE repository_id=?", (encode(lease_doc), current["repository_registration_id"]))
            if active_attempt_id is not None:
                attempt_doc = self.store.detail("attempts", active_attempt_id)
                settled_status = "cancelled" if outcome in {"cancelled", "not_sent"} else ("failed" if outcome == "failed" else "completed")
                attempt_doc.update(
                    status=settled_status,
                    termination_confirmed=True,
                    finished_at=attempt_doc.get("finished_at") or now(),
                    reconciled_evidence_digest=ev_digest,
                )
                db.execute("UPDATE attempts SET active=0, document=? WHERE attempt_id=?", (encode(attempt_doc), active_attempt_id))
                for entry in current["attempts"]:
                    if entry["attempt_id"] == active_attempt_id:
                        entry["status"] = settled_status
                current["active_attempt_id"] = None
            for eid in list(current["pending_effect_ids"]):
                eff = self.store.detail("effects", eid)
                eff_response = dict(eff.get("response") or {})
                eff_response.update({
                    "reconciled": True,
                    "reconciled_evidence_digest": ev_digest,
                    "termination_confirmed": True,
                    "outcome": effect_outcomes[eid],
                })
                eff.update(phase="observed", response=eff_response)
                db.execute("UPDATE effects SET phase='observed', document=? WHERE effect_id=?", (encode(eff), eid))
                current["pending_effect_ids"] = [v for v in current["pending_effect_ids"] if v != eid]
            if current["state"] == "cancel_pending" or outcome in {"cancelled", "not_sent"}:
                current["state"] = "cancelled"
                current["blocked_from"] = None
                current["blockers"] = []
            elif outcome == "failed":
                current["state"] = "failed"
                current["blocked_from"] = None
                current["blockers"] = []
            else:
                # RS-47647E: Preserve non-uncertainty blockers instead of clobbering them.
                preserved = [
                    b for b in (current.get("blockers") or ())
                    if b.get("effect_outcome") != "uncertain" and b.get("code") not in {"start_unreconciled", "effect_unreconciled"}
                ]
                if not any(b.get("code") == "continuation_required" for b in preserved):
                    preserved.append({
                        "code": "continuation_required",
                        "effect_outcome": "known",
                        "message": "Held operation reconciled with confirmed outcome; choose explicit continuation.",
                        "recovery": [{"action": "resume_explicit_mode"}],
                    })
                current["state"] = "blocked"
                current["blocked_from"] = current.get("blocked_from") or "running"
                current["blockers"] = preserved

        return self.store.mutate(
            run_id,
            "reconcile",
            operation_key,
            expected_revision,
            request,
            settle,
            events=events_to_emit,
            actor="operator",
        )

    def _reconcile(self, run_id, *, operation_key, expected_revision):
        run = self.store.run(run_id)
        from .executors.observed_capture import validate_completed_run
        validate_completed_run(self.store, run)
        prior = self.store.operation("reconcile", run_id, operation_key, {})
        if prior:
            return prior
        if run["revision"] != expected_revision:
            raise CodeSenseiError("revision_conflict", "Inspect the current revision before reconciliation.", exit_code=4)
        if run["blocked_from"] == "publishing" or run["state"] == "publishing":
            with self.store.guard(run_id, "publish"):
                intent = self.publish_intent(run_id)
                result = self._publish_effects(run_id, intent, reconcile_only=True)
                return self.store.mutate(run_id, "reconcile", operation_key, None, {}, lambda current, db: None, events=[("effect.observed" if result["state"] == "draft_published" else "effect.unknown", {"kind": "publication"})])
        if run["active_attempt_id"]:
            item = self.store.detail("attempts", run["active_attempt_id"])
            if (run["schema_version"] == "2.10" and item.get("spawn_phase") == "not_dispatched"
                    and (item.get("supervisor_launch") or item.get("import_journal_blob_sha256"))):
                # The supervisor lock plus the durable absence of executor
                # intent proves that no target ran. Never use a stored PID.
                from ._supervisor import run_guard
                with run_guard(self.store.root, run_id):
                    if self.store.db.execute("SELECT 1 FROM effects WHERE run_id=? AND kind='executor.start' AND operation_key=?", (run_id,item["attempt_id"])).fetchone():
                        raise CodeSenseiError("effect_unreconciled", "A target execution intent requires owned reconciliation.", exit_code=5,effect_outcome="uncertain")
                    self.store.require_fence(run,item["lease_generation"])
                    if run["cancellation_requested"]:
                        from .artifact_handoff import settle_cancelled_import
                        settle_cancelled_import(self.store,run,item)
                        _finish_attempt(self.store,run_id,item["attempt_id"],{"state":"cancelled","thread_id":None,
                            "process":{"termination_confirmed":True,"duration_ms":0,"output_bytes":0},"usage":{}},None)
                        return self.store.mutate(run_id,"reconcile",operation_key,None,{},lambda current,db:None)
                self._launch_supervisor(run_id,item["attempt_id"])
                return self.store.mutate(run_id,"reconcile",operation_key,None,{},lambda current,db:None,
                    events=[("recovery.import_resumed",{"attempt_id":item["attempt_id"]})])
            if item.get("spawn_phase") == "not_dispatched" and not item.get("supervisor_launch"):
                # Proven no dispatch: recover only the exact DB+common-marker intent.
                effect = self.store.detail("effects", item["workspace_effect_id"])
                manager = self._manager(run)
                if effect["kind"] == "workspace.reacquire":
                    self.store.require_fence(run, run["lease_generation"])
                    previous = self.store.detail("attempts", run["attempts"][-2]["attempt_id"])
                    spec = self.store.spec(run)
                    if spec["schema_version"] in {"2.5", "2.6"} and previous["status"] == "completed":
                        from .executors.observed_capture import validate_handoff
                        validate_handoff(self.store, run, spec, previous)
                    checkpoint = previous.get("checkpoint") or {}
                    observed = manager.observe_generation(effect["request"], run["lease_generation"] - 1, run["lease_generation"])
                    snapshot = manager.snapshot(observed, spec["scope"], expected_head=spec["repository"]["base_commit"])
                    if (not previous.get("termination_confirmed") or checkpoint.get("content_digest") != snapshot["content_digest"]
                            or checkpoint.get(_worker_identity_key(spec)) != self._profile(spec, previous.get("step_index", 0))["digest"] or checkpoint.get("spec_digest") != spec["digest"]):
                        raise CodeSenseiError("checkpoint_stale", "The stopped checkpoint changed during interrupted reacquisition; preserve it.", exit_code=3)
                    workspace = manager.reconcile_generation(effect["request"], run["lease_generation"] - 1, run["lease_generation"])
                else:
                    workspace = manager.reconcile(item["workspace"])
                self._workspace_ready(run, item, workspace)
                self._launch_supervisor(run_id, item["attempt_id"])
                return self.store.mutate(run_id, "reconcile", operation_key, None, {}, lambda current, db: None, events=[("effect.observed", {"kind": "proven_no_dispatch_recovered"})])
            if item.get("status") in {"completed", "failed", "cancelled"} and item.get("termination_confirmed"):
                def change(current, db):
                    current["active_attempt_id"] = None
                    current["state"] = "blocked"
                    current["blocked_from"] = "running"
                    current["blockers"] = [{"code": "continuation_required", "message": "Choose an explicit continuation mode.", "recovery": [{"action": "resume_explicit_mode"}]}]
                    db.execute("UPDATE attempts SET active=0 WHERE attempt_id=?", (item["attempt_id"],))
                return self.store.mutate(run_id, "reconcile", operation_key, expected_revision, {}, change, events=[("recovery.blocked", {"code": "continuation_required"})])
            # Read-only live identity inspection cannot prove cessation after supervisor loss.
            from .process import receipt_is_alive
            if item.get("process_receipt") and receipt_is_alive(item["process_receipt"]):
                raise CodeSenseiError("process_identity_unreconciled", "The recorded process or group is live or ambiguous; only its owning supervisor may cancel it.", exit_code=5, effect_outcome="uncertain")
            def unknown(current, db):
                current["state"] = "blocked"
                current["blocked_from"] = "running"
                current["blockers"] = [{"code": "start_unreconciled", "effect_outcome": "uncertain", "message": "Process cessation remains uncertain.", "recovery": [{"action": "operator_process_reconciliation"}]}]
                lease = self.store.lease(current)
                lease["state"] = "quarantined"
                db.execute("UPDATE leases SET state='quarantined',document=? WHERE repository_id=?", (encode(lease), current["repository_registration_id"]))
            return self.store.mutate(run_id, "reconcile", operation_key, expected_revision, {}, unknown, events=[("effect.unknown", {"code": "start_unreconciled"})])
        if run["pending_effect_ids"]:
            # Candidate object creation has deterministic inputs; safely repeat only plumbing CAS.
            for effect_id in run["pending_effect_ids"]:
                effect = self.store.detail("effects", effect_id)
                if effect["kind"] == "candidate.freeze":
                    candidate = self._manager(run).freeze(effect["request"])
                    self._candidate_observed(run_id, effect_id, candidate)
                else:
                    raise CodeSenseiError("effect_unreconciled", "Pending effect needs exact adapter reconciliation before continuation.", exit_code=5, effect_outcome="uncertain")
        if self.store.run(run_id)["state"] == "cancel_pending":
            return self.store.mutate(run_id, "reconcile", operation_key, None, {}, self._confirm_cancel,
                events=[("cancel.confirmed", {"local_cessation": True})], actor="operator")
        def observed(current, db):
            pass
        return self.store.mutate(run_id, "reconcile", operation_key, None, {}, observed, events=[("recovery.blocked", {"code": "no_implicit_retry"})])

    def verify(self, run_id, *, operation_key, expected_revision):
        self._refuse_trial_run(run_id)
        with self.store.guard(run_id, "verify"):
            try:
                return self._verify(run_id, operation_key=operation_key, expected_revision=expected_revision)
            except CodeSenseiError as exc:
                if exc.code == "verification_state_changed" and self.store.run(run_id)["state"] == "cancel_pending":
                    return self._cancel_verification(run_id)
                raise

    def _verify(self, run_id, *, operation_key, expected_revision):
        from .executors.observed_capture import validate_completed_run
        validate_completed_run(self.store, self.store.run(run_id))
        request = {}
        prior = self.store.operation("verify", run_id, operation_key, request)
        if prior:
            return prior
        run = self.store.run(run_id)
        if run["revision"] != expected_revision:
            raise CodeSenseiError("revision_conflict", "Run revision changed before verification.", exit_code=4)
        spec = self.store.spec(run)
        verification_authority = self.store.authority(run, {"verify", "commit_candidate"}, spec["digest"])
        if spec["schema_version"] == "2.10" and run["cancellation_requested"]:
            raise CodeSenseiError("cancel_pending", "Cancellation prevents final handoff verification.", exit_code=6)
        check_profile = None
        if spec["schema_version"] == "2.10":
            from .artifact_handoff import admit
            _, _, check_profile = admit(self.store, spec, check=True)
        if spec["schema_version"] in {"2.2", "2.3", "2.4", "2.5", "2.6", "2.9", "2.12"}:
            from .admission import resolve
            _, _, check_profile = resolve(self.store, spec)
        if run["active_attempt_id"] is not None or run["state"] not in {"verifying", "blocked", "accepted"}:
            raise CodeSenseiError("workspace_not_quiescent", "Verification requires a completed, stopped worker.", exit_code=3)
        if run["pending_effect_ids"]:
            raise CodeSenseiError("effect_unreconciled", "Verification requires every previous effect to be reconciled.", exit_code=5, effect_outcome="uncertain")
        attempt = self.store.detail("attempts", run["attempts"][-1]["attempt_id"])
        if not attempt.get("termination_confirmed") or attempt["status"] != "completed":
            raise CodeSenseiError("worker_handoff_missing", "Verification requires the exact completed worker handoff.", exit_code=3)
        self._preflight_review(spec)
        if spec["schema_version"] in {"2.7", "2.10"}:
            from .steps import validate_chain, reserve
            validate_chain(self.store, run, live=True, complete=True)
            def reserve_pass(current, db):
                if current["state"] == "cancel_pending":
                    raise CodeSenseiError("cancel_pending", "Cancellation prevents final verification.", exit_code=6)
                reserve(current, spec, reservation_id=identifier(), kind="verification", owner_id=operation_key)
                current["final_verification_ids"].append(operation_key)
            self.store.mutate(run_id, "verification.reserve", operation_key, run["revision"], {}, reserve_pass)
            run = self.store.run(run_id)
        workspace = self.store.lease(run)["workspace"]
        manager = self._manager(run)
        manager.validate(workspace, run["lease_generation"])
        if not run["candidate"]:
            intent = manager.candidate_intent(workspace, spec["scope"], spec["repository"]["base_commit"], attempt["created_at"], "Code Sensei bounded candidate " + run_id)
            def freeze_intent(current, db):
                _effect(db, current, "candidate.freeze", operation_key, intent)
            prepared = self.store.mutate(run_id, "candidate.prepare", operation_key, run["revision"], {"intent_digest": digest(intent)}, freeze_intent, events=[("effect.prepared", {"kind": "candidate.freeze"})], fence=run["lease_generation"])
            effect_id = prepared["pending_effect_ids"][-1]
            candidate = manager.freeze(intent)
            run = self._candidate_observed(run_id, effect_id, candidate)
        candidate = run["candidate"]
        manager.assert_candidate(workspace, candidate, spec["scope"])
        existing_claim = self.store.operation("verification.claim", run_id, "verification-claim:" + operation_key, {})
        if existing_claim and run["state"] != "verifying":
            raise CodeSenseiError("verification_unreconciled", "Interrupted verification is not in its saved phase.",
                                  exit_code=5, effect_outcome="uncertain")
        if run["state"] != "verifying":
            def entering(current, db):
                if current["state"] == "cancel_pending":
                    raise CodeSenseiError("cancel_pending", "Cancellation prevents new verification effects.", exit_code=6)
                current["state"] = "verifying"
                current["blocked_from"] = None
                current["blockers"] = []
                current["acceptance_id"] = None
            run = self.store.mutate(run_id, "verification.begin", operation_key, run["revision"], {}, entering, events=[("acceptance.invalidated", {"reason": "fresh_verification"})], fence=run["lease_generation"])
        # Reuse only receipts for this exact durable verification invocation.
        verification_key = "verification-claim:" + operation_key
        prior_claim = existing_claim
        from .process import ProcessBoundaryError, collect_interrupts, run_bounded
        from .command_sandbox import command_sandbox_for
        from .evidence import acceptance_reasons
        profile = check_profile or self._profile(spec)
        # Exercise the continuation contract only in the existing v1 fixture
        # workflow. This does not admit production E1 or any other live route.
        fixture_scope = spec["schema_version"] == "1.0" and run["qualification"] == "synthetic"
        review = self.store.setting("review") if fixture_scope else None
        checkpoint_enabled = review is not None and bool(review.get("fixture_response"))
        checkpoint_revision = None
        checkpoint_key = _internal_key("pre-review", operation_key)
        if prior_claim:
            held = CodeSenseiError("verification_unreconciled",
                "Interrupted verification cannot continue without an exact pre-review checkpoint.",
                exit_code=5, effect_outcome="uncertain")
            if not checkpoint_enabled or run["state"] != "verifying":
                raise held
            evidence_records = self._pre_review_records(run, prior_claim, spec, attempt, candidate, profile, operation_key)
            inputs = {"evidence": digest(evidence_records), "review": digest(review),
                      "authority": digest(verification_authority)}
            if self.store.operation("verification.pre_review", run_id, checkpoint_key, inputs) != run:
                raise held
            checkpoint_revision = run["revision"]
        else:
            claim = self.store.mutate(run_id, "verification.claim", verification_key, None, {},
                lambda current, db: None, events=[("effect.prepared", {"kind": "verification"})],
                fence=run["lease_generation"])
            evidence_records = []
            scope_record = self._evidence_base(run, spec, attempt, candidate, check_profile or self._profile(spec), "scope", "passed")
            scope_record["artifacts"] = [self.store.put_blob(canonical_bytes(manager.snapshot(workspace, spec["scope"], expected_head=candidate["commit"])["manifest"]))]
            self._record_evidence(run_id, scope_record)
            evidence_records.append(scope_record)
            launcher = command_sandbox_for(profile)
            for check in spec["checks"]:
                if check_profile is not None:
                    if spec["schema_version"] == "2.10":
                        admit(self.store, spec, check=True)
                    else:
                        resolve(self.store, spec)
                self.store.require_fence(self.store.run(run_id), run["lease_generation"])
                manager.assert_candidate(workspace, candidate, spec["scope"])
                sandbox = self.store.setting("command_sandbox")
                if run["qualification"] == "synthetic" and sandbox:
                    executable = Path(sandbox["executable"])
                    if hashlib.sha256(executable.read_bytes()).hexdigest() != sandbox["sha256"]:
                        raise CodeSenseiError("sandbox_changed", "Synthetic command launcher changed after configuration.", exit_code=3)
                    argv = [str(executable), "--workspace", workspace["path"], "--git-common", self.store.repository(run["repository_registration_id"])["common_dir"], "--control", str(self.store.root), "--", *check["argv"]]
                else:
                    argv = launcher.prepare_check(check["argv"], workspace=workspace["path"], git_common_dir=self.store.repository(run["repository_registration_id"])["common_dir"], control_dir=str(self.store.root))
                if self.store.run(run_id)["state"] == "cancel_pending":
                    return self._cancel_verification(run_id)
                started = now()
                scratch = Path(workspace["path"]) / ".code-sensei-scratch"
                scratch.mkdir(mode=0o700, exist_ok=True)
                environment = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "LANG": "C.UTF-8", "PYTHONDONTWRITEBYTECODE": "1", "TMPDIR": str(scratch), "HOME": str(scratch)}
                check_cwd = Path(workspace["path"]) if check["cwd"] == "." else Path(workspace["path"]) / check["cwd"]
                with collect_interrupts() as interruption:
                    capture = self._capture_prepare(run_id, "check:" + check["id"], operation_key)
                    if interruption.requested:
                        self._capture_finish(run_id, capture, 0, confirmed=True)
                        self._verification_interrupted(run_id, confirmed=True)
                    def before_dispatch(receipt):
                        if interruption.requested:
                            raise ProcessBoundaryError("Foreground verification stopped before dispatch.", code="verification_interrupted", effect_outcome="not_sent")
                        if check_profile is not None or spec["schema_version"] in {"2.7", "2.10"}:
                            current = self.store.run(run_id)
                            if current["state"] == "cancel_pending":
                                raise ProcessBoundaryError("Cancellation prevents verifier dispatch.", code="cancel_pending", effect_outcome="not_sent")
                            self.store.authority(current, {"verify", "commit_candidate"}, spec["digest"])
                            if spec["schema_version"] in {"2.7", "2.10"}:
                                from .steps import validate_chain
                                validate_chain(self.store, current, live=True, complete=True)
                            else:
                                resolve(self.store, spec)
                    try:
                        outcome = run_bounded(argv, cwd=check_cwd, timeout_seconds=check["timeout_seconds"], max_output_bytes=capture["request"]["reserved_output_bytes"], env=environment, on_spawn=before_dispatch, cancel_requested=lambda: interruption.requested or self.store.run(run_id)["state"] == "cancel_pending")
                    except ProcessBoundaryError as exc:
                        # A closed target gate says nothing about its owned
                        # wrapper's cleanup. Settle only an actual cessation
                        # receipt as well as a non-uncertain effect outcome.
                        confirmed = (exc.effect_outcome != "uncertain" and exc.process_result is not None
                                     and exc.process_result.termination_confirmed is True)
                        consumed = (0 if confirmed and exc.code == "verification_interrupted"
                                    and exc.effect_outcome == "not_sent" else capture["request"]["reserved_output_bytes"])
                        self._capture_finish(run_id, capture, consumed, confirmed=confirmed)
                        if interruption.requested:
                            self._verification_interrupted(run_id, confirmed=confirmed)
                        if self.store.run(run_id)["state"] == "cancel_pending":
                            return self._cancel_verification(run_id)
                        return _block(self.store, run_id, exc.code, phase="verifying", uncertain=not confirmed)
                    self._capture_finish(run_id, capture, outcome.output_bytes, confirmed=outcome.termination_confirmed)
                    if interruption.requested:
                        self._verification_interrupted(run_id, confirmed=outcome.termination_confirmed)
                if not outcome.termination_confirmed:
                    return _block(self.store, run_id, "cancellation_unconfirmed", phase="verifying", uncertain=True)
                if outcome.output_limited:
                    return _block(self.store, run_id, "output_budget_exhausted", phase="verifying")
                if outcome.cancelled:
                    return self._cancel_verification(run_id)
                try:
                    manager.assert_candidate(workspace, candidate, spec["scope"])
                except CodeSenseiError:
                    return _block(self.store, run_id, "check_mutated_candidate", phase="verifying")
                artifact = self.store.put_blob(outcome.stdout + outcome.stderr, media_type="text/plain")
                record = self._command_evidence(run, spec, attempt, check, candidate, profile, outcome, started, artifact)
                evidence_records.append(record)
                self._record_evidence(run_id, record)
            review = self.store.setting("review")
            if (checkpoint_enabled and review is not None and review.get("fixture_response")
                    and all(record["result"] == "passed" for record in evidence_records)):
                current = self.store.run(run_id)
                eligible = self._pre_review_records(current, claim, spec, attempt, candidate, profile, operation_key)
                if eligible == evidence_records:
                    saved = self.store.mutate(run_id, "verification.pre_review", checkpoint_key,
                        current["revision"], {"evidence": digest(eligible), "review": digest(review),
                                              "authority": digest(verification_authority)},
                        lambda run, db: None, fence=run["lease_generation"])
                    checkpoint_revision = saved["revision"]
        if review is None:
            return _block(self.store, run_id, "required_review_missing", phase="verifying")
        if check_profile is not None:
            if spec["schema_version"] == "2.10":
                admit(self.store, spec, check=True)
            else:
                resolve(self.store, spec)
        from .integrations.reviewsensei import ReviewSenseiAdapter
        try:
            installed_review(review["executable"], review["python_executable"], review["executable_sha256"])
        except CodeSenseiError as exc:
            return _block(self.store, run_id, exc.code, phase="verifying", effect_outcome=exc.effect_outcome)
        snapshot = manager.snapshot(workspace, spec["scope"], expected_head=candidate["commit"])
        # Diff is base..candidate, not the now-clean index/worktree.
        diff_bytes = manager.diff_bytes(workspace, candidate)
        invocation_dir = self.store.root / "review" / identifier()
        invocation_dir.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
        with collect_interrupts() as interruption:
            capture = self._capture_prepare(run_id, "review", operation_key, expected_revision=checkpoint_revision)
            if interruption.requested:
                self._capture_finish(run_id, capture, 0, confirmed=True)
                self._verification_interrupted(run_id, confirmed=True)
            try:
                def review_gate():
                    current = self.store.run(run_id)
                    if current["state"] == "cancel_pending":
                        raise CodeSenseiError("cancel_pending", "Cancellation prevents review dispatch.", exit_code=6)
                    authority = self.store.authority(current, {"verify", "commit_candidate"}, spec["digest"])
                    if checkpoint_revision is not None and authority != verification_authority:
                        raise CodeSenseiError("authority_changed", "Verification authority no longer matches the checkpoint.", exit_code=3)
                    if spec["schema_version"] in {"2.7", "2.10"}:
                        from .steps import validate_chain
                        validate_chain(self.store, current, live=True, complete=True)
                    elif check_profile is not None:
                        resolve(self.store, spec)
                review_options = {}
                if spec["schema_version"] == "2.12":
                    from .muse_lifecycle import review_options as production_review_options
                    review_options = production_review_options(self.store, spec)
                receipt = ReviewSenseiAdapter(review["executable"], python_executable=review["python_executable"], expected_executable_sha256=review["executable_sha256"], **review_options, interrupt_requested=lambda: interruption.requested, pre_dispatch=review_gate if checkpoint_revision is not None or check_profile or spec["schema_version"] in {"2.7", "2.10"} else None).review(diff_bytes, {"base_commit": candidate["base_commit"], "candidate_commit": candidate["commit"], "candidate_tree": candidate["tree"], "diff_sha256": candidate["diff_sha256"]}, config_path=review["config_path"], qualification=run["qualification"], invocation_dir=invocation_dir, expected_config_digest=spec["review"]["config_digest"], fixture_response=review["fixture_response"], max_output_bytes=capture["request"]["reserved_output_bytes"], cancel_requested=lambda: interruption.requested or self.store.run(run_id)["state"] == "cancel_pending")
                self._capture_finish(run_id, capture, receipt.output_bytes, confirmed=True)
                if interruption.requested:
                    self._verification_interrupted(run_id, confirmed=True)
                manager.assert_candidate(workspace, candidate, spec["scope"])
                record = self._review_evidence(run, spec, attempt, candidate, profile, receipt)
                evidence_records.append(record)
                self._record_evidence(run_id, record)
            except CodeSenseiError as exc:
                if exc.code == "verification_interrupted":
                    raise
                # A failed external capture consumes its reserved bound conservatively.
                if self.store.detail("effects", capture["effect_id"])["phase"] != "observed":
                    reported = getattr(exc, "output_bytes", None)
                    reserved = capture["request"]["reserved_output_bytes"]
                    consumed = reported if exc.effect_outcome != "uncertain" and type(reported) is int and 0 <= reported <= reserved else reserved
                    self._capture_finish(run_id, capture, consumed, confirmed=exc.effect_outcome != "uncertain")
                if interruption.requested:
                    self._verification_interrupted(run_id, confirmed=exc.effect_outcome != "uncertain")
                if self.store.run(run_id)["state"] == "cancel_pending":
                    return self._cancel_verification(run_id)
                return _block(self.store, run_id, exc.code, phase="verifying", uncertain=exc.effect_outcome == "uncertain")
            if interruption.requested:
                self._verification_interrupted(run_id, confirmed=True)
        # Re-read immutable records and artifact bytes, never trust a worker-supplied verifier field.
        current = self.store.run(run_id)
        for evidence in evidence_records:
            for artifact in evidence["artifacts"]:
                self.store.get_blob(artifact["sha256"])
        manager.assert_candidate(workspace, candidate, spec["scope"])
        validate_completed_run(self.store, current)
        reasons = acceptance_reasons(spec, current, evidence_records, workspace_quiescent=True, current_subject=candidate, packet_digest=attempt["packet"]["digest"], lease_generation=run["lease_generation"], owned_invocation_ids={e["producer"]["invocation_id"] for e in evidence_records}, verification_profile_digest=check_profile["digest"] if check_profile else None)
        decision = "accepted" if not reasons else "blocked"
        acceptance = {"kind": "acceptance", "schema_version": "1.0", "acceptance_id": identifier(), "run_id": run_id, "spec_digest": spec["digest"], "candidate": candidate, "policy_digest": digest(spec["review"]), "evidence_ids": sorted(e["evidence_id"] for e in evidence_records), "evidence_set_digest": digest(sorted(e["evidence_id"] for e in evidence_records)), "verifier": {"version": "0.1.0a1", "identity": "owned-independent-verifier"}, "decision": decision, "reasons": reasons, "at": now(), "qualification": run["qualification"], "extensions": {}}
        if spec["schema_version"] in {"2.7", "2.10"}:
            from .steps import validate_chain
            acceptance["extensions"]["code-sensei:execution_chain_digest"] = validate_chain(self.store, current, live=True, complete=True)
        acceptance = seal("acceptance", acceptance)
        def accept(updated, db):
            self.store.require_fence(updated, run["lease_generation"], db=db)
            validate_completed_run(self.store, updated)
            if spec["schema_version"] in {"2.7", "2.10"}:
                if validate_chain(self.store, updated, live=True, complete=True) != acceptance["extensions"]["code-sensei:execution_chain_digest"]:
                    raise CodeSenseiError("step_chain_changed", "The ordered results changed before final acceptance.", exit_code=3)
            if updated["state"] != "verifying":
                raise CodeSenseiError("verification_state_changed", "Cancellation or recovery changed the run before acceptance.", exit_code=6)
            db.execute("INSERT INTO acceptances VALUES (?,?,?)", (acceptance["acceptance_id"], run_id, encode(acceptance)))
            updated["acceptance_id"] = acceptance["acceptance_id"]
            updated["state"] = "accepted" if decision == "accepted" else "blocked"
            updated["blocked_from"] = None if decision == "accepted" else "verifying"
            updated["blockers"] = [] if decision == "accepted" else [{"code": r["code"], "message": r["message"], "recovery": []} for r in reasons]
        return self.store.mutate(run_id, "verify", operation_key, None, request, accept, events=[("acceptance.recorded", {"acceptance_id": acceptance["acceptance_id"], "decision": decision})], actor="verifier", fence=run["lease_generation"])

    def _pre_review_records(self, run, claim, spec, attempt, candidate, profile, operation_key):
        """Read passing receipts written after this exact verification claim."""
        def invalid():
            return CodeSenseiError("verification_unreconciled", "The saved verification evidence did not match.",
                                  exit_code=5, effect_outcome="uncertain")

        before, after = claim["evidence_ids"], run["evidence_ids"]
        if (run["state"] != "verifying" or run["pending_effect_ids"]
                or after[:len(before)] != before or len(after) - len(before) != 1 + len(spec["checks"])):
            raise invalid()
        records = [self.store.detail("evidence", identity) for identity in after[len(before):]]
        subject = dict(base_commit=candidate["base_commit"], candidate_commit=candidate["commit"],
                       candidate_tree=candidate["tree"], diff_sha256=candidate["diff_sha256"])
        expected = [("scope", None)] + [("command", digest(check)) for check in spec["checks"]]
        for record, (kind, check_digest) in zip(records, expected, strict=True):
            if (record["type"] != kind or record["result"] != "passed" or
                    record["subject"] != subject or record["run_id"] != run["run_id"] or
                    record["attempt_id"] != attempt["attempt_id"] or
                    record["packet_digest"] != attempt["packet"]["digest"] or
                    record["lease_generation"] != run["lease_generation"] or
                    record["spec_digest"] != spec["digest"] or
                    record["inputs"]["check_digest"] != check_digest or
                    record["inputs"]["runtime_profile_digest"] != profile["digest"]):
                raise invalid()
            if len(record["artifacts"]) != 1:
                raise invalid()
            self.store.get_blob(record["artifacts"][0]["sha256"])
        for check, record in zip(spec["checks"], records[1:], strict=True):
            label = "check:" + check["id"]
            key = _internal_key(label, operation_key)
            prepared = self.store.operation("capture.prepare", run["run_id"], key, {"label": label})
            if not prepared or len(prepared["pending_effect_ids"]) != 1:
                raise invalid()
            effect = self.store.detail("effects", prepared["pending_effect_ids"][0])
            if (effect["kind"] != "verifier.capture" or effect["operation_key"] != key
                    or effect["run_id"] != run["run_id"] or effect["request"]["label"] != label
                    or effect["phase"] != "observed" or not effect["response"]
                    or effect["response"]["termination_confirmed"] is not True
                    or record["command"]["exit_code"] != check["expected_exit_code"]
                    or record["command"]["timed_out"]):
                raise invalid()
        return records

    def _verification_interrupted(self, run_id, *, confirmed):
        outcome = "known" if confirmed else "uncertain"
        if self.store.run(run_id)["state"] == "cancel_pending":
            self._cancel_verification(run_id)
        else:
            _block(self.store, run_id, "verification_interrupted", phase="verifying", effect_outcome=outcome)
        raise CodeSenseiError("verification_interrupted", "Foreground verification was interrupted; inspect the retained run before continuing.",
                           exit_code=130, effect_outcome=outcome,
                           recovery=[{"action": "inspect_and_reconcile" if not confirmed else "inspect_and_verify_with_fresh_key"}])

    def _capture_prepare(self, run_id, label, key, *, expected_revision=None):
        run = self.store.run(run_id)
        spec = self.store.spec(run)
        remaining = spec["budget"]["max_output_bytes"] - run["budget_consumed"]["output_bytes"]
        if spec["schema_version"] in {"2.7", "2.10"}:
            # Each no-refund pass owns its own captured-output allowance.
            consumed = 0
            for row in self.store.db.execute("SELECT document FROM effects WHERE run_id=? AND kind='verifier.capture'", (run_id,)):
                from .validation import loads
                prior = loads(row[0])
                if prior["request"].get("verification_key") == key:
                    consumed += (prior.get("response") or {}).get("output_bytes", prior["request"]["reserved_output_bytes"])
            remaining = spec["final_verification"]["max_output_bytes"] - consumed
        if remaining <= 0:
            raise CodeSenseiError("output_budget_exhausted", "The persisted aggregate output budget is exhausted.", exit_code=3)
        selected = {}
        def prepare(current, db):
            if current["state"] != "verifying":
                raise CodeSenseiError("verification_state_changed", "Cancellation prevents a new verifier invocation.", exit_code=6)
            item = _effect(db, current, "verifier.capture", _internal_key(label, key), {"label": label, "reserved_output_bytes": remaining})
            if spec["schema_version"] in {"2.7", "2.10"}:
                item["request"]["verification_key"] = key
                item["request_digest"] = digest(item["request"])
                db.execute("UPDATE effects SET request_digest=?,document=? WHERE effect_id=?", (item["request_digest"], encode(item), item["effect_id"]))
            selected.update(item)
        self.store.mutate(run_id, "capture.prepare", _internal_key(label, key), expected_revision, {"label": label}, prepare, events=[("effect.prepared", {"kind": "verifier.capture", "label": label})], fence=run["lease_generation"])
        return selected

    def _capture_finish(self, run_id, capture, observed_bytes, *, confirmed):
        def observed(run, db):
            effect = self.store.detail("effects", capture["effect_id"])
            effect.update(phase="observed" if confirmed else "unknown", response={"output_bytes": observed_bytes, "termination_confirmed": confirmed})
            db.execute("UPDATE effects SET phase=?,document=? WHERE effect_id=?", (effect["phase"], encode(effect), effect["effect_id"]))
            run["budget_consumed"]["output_bytes"] += observed_bytes if confirmed else capture["request"]["reserved_output_bytes"]
            if confirmed:
                run["pending_effect_ids"] = [eid for eid in run["pending_effect_ids"] if eid != effect["effect_id"]]
        return self.store.mutate(run_id, "capture.observed", capture["effect_id"], None, {"bytes": observed_bytes, "confirmed": confirmed}, observed, events=[("effect.observed" if confirmed else "effect.unknown", {"kind": "verifier.capture"})])

    def _candidate_observed(self, run_id, effect_id, candidate):
        def frozen(current, db):
            effect = self.store.detail("effects", effect_id)
            effect.update(phase="observed", response=candidate)
            db.execute("UPDATE effects SET phase='observed',document=? WHERE effect_id=?", (encode(effect), effect_id))
            current["pending_effect_ids"] = [item for item in current["pending_effect_ids"] if item != effect_id]
            current["candidate"] = candidate
            if current["state"] != "cancel_pending":
                current["state"] = "verifying"
        run = self.store.run(run_id)
        return self.store.mutate(run_id, "candidate.observed", effect_id, None, {"candidate": candidate}, frozen, events=[("candidate.frozen", candidate), ("effect.observed", {"effect_id": effect_id})], fence=run["lease_generation"])

    def publish_intent(self, run_id):
        self._refuse_trial_run(run_id)
        if self.store.spec(self.store.run(run_id))["schema_version"] in {"2.7", "2.10"}:
            raise CodeSenseiError("ordered_publication_unsupported", "M10 cannot publish a branch or pull request.", exit_code=3)
        from .integrations.github import build_publish_intent
        run = self.store.run(run_id)
        from .executors.observed_capture import validate_completed_run
        validate_completed_run(self.store, run)
        spec = self.store.spec(run)
        if not run["acceptance_id"]:
            raise CodeSenseiError("publication_not_ready", "Publication requires independent acceptance of the exact candidate.", exit_code=3)
        acceptance = validate("acceptance", self.store.detail("acceptances", run["acceptance_id"]))
        if run["active_attempt_id"] is not None:
            raise CodeSenseiError("workspace_not_quiescent", "Publication cannot run while an executor owns the workspace.", exit_code=3)
        self.store.require_fence(run, run["lease_generation"])
        self._manager(run).assert_candidate(self.store.lease(run)["workspace"], run["candidate"], spec["scope"])
        for evidence_id in acceptance["evidence_ids"]:
            evidence = self.store.detail("evidence", evidence_id)
            for artifact in evidence["artifacts"]:
                self.store.get_blob(artifact["sha256"])
        return build_publish_intent(run, spec, acceptance)

    def publish(self, run_id, *, intent_digest, operation_key, expected_revision):
        self._refuse_trial_run(run_id)
        if self.store.spec(self.store.run(run_id))["schema_version"] in {"2.7", "2.10"}:
            raise CodeSenseiError("ordered_publication_unsupported", "M10 cannot publish a branch or pull request.", exit_code=3)
        with self.store.guard(run_id, "publish"):
            request = {"intent_digest": intent_digest}
            prior = self.store.operation("publish", run_id, operation_key, request)
            if prior:
                return self.store.run(run_id)
            refuse_opaque_outbound()
            run = self.store.run(run_id)
            if run["revision"] != expected_revision:
                raise CodeSenseiError("revision_conflict", "Inspect the exact accepted candidate before publication.", exit_code=4)
            if run["state"] != "accepted" or run["pending_effect_ids"]:
                raise CodeSenseiError("publication_not_ready", "Publication requires accepted state and no unresolved effect.", exit_code=3)
            intent = self.publish_intent(run_id)
            if intent["digest"] != intent_digest:
                raise CodeSenseiError("publication_intent_changed", "Publication inputs differ from the explicitly supplied intent digest.", exit_code=3)
            # This method is an OS-operator control-plane invocation over exact bytes.
            # It does not claim a human was authenticated from worker text.
            self.authorize(run_id, decision_digest=intent_digest, scope=["push_branch", "create_draft_pr"])
            self.store.authority(run, {"push_branch", "create_draft_pr"}, intent_digest)
            def prepare(current, db):
                current["state"] = "publishing"
            self.store.mutate(run_id, "publish", operation_key, expected_revision, request, prepare, events=[("effect.prepared", {"kind": "publication", "intent_digest": intent_digest})], actor="operator", fence=run["lease_generation"])
            return self._publish_effects(run_id, intent, reconcile_only=False)

    def _publish_effects(self, run_id, intent, *, reconcile_only):
        from .integrations.github import GitHubPublisher
        run = self.store.run(run_id)
        transport = self.store.setting("publication_transport")
        if not transport or transport["qualification"] != run["qualification"]:
            return _block(self.store, run_id, "publication_transport_unqualified", phase="publishing")
        if hashlib.sha256(Path(transport["gh_path"]).read_bytes()).hexdigest() != transport["gh_sha256"]:
            return _block(self.store, run_id, "publication_transport_changed", phase="publishing")
        workspace = self.store.lease(run)["workspace"]
        effects = {}
        for row in self.store.db.execute("SELECT document FROM effects WHERE run_id=? AND kind IN ('push_branch','create_draft_pr')", (run_id,)):
            from .validation import loads
            item = loads(row[0])
            effects[item["kind"]] = item
        def record(kind, phase, data):
            def change(current, db):
                self.store.require_fence(current, run["lease_generation"], db=db)
                prior_effect = effects.get(kind)
                if prior_effect is None:
                    item = {"effect_id": identifier(), "run_id": run_id, "operation_key": intent["digest"], "kind": kind,
                            "request_digest": data.get("request_digest", intent["digest"]), "phase": phase,
                            "request": data.get("request", {"intent_digest": intent["digest"]}), "response": None}
                    db.execute("INSERT INTO effects VALUES (?,?,?,?,?,?,?)", (item["effect_id"], run_id, item["operation_key"], kind, item["request_digest"], phase, encode(item)))
                else:
                    item = dict(prior_effect)
                    item["phase"] = phase
                    if phase == "observed": item["response"] = data
                    db.execute("UPDATE effects SET phase=?,document=? WHERE effect_id=?", (phase, encode(item), item["effect_id"]))
                if phase == "observed":
                    current["pending_effect_ids"] = [eid for eid in current["pending_effect_ids"] if eid != item["effect_id"]]
                elif item["effect_id"] not in current["pending_effect_ids"]:
                    current["pending_effect_ids"].append(item["effect_id"])
                effects[kind] = item
            event = "effect.observed" if phase == "observed" else ("effect.unknown" if phase == "unknown" else "effect.prepared")
            self.store.mutate(run_id, "publication.journal", identifier(), None, {"kind": kind, "phase": phase, "data": data}, change, events=[(event, {"kind": kind, "phase": phase})], actor="publisher", fence=run["lease_generation"])
        try:
            receipt = GitHubPublisher(transport["gh_path"], git_remote=transport["git_remote"], qualification=transport["qualification"]).publish(intent, workspace=workspace["path"], effects=effects, record=record, reconcile_only=reconcile_only)
            self._manager(run).assert_candidate(workspace, run["candidate"], self.store.spec(run)["scope"])
        except CodeSenseiError as exc:
            return _block(self.store, run_id, exc.code, phase="publishing", uncertain=exc.effect_outcome == "uncertain")
        def published(current, db):
            current["state"] = "draft_published"
            current["publication"] = receipt
            current["blocked_from"] = None
            current["blockers"] = []
        return self.store.mutate(run_id, "publication.observed", intent["digest"], None, receipt, published, events=[("draft.published", receipt)], actor="publisher", fence=run["lease_generation"])

    def _confirm_cancel(self, run, db):
        if run["state"] != "cancel_pending":
            raise CodeSenseiError("cancellation_state_changed", "Cancellation no longer owns this transition.", exit_code=4)
        if (run["active_attempt_id"] or run["pending_effect_ids"]
                or any(not self.store.detail("attempts", item["attempt_id"]).get("termination_confirmed") for item in run["attempts"])):
            raise CodeSenseiError("cancellation_unconfirmed", "An owned invocation or effect remains unreconciled.", exit_code=5, effect_outcome="uncertain")
        run["state"] = "cancelled"
        run["blockers"] = []
        run["blocked_from"] = None

    def _cancel_verification(self, run_id):
        run = self.store.run(run_id)
        if run["active_attempt_id"] or run["pending_effect_ids"]:
            return _block(self.store, run_id, "cancellation_unconfirmed", phase="verifying", uncertain=True)
        return self.store.mutate(run_id, "verification.cancel", identifier(), None, {}, self._confirm_cancel, events=[("cancel.confirmed", {"local_cessation": True})])

    def _record_evidence(self, run_id, record):
        record = validate("evidence", record)
        canonical_ref = None
        attempt = self.store.detail("attempts", record["attempt_id"])
        if attempt.get("canonical_packet") and attempt["canonical_packet"]["schema_version"] not in {"2.9", "2.10", "2.12"}:
            from .validation import seal_versioned
            canonical = seal_versioned("evidence", {"run_id":run_id, "attempt_id":record["attempt_id"],
                "spec_digest":record["spec_digest"], "binding_digest":attempt["admission"]["binding"]["digest"],
                "admission_digest":attempt["dispatch_admission"]["digest"],
                "canonical_packet_digest":attempt["canonical_packet"]["digest"], "wire_packet_digest":record["packet_digest"],
                "legacy_evidence_digest":digest(record), "legacy_evidence_id":record["evidence_id"],
                "role":"independent_verifier", "result":record["result"], "qualification":record["qualification"]}, version="2.2")
            canonical_ref = self.store.put_blob(canonical_bytes(canonical))
        def change(run, db):
            db.execute("INSERT INTO evidence VALUES (?,?,?)", (record["evidence_id"], run_id, encode(record)))
            run["evidence_ids"].append(record["evidence_id"])
            if canonical_ref is not None:
                item = self.store.detail("attempts", record["attempt_id"])
                item.setdefault("canonical_evidence_refs", []).append(canonical_ref)
                db.execute("UPDATE attempts SET document=? WHERE attempt_id=?", (encode(item), item["attempt_id"]))
        self.store.mutate(run_id, "evidence.record", record["evidence_id"], None, {"evidence_id": record["evidence_id"]}, change, events=[("evidence.recorded", {"evidence_id": record["evidence_id"]})], actor="verifier", fence=record["lease_generation"])

    def _evidence_base(self, run, spec, attempt, candidate, profile, type_, result):
        return {"kind": "evidence", "schema_version": "1.0", "evidence_id": identifier(), "run_id": run["run_id"], "task_revision": run["task_revision"], "spec_digest": run["spec_digest"], "attempt_id": attempt["attempt_id"], "packet_digest": attempt["packet"]["digest"], "lease_generation": run["lease_generation"], "producer": {"role": "verifier", "invocation_id": identifier(), "tool": "code-sensei", "version": "0.1.0a1", "executable_sha256": hashlib.sha256(Path(sys.executable).read_bytes()).hexdigest()}, "type": type_, "criterion_ids": [], "subject": {"base_commit": candidate["base_commit"], "candidate_commit": candidate["commit"], "candidate_tree": candidate["tree"], "diff_sha256": candidate["diff_sha256"]}, "inputs": {"check_digest": None, "review_config_digest": None, "runtime_profile_digest": profile["digest"]}, "result": result, "started_at": now(), "finished_at": now(), "duration_ms": 0, "artifacts": [], "command": None, "qualification": run["qualification"], "extensions": {}}

    def _command_evidence(self, run, spec, attempt, check, candidate, profile, outcome, started, artifact):
        record = self._evidence_base(run, spec, attempt, candidate, profile, "command", "passed" if outcome.exit_code == check["expected_exit_code"] and not (outcome.timed_out or outcome.cancelled or outcome.output_limited) else "failed")
        record.update(criterion_ids=check["criterion_ids"], started_at=started, finished_at=now(), duration_ms=outcome.duration_ms, artifacts=[artifact], command={"argv_digest": digest(check["argv"]), "cwd_relative": check["cwd"], "exit_code": outcome.exit_code, "timed_out": outcome.timed_out})
        record["inputs"]["check_digest"] = digest(check)
        record["producer"]["invocation_id"] = outcome.receipt.invocation_id
        record["producer"]["executable_sha256"] = outcome.receipt.executable_sha256
        return record

    def _review_evidence(self, run, spec, attempt, candidate, profile, observation):
        receipt = observation.to_dict()
        record = self._evidence_base(run, spec, attempt, candidate, profile, "review", "passed")
        record["inputs"]["review_config_digest"] = spec["review"]["config_digest"]
        record["producer"]["tool"] = "review-sensei"
        record["producer"]["version"] = receipt["version"]
        record["producer"]["invocation_id"] = receipt["invocation_id"]
        record["producer"]["executable_sha256"] = receipt["executable_sha256"]
        record["duration_ms"] = receipt["duration_ms"]
        # The sealed receipt comes first; its three references identify the
        # original CLI bytes in result, outcome, inventory order.
        record["artifacts"] = [
            self.store.put_blob(canonical_bytes(receipt)),
            *(self.store.put_blob(raw, redaction_version="private-v1") for raw in observation.originals),
        ]
        record["extensions"]["code-sensei:review"] = receipt
        return record


def drive_run(state_dir, run_id, attempt_id):
    """Called only by the guarded per-run supervisor, never by a worker."""
    with Store(state_dir) as store:
        workflow = Workflow(store)
        run = store.run(run_id)
        attempt = store.detail("attempts", attempt_id)
        if run["active_attempt_id"] != attempt_id or attempt["spawn_phase"] != "not_dispatched":
            return
        spec = store.spec(run)
        if spec["schema_version"] == "2.8":
            raise CodeSenseiError("trial_runtime_unqualified", "The E1 trial runtime is not qualified or enabled.", exit_code=3)
        profile = workflow._profile(spec, attempt.get("step_index", 0))
        workspace = attempt["workspace"]
        manager = workflow._manager(run)
        manager.validate(workspace, run["lease_generation"])
        if run["state"] == "cancel_pending":
            if spec["schema_version"] == "2.10" and attempt.get("import_journal_blob_sha256"):
                _block(store,run_id,"artifact_import_cancelled",phase="ready",uncertain=True)
                return
            _finish_attempt(store, run_id, attempt_id, {"state": "cancelled", "thread_id": None, "process": {"termination_confirmed": True, "duration_ms": 0}, "usage": {}}, None)
            return
        seconds_remaining = int((datetime.fromisoformat(attempt["deadline"].replace("Z", "+00:00")) - datetime.now(timezone.utc)).total_seconds())
        if seconds_remaining <= 0:
            _finish_attempt(store, run_id, attempt_id, {"state": "failed", "error": "attempt_deadline_exhausted", "thread_id": None, "process": {"termination_confirmed": True, "duration_ms": 0, "output_bytes": 0}, "usage": {}}, None)
            return
        if spec["schema_version"] in {"2.2", "2.3", "2.4", "2.5", "2.6", "2.9", "2.12"}:
            try:
                from .admission import resolve
                authority = store.authority(run, {"execute", "verify", "commit_candidate"}, spec["digest"], attempt["admission"]["authority_id"])
                admission, profile, _ = resolve(store, spec, mode=attempt["mode"], authority_id=authority["authority_id"])
                if admission["projection"] != attempt["admission"]["projection"]:
                    raise CodeSenseiError("admission_changed", "The prepared execution context changed before dispatch.", exit_code=3)
                attempt["dispatch_admission"] = admission
            except CodeSenseiError as exc:
                _finish_attempt(store, run_id, attempt_id, {"state": "failed", "error": exc.code, "thread_id": None,
                    "process": {"termination_confirmed": True, "duration_ms": 0, "output_bytes": 0}, "usage": {}}, None)
                return
        if spec["schema_version"] == "2.10":
            try:
                from .artifact_handoff import admit, prepare_import
                authority = store.authority(run, {"execute", "verify", "commit_candidate"}, spec["digest"], attempt["admission"]["authority_id"])
                fresh, profile, _ = admit(store, spec, attempt["step_index"], authority_id=authority["authority_id"])
                if fresh["projection"] != attempt["admission"]["projection"] or fresh["trust_digest"] != attempt["admission"]["trust_digest"]:
                    raise CodeSenseiError("admission_changed", "The artifact route changed before preparation.", exit_code=3)
                attempt["dispatch_admission"] = fresh
                attempt = prepare_import(store, store.run(run_id), attempt, manager, workspace) | {"dispatch_admission":fresh}
                run = store.run(run_id)
            except CodeSenseiError as exc:
                _block(store,run_id,exc.code,phase="ready",uncertain=bool(store.run(run_id)["pending_effect_ids"]))
                return
        snapshot = manager.snapshot(workspace, spec["scope"], expected_head=spec["repository"]["base_commit"])
        if spec["schema_version"] in {"2.7", "2.10"}:
            from .steps import validate_chain, inputs
            validate_chain(store, run)
            inputs(spec, workspace["path"], attempt["step_index"])
        if spec["schema_version"] != "2.10" and attempt["mode"] in {"native_resume", "restart"}:
            previous = store.detail("attempts", run["attempts"][-2]["attempt_id"])
            if spec["schema_version"] in {"2.5", "2.6"} and previous["status"] == "completed":
                from .executors.observed_capture import validate_handoff
                try:
                    validate_handoff(store, run, spec, previous)
                except CodeSenseiError as exc:
                    # No worker gate or executor.start effect has been created
                    # for this prepared attempt. A bad predecessor is no proof
                    # of a successful new handoff or uncertain target dispatch.
                    _finish_attempt(store, run_id, attempt_id, {"state": "failed", "error": exc.code,
                        "thread_id": None, "process": {"termination_confirmed": True,
                            "duration_ms": 0, "output_bytes": 0}, "usage": {}}, None)
                    return
            checkpoint = previous.get("checkpoint") or {}
            if (not previous.get("termination_confirmed") or checkpoint.get("content_digest") != snapshot["content_digest"]
                    or checkpoint.get("spec_digest") != spec["digest"] or checkpoint.get(_worker_identity_key(spec)) != profile["digest"]):
                _finish_attempt(store, run_id, attempt_id, {"state": "failed", "error": "checkpoint_stale", "thread_id": None,
                    "process": {"termination_confirmed": True, "duration_ms": 0, "output_bytes": 0}, "usage": {}}, None)
                return
        packet_fields = {"packet_id":identifier(), "run_id":run_id, "attempt_id":attempt_id, "spec_digest":spec["digest"],
            "goal":spec["goal"], "non_goals":spec["non_goals"], "scope":spec["scope"], "checks":spec["checks"],
            "bindings":{"base_commit":spec["repository"]["base_commit"], "initial_head":snapshot["head"],
                "initial_content_digest":snapshot["content_digest"], "workspace_id":workspace["workspace_id"],
                "lease_generation":run["lease_generation"]},
            "remaining_budget":{**spec["budget"], "attempt_seconds":min(seconds_remaining,spec["budget"]["attempt_seconds"]),
                "max_attempts":spec["budget"]["max_attempts"]-run["budget_consumed"]["attempts"]+1,
                "max_output_bytes":spec["budget"]["max_output_bytes"]-run["budget_consumed"]["output_bytes"]},
            "qualification":run["qualification"], "extensions":{}}
        if spec["schema_version"] not in {"2.3", "2.4", "2.5", "2.6", "2.9", "2.10", "2.12"}:
            packet_fields["bindings"]["runtime_profile_digest"] = profile["digest"]
            packet_fields["result_schema_id"] = "urn:code-sensei:schema:v1:worker-result"
        if spec["schema_version"] in {"2.7", "2.10"}:
            step = spec["steps"][attempt["step_index"]]
            packet_fields["goal"], packet_fields["scope"] = step["goal"], step["scope"]
            packet_fields["remaining_budget"].pop("attempt_output_bytes", None)
            packet_fields["remaining_budget"].update(max_attempts=1, max_output_bytes=spec["budget"]["attempt_output_bytes"])
            packet_fields.setdefault("result_schema_id", "urn:code-sensei:schema:v1:worker-result")
            packet_fields["extensions"]["code-sensei:ordered_step"] = {"step_id": step["step_id"], "step_index":attempt["step_index"],
                "step_digest":digest(step), "predecessor_digest":run["steps"][attempt["step_index"]-1]["receipt_digest"] if attempt["step_index"] else None,
                "reservation_digest":digest(attempt["reservation"]), "inputs":step["inputs"]}
        from .admission import worker_contract
        contract, provider = worker_contract(store, spec, profile)
        try:
            if spec["schema_version"] == "2.10":
                from .artifact_handoff import compile_packet
                canonical_packet, packet, projection, contract, provider = compile_packet(store, run, attempt, packet_fields, attempt["dispatch_admission"])
            else:
                canonical_packet, packet, projection = contract.compile_packet(packet_fields, attempt.get("dispatch_admission"))
        except CodeSenseiError as exc:
            if spec["schema_version"] != "2.10":
                raise
            _block(store,run_id,exc.code,phase="ready",uncertain=False)
            return
        if canonical_packet is not None:
            store.put_blob(canonical_bytes(canonical_packet))
            store.put_blob(canonical_bytes(projection))
        store.put_blob(canonical_bytes(packet))
        def prepared(current, db):
            item = store.detail("attempts", attempt_id)
            if spec["schema_version"] in {"2.2", "2.3", "2.4", "2.5", "2.6", "2.9", "2.12"}:
                if current["state"] == "cancel_pending":
                    raise CodeSenseiError("cancel_pending", "Cancellation prevents worker dispatch.", exit_code=6)
                item.update(canonical_packet=canonical_packet, packet_projection=projection, dispatch_admission=attempt["dispatch_admission"])
                if spec["schema_version"] in {"2.3", "2.4"}:
                    item["driver_session_id"] = packet["session_id"]
            if spec["schema_version"] in {"2.7", "2.10"}:
                if current["state"] == "cancel_pending":
                    raise CodeSenseiError("cancel_pending", "Cancellation prevents worker dispatch.", exit_code=6)
                item.update(starting_snapshot_digest=snapshot["content_digest"], starting_manifest=snapshot["manifest"])
                if spec["schema_version"] == "2.10":
                    item.update(canonical_packet=canonical_packet, packet_projection=projection, dispatch_admission=attempt["dispatch_admission"])
            item["packet"] = packet
            item["spawn_phase"] = "dispatching"
            db.execute("UPDATE attempts SET document=? WHERE attempt_id=?", (encode(item), attempt_id))
            _effect(db, current, "executor.start", attempt_id, {"packet_digest": packet["digest"], _worker_identity_key(spec): profile["digest"]})
        try:
            store.mutate(run_id, "executor.prepare", attempt_id, None, {"packet_digest": packet["digest"]}, prepared, events=[("effect.prepared", {"kind": "executor.start"})], fence=run["lease_generation"])
        except CodeSenseiError as exc:
            if (spec["schema_version"] in {"2.2", "2.3", "2.4", "2.5", "2.6", "2.7", "2.9", "2.10", "2.12"} and exc.code == "cancel_pending"
                    and store.detail("attempts", attempt_id)["spawn_phase"] == "not_dispatched"):
                # This supervisor has not created a worker gate or sent target
                # code. The rolled-back preparation cannot leave a dispatch.
                _finish_attempt(store, run_id, attempt_id, {"state":"cancelled", "thread_id":None,
                    "process":{"termination_confirmed":True, "duration_ms":0, "output_bytes":0}, "usage":{}}, None)
                return
            raise
        def on_spawn(receipt):
            if hasattr(receipt, "to_dict"):
                receipt = receipt.to_dict()
            def spawned(current, db):
                if spec["schema_version"] in {"2.7", "2.10"}:
                    if current["state"] == "cancel_pending":
                        raise CodeSenseiError("cancel_pending", "Cancellation prevents ordered worker dispatch.", exit_code=6)
                    from .steps import preflight, validate_chain, inputs
                    store.authority(current, {"execute", "verify", "commit_candidate"}, spec["digest"])
                    store.require_fence(current, attempt["lease_generation"])
                    preflight(workflow, spec)
                    validate_chain(store, current)
                    inputs(spec, workspace["path"], attempt["step_index"])
                    if spec["schema_version"] == "2.10":
                        from .artifact_handoff import admit, validate_import, validate_packet
                        fresh, _, _ = admit(store, spec, attempt["step_index"], authority_id=attempt["admission"]["authority_id"])
                        if fresh["projection"] != attempt["dispatch_admission"]["projection"] or fresh["trust_digest"] != attempt["dispatch_admission"]["trust_digest"]:
                            raise CodeSenseiError("admission_changed", "The admitted target route changed.", exit_code=3)
                        validate_import(store, current, store.detail("attempts", attempt_id), staged=True)
                        validate_packet(store, current, store.detail("attempts", attempt_id), before_spawn=True)
                    if manager.snapshot(workspace, spec["scope"], expected_head=spec["repository"]["base_commit"])["content_digest"] != snapshot["content_digest"]:
                        raise CodeSenseiError("checkpoint_stale", "Workspace changed before dispatch.", exit_code=3)
                if spec["schema_version"] in {"2.2", "2.3", "2.4", "2.5", "2.6", "2.9", "2.12"}:
                    # run_bounded invokes this callback while the owned gate is
                    # still closed. An exception prevents target execve.
                    if current["state"] == "cancel_pending":
                        raise CodeSenseiError("cancel_pending", "Cancellation prevents worker dispatch.", exit_code=6)
                    if datetime.fromisoformat(attempt["deadline"].replace("Z", "+00:00")) <= datetime.now(timezone.utc):
                        raise CodeSenseiError("attempt_deadline_exhausted", "The reserved attempt deadline elapsed before gate release.", exit_code=3)
                    authority = store.authority(current, {"execute", "verify", "commit_candidate"}, spec["digest"], attempt["admission"]["authority_id"])
                    from .admission import resolve
                    fresh, _, _ = resolve(store, spec, mode=attempt["mode"], authority_id=authority["authority_id"])
                    if fresh["projection"] != attempt["dispatch_admission"]["projection"] or fresh["trust_digest"] != attempt["dispatch_admission"]["trust_digest"]:
                        raise CodeSenseiError("admission_changed", "The frozen dispatch context changed before gate release.", exit_code=3)
                item = store.detail("attempts", attempt_id)
                item.update(status="running", spawn_phase="spawned", process_receipt=receipt)
                db.execute("UPDATE attempts SET document=? WHERE attempt_id=?", (encode(item), attempt_id))
                if spec["schema_version"] == "2.12":
                    from .muse_exposure import before_release
                    before_release(store, db, store.detail("attempts", attempt_id), receipt)
                if current["state"] != "cancel_pending":
                    current["state"] = "running"
                    current["blockers"] = []
                    current["blocked_from"] = None
                current["attempts"][-1]["status"] = "running"
            store.mutate(run_id, "executor.spawned", attempt_id, None, {"receipt": receipt}, spawned, events=[("executor.started", {"attempt_id": attempt_id})], fence=run["lease_generation"])
        output = store.root / "attempts" / attempt_id
        # parents=True applies mode only to the leaf, leaving a new control
        # container to the ambient umask. Never chmod an existing container.
        output.parent.mkdir(mode=0o700, exist_ok=True)
        output.mkdir(mode=0o700)
        from .executors.registry import executor_for
        try:
            result = contract.factory(profile, provider).run(packet, workspace=workspace["path"], output_dir=output, cancel_requested=lambda: store.run(run_id)["state"] == "cancel_pending", heartbeat=lambda: store.heartbeat(run_id, attempt_id), on_spawn=on_spawn, git_common_dir=store.repository(run["repository_registration_id"])["common_dir"], control_dir=str(store.root), mode="native_resume" if attempt["mode"] == "native_resume" else "start", thread_id=attempt.get("thread_id"))
            if spec["schema_version"] in {"2.9", "2.12"}:
                if spec["schema_version"] == "2.12":
                    from .muse_lifecycle import retain_capture, create_handoff
                    expected_handoff = "muse-production-execution-handoff/1"
                else:
                    from .muse_handoff import retain_capture, create_handoff
                    expected_handoff = "muse-execution-handoff/1"
                if contract.supervisor_handoff != expected_handoff:
                    raise CodeSenseiError("adapter_unavailable", "The selected contract cannot issue a supervisor handoff.", exit_code=3)
                retain_capture(store, run_id, attempt_id, result)
                handoff = None
                if store.run(run_id)["state"] == "cancel_pending" and result["process"].get("termination_confirmed"):
                    result.update(state="cancelled", error="cancel_pending")
                elif result["state"] == "completed":
                    handoff = create_handoff(store, run_id, attempt_id, manager, workspace)
                _finish_attempt(store, run_id, attempt_id, result, None, execution_handoff=handoff)
                finished = store.run(run_id)
                if finished["state"] == "verifying":
                    workflow.verify(run_id, operation_key="supervisor-verify:" + attempt_id, expected_revision=finished["revision"])
                return
            if spec["schema_version"] in {"2.5", "2.6"}:
                from .executors.observed_capture import retain_handoff
                retain_handoff(store, run, spec, store.detail("attempts", attempt_id), result)
            worker = result.get("result")
            try:
                stopped_snapshot = manager.snapshot(workspace, spec["scope"], expected_head=spec["repository"]["base_commit"])
                result["checkpoint"] = {_worker_identity_key(spec):profile["digest"], "spec_digest":spec["digest"], "content_digest":stopped_snapshot["content_digest"]}
                if spec["schema_version"] in {"2.5", "2.6"}:
                    association = result.get(capture_for_version(spec["schema_version"]).name + "_capture")
                    result["checkpoint"].update(session_policy="fresh", requested_session_id=None,
                        observed_session_id=result.get("session_id"),
                        capture_digest=association["digest"] if association else None)
                elif spec["schema_version"] in {"2.3", "2.4"}:
                    result["checkpoint"].update(requested_session_id=packet["session_id"], observed_session_id=result.get("session_id"))
                elif spec["schema_version"] == "2.10":
                    result["checkpoint"].update(session_policy="fresh", requested_session_id=packet.get("session_id"),
                        observed_session_id=result.get("session_id") or result.get("thread_id"))
                else:
                    result["checkpoint"]["thread_id"] = result.get("thread_id")
            except CodeSenseiError:
                result["checkpoint"] = None
            if spec["schema_version"] in {"2.7", "2.10"} and result["checkpoint"] is not None:
                from .steps import delta
                try:
                    delta(snapshot["manifest"], stopped_snapshot["manifest"], spec["steps"][attempt["step_index"]]["scope"])
                except CodeSenseiError:
                    # A settled failure cannot make an illegal partial edit a
                    # reusable retry checkpoint.
                    result["checkpoint"] = None
                    raise
            if result["state"] == "completed":
                if spec["schema_version"] in {"2.5", "2.6"}:
                    validate_versioned("worker-result", worker, expected_version="2.5")
                elif spec["schema_version"] in {"2.3", "2.4"}:
                    validate_versioned("worker-result", worker, expected_version="2.3")
                    expected = {key:packet["bindings"][key] for key in ("driver_config_digest", "provider_profile_digest")}
                    expected["session_id"] = packet["session_id"]
                    if any(worker[key] != value for key,value in expected.items()):
                        raise CodeSenseiError("worker_binding_mismatch", "The worker result names another driver context.", exit_code=3)
                elif spec["schema_version"] == "2.10":
                    from .artifact_handoff import validate_worker, validate_import
                    validate_worker(store, store.run(run_id), store.detail("attempts", attempt_id), worker)
                    validate_import(store, store.run(run_id), store.detail("attempts", attempt_id), staged=True)
                else:
                    validate("worker-result", worker)
                for name in ("run_id", "attempt_id", "spec_digest", "packet_id"):
                    if worker[name] != packet[name]:
                        raise CodeSenseiError("worker_binding_mismatch", "Worker result belongs to different immutable inputs.", exit_code=3)
                if worker["packet_digest"] != packet["digest"] or worker["qualification"] != run["qualification"] or worker["status"] != "completed" or worker["blockers"] or worker["deviations"]:
                    raise CodeSenseiError("worker_handoff_blocked", "Worker handoff is incomplete or disagrees with the packet.", exit_code=3)
                actual = manager.snapshot(workspace, spec["scope"], expected_head=spec["repository"]["base_commit"])
                actual_changes = actual["changed_files"]
                if spec["schema_version"] in {"2.7", "2.10"}:
                    from .steps import delta
                    actual_changes = delta(snapshot["manifest"], actual["manifest"], spec["steps"][attempt["step_index"]]["scope"])
                if sorted(worker["changed_files"], key=lambda x: x["path"]) != sorted(actual_changes, key=lambda x: x["path"]):
                    raise CodeSenseiError("worker_scope_claim_mismatch", "Actual changed files disagree with the worker's claim.", exit_code=3)
            _finish_attempt(store, run_id, attempt_id, result, worker)
            finished = store.run(run_id)
            if finished["state"] == "verifying":
                workflow.verify(run_id, operation_key="supervisor-verify:" + attempt_id, expected_revision=finished["revision"])
        except CodeSenseiError as exc:
            if "result" in locals() and store.run(run_id)["active_attempt_id"] == attempt_id:
                result.update(state="failed", error=exc.code)
                _finish_attempt(store, run_id, attempt_id, result, None)
                if spec["schema_version"] in {"2.5", "2.6", "2.7", "2.9", "2.10", "2.12"}:
                    # The fenced finish already recorded the exact failure.
                    # A later generic blocker could overwrite a new restart
                    # admitted after that durable, settled state became visible.
                    return
            if spec["schema_version"] in {"2.5", "2.6", "2.9", "2.12"} and "result" in locals():
                confirmed = (result.get("process") or {}).get("termination_confirmed") is True
                _block(store, run_id, exc.code, phase="running", uncertain=not confirmed,
                       effect_outcome="known" if confirmed else "uncertain")
            else:
                _block(store, run_id, exc.code, phase="running", uncertain=exc.effect_outcome == "uncertain")
        except Exception:
            _block(store, run_id, "supervisor_internal_failure", phase="running", uncertain=True)


def _finish_attempt(store, run_id, attempt_id, result, worker, *, execution_handoff=None):
    run = store.run(run_id)
    process = result.get("process", {})
    ordered = store.spec(run)["schema_version"] in {"2.7", "2.10"}
    receipt_digest = None
    output_manifest_sha = None
    if ordered:
        worker_bytes = canonical_bytes(worker) if worker else None
        replay_artifact = ({"sha256":hashlib.sha256(worker_bytes).hexdigest(), "bytes":len(worker_bytes),
            "media_type":"application/json", "redaction_version":"1"} if worker_bytes is not None else None)
        retained = store.operation("executor.finish", run_id, attempt_id, {"state":result["state"],
            "artifact":replay_artifact})
        if retained is not None:
            return retained
        item = store.detail("attempts", attempt_id)
        if run["active_attempt_id"] != attempt_id or item["lease_generation"] != run["lease_generation"]:
            raise CodeSenseiError("lease_fenced", "Only the active ordered attempt can finish.", exit_code=4)
        from .steps import require_finish_identity
        require_finish_identity(run, store.spec(run), item)
        if store.spec(run)["schema_version"] == "2.10" and result["state"] == "completed":
            session = result.get("session_id") or result.get("thread_id")
            if not session or any(store.detail("attempts", brief["attempt_id"]).get("observed_session_id") == session
                                  for brief in run["attempts"] if brief["attempt_id"] != attempt_id):
                raise CodeSenseiError("artifact_session_reused", "An artifact target requires its own fresh observed session.", exit_code=3)
        if result["state"] == "completed" and process.get("termination_confirmed") and run["state"] != "cancel_pending":
            from .steps import completed_receipt, validate_chain
            validate_chain(store, run)
            receipt_digest = completed_receipt(store, run, item, result, worker)
            if store.spec(run)["schema_version"] == "2.10":
                from .artifact_handoff import capture_outputs
                output_manifest_sha = capture_outputs(store, run, item, result, receipt_digest)
    artifact = store.put_blob(canonical_bytes(worker)) if worker else None
    capture = capture_for_version(store.spec(run)["schema_version"])
    association = result.get(capture.name + "_capture") if capture and result["state"] == "completed" else None
    request = {"state": result["state"], "artifact": artifact}
    muse = store.spec(run)["schema_version"] in {"2.9", "2.12"}
    muse_ref = store.put_blob(canonical_bytes(execution_handoff)) if execution_handoff is not None else None
    if muse:
        request["execution_handoff"] = muse_ref
    if capture:
        request[capture.name + "_capture_digest"] = association["digest"] if association else None
    terminal_events = []
    def finish(current, db):
        item = store.detail("attempts", attempt_id)
        if ordered and (current["active_attempt_id"] != attempt_id or item["lease_generation"] != current["lease_generation"]):
            raise CodeSenseiError("lease_fenced", "A stale ordered result cannot replace a newer step.", exit_code=4)
        if ordered:
            require_finish_identity(current, store.spec(current), item)
        if muse:
            if current["active_attempt_id"] != attempt_id or item["lease_generation"] != current["lease_generation"]:
                raise CodeSenseiError("lease_fenced", "Only the active fenced Muse attempt may finish.", exit_code=4)
            if result["state"] == "completed":
                if store.spec(current)["schema_version"] == "2.12":
                    from .muse_lifecycle import validate_handoff
                else:
                    from .muse_handoff import validate_handoff
                validate_handoff(store, current, store.spec(current), item, Workflow(store)._manager(current),
                    store.lease(current)["workspace"], before_finish=True, handoff=execution_handoff)
            item["execution_handoff"] = muse_ref
        if capture:
            if current["active_attempt_id"] != attempt_id or item["lease_generation"] != current["lease_generation"]:
                raise CodeSenseiError("lease_fenced", "Only the exact active observed-session attempt can finish.", exit_code=4)
            if result["state"] == "completed":
                if association is None or association["result_artifact"] != artifact:
                    raise CodeSenseiError(capture.error_prefix + "_capture_invalid", "A completed observed-session handoff requires its exact private capture.", exit_code=70)
                session = association["observation"]["observed_session_id"]
                for prior in current["attempts"][:-1]:
                    previous = store.detail("attempts", prior["attempt_id"])
                    if (previous.get("checkpoint") or {}).get("observed_session_id") == session:
                        raise CodeSenseiError(capture.error_prefix + "_session_reused", "A fresh attempt cannot reuse a known prior native session.", exit_code=3)
        if store.spec(current)["schema_version"] == "2.12":
            not_dispatched = (item.get("spawn_phase") == "not_dispatched" and not item.get("process_receipt")
                and db.execute("SELECT 1 FROM operations WHERE command='executor.prepare' AND run_id=? AND operation_key=?",
                    (run_id, attempt_id)).fetchone() is None)
            confirmed = (process.get("termination_confirmed") is True and (not_dispatched or
                (process.get("group_termination_confirmed") is True and process.get("unaccounted_descendants") is False)))
        else:
            confirmed = bool(process.get("termination_confirmed"))
        item.update(status=result["state"], termination_confirmed=confirmed, thread_id=result.get("thread_id"), finished_at=now(), result_artifact=artifact, process=process, checkpoint=result.get("checkpoint"), error=result.get("error"))
        if current["schema_version"] == "2.10":
            item["observed_session_id"] = result.get("session_id") or result.get("thread_id")
        if "driver_config_digest" in item:
            item["driver_report"] = {"reported_session_id":result.get("session_id"),
                "reported_usage":result.get("reported_usage"), "diagnostics":result.get("diagnostics")}
        if capture:
            item[capture.name + "_raw_capture"] = result.get(capture.name + "_raw_capture")
            item[capture.name + "_capture"] = association
        db.execute("UPDATE attempts SET active=?,document=? WHERE attempt_id=?", (0 if confirmed else 1, encode(item), attempt_id))
        if store.spec(current)["schema_version"] == "2.12":
            from .muse_exposure import finish as finish_exposure
            finish_exposure(store, db, item, process, local_confirmed=confirmed, not_dispatched=not_dispatched)
        current["attempts"][-1]["status"] = result["state"]
        if confirmed:
            current["active_attempt_id"] = None
        if current["state"] == "cancel_pending" and confirmed:
            current["state"] = "cancelled"
        elif result["state"] == "completed" and confirmed:
            current["state"] = "verifying"
        elif result["state"] == "cancelled" and confirmed:
            current["state"] = "cancelled"
        else:
            current["state"] = "blocked"
            current["blocked_from"] = "running"
            current["blockers"] = [{"code": result.get("error") or "executor_incomplete", "effect_outcome": "known" if confirmed else "uncertain", "message": "Inspect the stopped attempt before continuation.", "recovery": [{"action": "reconcile"}]}]
        if ordered:
            state = current["steps"][item["step_index"]]
            # Cancellation may have committed after the immutable receipt was
            # prepared. Decide attachment from current transactional state;
            # any unused blob remains inert, with the worker artifact retained.
            attached_receipt = receipt_digest if current["state"] != "cancelled" else None
            state["status"] = "cancelled" if current["state"] == "cancelled" else "completed" if attached_receipt else "failed"
            state["receipt_digest"] = attached_receipt
            if current["schema_version"] == "2.10":
                state["output_manifest_blob_sha256"] = output_manifest_sha if attached_receipt else None
                item["output_manifest_blob_sha256"] = state["output_manifest_blob_sha256"]
                db.execute("UPDATE attempts SET document=? WHERE attempt_id=?", (encode(item), attempt_id))
            if attached_receipt:
                current["blockers"], current["blocked_from"] = [], None
                if all(s["status"] == "completed" for s in current["steps"]):
                    current["execution_chain_digest"] = digest({"spec_digest":current["spec_digest"], "step_receipts":[s["receipt_digest"] for s in current["steps"]]})
                else:
                    current["state"] = "ready"
        for effect_id in list(current["pending_effect_ids"]):
            effect = store.detail("effects", effect_id)
            if effect["kind"] == "executor.start":
                effect.update(phase="observed" if confirmed else "unknown", response={"state": result["state"], "termination_confirmed": confirmed})
                db.execute("UPDATE effects SET phase=?,document=? WHERE effect_id=?", (effect["phase"], encode(effect), effect_id))
                if confirmed:
                    current["pending_effect_ids"].remove(effect_id)
        current["budget_consumed"]["output_bytes"] += process.get("output_bytes", 0)
        usage = result.get("usage", {})
        for name in ("input_tokens", "output_tokens"):
            value, previous = usage.get(name), current["budget_consumed"][name]
            # Null after an earlier attempt means an incomplete aggregate, not
            # zero. Never relabel a later known report as a complete run total.
            if value is None or (previous is None and len(current["attempts"]) > 1):
                current["budget_consumed"][name] = None
            else:
                total = (previous or 0) + value
                current["budget_consumed"][name] = total if total <= 9007199254740991 else None
        # The selected runtime does not report measured provider cost.
        current["budget_consumed"]["cost_usd"] = None
        event = "cancel.confirmed" if current["state"] == "cancelled" and confirmed else "executor.completed" if result["state"] == "completed" else "executor.failed"
        terminal_events.append((event, {"attempt_id": attempt_id, "termination_confirmed": confirmed,
                                      **({"local_cessation": True} if event == "cancel.confirmed" else {})}))
    return store.mutate(run_id, "executor.finish", attempt_id, None, request, finish, events=terminal_events, fence=run["lease_generation"])

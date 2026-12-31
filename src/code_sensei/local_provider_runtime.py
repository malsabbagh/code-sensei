"""One durable, supervised configured-provider owner.

This experimental route stages proposals for manual review. A local deadline,
capture closure or native terminal record is never remote settlement, complete
descendant cessation, independent acceptance or permission to retry.
"""
from __future__ import annotations

from contextlib import closing
import hashlib
import json
import os
import sqlite3
from pathlib import Path
import sys
import time
import uuid

from .artifact_io import read_regular, _parent, _unchanged_directories
from . import configured_selection
from .errors import CodeSenseiError
from .local_provider_artifacts import _blob, proposal_shapes, validate_response
from .local_sanitizer import privacy_task
from .outbound_privacy import refuse_opaque_outbound
from .provider_contracts import refuse_unintegrated_provider
from .local_provider_capture import PrivateCapture
from .local_provider_contract import ProviderLimits
from .local_provider_tasks import (MAX_WRITABLE_PATHS, TASK_DEFAULTS, _selected_intent, codex_git_entry_floor,
                                   cross_mode_intent, prepare_task, render_prompt, task_limits_for,
                                   validate_plan, verify_task)
from .process import ProcessBoundaryError, fingerprint, minimal_environment, run_bounded
from .sanitization import SANITIZATION_MODES, SanitizationSession
from .store import identifier, key_check, now
from .supervised_pilot import _destination, _write
from .validation import MAX_DOCUMENT_BYTES, canonical_bytes, digest, loads, screen_sensitive

PROVIDERS = frozenset({"codex", "antigravity", "claude-code"})
_FORMAT = "configured-provider-profile/1"


def _fail(code, message, *, uncertain=False):
    raise CodeSenseiError(code, message, exit_code=4 if uncertain else 3,
                         effect_outcome="uncertain" if uncertain else "not_sent")


def _adapters():
    from . import local_provider_adapters
    return local_provider_adapters


def _passive(config):
    return {k:v for k,v in config.items() if k != "digest"}


def _native_roots(config):
    """Observe only selected directory identities; never read native contents."""
    if config["provider"] != "codex":
        return {}
    roots = config.get("native_roots", {})
    if "CODEX_HOME" in os.environ and "CODEX_HOME" not in roots:
        _fail("provider_native_root_unsupported", "Select CODEX_HOME explicitly with profile/3 before submission.")
    observed = {}
    try:
        for key, path in roots.items():
            # Reuse held no-follow traversal without creating or opening a file.
            with _parent(path, "native-root-observation", private=False) as (fd, _, links):
                info = os.fstat(fd)
                observed[key] = {"path": path, "device": info.st_dev, "inode": info.st_ino, "owner": info.st_uid}
                _unchanged_directories(links)
    except (CodeSenseiError, OSError):
        _fail("provider_native_root_unavailable", "The selected native directory is unavailable or unsafe.")
    return observed


def _check_native_roots(store, config, bound=None):
    observed = _native_roots(config)
    if config["provider"] != "codex" or config["format"] not in {"configured-provider-profile/3", "configured-provider-profile/4", "configured-provider-profile/5"}:
        return
    if bound is None:
        pointer = store.setting("provider-native-roots:" + config["digest"])
        if (type(pointer) is not dict or pointer.get("digest") != digest(pointer)
                or pointer.get("configuration_digest") != config["digest"]
                or type(pointer.get("observation_digest")) is not str):
            _fail("provider_native_root_changed", "The selected native directory binding is unavailable.")
        bound = store.setting("provider-native-root-observation:" + pointer["observation_digest"])
    if (type(bound) is not dict or bound.get("digest") != digest(bound)
            or bound.get("configuration_digest") != config["digest"] or bound.get("roots") != observed
            or store.setting("provider-native-root-observation:" + bound["digest"]) != bound):
        _fail("provider_native_root_changed", "The selected native directory binding changed; configure it again.")
    return bound


def configure(store, provider, value):
    if type(provider) is not str or provider not in PROVIDERS:
        _fail("provider_unavailable", "Select an implemented configured provider.")
    screen_sensitive(value)
    config = _adapters().normalize_configuration(provider, value)
    _check_executables(config)
    roots = _native_roots(config)
    config["digest"] = digest(config)
    with store.transaction() as db:
        raw = canonical_bytes(config).decode()
        db.execute("INSERT OR IGNORE INTO settings VALUES (?,?)", ("provider-config:" + config["digest"], raw))
        if config["provider"] == "codex" and config["format"] in {"configured-provider-profile/3", "configured-provider-profile/4", "configured-provider-profile/5"}:
            binding = {"configuration_digest": config["digest"], "roots": roots}
            binding["digest"] = digest(binding)
            name = "provider-native-root-observation:" + binding["digest"]
            existing = store.setting(name)
            if existing is not None and existing != binding:
                _fail("provider_native_root_changed", "Retained native directory evidence conflicts.")
            db.execute("INSERT OR IGNORE INTO settings VALUES (?,?)", (name, canonical_bytes(binding).decode()))
            pointer = {"configuration_digest": config["digest"], "observation_digest": binding["digest"]}
            pointer["digest"] = digest(pointer)
            db.execute("INSERT INTO settings VALUES (?,?) ON CONFLICT(name) DO UPDATE SET document=excluded.document",
                       ("provider-native-roots:" + config["digest"], canonical_bytes(pointer).decode()))
        db.execute("INSERT INTO settings VALUES (?,?) ON CONFLICT(name) DO UPDATE SET document=excluded.document",
                   ("provider:" + provider, raw))
    return _view(config)


def _configuration(store, provider):
    if provider not in PROVIDERS:
        _fail("provider_unavailable", "Select an implemented configured provider.")
    stored = store.setting("provider:" + provider)
    if stored is None:
        _fail("provider_not_configured", "Configure the selected local provider first.")
    if stored.get("digest") != digest(stored):
        _fail("provider_configuration_changed", "The sealed local configuration changed.")
    unsigned = {k:v for k,v in stored.items() if k != "digest"}
    if _adapters().normalize_configuration(provider, unsigned) != unsigned:
        _fail("provider_configuration_changed", "The current adapter does not recognize this configuration.")
    return stored


def _view(config):
    inner = config["adapter_configuration"]
    result = {"provider": config["provider"], "configured": True, "experimental": True,
            "configuration_digest": config["digest"], "model": inner["model"],
            "reasoning_effort": inner.get("effort"), "context": inner["context"],
            "backend": inner.get("backend"), "activation_required": False,
            "limits": config["limits"],
            "capabilities": _adapters().capabilities(_passive(config))}
    if config["format"] == "configured-provider-profile/5":
        result["requested_route"] = config["route"]
    return result


def providers(store):
    return [_view(_configuration(store, name)) for name in sorted(PROVIDERS)
            if store.setting("provider:" + name) is not None]


def _check_executables(config):
    """Bind the declared executable closure without executing any of it."""
    try:
        for value in _adapters().executable_descriptors(_passive(config)):
            if fingerprint(value["path"]) != value["sha256"]:
                _fail("provider_executable_changed", "A selected runtime component changed; configure it again.")
        inner = config["adapter_configuration"]
        closure = inner["runtime_closure"]
        if closure["kind"] == "ollama-launch":
            settings = closure["settings_file"]
            home = os.environ.get("HOME")
            if not home or str(Path(home) / ".ollama/config.json") != settings["path"]:
                _fail("provider_backend_home_mismatch", "Bind the existing Ollama settings under the effective HOME.")
            source = Path(settings["path"])
            raw = read_regular(source.parent, source.name, max_bytes=65536,
                expected_sha256=settings["sha256"])
            _adapters().validate_saved_model(_passive(config), raw)
            if Path(closure["claude_on_path"]["path"]).resolve(strict=True) != Path(inner["executable"]["path"]).resolve(strict=True):
                _fail("provider_backend_path_mismatch", "The launcher PATH must resolve the selected existing Claude executable.")
    except (OSError, ProcessBoundaryError):
        _fail("provider_executable_unavailable", "The selected runtime closure is unavailable.")


def _resolve_sanitization_mode(request, override=None):
    """Validate sanitization_mode strictly before any reservation, claim, or write."""
    if override is not None:
        mode = override
    elif type(request) is dict and "sanitization_mode" in request:
        mode = request["sanitization_mode"]
    else:
        mode = "reject"
    if type(mode) is not str or mode not in SANITIZATION_MODES:
        _fail("provider_task_invalid", "Select a supported sanitization mode.")
    return mode


def _observe_request(config, request, *, session, mode, measurements=None):
    if type(request) is not dict:
        _fail("provider_task_invalid", "Supply a scoped repository task request.")
    required = {"repository", "base_commit", "task", "writable_paths"}
    optional = {"read_paths", "artifact_format", "sanitization_mode", "task_limits", "context_selection"}
    if not required <= set(request) or set(request) - required - optional:
        _fail("provider_task_invalid", "Declare repository, base, task and writable paths; reference paths remain read-only.")
    if "task_limits" in request:
        task_limits_for(request)
    if "context_selection" in request and type(request["context_selection"]) is not dict:
        _fail("provider_selection_invalid", "Select a versioned context request and manifest or omit selection.")
    sanitization_mode = _resolve_sanitization_mode(request, mode)
    inner = config["adapter_configuration"]
    return prepare_task(request["repository"], base_commit=request["base_commit"], task=request["task"],
        provider=config["provider"], backend=inner.get("backend"), model=inner["model"],
        reasoning_effort=inner.get("effort"), context_policy=inner["context"],
        writable_paths=request["writable_paths"], read_paths=request.get("read_paths", []),
        artifact_format=request.get("artifact_format", "file-replacements/1"),
        sanitization_mode=sanitization_mode, sanitization_session=session, task_limits=request.get("task_limits"),
        context_selection=request.get("context_selection"), _measurements=measurements)


def _projected_git_objects(files):
    """Return distinct (blob_oids, tree_oids) for the projected Git snapshot."""
    entries = {"": []}
    subdirs = {"": set()}
    blobs = set()
    for path, snapshot in files.items():
        oid = _blob(snapshot["content"].encode("utf-8"))
        blobs.add(oid)
        parent, _, name = path.rpartition("/")
        raw_name = name.encode("utf-8")
        entries.setdefault(parent, []).append(
            (raw_name, snapshot["git_mode"].encode("ascii"), raw_name, oid)
        )
        while parent:
            grandparent, _, dirname = parent.rpartition("/")
            entries.setdefault(parent, [])
            subdirs.setdefault(parent, set())
            subdirs.setdefault(grandparent, set()).add((dirname, parent))
            parent = grandparent
    tree_oid_by_dir = {}
    trees = set()
    for directory in sorted(entries, key=lambda item: (bool(item), item.count("/")), reverse=True):
        children = entries[directory]
        for dirname, child_path in subdirs.get(directory, ()):
            raw_name = dirname.encode("utf-8")
            children.append((raw_name + b"/", b"40000", raw_name, tree_oid_by_dir[child_path]))
        body = b"".join(mode + b" " + name + b"\0" + bytes.fromhex(oid)
                        for _, mode, name, oid in sorted(children))
        oid = hashlib.sha1(b"tree " + str(len(body)).encode("ascii") + b"\0" + body).hexdigest()
        tree_oid_by_dir[directory] = oid
        trees.add(oid)
    return blobs, trees


def _workspace_entry_floor(plan, *, limit=None):
    """Count selected files, their distinct parents and mandatory Git entries."""
    files = {path: snapshot for role in ("read_context", "writable_outputs")
             for path, snapshot in plan[role].items() if snapshot is not None}
    entries_count = 0
    previous = ""
    for path in sorted(files):
        # Sorted paths sharing a directory are adjacent. Count only complete
        # directory prefixes, without allocating a string for every ancestor.
        entries_count += 1 + path.count("/") - os.path.commonprefix((previous, path)).count("/")
        previous = path
    floor = entries_count + codex_git_entry_floor(int(bool(files)))
    if limit is not None and floor > limit:
        return floor
    # The workspace stores projected bytes, which can differ from source blobs.
    blobs, trees = _projected_git_objects(files)
    buckets = {oid[:2] for oid in blobs | trees}
    return entries_count + codex_git_entry_floor(len(blobs), object_directories=max(1, len(buckets)),
                                                 tree_count=len(trees))


def _capacity(store, config, plan, *, output=None):
    """Prove impossible local envelopes only. Actual provider framing can cost more."""
    _adapters().check_artifact_format(config["provider"], plan["artifact_format"])
    selected = config["limits"]
    patch_limit = _adapters().patch_limit(config["format"])
    shapes = proposal_shapes(plan, patch_limit=patch_limit)
    reserve = task_limits_for(plan)["min_proposal_bytes"]
    # The default run directory has fixed UUID width. Antigravity must echo
    # the actual workspace and schema, including any custom output path.
    workspace = None
    if config["provider"] == "antigravity":
        root = (store.root / "provider-output" / str(uuid.UUID(int=0)) if output is None
                else _destination(output))
        workspace = root / "workspace"
    separate = config["provider"] == "codex"
    by_echo = {}

    def measure(shape, size, *, patch_target=patch_limit):
        patch_bytes, extra = shape.patch_cost(size, patch_target)
        echo = shape.echo_overhead + extra
        if echo not in by_echo:
            by_echo[echo] = _adapters().minimum_record_costs(config, plan, workspace, echo_overhead=echo)
        limit, wire, needed = _record_capacity(selected, by_echo[echo], size, separate)
        blocked = [key for key, amount in needed.items() if selected[key] < amount]
        if patch_bytes > patch_limit:
            blocked.append("patch_limit_bytes")
        return limit, blocked, needed, wire, patch_bytes

    choices = []
    ceiling = 0
    for shape in shapes:
        required = max(shape.minimum_bytes, reserve) if shape.can_grow else shape.minimum_bytes
        limit, blocked, needed, wire, patch_bytes = measure(shape, shape.minimum_bytes)
        if not blocked and limit > ceiling:
            high = limit if shape.can_grow else shape.minimum_bytes
            # The patch and the echoed record grow monotonically. Usually
            # the wire ceiling itself fits. Search only when they interact.
            if high > shape.minimum_bytes and measure(shape, high)[1]:
                low = shape.minimum_bytes
                while low < high:
                    mid = (low + high + 1) // 2
                    if measure(shape, mid)[1]:
                        high = mid - 1
                    else:
                        low = mid
            ceiling = max(ceiling, high)
        if required >= reserve:
            if required != shape.minimum_bytes:
                _, blocked, needed, wire, patch_bytes = measure(shape, required)
            choices.append((blocked, needed, wire, patch_bytes))
            if patch_bytes >= patch_limit:
                # At the patch boundary a less escaped proposal can avoid
                # wire shortfalls. Each escape traded for two plain bytes
                # saves one echo byte and costs one extra patch byte.
                over = max(needed[key] - selected[key] for key in ("max_record_bytes", "max_output_bytes"))
                if over > 0:
                    # Compare diagnostics only. Both candidates are checked
                    # against the original limits and cannot raise the ceiling.
                    choices.append(measure(shape, required, patch_target=patch_bytes + over)[1:])
    # Report the requirements of a single achievable response. If none fit,
    # prefer fewer shortfalls and, on a tie, keep the existing patch profile.
    blocked, needed, wire, patch_bytes = min(choices, key=lambda item: (
        len(item[0]), "patch_limit_bytes" in item[0],
        item[1]["max_proposal_bytes"], item[1]["max_output_bytes"], item[3]))
    workspace_limits = {}
    if config["provider"] == "codex":
        from .local_provider_workspace import _MAX_ENTRIES

        entries = _workspace_entry_floor(plan, limit=_MAX_ENTRIES)
        workspace_limits = {"workspace_entry_limit": _MAX_ENTRIES, "required_workspace_entries": entries}
        if entries > _MAX_ENTRIES:
            blocked.append("workspace_entry_limit")
    return {**workspace_limits, "envelope_lower_bound_bytes": shapes[0].minimum_bytes,
            "required_proposal_bytes": needed["max_proposal_bytes"],
            "proposal_ceiling_bytes": ceiling,
            "result_wire_limit_bytes": wire, "separate_result_file": separate,
            "patch_limit_bytes": patch_limit, "required_patch_bytes": patch_bytes,
            "prompt_limit_bytes": MAX_DOCUMENT_BYTES, "plan_limit_bytes": MAX_DOCUMENT_BYTES,
            "max_writable_paths": MAX_WRITABLE_PATHS, "required_minimum": needed,
            "blocking_limits": blocked}


def capacity_shortfalls(limits, capacity):
    """Yield the name, effective limit and requirement for each local blocker."""
    for name in capacity["blocking_limits"]:
        if name == "patch_limit_bytes":
            yield name, capacity["patch_limit_bytes"], capacity["required_patch_bytes"]
        elif name == "workspace_entry_limit":
            yield name, capacity[name], capacity["required_workspace_entries"]
        else:
            yield name, limits[name], capacity["required_minimum"][name]


def _record_capacity(selected, costs, required, separate):
    capture_overhead = sum(fixed + 1 for fixed, _ in costs)
    copies = sum(count for _, count in costs) + int(separate)
    largest_record = max(fixed + count * required for fixed, count in costs)
    wire = selected["max_record_bytes"]
    if separate:
        wire = min(wire, _adapters().MAX_CODEX_RESULT_BYTES)
        largest_record = max(largest_record, required)
    ceiling = min(selected["max_proposal_bytes"], wire,
                  (selected["max_output_bytes"] - capture_overhead) // copies)
    for fixed, count in costs:
        if count:
            ceiling = min(ceiling, (wire - fixed) // count)
        elif fixed > wire:
            ceiling = 0
    if selected["max_protocol_records"] < len(costs):
        ceiling = 0
    needed = {"max_proposal_bytes": required, "max_record_bytes": largest_record,
              "max_output_bytes": required * copies + capture_overhead, "max_protocol_records": len(costs)}
    return max(0, ceiling), wire, needed


def _outbound_prompt(plan):
    # One projection of the prepared plan, including instructions, framing and final LF.
    with privacy_task():
        return render_prompt(plan)


def prepare(store, provider, *, request, _sanitization_session=None, _sanitization_mode=None,
            _route_configuration_digest=None, _prompt_out=None, _output=None):
    """Observe explicit source roles. No output, claim or provider subprocess."""
    config = _configuration(store, provider)
    if _route_configuration_digest is not None and config["digest"] != _route_configuration_digest:
        _fail("provider_configuration_changed", "The selected model configuration changed before planning.")
    plan = _observe_request(config, request, session=_sanitization_session, mode=_sanitization_mode)
    capacity = _capacity(store, config, plan, output=_output)
    if capacity["blocking_limits"]:
        reasons = ", ".join(f"{key}={actual} requires at least {required}"
                            for key, actual, required in capacity_shortfalls(config["limits"], capacity))
        guidance = ("Select a smaller complete workspace before submission."
                    if "workspace_entry_limit" in capacity["blocking_limits"] else
                    "Review provider-budget and explicitly select sufficient local capacity before submission.")
        _fail("provider_capacity_insufficient",
              f"{config['format']} cannot represent this task. {reasons}. {guidance}")
    prompt = _outbound_prompt(plan)
    if _prompt_out is not None:
        _prompt_out.append(prompt)
    return plan


def budget(store, provider, *, request):
    config = _configuration(store, provider)
    _check_native_roots(store, config)
    sanitization_mode = _resolve_sanitization_mode(request)
    session = SanitizationSession(task_scope=f"budget:{provider}")
    sizes = {}
    plan = _observe_request(config, request, mode=sanitization_mode, measurements=sizes,
                            session=session if sanitization_mode == "sanitize-and-continue" else None)
    prompt = _outbound_prompt(plan)
    limits = ProviderLimits.from_dict(config["limits"])
    chosen = plan.get("task_limits", {})
    native_timeout = config["adapter_configuration"].get("print_timeout_seconds")
    capacity = _capacity(store, config, plan)
    return {"provider": provider, "model_free": True, "controller_submissions": 0,
            "state": "blocked" if capacity["blocking_limits"] else "measured",
            "profile": config["format"], "configuration_digest": config["digest"],
            "profile_ceilings": _adapters().profile_ceilings(config["format"]),
            "limits_source": "configured-provider-profile.limits",
            "task_limits": {key: {"requested": chosen.get(key), "effective": value,
                                   "default": TASK_DEFAULTS[key],
                                   "source": "request.task_limits" if key in chosen else "default"}
                            for key, value in task_limits_for(plan).items()},
            "source": {**sizes, "read_paths": len(plan["read_context"]), "writable_paths": len(plan["writable_outputs"]),
                       "plan_bytes": len(canonical_bytes(plan))},
            "capacity": capacity,
            "native_print_timeout_seconds": native_timeout,
            "effective_timeout_ceiling_seconds": min(limits.attempt_seconds, native_timeout or limits.attempt_seconds),
            "plan_digest": plan["digest"], "intent_digest": plan["intent_digest"],
            "prompt_bytes": len(prompt), "limits": limits.to_dict(),
            **({"selection": {"digest": plan["selection"]["selection_digest"], "native_dispatch": "unsupported"}}
               if plan["format"] == configured_selection.PLAN_FORMAT else {}),
            "response_fit_guaranteed": False, "input_echo_contract": "unknown",
            "sanitization": session.report()}


def _event(store, record, root, state, **values):
    value = {**record, **values, "state": state, "revision": record["revision"] + 1, "at": now()}
    value.pop("digest", None)
    value["digest"] = digest(value)
    _write(root, f"events/{value['revision']:04d}.json", canonical_bytes(value))
    # The filesystem event precedes the SQLite pointer. A crash leaves an
    # observable orphan, which controls refuse instead of replaying its effect.
    with store.transaction() as db:
        previous = store.setting("provider-run:" + value["run_id"])
        if previous != (None if record["revision"] == 0 else record):
            _fail("provider_history_conflict", "The owner revision changed; preserve retained evidence.", uncertain=True)
        db.execute("INSERT INTO settings VALUES (?,?) ON CONFLICT(name) DO UPDATE SET document=excluded.document",
                   ("provider-run:" + value["run_id"], canonical_bytes(value).decode()))
    return value


def _require_available_claim(store, plan, *, task):
    key = "configured-provider-claim:" + plan["intent_digest"]
    mode = "selected" if plan["format"] == configured_selection.PLAN_FORMAT else "legacy"
    task_digest = digest({"task": task})
    mode_key = "configured-provider-mode-claim:" + cross_mode_intent(plan, task_digest)
    prior = store.setting(mode_key)
    if (store.setting(key) is not None
            or prior is not None and (type(prior) is not dict or prior.get("mode") != mode
                                     or prior.get("format") != "configured-provider-mode-claim/1")
            or mode == "legacy" and store.setting(
                "configured-provider-claim:" + _selected_intent(plan, task_digest)) is not None):
        _fail("provider_already_submitted", "This logical task has a consumed or uncertain claim; inspect it without redispatch.")
    return key, mode_key, mode, prior


def _check_retained_legacy_claims(store, plan, *, deadline_ms):
    """Match older claims from their checked plan without reading excluded Git inputs."""
    task_digests = {plan["selection"]["task_digest"], digest({"task": plan["task"]})}
    intents = {cross_mode_intent(plan, task_digest) for task_digest in task_digests}
    rows = store.db.execute(
        "SELECT document FROM settings WHERE name >= 'configured-provider-claim:' "
        "AND name < 'configured-provider-claim;'"
    )
    with closing(rows):
        for (document,) in rows:
            if time.time() * 1000 >= deadline_ms:
                _fail("provider_deadline_expired", "The reserved deadline expired while checking retained claims.")
            claim = loads(document)
            if claim["remote_usage"] != "unknown":
                continue
            record = store.setting("provider-run:" + claim["run_id"])
            if type(record) is not dict or record.get("run_id") != claim["run_id"] or record.get("digest") != digest(record):
                _fail("provider_history_conflict", "A retained native claim has no owner record.")
            if (record.get("provider"), record.get("backend")) != (plan["provider"], plan["backend"]):
                continue
            if (claim["plan_digest"], claim["intent_digest"]) != (record.get("request_digest"), record.get("intent_digest")):
                _fail("provider_history_conflict", "The retained native owner and claim disagree.")
            raw = read_regular(record["control_root"], "plan.json", max_bytes=MAX_DOCUMENT_BYTES,
                               private=True, expected_mode=0o400)
            historical = validate_plan(loads(raw))
            if canonical_bytes(historical) != raw or (historical["digest"], historical["intent_digest"]) != (
                claim["plan_digest"], claim["intent_digest"]
            ):
                _fail("provider_history_conflict", "The retained native plan and claim disagree.")
            observed = cross_mode_intent(historical, digest({"task": historical["task"]}))
            if observed in intents:
                _fail("provider_already_submitted", "This logical task already has a retained native claim.")
    if time.time() * 1000 >= deadline_ms:
        _fail("provider_deadline_expired", "The reserved deadline expired while checking retained claims.")


def _claim(store, record, plan, *, task):
    with store.transaction() as db:
        key, mode_key, mode, prior = _require_available_claim(store, plan, task=task)
        db.execute("INSERT INTO settings VALUES (?,?)", (key, canonical_bytes({
            "format": "configured-provider-claim/1", "run_id": record["run_id"],
            "plan_digest": plan["digest"], "intent_digest": plan["intent_digest"],
            "configuration_digest": record["configuration_digest"],
            "reserved_controller_submissions": 1,
            "remote_usage": "not_sent" if record.get("fixture_only") is True else "unknown",
            "automatic_retry_allowed": False}).decode()))
        if prior is None:
            db.execute("INSERT INTO settings VALUES (?,?)", (mode_key, canonical_bytes({
                "format": "configured-provider-mode-claim/1", "mode": mode,
                "intent_digest": plan["intent_digest"],
            }).decode()))


def _cancelled(store, record, control):
    marker = control / "cancel-request.json"
    if not marker.exists() and not marker.is_symlink():
        return False
    value = loads(read_regular(control, marker.name, max_bytes=1048576, private=True, expected_mode=0o400))
    slot = store.setting("provider-control:cancel:" + record["run_id"])
    intent = store.setting(slot.get("operation", "")) if type(slot) is dict else None
    if (type(intent) is not dict or intent.get("digest") != digest(intent)
            or slot.get("intent_digest") != intent["digest"]
            or value.get("digest") != digest(value) or value.get("format") != "configured-provider-cancel/1"
            or value.get("intent_digest") != intent["digest"] or value.get("binding") != intent.get("binding")
            or value.get("automatic_retry_allowed") is not False):
        _fail("provider_control_marker_conflict", "Cancellation evidence conflicts; stop the owned child and preserve evidence.", uncertain=True)
    binding = value["binding"]
    if (any(binding.get(k) != record.get(k) for k in ("run_id", "provider", "configuration_digest", "request_digest"))
            or type(binding.get("revision")) is not int or binding["revision"] > record["revision"]
            or binding.get("process_receipt") is not None and binding["process_receipt"] != record.get("process_receipt")):
        _fail("provider_control_marker_conflict", "Cancellation belongs to a different owned process.", uncertain=True)
    return True


def _process(config, prepared, invocation, *, output_chunk, cancelled, spawned):
    """Existing POSIX owner, never saved-PID recovery or a second Codex driver."""
    limits = prepared["remaining_budget"]
    remaining_seconds = (prepared["absolute_deadline"] - time.time()*1000) / 1000
    if remaining_seconds <= 0:
        _fail("provider_deadline_expired", "The bound local deadline expired before target launch.")
    timeout = min(limits["attempt_seconds"], remaining_seconds)
    env = minimal_environment(runtime_parent=True)
    env.update(invocation["env_overrides"])
    stream_options = {"_retain_output": False} if config.get("format") in {"configured-provider-profile/4", "configured-provider-profile/5"} else {}
    if sys.platform == "darwin":
        from .experimental_process import FOREGROUND_EXPERIMENT, run_foreground_experiment
        result = run_foreground_experiment(invocation["argv"], mode=FOREGROUND_EXPERIMENT,
            cwd=prepared["workspace"], stdin=invocation["stdin"], env=env,
            timeout_seconds=timeout, max_output_bytes=limits["max_output_bytes"],
            cancel_requested=cancelled, on_spawn=spawned, _on_output_chunk=output_chunk, **stream_options)
        summary = result.to_dict()
    else:
        failure_code, failures, effect = None, (), "uncertain"
        try:
            result = run_bounded(invocation["argv"], cwd=prepared["workspace"], stdin=invocation["stdin"], env=env,
                timeout_seconds=timeout, max_output_bytes=limits["max_output_bytes"],
                cancel_requested=cancelled, on_spawn=spawned, _on_output_chunk=output_chunk, **stream_options)
        except ProcessBoundaryError as exc:
            if exc.process_result is None:
                raise
            result = exc.process_result
            failure_code, failures, effect = exc.code, exc.boundary_failures, exc.effect_outcome
        summary = result.to_dict()
        summary.update(root_exit_code=result.exit_code, root_exit_observed=result.exit_code is not None,
                       descendant_cessation="unknown", production_dispatch_allowed=False, acceptance_allowed=False,
                       failure_code=failure_code, boundary_failures=failures, effect_outcome=effect)
    summary.pop("stdout", None)
    summary.pop("stderr", None)
    summary["observed_output_bytes"] = result.output_bytes
    # dataclasses.asdict preserves tuple-valued experimental diagnostics;
    # persisted strict JSON requires arrays, including the failure path.
    return loads(json.dumps(summary))


def _execute_codex(config, prepared, *, workspace, output_dir, owner, mode, thread_id):
    """Versioned CodexCLI.run handoff; legacy production admission is untouched."""
    if (config.get("provider") != "codex" or prepared.get("provider") != "codex"
            or mode != "start" or thread_id is not None or not callable(owner)
            or str(workspace) != prepared.get("workspace") or str(output_dir) != prepared.get("control_root")
            or prepared.get("configuration_digest") != config.get("digest")):
        _fail("runtime_owner_invalid", "Codex requires the current configured owner and one fresh bound turn.")
    return owner()


def run(store, provider, *, request, output=None, _run_id=None, _admit=None, _deadline_ms=None,
        _sanitization_backend=None, _sanitization_session=None, _sanitization_mode=None, _restriction_hook=None,
        _route_configuration_digest=None):
    """Internal reserved runs supply a UUID, an idempotent gate and a UTC epoch-ms deadline together."""
    refuse_unintegrated_provider()
    refuse_opaque_outbound()
    if any(value is not None for value in (_run_id, _admit, _deadline_ms)):
        try:
            valid = str(uuid.UUID(_run_id, version=4)) == _run_id
        except (ValueError, TypeError, AttributeError):
            valid = False
        if (not valid or not callable(_admit) or type(_deadline_ms) is not int
                or _deadline_ms <= 0 or store.setting("provider-run:" + _run_id) is not None):
            _fail("campaign_run_binding_invalid", "A campaign requires its unused reserved native run identity.")
        if _deadline_ms <= time.time() * 1000:
            _fail("provider_deadline_expired", "The reserved deadline expired; no provider submission was claimed.")
    if sys.platform not in {"darwin", "linux"}:
        _fail("provider_platform_unsupported", "The configured process owner currently supports macOS and Linux.")
    sanitization_mode = _resolve_sanitization_mode(request, _sanitization_mode)
    config = _configuration(store, provider)
    if _route_configuration_digest is not None and config["digest"] != _route_configuration_digest:
        _fail("provider_configuration_changed", "The selected model configuration changed before launch.")
    native_binding = _check_native_roots(store, config)
    run_id, attempt = _run_id or identifier(), identifier()
    if sanitization_mode == "sanitize-and-continue":
        sanitization_session = _sanitization_session or SanitizationSession(
            task_scope=f"provider-run:{provider}:{run_id}",
            backend=_sanitization_backend,
            restriction_hook=_restriction_hook,
        )
    else:
        # In reject mode do not invoke any caller-supplied sanitizer backend.
        sanitization_session = SanitizationSession(task_scope=f"provider-run:{provider}:{run_id}")
    rendered = []
    plan = prepare(
        store,
        provider,
        request=request,
        _prompt_out=rendered,
        _output=output,
        _sanitization_session=sanitization_session if sanitization_mode == "sanitize-and-continue" else None,
        _sanitization_mode=sanitization_mode,
        _route_configuration_digest=config["digest"],
    )
    if _admit is not None:
        _admit(config, plan)
    # Dispatch the exact bytes measured during this fresh preparation.
    prompt, = rendered
    if plan["format"] == configured_selection.PLAN_FORMAT:
        _fail("provider_selection_transport_unsupported", "Selected native dispatch requires proven tool visibility.")
    limits = ProviderLimits.from_dict(config["limits"])
    _check_executables(config)
    # Budget or artifact-format changes do not create fresh dispatch authority.
    _require_available_claim(store, plan, task=request["task"])
    if output is None:
        parent = store.root / "provider-output"
        parent.mkdir(mode=0o700, exist_ok=True)
        output = str(parent / run_id)
    root = _destination(output)
    control, workspace = root / "control", root / "workspace"
    prepared = {"provider": provider, "backend": plan["backend"], "run_id": run_id, "attempt_id": attempt,
        "operation_key": run_id, "request_digest": plan["digest"], "bundle_digest": plan["digest"],
        "configuration_digest": config["digest"], "read_context": plan["read_context"],
        "writable_outputs": plan["writable_outputs"], "workspace": str(workspace), "control_root": str(control),
        "prompt_file": str(control / "prompt.txt"), "result_file": str(control / "result.json"),
        "absolute_deadline": int(time.time()*1000) + limits.attempt_seconds*1000,
        "remaining_budget": limits.to_dict(), "context_policy": plan["context_policy"],
        "requested_model": plan["model"], "requested_effort": plan["reasoning_effort"],
        "artifact_format": plan["artifact_format"]}
    if _deadline_ms is not None:
        prepared["absolute_deadline"] = min(prepared["absolute_deadline"], _deadline_ms)
    if native_binding is not None:
        prepared["native_root_binding"] = native_binding
    if config["format"] == "configured-provider-profile/5":
        prepared["route_digest"] = digest(config["route"])
    # Adapter projection and unsupported feature checks precede any claim.
    invocation = _adapters().adapter_invocation(_passive(config), prepared, prompt)
    decoder = _adapters().decoder(_passive(config), prepared, limits)
    root.mkdir(mode=0o700)
    control.mkdir(mode=0o700)
    workspace.mkdir(mode=0o700)
    _write(control, "prompt.txt", prompt)
    _write(control, "plan.json", canonical_bytes(plan))
    if provider == "codex":
        _write(control, "proposal-schema.json", canonical_bytes(_adapters().proposal_schema(_passive(config), prepared)))
    record = {"format": "configured-provider-run/1", "provider": provider, "backend": plan["backend"],
        "run_id": run_id, "revision": 0, "request_digest": plan["digest"], "intent_digest": plan["intent_digest"],
        "configuration_digest": config["digest"], "output": str(root), "control_root": str(control),
        "controller_submissions": 0, "remote_usage": "not_sent", "native_internal_retries": "unknown",
        "descendant_cessation": "unknown", "automatic_retry_allowed": False, "patch_applied": False,
        "acceptance_allowed": False, "production_dispatch_allowed": False, "experimental": True,
        "limits": limits.to_dict(), "sanitization": sanitization_session.report()}
    if native_binding is not None:
        record["native_root_binding"] = native_binding
    if config["format"] == "configured-provider-profile/5":
        record["requested_route"] = config["route"]
    elif _run_id is not None and provider == "claude-code" and plan["backend"] == "anthropic":
        record["requested_route"] = config["adapter_configuration"]["backend_config"]
    record = _event(store, record, root, "preflight")
    capture = PrivateCapture(control / "capture", max_output_bytes=limits.max_output_bytes,
                             max_records=min(8192, max(2, limits.max_protocol_records)),
                             schema_version="2.0" if config["format"] in {"configured-provider-profile/4", "configured-provider-profile/5"} else "1.0")
    claimed = False
    process = None
    closure = None
    decoder_error = None
    workspace_receipt = None
    workspace_bytes = None
    workspace_observation = {}
    try:
        verify_task(plan, repository=request["repository"],
                    sanitization_mode=sanitization_mode)
        _check_executables(config)
        _check_native_roots(store, config, native_binding)
        if provider == "codex":
            from .local_provider_workspace import prepare_owned_workspace, verify_owned_workspace
            # plan is already sanitized once when sanitization_mode == "sanitize-and-continue".
            workspace_receipt = prepare_owned_workspace(plan, workspace=workspace, control_root=control,
                remaining_seconds=(prepared["absolute_deadline"] - time.time()*1000)/1000)
            workspace_bytes = canonical_bytes(workspace_receipt)
            _write(control, "workspace.json", workspace_bytes)
            verify_owned_workspace(plan, workspace=workspace, receipt=workspace_receipt,
                remaining_seconds=(prepared["absolute_deadline"] - time.time()*1000)/1000)
            # Bind the selected-file Git snapshot separately from the source base.
            # No native trust exemption or source repository setting is changed.
            workspace_observation["workspace_snapshot"] = {"format": workspace_receipt["format"],
                "digest": workspace_receipt["digest"], "head": workspace_receipt["head"],
                "tree": workspace_receipt["tree"], "source_base_commit": plan["base_commit"]}
            verify_task(plan, repository=request["repository"],
                        sanitization_mode=sanitization_mode)
        if time.time()*1000 >= prepared["absolute_deadline"]:
            _fail("provider_deadline_expired", "The local deadline expired during preparation; no provider submission was claimed.")
        if _admit is not None:
            _admit(config, plan)
        _claim(store, record, plan, task=request["task"])
        claimed = True
        record = _event(store, record, root, "starting", controller_submissions=1, remote_usage="unknown",
                        sanitization=sanitization_session.report(), **workspace_observation)

        def spawned(receipt):
            nonlocal record
            _check_executables(config)
            _check_native_roots(store, config, native_binding)
            verify_task(plan, repository=request["repository"],
                        sanitization_mode=sanitization_mode)
            read_regular(control, "prompt.txt", max_bytes=len(prompt), expected_sha256=hashlib.sha256(prompt).hexdigest(),
                         private=True, expected_mode=0o400)
            if workspace_receipt is not None:
                verify_owned_workspace(plan, workspace=workspace, receipt=workspace_receipt,
                    remaining_seconds=(prepared["absolute_deadline"] - time.time()*1000)/1000)
                read_regular(control, "workspace.json", max_bytes=len(workspace_bytes),
                    expected_sha256=hashlib.sha256(workspace_bytes).hexdigest(), private=True, expected_mode=0o400)
            if time.time()*1000 >= prepared["absolute_deadline"]:
                _fail("provider_deadline_expired", "The local deadline expired before target gate release.")
            record = _event(store, record, root, "running", process_receipt=receipt.to_dict())
            if _cancelled(store, record, control):
                _fail("cancel_pending", "Cancellation was requested before target gate release.")
            if _admit is not None:
                _admit(config, plan)
            if time.time()*1000 >= prepared["absolute_deadline"]:
                _fail("provider_deadline_expired", "The local deadline expired before target gate release.")

        def chunk(stream, data):
            nonlocal decoder_error
            capture.write(stream, data)
            if not capture.limited and decoder_error is None:
                try:
                    decoder.feed(stream, data)
                except CodeSenseiError as exc:
                    # Parser rejection stops inference, not durable pipe drain.
                    decoder_error = exc.code

        owner = lambda: _process(config, prepared, invocation, output_chunk=chunk,
            cancelled=lambda: bool(decoder_error or capture.limited or _cancelled(store, record, control)), spawned=spawned)
        if provider == "codex":
            from .executors.codex_cli import CodexCLI
            process = CodexCLI(config).run(prepared, workspace=workspace, output_dir=control,
                                          _configured_owner=owner)
        else:
            process = owner()
        # Codex's schema-bound result file is part of the same aggregate cap.
        result_bytes = 0
        if provider == "codex" and (control / "result.json").exists():
            remaining = max(0, limits.max_output_bytes - process["observed_output_bytes"])
            result_limit = min(remaining, limits.max_record_bytes, _adapters().MAX_CODEX_RESULT_BYTES)
            raw = read_regular(control, "result.json", max_bytes=result_limit, private=True)
            result_bytes = len(raw)
            chunk("result", raw)
        closure = capture.finalize()
        observed_pipes = sum(closure["streams"][s]["observed_bytes"] for s in ("stdout", "stderr"))
        process["process_stream_complete"] = observed_pipes == process["observed_output_bytes"]
        process["observed_pipe_bytes"] = process["observed_output_bytes"]
        process["observed_result_bytes"] = result_bytes
        process["observed_output_bytes"] += result_bytes
        process["retained_output_bytes"] = sum(closure["streams"][s]["retained_bytes"] for s in ("stdout", "stderr", "result"))
        _write(root, "process.json", canonical_bytes(process))
        observation = decoder.finish(process["root_exit_code"])
        response = observation["structured_result"]
        if config["format"] in {"configured-provider-profile/4", "configured-provider-profile/5"} and response is not None:
            # Authority/event documents keep their original one-MiB ceiling.
            # A boundary-sized response lives as its own immutable object.
            screen_sensitive(response)
            response_bytes = canonical_bytes(response)
            if len(response_bytes) > limits.max_proposal_bytes:
                _fail("provider_proposal_too_large", "The canonical proposal exceeds its finite limit.", uncertain=True)
            _write(root, "response.json", response_bytes)
            observation = {**observation, "structured_result": None, "structured_result_reference": {
                "format": "configured-provider-response-reference/1", "path": "response.json",
                "sha256": hashlib.sha256(response_bytes).hexdigest(), "bytes": len(response_bytes),
                "plan_digest": plan["digest"], "artifact_format": plan["artifact_format"]}}
        capture_failure = capture.limited or process.get("output_limited")
        if (process["root_exit_code"] != 0 or process.get("timed_out") or process.get("cancelled")
                or capture_failure or process.get("failure_code") or observation["terminal_status"] != "completed"
                or observation["protocol_errors"] or not process["process_stream_complete"]):
            return _event(store, record, root, "failed", process=process, observation=observation,
                          error="provider_local_or_protocol_failure", capture=closure)
        screen_sensitive(response)
        artifact = validate_response(plan, response, max_proposal_bytes=limits.max_proposal_bytes,
            max_patch_bytes=_adapters().patch_limit(config["format"]))
        _write(root, "proposed.patch", artifact.patch_bytes)
        _write(root, "proposal.json", artifact.manifest_json)
        return _event(store, record, root, "proposal_ready", process=process, observation=observation,
            capture=closure, proposal_path=str(root / "proposed.patch"), proposal=artifact.to_dict())
    except (CodeSenseiError, ProcessBoundaryError, OSError) as exc:
        # Preserve a cleaned-up owner's result even when a sink/decoder failed.
        if isinstance(exc, ProcessBoundaryError) and exc.process_result is not None:
            process = exc.process_result.to_dict()
            process.pop("stdout", None)
            process.pop("stderr", None)
            process.update(root_exit_code=exc.process_result.exit_code,
                root_exit_observed=exc.process_result.exit_code is not None, descendant_cessation="unknown")
            if not (root / "process.json").exists():
                _write(root, "process.json", canonical_bytes(process))
        if process is not None and not (root / "process.json").exists():
            # A result-file/capture failure occurs after owned cleanup. Keep
            # that authentic process observation even though no proposal exists.
            _write(root, "process.json", canonical_bytes(process))
        if closure is None:
            try:
                closure = capture.finalize()
            except (CodeSenseiError, OSError):
                # A poisoned sink remains partial evidence, never byte closure.
                closure = None
        code = getattr(exc, "code", "provider_local_io")
        try:
            sanitization_report = sanitization_session.report()
        except CodeSenseiError:
            sanitization_report = {
                "schema": "sensei.local-sanitization/1.0",
                "mode": "local-offline",
                "status": "unavailable",
                "continue_allowed": False,
                "review_hold_introduced": True,
            }
        record = _event(store, record, root, "failed" if claimed else "blocked", error=code,
                        remote_usage="unknown" if claimed else "not_sent", process=process, capture=closure,
                        sanitization=sanitization_report)
        if code in {"sanitization_unavailable", "sanitization_restricted"} and not claimed:
            raise CodeSenseiError(code, exc.message, exit_code=3, effect_outcome="not_sent") from exc
        _fail(code, "The provider attempt stopped; inspect retained evidence without redispatch.", uncertain=claimed)
    except KeyboardInterrupt:
        _event(store, record, root, "interrupted", remote_usage="unknown" if claimed else "not_sent")
        raise
    finally:
        capture.close()


def inspect(store, run_id):
    record = store.setting("provider-run:" + run_id) if type(run_id) is str else None
    if type(record) is not dict or record.get("format") != "configured-provider-run/1":
        return None
    from .local_provider_controls import inspect_run
    observation = inspect_run(store, run_id)
    return {**record, "runtime_observation": observation}


def _reserved_id(value):
    try:
        return type(value) is str and str(uuid.UUID(value, version=4)) == value
    except ValueError:
        return False


def _operation_identity(provider, request, output, key):
    key_check(key)
    name = "configured-provider-operation:" + key
    payload = digest({"provider": provider, "request": request,
                      "output": str(Path(output).absolute()) if output is not None else None})
    return name, payload


def _check_approval(expected, plan_digest, configuration_digest, *, reserved):
    """Optional precondition, never a source of dispatch or retry authority."""
    from .local_provider_controls import _sha
    if expected[0] is None and expected[1] is None:
        return
    if not all(_sha(value) for value in expected) or expected != (plan_digest, configuration_digest):
        _fail("provider_approval_mismatch", "Use the approved task and configuration digests together.",
              uncertain=reserved)


def _check_handoff(handoff, expected, reservation):
    """A bound key always needs the caller's independently approved subject.

    Missing pins refuse this lookup only. No change to the native operation
    or its recovery with the original three digests is permitted here.
    """
    from .local_provider_controls import _sha
    if handoff is None and (reservation is None or "handoff_digest" not in reservation):
        return
    if (not _sha(handoff) or not all(_sha(item) for item in expected)
            or reservation is not None and reservation.get("handoff_digest") != handoff):
        _fail("provider_handoff_mismatch", "Use the original handoff and both approval digests.",
              uncertain=reservation is not None)


def _check_autofix(subject, expected, reservation):
    """A direct subject cannot adopt a legacy key or masquerade as a Manager."""
    from .local_provider_controls import _sha
    if subject is None and "autofix_digest" not in reservation:
        return
    if (not _sha(subject) or not all(_sha(pin) for pin in expected)
            or reservation.get("autofix_digest") != subject):
        _fail("provider_autofix_mismatch", "Use the original direct request and both approvals.", uncertain=True)


def _reserved_result(store, reservation, key, payload, provider, *, retain, expected, handoff_digest,
                     autofix_digest=None):
    from .local_provider_controls import _sha
    fields = {"operation_key", "payload_digest", "run_id", "configuration_digest",
              "plan_digest", "deadline_ms", "digest"}
    if (type(reservation) is not dict or set(reservation) not in (
            fields, fields | {"handoff_digest"}, fields | {"autofix_digest"})
            or "handoff_digest" in reservation and not _sha(reservation["handoff_digest"])
            or reservation["operation_key"] != key or reservation["digest"] != digest(reservation)
            or type(reservation["deadline_ms"]) is not int or reservation["deadline_ms"] <= 0
            or not all(_sha(reservation[k]) for k in ("payload_digest", "plan_digest", "configuration_digest"))
            or not _reserved_id(reservation["run_id"])):
        _fail("provider_history_conflict", "The reserved operation record changed.", uncertain=True)
    if reservation["payload_digest"] != payload:
        _fail("operation_key_conflict", "This operation key already belongs to different inputs.")
    _check_handoff(handoff_digest, expected, reservation)
    _check_autofix(autofix_digest, expected, reservation)
    _check_approval(expected, reservation["plan_digest"], reservation["configuration_digest"], reserved=True)
    result = inspect(store, reservation["run_id"])
    if result is not None:
        if (result.get("provider") != provider or result["configuration_digest"] != reservation["configuration_digest"]
                or result.get("request_digest") != reservation["plan_digest"]):
            _fail("provider_history_conflict", "The reserved run and native event disagree.", uncertain=True)
        if result["state"] in {"proposal_ready", "fixture_proposal_ready", "failed", "blocked"}:
            result.pop("runtime_observation")
            if result.get("fixture_only") is True and any(item is None for item in expected):
                _fail("provider_approval_mismatch", "Use both original digests to read the selected fixture.")
            if result["state"] == "fixture_proposal_ready":
                configured_selection.verify_fixture_result(store, result)
            if result["state"] == "proposal_ready":
                from .provider_evidence import retained_proposal, validated_proposal
                read = retained_proposal if retain else validated_proposal
                if read(store, reservation["run_id"])[0] != result:
                    _fail("provider_history_conflict", "The observed proposal changed.", uncertain=True)
            return result
    return {"state": "blocked", "run_id": reservation["run_id"], "automatic_retry_allowed": False,
            "native_state": result["state"] if result else "unknown",
            "blockers": [{"code": "provider_operation_unresolved", "effect_outcome": "uncertain"}]}


def read_operation(store, provider, *, request, output, key,
                   expected_plan_digest=None, expected_configuration_digest=None, handoff_digest=None,
                   include_reservation=False, _autofix_digest=None):
    """Read the original native operation with its exact subject, if any."""
    if type(include_reservation) is not bool:
        _fail("invalid_request", "Select a boolean reservation preference.")
    if type(provider) is not str or provider not in PROVIDERS:
        _fail("provider_unavailable", "Select an implemented configured provider.")
    name, payload = _operation_identity(provider, request, output, key)
    try:
        previous = store.setting(name)
        if previous is None:
            _fail("provider_operation_unobserved", "No matching reservation. Confirm the original State and key.",
                  uncertain=True)
        result = _reserved_result(store, previous, key, payload, provider, retain=False,
                                  expected=(expected_plan_digest, expected_configuration_digest),
                                  handoff_digest=handoff_digest, autofix_digest=_autofix_digest)
        if not include_reservation:
            return result
        # Export the same checked record, never a reconstruction from caller flags.
        if "handoff_digest" not in previous and _autofix_digest is None:
            _fail("provider_handoff_mismatch", "This reservation has no Manager handoff.", uncertain=True)
        if result.get("run_id") != previous["run_id"]:
            _fail("provider_history_conflict", "The reserved operation and run disagree.", uncertain=True)
        return result, previous
    except CodeSenseiError as exc:
        if exc.code == "operation_key_conflict" or exc.effect_outcome == "uncertain":
            raise
        # Preserve the safe diagnostic. A read failure says nothing about
        # whether the original submission reached the configured owner.
        raise CodeSenseiError(exc.code, exc.message, exit_code=5, effect_outcome="uncertain") from exc
    except (OSError, sqlite3.Error, ValueError, TypeError, KeyError, AttributeError) as exc:
        raise CodeSenseiError("provider_operation_unresolved", "Preserve the original operation and evidence.",
                              exit_code=5, effect_outcome="uncertain") from exc


def run_once(store, provider, *, request, output, key,
             expected_plan_digest=None, expected_configuration_digest=None, handoff_digest=None, _autofix=None,
             _sanitization_session=None, _sanitization_backend=None, _sanitization_mode=None, _restriction_hook=None,
             _route_configuration_digest=None):
    """Reserve an ordinary implementation handle before the first external effect."""
    expected = (expected_plan_digest, expected_configuration_digest)
    subject = None if _autofix is None else _autofix.request_sha256
    name, payload = _operation_identity(provider, request, output, key)
    previous = store.setting(name)
    if previous is not None:
        return _reserved_result(store, previous, key, payload, provider, retain=_autofix is None,
                                expected=expected, handoff_digest=handoff_digest, autofix_digest=subject)
    refuse_unintegrated_provider()
    refuse_opaque_outbound()
    sanitization_mode = _resolve_sanitization_mode(request, _sanitization_mode)
    config = _configuration(store, provider)
    if _route_configuration_digest is not None and config["digest"] != _route_configuration_digest:
        _fail("provider_configuration_changed", "The selected model configuration changed before reservation.")
    sanitization_session = _sanitization_session
    if sanitization_session is None and sanitization_mode == "sanitize-and-continue":
        sanitization_session = SanitizationSession(
            task_scope=f"operation:{key}",
            backend=_sanitization_backend,
            restriction_hook=_restriction_hook,
        )
    rendered = [] if type(request) is dict and "context_selection" in request else None
    plan = prepare(
        store,
        provider,
        request=request,
        _output=output,
        _sanitization_session=sanitization_session if sanitization_mode == "sanitize-and-continue" else None,
        _sanitization_mode=sanitization_mode,
        _route_configuration_digest=_route_configuration_digest,
        _prompt_out=rendered,
    )
    exchange = None
    fixture_deadline = None
    if plan["format"] == configured_selection.PLAN_FORMAT:
        exchange = configured_selection.require_fixture(config, plan, independent=_autofix is None and handoff_digest is None)
        if any(item is None for item in expected):
            _fail("provider_approval_mismatch", "A selected fixture requires both prepared and configured digests.")
        _check_approval(expected, plan["digest"], config["digest"], reserved=False)
        _require_available_claim(store, plan, task=request["task"])
        fixture_deadline = int(time.time() * 1000) + 1000 * config["limits"]["attempt_seconds"]
        _check_retained_legacy_claims(store, plan, deadline_ms=fixture_deadline)

    with store.transaction() as db:
        previous = store.setting(name)
        if previous is None:
            _check_handoff(handoff_digest, expected, None)
            _check_approval(expected, plan["digest"], config["digest"], reserved=False)
            _require_available_claim(store, plan, task=request["task"])
            reservation = {"operation_key": key, "payload_digest": payload, "run_id": identifier(),
                           "configuration_digest": config["digest"], "plan_digest": plan["digest"],
                           "deadline_ms": fixture_deadline or int(time.time() * 1000) + 1000 * config["limits"]["attempt_seconds"]}
            if handoff_digest is not None:
                reservation["handoff_digest"] = handoff_digest
            if _autofix is not None:
                if handoff_digest is not None or output is not None:
                    _fail("provider_autofix_mismatch", "A direct proposal requires private managed output.")
                reservation["autofix_digest"] = subject
                _check_autofix(subject, expected, reservation)
            reservation["digest"] = digest(reservation)
            if _autofix is not None:
                _autofix.reserve(store, db, reservation, plan)
            db.execute("INSERT INTO settings VALUES (?,?)", (name, canonical_bytes(reservation).decode()))
    if previous is not None:
        return _reserved_result(store, previous, key, payload, provider, retain=_autofix is None,
                                expected=expected, handoff_digest=handoff_digest, autofix_digest=subject)

    def admit(current, current_plan):
        if (current["digest"] != config["digest"] or _configuration(store, provider)["digest"] != config["digest"]
                or current_plan["digest"] != plan["digest"]):
            _fail("provider_operation_mismatch", "The configured route or frozen task changed before launch.")
        if _autofix is not None:
            _autofix.admit(store, reservation, current_plan)

    if exchange is not None:
        prompt, = rendered
        return configured_selection.run_fixture(
            store, config, plan, prompt, request=request, output=output, run_id=reservation["run_id"],
            deadline_ms=reservation["deadline_ms"], admit=admit, mode=sanitization_mode, exchange=exchange,
        )
    return run(store, provider, request=request, output=output, _run_id=reservation["run_id"],
               _deadline_ms=reservation["deadline_ms"], _admit=admit,
               _sanitization_backend=_sanitization_backend,
               _sanitization_session=sanitization_session,
               _sanitization_mode=sanitization_mode,
               _restriction_hook=_restriction_hook,
               _route_configuration_digest=_route_configuration_digest)

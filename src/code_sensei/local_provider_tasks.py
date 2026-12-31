"""Observed, scope-bound task plans, without dispatch or application authority.

Read-only context never implicitly grants edit permission. Plan integrity is not
an authorization token. The owner supplies the registered repository again when
rechecking a plan; no untrusted document chooses a filesystem root.
"""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import re

from .outbound_privacy import refuse_opaque_outbound
from .artifact_io import read_regular, require_absent
from .configured_selection import PLAN_FORMAT, check_projected_prompt, observe_selection, prompt_request, validate_selection_binding
from .errors import CodeSenseiError
from .local_sanitizer import LocalSanitizer, current_sanitizer
from .paths import contained_path
from .sanitization import SANITIZATION_MODES, SanitizationSession
from .supervised_pilot import _path
from .validation import MAX_DOCUMENT_BYTES, canonical_bytes, digest, screen_sensitive

FORMAT = "configured-provider-task-plan/1"
FORMAT_V2 = "configured-provider-task-plan/2"
ARTIFACT_FORMATS = frozenset({"file-replacements/1", "unified-diff/1"})
MAX_FILE_BYTES = 262144
MAX_SNAPSHOT_BYTES = 524288
MAX_WRITABLE_PATHS = 32  # Native response schema binding, independent of reference selection.
TASK_DEFAULTS = {"max_read_paths": 32, "max_file_bytes": MAX_FILE_BYTES,
                 "max_snapshot_bytes": MAX_SNAPSHOT_BYTES, "min_proposal_bytes": 0}
_TASK_CEILINGS = {**dict.fromkeys(TASK_DEFAULTS, MAX_DOCUMENT_BYTES),
                  "max_read_paths": 4096}  # Strict JSON list/map cardinality.
_FIELDS = {"format", "repository_identity", "base_commit", "base_tree", "task", "provider",
           "backend", "model", "reasoning_effort", "context_policy", "artifact_format",
           "read_context", "writable_outputs", "snapshot_provenance",
           "manual_application_required", "automatic_retry_allowed", "intent_digest", "digest"}


def _fail(code, message):
    raise CodeSenseiError(code, message, exit_code=3, effect_outcome="not_sent")


def codex_git_entry_floor(blob_count, *, object_directories=1, tree_count=1):
    """Minimum inventory for the fresh, unpacked Git snapshot made by workspace setup."""
    fixed = (".git", ".git/HEAD", ".git/config", ".git/index", ".git/refs",
             ".git/refs/heads", ".git/refs/heads/code-sensei-snapshot", ".git/refs/tags",
             ".git/objects", ".git/objects/info", ".git/objects/pack")
    # The commit and root tree always exist, even for a new output alone.
    return len(fixed) + object_directories + 1 + tree_count + blob_count


def _text(value, name, maximum=256):
    try:
        size = len(value.encode("utf-8")) if type(value) is str else maximum + 1
    except UnicodeError:
        size = maximum + 1
    if (type(value) is not str or not value.strip() or size > maximum
            or any(ord(c) < 32 and c not in "\n\t" or ord(c) == 127 for c in value)):
        _fail("provider_task_invalid", f"{name} must be explicit bounded text.")


def task_limits_for(plan):
    """Local planning choices cannot expand the configured native output envelope."""
    if "task_limits" not in plan:
        return TASK_DEFAULTS.copy()
    requested = plan["task_limits"]
    if (type(requested) is not dict or not requested or not requested.keys() <= TASK_DEFAULTS.keys()
            or any(type(value) is not int or not 1 <= value <= _TASK_CEILINGS[key]
                   for key, value in requested.items())):
        _fail("provider_task_limits_invalid",
              "Select positive task_limits for max_read_paths (up to 4096), max_file_bytes, "
              "max_snapshot_bytes or min_proposal_bytes (up to 1048576 bytes).")
    return TASK_DEFAULTS | requested


def _paths(values, maximum, field):
    if type(values) not in (list, tuple) or len(values) > maximum:
        count = len(values) if type(values) in (list, tuple) else "invalid"
        _fail("provider_task_scope_invalid", f"Selected {count} paths for {field}={maximum}. "
              "Select a complete supported scope before submission.")
    for value in values:
        try:
            _path(value)
        except UnicodeError:
            _fail("provider_task_scope_invalid", "Scope paths must be bounded supported Unicode text.")
    return sorted(values)


def _scope(read_paths, writable_paths, limits):
    reads = _paths(read_paths, limits["max_read_paths"], "task_limits.max_read_paths")
    writes = _paths(writable_paths, MAX_WRITABLE_PATHS, "native.max_writable_paths")
    if not writes:
        _fail("provider_task_outputs_missing", "Declare writable output paths, including new files, before dispatch.")
    folded = [p.casefold() for p in reads + writes]
    if len(set(folded)) != len(folded) or any(a.startswith(b + "/") for a in folded for b in folded if a != b):
        _fail("provider_task_scope_alias", "A path has one role; duplicate, case and ancestor aliases are forbidden.")
    return reads, writes


def _repository(repository):
    """Read metadata without the legacy workspace's whole-tree qualification.

    Unselected files, assets and submodules are not task inputs. Commands use
    the existing no-hook/no-fsmonitor/no-prompt Git boundary; quiet checks never
    invoke external diff or text conversion. No registration/ownership is made.
    """
    from .workspace import _git, _no_symlinks, git
    root = _no_symlinks(Path(repository))
    if not root.is_dir() or git(root, "rev-parse", "--is-bare-repository") != "false":
        _fail("provider_task_repository_invalid", "Select a non-bare worktree root.")
    if root.resolve() != Path(git(root, "rev-parse", "--show-toplevel")).resolve():
        _fail("provider_task_repository_invalid", "Select the exact worktree root.")
    if git(root, "rev-parse", "--show-object-format") != "sha1":
        _fail("provider_task_repository_invalid", "This task-plan version supports SHA-1 repositories.")
    common = _no_symlinks(Path(git(root, "rev-parse", "--path-format=absolute", "--git-common-dir")))
    head = git(root, "rev-parse", "--verify", "HEAD^{commit}")
    # Use `git diff --quiet` instead of plumbing `diff-index` so stat-dirty entries
    # (for example permission chmods that only change ctime) are re-checked against
    # tracked blob content/mode without mutating `.git/index`.
    result = _git(root, "diff", "--quiet", "--no-ext-diff", "--no-textconv",
                  "--ignore-submodules=all", head, "--", check=False)
    if result.returncode != 0:
        _fail("provider_task_repository_dirty", "Tracked changes must be reconciled before planning; no reset is performed.")
    identity = digest({"common_dir": str(common), "device": common.stat().st_dev, "inode": common.stat().st_ino})
    return {"path": str(root.resolve()), "head": head, "identity": identity}


def _check_size(size, limit, field):
    if not 0 <= size <= limit:
        _fail("provider_task_snapshot_limit",
              f"Selected source requires {size} bytes, exceeding task_limits.{field}={limit}. "
              "The complete plan and prompt must each fit one MiB.")


def _path_batches(paths):
    """Bound each literal Git argument list without limiting the selected scope."""
    batch, size = [], 0
    for path in paths:
        width = len(os.fsencode(":(literal)" + path)) + 1
        if batch and size + width > 32 * 1024:
            yield batch
            batch, size = [], 0
        batch.append(path)
        size += width
    if batch:
        yield batch


def _tree_entries(root, commit, paths):
    from .workspace import git

    entries = {}
    for batch in _path_batches(paths):
        names = {os.fsencode(path): path for path in batch}
        raw = git(root, "ls-tree", "-l", "-z", commit, "--",
                  *(":(literal)" + path for path in batch), binary=True)
        records = raw.split(b"\0")
        if records.pop():
            _fail("provider_task_snapshot_invalid", "Incomplete Git metadata for selected paths.")
        for record in records:
            header, _, name = record.partition(b"\t")
            path = names.pop(name, None)
            fields = header.split()
            if path is None or len(fields) != 4:
                _fail("provider_task_snapshot_invalid", "A selected path must name one Git blob.")
            mode, kind, oid, size = fields
            if (kind != b"blob" or mode not in {b"100644", b"100755"}
                    or not re.fullmatch(rb"[a-f0-9]{40}", oid) or not size.isdigit()):
                _fail("provider_task_snapshot_invalid", "Only regular tracked text blobs are supported.")
            entries[path] = (mode.decode("ascii"), oid.decode("ascii"), int(size))
    return entries


def _snapshots(root, commit, reads, writes, limits):
    """Size every selected file before fetching one bounded stream of blobs."""
    from .workspace import _git

    paths = {name: contained_path(root, name) for name in reads + writes}
    entries = _tree_entries(root, commit, paths)
    used = 0
    for name, path in paths.items():
        if name not in entries:
            if name not in writes or path.exists() or path.is_symlink():
                _fail("provider_task_snapshot_missing", "Read inputs must be tracked; new outputs must actually be absent.")
            require_absent(root, name)
            continue
        size = entries[name][2]
        _check_size(size, limits["max_file_bytes"], "max_file_bytes")
        used += size
        _check_size(used, limits["max_snapshot_bytes"], "max_snapshot_bytes")

    snapshots = dict.fromkeys(paths)
    if entries:
        remaining = sum(len(f"{oid} blob {size}\n") + size + 1 for _, oid, size in entries.values())

        def read_batch(stdin, stdout):
            nonlocal remaining
            for name, (mode, oid, size) in entries.items():
                expected = f"{oid} blob {size}\n".encode("ascii")
                stdin.write(oid.encode("ascii") + b"\n")
                stdin.flush()
                header = stdout.readline(len(expected) + 1)
                remaining -= len(header)
                if header != expected or remaining < size + 1:
                    _fail("provider_task_snapshot_changed", "Git blob metadata changed during observation.")
                data = stdout.read(size)
                trailer = stdout.read(1)
                remaining -= len(data) + len(trailer)
                if len(data) != size or trailer != b"\n" or remaining < 0:
                    _fail("provider_task_snapshot_changed", "Incomplete Git blob during observation.")
                snapshots[name] = _snapshot(root, name, mode, oid, size, data, limits)

        _git(root, "cat-file", "--batch", stream_reader=read_batch)
    return {name: snapshots[name] for name in reads}, {name: snapshots[name] for name in writes}


def _snapshot(root, relative, mode, oid, size, data, limits):
    if len(data) != size or hashlib.sha1(b"blob " + str(size).encode("ascii") + b"\0" + data).hexdigest() != oid:
        _fail("provider_task_snapshot_changed", "Git blob size changed during observation.")
    sha = hashlib.sha256(data).hexdigest()
    actual = read_regular(root, relative, max_bytes=limits["max_file_bytes"], expected_sha256=sha, expected_bytes=size,
                          expected_mode=int(mode, 8) & 0o7777)
    try:
        text = actual.decode("utf-8")
    except UnicodeError:
        _fail("provider_task_snapshot_invalid", "Snapshots must be UTF-8 text.")
    if any(ord(c) < 32 and c not in "\n\t" or ord(c) == 127 for c in text):
        _fail("provider_task_snapshot_invalid", "Binary/control content is not a text snapshot.")
    return {"content": text, "sha256": sha, "bytes": size, "git_blob": oid, "git_mode": mode}


_CLAIM_SUBJECT_FIELDS = ("repository_identity", "base_commit", "provider", "backend", "model",
                         "reasoning_effort", "context_policy")


def _selected_intent(plan, task_digest):
    # Keep the historical selected claim key available even from a legacy plan.
    return digest({key: plan[key] for key in _CLAIM_SUBJECT_FIELDS} | {
        "format": PLAN_FORMAT, "task_digest": task_digest, "writable_outputs": plan["writable_outputs"],
    })


def cross_mode_intent(plan, task_digest):
    # The pinned base and output paths identify the write grant independent of projection.
    return digest({key: plan[key] for key in _CLAIM_SUBJECT_FIELDS} | {
        "task_digest": task_digest, "writable_paths": sorted(plan["writable_outputs"]),
    })


def _intent(plan):
    # Transport format and budget changes cannot manufacture a new task identity.
    if plan["format"] == PLAN_FORMAT:
        # A different selection or excluded candidate set cannot enable another attempt.
        return _selected_intent(plan, plan["selection"]["task_digest"])
    return digest({key: plan[key] for key in _CLAIM_SUBJECT_FIELDS + (
        "task", "read_context", "writable_outputs",
    )})


def _observe_raw_plan(repository, *, base_commit, task, provider, model, reasoning_effort,
                      writable_paths, read_paths=(), backend=None, context_policy="include",
                      artifact_format="file-replacements/1", task_limits=None, context_selection=None):
    """Observe clean selected Git text and explicit outputs without screening or writes."""
    if os.name != "posix":
        _fail("provider_task_observer_unsupported", "The current owned Git observer supports POSIX hosts.")
    if type(base_commit) is not str or not re.fullmatch(r"[a-f0-9]{40}", base_commit):
        _fail("provider_task_base_invalid", "An exact existing commit is required.")
    _text(task, "task", 16384)
    for name, value in (("provider", provider), ("model", model), ("reasoning_effort", reasoning_effort)):
        _text(value, name)
    if backend is not None:
        _text(backend, "backend")
    if type(context_policy) is not str or context_policy not in {"include", "exclude", "native-only"}:
        _fail("provider_task_invalid", "Select an explicit context policy.")
    if type(artifact_format) is not str or artifact_format not in ARTIFACT_FORMATS:
        _fail("provider_task_artifact_unsupported", "Select a versioned proposal representation.")
    options = {} if task_limits is None else {"task_limits": task_limits}
    limits = task_limits_for(options)
    reads, writes = _scope(read_paths, writable_paths, limits)
    selection = None
    if context_selection is not None:
        selection = observe_selection(context_selection, task=task, reads=reads, writes=writes)
        reads = list(selection.reads)
    if provider == "codex":
        from .local_provider_workspace import _MAX_ENTRIES

        # Reads must exist. Until observed, they might all share one blob.
        required = len(reads) + codex_git_entry_floor(int(bool(reads)))
        if required > _MAX_ENTRIES:
            _fail("provider_capacity_insufficient",
                  f"The references and Git metadata need at least {required} entries. "
                  f"Codex workspace_entry_limit={_MAX_ENTRIES}. Select a smaller complete scope.")
    from .workspace import git, isolated_git
    with isolated_git():
        observed = _repository(repository)
        if observed["head"] != base_commit:
            _fail("provider_task_base_changed", "The selected checkout differs from the intended base commit.")
        root = Path(observed["path"])
        if selection is not None:
            base_tree = git(root, "rev-parse", base_commit + "^{tree}")
            subject = selection.subject.to_document()
            if (subject["repo"], subject["base_commit"], subject["base_tree"]) != (
                observed["identity"], base_commit, base_tree
            ):
                _fail("provider_selection_subject_changed", "The selected repository or base differs from the context subject.")
        before, outputs = _snapshots(root, base_commit, reads, writes, limits)
        if _repository(root) != observed:
            _fail("provider_task_base_changed", "Repository identity changed during snapshot observation.")
        if selection is None:
            base_tree = git(root, "rev-parse", base_commit + "^{tree}")
    if task_limits is not None:
        options["task_limits"] = task_limits.copy()
    if selection is not None:
        binding = selection.bind(identity=observed["identity"], commit=base_commit, tree=base_tree,
                                 read_context=before, writable_outputs=outputs)
        options["selection"] = binding
    return {"format": PLAN_FORMAT if selection is not None else FORMAT_V2 if options else FORMAT,
        **options,
        "repository_identity": observed["identity"], "base_commit": base_commit,
        "base_tree": base_tree, "task": task, "provider": provider,
        "backend": backend, "model": model, "reasoning_effort": reasoning_effort, "context_policy": context_policy,
        "artifact_format": artifact_format, "read_context": before, "writable_outputs": outputs,
        "snapshot_provenance": "observed-selected-git", "manual_application_required": True,
        "automatic_retry_allowed": False}


def _provenance(plan):
    """Non-sanitized repository provenance used to verify a sanitized plan without re-running backends."""
    def role_provenance(entries):
        return {
            path: None if snap is None else {"git_blob": snap["git_blob"], "git_mode": snap["git_mode"]}
            for path, snap in entries.items()
        }
    return {
        "repository_identity": plan["repository_identity"],
        "base_commit": plan["base_commit"],
        "base_tree": plan["base_tree"],
        "provider": plan["provider"],
        "backend": plan["backend"],
        "model": plan["model"],
        "reasoning_effort": plan["reasoning_effort"],
        "context_policy": plan["context_policy"],
        "artifact_format": plan["artifact_format"],
        "read_context": role_provenance(plan["read_context"]),
        "writable_outputs": role_provenance(plan["writable_outputs"]),
    }


def _snapshot_sizes(plan):
    sizes = [s["bytes"] for role in ("read_context", "writable_outputs")
             for s in plan[role].values() if s is not None]
    return {"snapshot_bytes": sum(sizes), "largest_snapshot_bytes": max(sizes, default=0)}


def prepare_task(repository, *, base_commit, task, provider, model, reasoning_effort,
                 writable_paths, read_paths=(), backend=None, context_policy="include",
                 artifact_format="file-replacements/1", sanitization_mode="reject",
                 sanitization_session=None, task_limits=None, context_selection=None, _measurements=None):
    """Observe clean selected Git text and explicit outputs; perform no writes."""
    if type(sanitization_mode) is not str or sanitization_mode not in SANITIZATION_MODES:
        _fail("provider_task_invalid", "Select a supported sanitization mode.")
    plan = _observe_raw_plan(
        repository,
        base_commit=base_commit,
        task=task,
        provider=provider,
        model=model,
        reasoning_effort=reasoning_effort,
        writable_paths=writable_paths,
        read_paths=read_paths,
        backend=backend,
        context_policy=context_policy,
        artifact_format=artifact_format,
        task_limits=task_limits,
        context_selection=context_selection,
    )
    # Keep pre-projection counts out of the sealed plan and the model packet.
    if _measurements is not None:
        _measurements["original"] = _snapshot_sizes(plan)
    if sanitization_mode == "sanitize-and-continue":
        limits = task_limits_for(plan)
        session = sanitization_session or SanitizationSession(
            task_scope=f"prepare:{provider}:{base_commit}"
        )
        plan["task"] = session.sanitize_text(plan["task"], path_label="task")
        projected_bytes = 0
        for role in ("read_context", "writable_outputs"):
            group = plan[role]
            for rel_path in sorted(group):
                snapshot = group[rel_path]
                if snapshot is None:
                    continue
                sanitized_content = session.sanitize_text(
                    snapshot["content"], path_label=f"{role}:{rel_path}"
                )
                if sanitized_content != snapshot["content"]:
                    if plan["format"] == PLAN_FORMAT and role == "writable_outputs":
                        _fail("provider_selection_baseline_restricted",
                              "A selected writable baseline must remain exact after sanitization.")
                    raw = sanitized_content.encode("utf-8")
                    _check_size(len(raw), limits["max_file_bytes"], "max_file_bytes")
                    snapshot = {
                        **snapshot,
                        "content": sanitized_content,
                        "sha256": hashlib.sha256(raw).hexdigest(),
                        "bytes": len(raw),
                    }
                projected_bytes += snapshot["bytes"]
                _check_size(projected_bytes, limits["max_snapshot_bytes"], "max_snapshot_bytes")
                group[rel_path] = snapshot
    else:
        screen_sensitive({k: v for k, v in plan.items() if k != "repository_identity"})
    if _measurements is not None:
        _measurements["projected"] = _snapshot_sizes(plan)
    try:
        plan["intent_digest"] = _intent(plan)
        plan["digest"] = digest(plan)
        canonical_bytes(plan)
    except CodeSenseiError as exc:
        if exc.code != "document_too_large":
            raise
        _fail("provider_task_plan_limit",
              "The complete task plan exceeds one MiB after JSON escaping and metadata. "
              "Select a smaller complete task before submission.")
    return plan


def validate_plan(plan):
    """Validate shape/integrity only, without trusting a document's source claims."""
    if (type(plan) is not dict or not (
            plan.get("format") == FORMAT and set(plan) == _FIELDS
            or plan.get("format") == FORMAT_V2 and set(plan) == _FIELDS | {"task_limits"}
            or plan.get("format") == PLAN_FORMAT and set(plan) in (
                _FIELDS | {"selection"}, _FIELDS | {"selection", "task_limits"}))
            or plan.get("manual_application_required") is not True or plan.get("automatic_retry_allowed") is not False
            or plan.get("snapshot_provenance") != "observed-selected-git"):
        _fail("provider_task_plan_invalid", "A closed versioned task plan is required.")
    # The sealed document includes the digest field that digest(plan)
    # omits. Bound the entire plan before validating its component fields.
    canonical_bytes(plan)
    for key in ("read_context", "writable_outputs"):
        if type(plan[key]) is not dict:
            _fail("provider_task_plan_invalid", "Snapshot roles must be explicit maps.")
    if plan["format"] == PLAN_FORMAT:
        validate_selection_binding(plan["selection"], plan["writable_outputs"])
    limits = task_limits_for(plan)
    _scope(list(plan["read_context"]), list(plan["writable_outputs"]), limits)
    for key in ("repository_identity", "intent_digest", "digest"):
        if type(plan[key]) is not str or not re.fullmatch(r"[a-f0-9]{64}", plan[key]):
            _fail("provider_task_plan_invalid", "Exact plan SHA256 identities are required.")
    for key in ("base_commit", "base_tree"):
        if type(plan[key]) is not str or not re.fullmatch(r"[a-f0-9]{40}", plan[key]):
            _fail("provider_task_plan_invalid", "Exact source identities are required.")
    _text(plan["task"], "task", 16384)
    for key in ("provider", "model", "reasoning_effort"):
        _text(plan[key], key)
    if plan["backend"] is not None:
        _text(plan["backend"], "backend")
    if type(plan["context_policy"]) is not str or plan["context_policy"] not in {"include", "exclude", "native-only"}:
        _fail("provider_task_plan_invalid", "Unknown context policy.")
    if type(plan["artifact_format"]) is not str or plan["artifact_format"] not in ARTIFACT_FORMATS:
        _fail("provider_task_plan_invalid", "Unknown artifact format.")
    total = 0
    for role in ("read_context", "writable_outputs"):
        for snapshot in plan[role].values():
            if snapshot is None and role == "writable_outputs":
                continue
            if type(snapshot) is not dict or set(snapshot) != {"content", "sha256", "bytes", "git_blob", "git_mode"}:
                _fail("provider_task_plan_invalid", "A complete source snapshot is required.")
            content = snapshot["content"]
            if type(content) is not str:
                _fail("provider_task_plan_invalid", "Source content must be text.")
            raw = content.encode("utf-8")
            if (type(snapshot["bytes"]) is not int or snapshot["bytes"] != len(raw) or len(raw) > limits["max_file_bytes"]
                    or snapshot["sha256"] != hashlib.sha256(raw).hexdigest()
                    or type(snapshot["git_blob"]) is not str or not re.fullmatch(r"[a-f0-9]{40}", snapshot["git_blob"])
                    or type(snapshot["git_mode"]) is not str or snapshot["git_mode"] not in {"100644", "100755"}
                    or any(ord(c) < 32 and c not in "\n\t" or ord(c) == 127 for c in content)):
                _fail("provider_task_plan_invalid", "Source snapshot content/hash/size/role disagrees.")
            total += len(raw)
    _check_size(total, limits["max_snapshot_bytes"], "max_snapshot_bytes")
    if plan["digest"] != digest(plan) or plan["intent_digest"] != _intent(plan):
        _fail("provider_task_plan_changed", "Task-plan integrity changed; no submission is authorized.")
    return plan


def verify_task(plan, *, repository, sanitization_mode="reject", sanitization_session=None, selection_request=None):
    """Reobserve the owner-selected repository instead of trusting sealed JSON.

    In ``sanitize-and-continue`` mode, verifies exact repository provenance
    (commit, tree, identity, file roles, git blobs, and modes) without re-running
    the sanitizer backend, preventing double-counting or mutation on non-idempotent
    custom backends.
    """
    validate_plan(plan)
    if type(sanitization_mode) is not str or sanitization_mode not in SANITIZATION_MODES:
        _fail("provider_task_invalid", "Select a supported sanitization mode.")
    selected = plan["format"] == PLAN_FORMAT
    if selected and (type(selection_request) is not dict
                     or not {"context_selection", "task", "writable_paths"} <= selection_request.keys()
                     or type(selection_request["context_selection"]) is not dict):
        _fail("provider_selection_invalid", "Rechecking selection requires the original authorized request.")
    if selected or sanitization_mode == "sanitize-and-continue":
        raw = _observe_raw_plan(
            repository,
            base_commit=plan["base_commit"],
            task=selection_request["task"] if selected else plan["task"],
            provider=plan["provider"],
            backend=plan["backend"],
            model=plan["model"],
            reasoning_effort=plan["reasoning_effort"],
            writable_paths=selection_request["writable_paths"] if selected else list(plan["writable_outputs"]),
            read_paths=selection_request.get("read_paths", []) if selected else list(plan["read_context"]),
            context_policy=plan["context_policy"],
            artifact_format=plan["artifact_format"],
            task_limits=plan.get("task_limits"),
            context_selection=selection_request["context_selection"] if selected else None,
        )
        if selected and (raw["selection"] != plan["selection"]
                         or raw["writable_outputs"] != plan["writable_outputs"]):
            _fail("provider_task_plan_changed", "The selected source or exact output baselines changed.")
        if selected and sanitization_mode == "reject":
            if raw != {key: value for key, value in plan.items() if key not in {"digest", "intent_digest"}}:
                _fail("provider_task_plan_changed", "The selected plan differs from its pinned source.")
        if canonical_bytes(_provenance(raw)) != canonical_bytes(_provenance(plan)):
            _fail("provider_task_plan_changed", "The actual repository/snapshots differ from the reviewed plan.")
        return plan
    fresh = prepare_task(repository, base_commit=plan["base_commit"], task=plan["task"], provider=plan["provider"],
        backend=plan["backend"], model=plan["model"], reasoning_effort=plan["reasoning_effort"],
        writable_paths=list(plan["writable_outputs"]), read_paths=list(plan["read_context"]),
        context_policy=plan["context_policy"], artifact_format=plan["artifact_format"],
        task_limits=plan.get("task_limits"),
        sanitization_mode=sanitization_mode, sanitization_session=sanitization_session)
    if canonical_bytes(fresh) != canonical_bytes(plan):
        _fail("provider_task_plan_changed", "The actual repository/snapshots differ from the reviewed plan.")
    return fresh


def render_prompt(plan, *, sanitization_session=None):
    """Render data roles; no local account/control paths are disclosed here.

    ``bundle_digest`` always carries the canonical local ``plan["digest"]``, while
    ``request`` carries the locally projected model-bound view. Projected prompt
    bytes must not be treated as canonical local bundle identity.
    """
    refuse_opaque_outbound()
    validate_plan(plan)
    rule = ("Return one JSON object with bundle_digest and changes (declared writable paths mapped to complete LF text or null)."
            if plan["artifact_format"] == "file-replacements/1" else
            "Return one JSON object with bundle_digest and patch (a bounded unified diff for declared writable paths only).")
    public = prompt_request(plan)
    if "edit_operations" in public:
        rule += " Use only the approved edit_operations for each changed file."
    if sanitization_session is not None:
        public = sanitization_session.sanitize_structure(public, path_label="prompt")
    else:
        sanitizer = current_sanitizer() or LocalSanitizer()
        public, _, _ = sanitizer.project(public)
    try:
        packet = canonical_bytes({"bundle_digest": plan["digest"], "request": public})
    except CodeSenseiError as exc:
        if exc.code != "document_too_large":
            raise
        _fail("provider_prompt_too_large", "The projected provider input exceeds one MiB after JSON encoding.")
    prefix = (rule + " Do not run tools, commands, grant access, retry or apply changes. Read_context is read-only reference data; "
              "only writable_outputs may change, including null baselines for new files. A human independently reviews/tests/applies proposals.\n")
    prompt = prefix.encode("utf-8") + packet + b"\n"
    if len(prompt) > MAX_DOCUMENT_BYTES:
        _fail("provider_prompt_too_large",
              f"The complete native input requires {len(prompt)} bytes and exceeds the one MiB packet limit.")
    if plan["format"] == PLAN_FORMAT:
        check_projected_prompt(plan, prompt)
    return prompt

"""Private durable controller records for the synthetic two-job qualification.

An operator-owned local directory is a second, authenticated witness for the
original State. Neither half can initialize, repair or replace the other.
"""
from __future__ import annotations

import base64
from contextlib import contextmanager
from dataclasses import dataclass, field
import fcntl
import hashlib
import hmac
import importlib.metadata
import os
from pathlib import Path
import platform
import secrets
import stat
import subprocess
import sys

from . import __version__, autofix, local_provider_runtime as owner
from .artifact_io import _parent, _unchanged_directories, read_regular, require_absent, stage_regular
from .autofix_contract import EVENT_FIELDS, request_digest, require_fresh, validate_host_case, validate_request
from .autofix_oracle import frozen_oracle
from .autofix_source import repository_path, source
from .errors import CodeSenseiError
from .store import encode, identifier
from .validation import canonical_bytes, digest, loads
from .workspace import isolated_git

# Only the checked-in, data-only synthetic executable can be enrolled. A caller
# cannot assert the safety of its own binary by supplying a matching digest.
_FIXTURE = "0251af5890917197bce192cb4c398ca7bf76d2bfbfe3dc49a7932f3c73d41776"
_PREFIX = "autofix-host:"
_RESPONSE = b"code-sensei:autofix-host-response/1\x00"
_ADMISSION = b"code-sensei:autofix-host-admission/1\x00"


def refuse(code, *, uncertain=True):
    raise CodeSenseiError(code, "Preserve the original controller, State and outstanding operations.",
                         exit_code=5 if uncertain else 3, effect_outcome="uncertain" if uncertain else "not_sent")


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _mac(key, domain, value):
    return hmac.new(key, domain + canonical_bytes(value), hashlib.sha256).hexdigest()


def _write(root, name, raw):
    stage_regular(root, name, raw, expected_sha256=_sha(raw))


def _read(root, name, *, size=1048576):
    return read_regular(root, name, max_bytes=size, private=True, expected_mode=0o400)


def _identity(info):
    return [str(info.st_dev), str(info.st_ino)]


def absolute(value):
    path = Path(value)
    if (not path.is_absolute() or ".." in path.parts or path.resolve() != path or not path.name
            or not str(path).isprintable()):
        refuse("autofix_host_path_invalid", uncertain=False)
    return path


def external(value, *protected):
    path = absolute(value)
    if any(path.is_relative_to(root) or Path(root).is_relative_to(path) for root in protected):
        refuse("autofix_host_path_invalid", uncertain=False)
    return path


def _directory(path):
    with _parent(path, "identity", private=True) as (fd, _, links):
        identity = _identity(os.fstat(fd))
        _unchanged_directories(links)
        return identity


def _create(path):
    with _parent(path.parent, path.name, private=True) as (fd, name, links):
        os.mkdir(name, mode=0o700, dir_fd=fd)
        os.fsync(fd)
        _unchanged_directories(links)


def owner_environment():
    return {"PATH": os.defpath, "LC_ALL": "C"}


_OWNER_MODULES = ("__init__", "__main__", "cli", "autofix_host")

# Use the launch interpreter's search path without importing the package.
# Pass only the installed directory and hashes from the checked wheel.
_OWNER_PROBE = """
import hashlib, importlib.util, json, sys
from importlib.machinery import PathFinder, SourceFileLoader
from pathlib import Path

root = Path(sys.argv[1])
package = importlib.util.find_spec("code_sensei")
locations = list(package.submodule_search_locations or ()) if package else []
if len(locations) != 1 or Path(locations[0]).resolve() != root:
    raise SystemExit(1)
for name, expected in json.loads(sys.argv[2]).items():
    spec = package if name == "__init__" else PathFinder.find_spec("code_sensei." + name, locations)
    if not spec or not isinstance(spec.loader, SourceFileLoader) or not spec.origin:
        raise SystemExit(1)
    path = Path(spec.origin)
    if path.is_symlink() or not path.is_file() or path.resolve() != root / (name + ".py"):
        raise SystemExit(1)
    with path.open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != expected:
            raise SystemExit(1)
"""


def check_isolated_owner(directory, entries):
    """Confirm the launcher and the isolated native owner see the same entry files."""
    root = Path(__file__).resolve().parent
    try:
        subprocess.run([sys.executable, "-I", "-B", "-c", _OWNER_PROBE, str(root),
                        canonical_bytes(entries).decode("ascii")], cwd=directory,
                       stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                       close_fds=True, env=owner_environment(), timeout=15, check=True)
    except (OSError, subprocess.SubprocessError):
        refuse("autofix_host_installation_unproven")


def _runtime(store, case, repository, probe_in=None):
    """Measure the actual installed payload and restrict every admission to an inert route."""
    config = owner._configuration(store, case["provider"])
    inner = config["adapter_configuration"]
    exe = absolute(inner["executable"]["path"])
    if (case["provider"] != "codex" or case["model"] != "synthetic-model"
            or config["format"] != "configured-provider-profile/1" or config["digest"] != case["configuration_sha256"]
            or inner["model"] != case["model"] or inner["context"] != "native-only"
            or inner["runtime_closure"] != {"kind": "native"} or inner["effort"] != "high"
            or inner["executable"]["version"] != "host-fixture/1" or inner["executable"]["sha256"] != _FIXTURE
            or exe.is_relative_to(repository) or exe.is_relative_to(store.root)
            or not os.access("/usr/bin/python3", os.X_OK)):
        refuse("autofix_host_isolation_unqualified", uncertain=False)
    read_regular(exe.parent, exe.name, private=True, expected_mode=0o500, max_bytes=8192, expected_sha256=_FIXTURE)
    if store.has_unexpected_settings({"provider:codex"}, prefix="provider:"):
        refuse("autofix_host_state_not_dedicated", uncertain=False)
    autofix._available(store, config)
    dist = importlib.metadata.distribution("code-sensei")
    if (dist.version != __version__ or Path(dist.locate_file("code_sensei")).resolve() != Path(__file__).parent.resolve()):
        refuse("autofix_host_installation_unproven")
    payload = {}
    for item in dist.files or ():
        if not str(item).startswith("code_sensei/") or item.suffix == ".pyc":
            continue
        path = Path(dist.locate_file(item))
        actual = hashlib.sha256(path.read_bytes()).digest()
        if (path.is_symlink() or not item.hash or item.hash.mode != "sha256"
                or base64.urlsafe_b64encode(actual).rstrip(b"=").decode() != item.hash.value):
            refuse("autofix_host_installation_unproven")
        payload[str(item)] = actual.hex()
    entries = {name: payload.get(f"code_sensei/{name}.py") for name in _OWNER_MODULES}
    if None in entries.values():
        refuse("autofix_host_installation_unproven")
    if probe_in is not None:
        check_isolated_owner(probe_in, entries)
    return {"platform": sys.platform, "architecture": platform.machine(), "python": platform.python_version(),
            "version": __version__, "package_sha256": digest(payload), "harness_sha256": _FIXTURE,
            "provider": case["provider"], "model": case["model"], "context": inner["context"],
            "configuration_sha256": config["digest"], "attempt_seconds": config["limits"]["attempt_seconds"],
            "credential_source": "none",
            "destination": "local-inert-process", "verification": "data-only-json",
            "runner": "local-single-operator", "qualification": "synthetic", "live_enabled": False}


@dataclass(frozen=True)
class Controller:
    store: object
    root: Path
    key: bytes = field(repr=False)
    registration: dict = field(repr=False)

    @property
    def service_key(self):
        return hmac.digest(self.key, b"code-sensei:autofix-host-review-service/1", "sha256")

    @property
    def repository(self):
        return self.registration["repository"]

    @property
    def oracle(self):
        return self.root / "oracle.json"

    def _seal(self, name, value):
        domain = b"code-sensei:autofix-host-record/1\x00" + name.encode() + b"\x00"
        return {"data": value, "mac_sha256": _mac(self.key, domain, value)}

    def observe(self, name):
        value = self.store.setting(_PREFIX + name)
        try:
            if value is None:
                require_absent(self.root, name + ".json")
                return None
            expected = self._seal(name, value["data"])
            if (not hmac.compare_digest(canonical_bytes(value), canonical_bytes(expected))
                    or _read(self.root, name + ".json") != canonical_bytes(expected)):
                refuse("autofix_host_checkpoint_mismatch")
            return value["data"]
        except (CodeSenseiError, OSError, TypeError, KeyError):
            refuse("autofix_host_checkpoint_mismatch")

    def record(self, name, value, *, request):
        # A crash between fsync and SQLite commit leaves a *conflict*, never a
        # free slot. No external work occurs during this transaction.
        with self.store.transaction() as db:
            # BEGIN IMMEDIATE may wait. Revocation must also work after expiry.
            if name != "revoked":
                self.check_authorized(request)
            self._record(db, name, value)

    def _record(self, db, name, value):
        if self.observe(name) is not None:
            refuse("autofix_host_checkpoint_conflict")
        sealed = self._seal(name, value)
        _write(self.root, name + ".json", canonical_bytes(sealed))
        db.execute("INSERT INTO settings VALUES (?,?)", (_PREFIX + name, encode(sealed)))

    def check_runtime(self, *, launching=False):
        observed = _runtime(self.store, self.registration["case"], self.repository,
                            self.root if launching else None)
        if observed != self.registration["runtime"]:
            refuse("autofix_host_environment_changed")

    def check_service(self, service):
        root = absolute(service)
        if (str(root) != self.registration["service"] or _directory(root) != self.registration["service_id"]
                or not hmac.compare_digest(_read(root, "admission.key", size=32), self.service_key)):
            refuse("autofix_host_service_mismatch")

    def current(self):
        """Reobserve the immutable fence even when a local lock is already held."""
        lease = self.root / "lease"
        if (self.observe("registration") != self.registration or self.observe("revoked") is not None
                or not hmac.compare_digest(_read(self.root, "controller.key", size=32), self.key)
                or self.registration["directory_id"] != _directory(self.root)
                or self.registration["state_id"] != _directory(self.store.root)
                or self.registration["database_id"] != _identity(self.store.db_path.lstat())
                or self.registration["lease_id"] != _identity(lease.lstat())
                or self.registration["lease_sha256"] != _sha(_read(self.root, "lease", size=32))):
            refuse("autofix_host_lease_changed")
        require_fresh(self.registration["case"])

    def check_case(self, request):
        validate_request(request)
        require_fresh(request)
        case = self.registration["case"]
        immutable = {k: v for k, v in request.items() if k not in EVENT_FIELDS}
        if request["expires_at"] > case["expires_at"] or immutable != {**case, "expires_at": request["expires_at"]}:
            refuse("autofix_host_case_mismatch", uncertain=False)

    def admission(self, request):
        self.check_case(request)
        body = {"schema": "sensei.autofix-host-admission/1", "controller_id": self.registration["controller_id"],
                "registration_sha256": digest(self.registration), "operation_key": request["operation_key"],
                "request_sha256": request_digest(request), "expires_at": request["expires_at"]}
        return {**body, "mac_sha256": _mac(self.service_key, _ADMISSION, body)}

    def authenticate(self, request, admission):
        expected = canonical_bytes(self.admission(request))
        path = absolute(admission)
        if not hmac.compare_digest(_read(path.parent, path.name, size=4096), expected):
            refuse("autofix_host_admission_invalid", uncertain=False)
        self.check_authorized(request)

    def _check_binding(self, request, binding):
        if (binding != {"request": request, "admission": self.admission(request)}
                or _read(self.root, "request.json") != canonical_bytes(request)):
            refuse("autofix_host_admission_mismatch")

    def check_authorized(self, request):
        self.current()
        self._check_binding(request, self.observe("authorized"))

    def authorize(self, request, service, output):
        self.check_service(service)
        proof = self.admission(request)
        target = external(output, self.root, self.store.root, self.repository, self.registration["service"])
        old = self.observe("authorized")
        new = {"request": request, "admission": proof}
        if old is None:
            key = request["operation_key"]
            # Revalidate after waiting for State and again with the staged bytes.
            # Only the matching pair of committed witnesses can authorize a copy.
            with self.store.transaction() as db:
                self.current()
                self.check_service(service)
                self.check_case(request)
                if any(self.store.setting(name) is not None for name in (
                        "configured-provider-operation:" + key, "autofix-subject:" + key,
                        "autofix-verification:" + key + ":baseline")):
                    refuse("autofix_host_existing_operation")
                _directory(target.parent)
                require_absent(target.parent, target.name)
                _write(self.root, "request.json", canonical_bytes(request))
                self.current()
                self.check_service(service)
                self._check_binding(request, new)
                self._record(db, "authorized", new)
                self.check_service(service)
                self.check_authorized(request)
        elif old != new:
            refuse("autofix_host_case_consumed")
        # A lost output must leave a durable binding for exact-copy recovery.
        self.check_service(service)
        self.check_authorized(request)
        _write(target.parent, target.name, canonical_bytes(proof))
        return {"state": "authorized", "admission_sha256": request_digest(proof)}

    def response(self, action, request, data):
        body = {"schema": "sensei.autofix-host-response/1", "controller_id": self.registration["controller_id"],
                "phase": action, "qualification": "synthetic", "live_enabled": False, "accepted": False,
                "workspace_reusable": False, "request_sha256": request_digest(request) if request else None,
                "operation_key": request["operation_key"] if request else None, "data_sha256": request_digest(data)}
        return {**body, "mac_sha256": _mac(self.service_key, _RESPONSE, body)}


def _registration_runtime(store, case, repository, probe_in=None):
    if store.setting(_PREFIX + "registration") is not None:
        refuse("autofix_host_already_registered")
    runtime = _runtime(store, case, repository, probe_in)
    if store.has_unexpected_settings({"provider:codex", "provider-config:" + case["configuration_sha256"]}):
        refuse("autofix_host_state_not_dedicated", uncertain=False)
    return runtime


def register(store, *, controller, service, case, repository, oracle, fixture):
    if not fixture:
        refuse("autofix_host_live_unqualified", uncertain=False)
    validate_host_case(case)
    require_fresh(case)
    if case["repository_id"] != case["head_repository_id"]:
        refuse("autofix_host_fork_unqualified", uncertain=False)
    repository = repository_path(repository)
    root = external(controller, store.root, repository)
    service = external(service, root, store.root, repository)
    runtime = _registration_runtime(store, case, repository, probe_in=store.root)
    with isolated_git():
        source(store, case, repository)
    frozen, raw = frozen_oracle(oracle, case, repository)
    if frozen.get("kind") != "json-fields":
        refuse("autofix_host_isolation_unqualified", uncertain=False)
    # The controller lease doesn't exist yet. Serialize on the dedicated State
    # and repeat preflight before either client's directory or keys can appear.
    with store.transaction() as db:
        if _registration_runtime(store, case, repository) != runtime:
            refuse("autofix_host_environment_changed")
        require_fresh(case)
        _create(root)
        _create(service)
        key = secrets.token_bytes(32)
        _write(root, "controller.key", key)
        _write(root, "oracle.json", raw)
        lease = secrets.token_bytes(32)
        _write(root, "lease", lease)
        definition = {"schema": "code-sensei.autofix-host/1", "controller_id": identifier(), "case": case,
                      "repository": repository, "runtime": runtime, "controller": str(root),
                      "directory_id": _directory(root), "lease_id": _identity((root / "lease").lstat()),
                      "lease_sha256": _sha(lease),
                      "state_uuid": store.store_uuid, "state_id": _directory(store.root),
                      "database_id": _identity(store.db_path.lstat()), "service": str(service),
                      "service_id": _directory(service)}
        host = Controller(store, root, key, definition)
        _write(service, "admission.key", host.service_key)
        host._record(db, "registration", definition)
        return host


@contextmanager
def opened(store, controller, *, revoking=False):
    root = absolute(controller)
    with _parent(root, "lease", private=True) as (parent, name, links):
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
        primary_error = None
        try:
            info = os.fstat(fd)
            if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != os.getuid()
                    or stat.S_IMODE(info.st_mode) != 0o400):
                refuse("autofix_host_lease_changed")
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                refuse("autofix_host_busy")
            key = _read(root, "controller.key", size=32)
            definition = Controller(store, root, key, {}).observe("registration")
            if (not definition or len(key) != 32 or definition["controller"] != str(root)
                    or definition["directory_id"] != _directory(root) or definition["lease_id"] != _identity(info)
                    or definition["state_uuid"] != store.store_uuid or definition["state_id"] != _directory(store.root)
                    or definition["database_id"] != _identity(store.db_path.lstat())):
                refuse("autofix_host_binding_mismatch")
            host = Controller(store, root, key, definition)
            if not revoking:
                if host.observe("revoked") is not None:
                    refuse("autofix_host_revoked")
                host.current()
                host.check_runtime()
                if _sha(_read(root, "oracle.json", size=65536)) != definition["case"]["oracle_sha256"]:
                    refuse("autofix_host_oracle_mismatch")
            _unchanged_directories(links)
            yield host
            if not revoking:
                host.current()
            _unchanged_directories(links)
        except BaseException as exc:
            primary_error = exc
            raise
        finally:
            try:
                os.close(fd)
            except OSError as cleanup:
                if primary_error is not None:
                    raise primary_error from cleanup
                raise

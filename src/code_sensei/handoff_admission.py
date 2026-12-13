"""Exact configured-route prerequisites for the two-phase experimental handoff."""
import hashlib
from importlib import metadata
import io
import os
from pathlib import Path
import platform
import re
import sys
import zipfile
import zlib

from . import __version__, local_provider_runtime as owner
from .artifact_io import read_regular
from .errors import CodeSenseiError
from .handoff_preparation import prepare, read_inputs
from .provider_evidence import refuse
from .store import now
from .validation import digest, loads
from .workspace import decode_git_path, git


def _sha(raw):
    return hashlib.sha256(raw).hexdigest()


def _read_checked(root, relative, *, code, max_bytes, private=False):
    """Keep the strict regular-file checks, but identify the failed prerequisite."""
    try:
        return read_regular(root, relative, max_bytes=max_bytes, private=private)
    except CodeSenseiError:
        refuse(code)


def installed_build(source, dist, expected):
    """Bind this site's verbatim, tracked package files to the exact wheel and Git tree."""
    dist, source = Path(dist), Path(source)
    wheels, sdists = list(dist.glob("*.whl")), list(dist.glob("*.tar.gz"))
    if (len(wheels) != 1 or len(sdists) != 1
            or git(source, "rev-parse", "HEAD", failure_code="campaign_build_mismatch") != expected["commit"]):
        refuse("campaign_build_mismatch")
    file_limit = 32 * 1048576
    wheel = _read_checked(dist, wheels[0].name, code="campaign_build_mismatch", max_bytes=file_limit)
    lock = git(source, "show", expected["commit"] + ":requirements-dev.lock", binary=True,
               failure_code="campaign_build_mismatch")
    if (_sha(wheel) != expected["wheel_sha256"] or _sha(lock) != expected["dependency_lock_sha256"]
            or _sha(_read_checked(dist, sdists[0].name, code="campaign_build_mismatch",
                                 max_bytes=file_limit)) != expected["sdist_sha256"]):
        refuse("campaign_build_mismatch")
    # The build lock also pins the runtime dependencies of this wheel.
    for name in ("jsonschema", "jsonschema-specifications", "referencing", "attrs", "rpds-py", "typing-extensions"):
        match = re.search(rb"(?m)^" + name.encode() + rb"==([^\s;]+)", lock)
        try:
            if not match or metadata.version(name) != match[1].decode("ascii"):
                refuse("campaign_dependency_mismatch")
        except (metadata.PackageNotFoundError, UnicodeDecodeError):
            refuse("campaign_dependency_mismatch")
    root = Path(__file__).resolve().parent
    if root.parent.name != "site-packages":
        refuse("campaign_installed_wheel_required")
    raw = git(source, "ls-tree", "-rz", expected["commit"], "--", "src/code_sensei", binary=True,
              failure_code="campaign_build_mismatch")
    source_oids = {}
    for entry in raw.split(b"\0")[:-1]:
        meta, path = entry.split(b"\t", 1)
        mode, kind, oid = meta.split()
        if kind != b"blob" or mode not in {b"100644", b"100755"}:
            refuse("campaign_build_mismatch")
        source_oids[decode_git_path(path).removeprefix("src/")] = oid.decode("ascii")
    installed_files = {"code_sensei/" + p.relative_to(root).as_posix() for p in root.rglob("*")
                       if not p.is_dir() and "__pycache__" not in p.relative_to(root).parts}
    if installed_files != source_oids.keys():
        refuse("campaign_build_mismatch")
    try:
        with zipfile.ZipFile(io.BytesIO(wheel)) as archive:
            payload = [f for f in archive.infolist() if f.filename.startswith("code_sensei/")]
            if (len(payload) != len(source_oids) or {f.filename for f in payload} != source_oids.keys()
                    or sum(f.file_size for f in payload) > file_limit):
                refuse("campaign_build_mismatch")
            for item in payload:
                # Our wheel is stored or deflated. Request only the bounded
                # declared length (+ one byte), never an unbounded decompression.
                if item.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED) or item.flag_bits & 1:
                    refuse("campaign_build_mismatch")
                with archive.open(item) as stream:
                    data = stream.read(item.file_size + 1)
                relative = item.filename.removeprefix("code_sensei/")
                installed = _read_checked(root, relative, code="campaign_build_mismatch", max_bytes=item.file_size)
                oid = hashlib.sha1(b"blob " + str(len(data)).encode() + b"\0" + data).hexdigest()
                if len(data) != item.file_size or data != installed or oid != source_oids[item.filename]:
                    refuse("campaign_build_mismatch")
    except (zipfile.BadZipFile, OSError, EOFError, NotImplementedError, zlib.error):
        refuse("campaign_build_mismatch")


def host_identity():
    architecture = platform.machine()
    return {"os": sys.platform, "architecture": "arm64" if architecture == "aarch64" else architecture,
            "release": platform.release(),
            "host": platform.node(), "uid": os.getuid(), "python": sys.version,
            "interpreter_sha256": owner.fingerprint(sys.executable)}


def check_route(store, route, selected, context_path, host, spec):
    installation, profile, binding = (route[k] for k in ("installation", "provider_profile", "binding"))
    if selected != installation["harness"] or selected not in {"codex", "claude-code"}:
        refuse("campaign_harness_unsupported")
    config = owner._configuration(store, selected)
    inner, budget = config["adapter_configuration"], binding["budget"]
    if selected == "codex":
        if config["format"] != "configured-provider-profile/5" or config["route"]["backend"] != "native-chatgpt":
            refuse("campaign_route_unsupported")
        provider, endpoint, adapter = "openai-account", config["route"]["base_url"], "codex-local"
    else:
        if inner["backend"] != "anthropic" or inner["backend_config"]["auth_mode"] != "existing-account":
            refuse("campaign_route_unsupported")
        provider, endpoint, adapter = "anthropic-account", inner["backend_config"]["endpoint"], "claude-local"
    executable = inner["executable"]
    if (route["configuration_digest"] != config["digest"] or installation["adapter_id"] != adapter
            or installation["driver_version"] != __version__ or installation["cli_version"] != executable["version"]
            or installation["executable_digest"] != executable["sha256"]
            or installation["runtime_closure_digest"] != digest(inner["runtime_closure"])
            or installation["platform"] != {"os": host["os"], "architecture": host["architecture"],
                                           "backend_id": "linux-child-subreaper"}
            or route["context"]["host_digest"] != digest(host) or profile["provider"] != provider
            or profile["endpoint"] != endpoint or profile["auth"]["mode"] != "account"
            or profile["model"]["requested"] != inner["model"] or profile["effort"] != inner["effort"]
            or profile["service_tier"] is not None or profile["auxiliary_routes"]
            or profile["allowed_disclosure"] != "provider-only"):
        refuse("campaign_route_mismatch")
    # Unlike distribution files, this private operator observation may describe
    # local context. The M9 subject binds its exact bytes, config and native root.
    roots = owner._check_native_roots(store, config)
    file = Path(context_path)
    context = {"configuration_digest": config["digest"], "native_root_binding": roots,
               "observation_sha256": _sha(_read_checked(file.parent, file.name, code="campaign_context_unavailable",
                                                        max_bytes=1048576, private=True))}
    if route["context"]["effective_context_digest"] != digest(context):
        refuse("campaign_context_changed")
    limits = config["limits"]
    if (binding["native_resume"] is not None or budget["max_attempts"] != 1
            or budget["hard_token_cap_required"] or budget["hard_cost_cap_required"]
            or budget["max_tokens"] is not None or budget["max_cost_micro_usd"] is not None
            or spec["budget"]["hard_cost_usd"] is not None or spec["budget"]["hard_tokens"] is not None
            or limits["attempt_seconds"] > min(budget["wall_seconds"], spec["budget"]["attempt_seconds"])
            or limits["max_output_bytes"] > spec["budget"]["attempt_output_bytes"]):
        refuse("campaign_budget_unsupported")
    owner._check_executables(config)
    return config


def mode_evidence(options):
    """Read fresh local snapshots; no manifest or mutable evidence mapping is cached."""
    manifest = Path(options["manifest"])
    try:
        value, blobs, trust = read_inputs(manifest, evidence_root=options.get("evidence_root"),
                                          trust_policy=Path(options["trust_policy"]))
        check = prepare(value, blobs=blobs, trust=trust, now=now(),
                        approved_destinations=frozenset(options["destinations"]))
    except (OSError, ValueError, CodeSenseiError):
        refuse("campaign_input_unavailable")
    if check["campaign_digest"] != options["campaign_sha256"]:
        refuse("campaign_manifest_mismatch")
    # The generated note may be unknown until the producer returns. No
    # fixture-supplied file can stand in for the owner's native checkpoint.
    for issue in check["issues"]:
        if issue["code"] != "producer_artifact_missing" or value["handoff_artifact"] is not None:
            raise CodeSenseiError(issue["code"], "The exact campaign prerequisites are unsatisfied.",
                                 exit_code=3, recovery=[{"action": "inspect_campaign_preparation", **issue}])
    return value, blobs, {"as_of": check["as_of"], "trust_policy_digest": trust.digest,
                          "operator_inputs_digest": check["operator_inputs_digest"]}


def _check_fixture(repository, commit, fixture):
    code = "campaign_fixture_repository_mismatch"
    if git(repository, "rev-parse", "HEAD", failure_code=code) != commit:
        refuse(code)
    tracked = git(repository, "ls-tree", "-rz", "--name-only", commit, binary=True,
                  failure_code=code).split(b"\0")[:-1]
    if (set(tracked) != {path.encode("utf-8") for path in fixture}
            or git(repository, "ls-files", "--others", "--exclude-standard", "-z", binary=True, failure_code=code)):
        refuse(code)
    for path, text in fixture.items():
        if _read_checked(repository, path, code=code, max_bytes=65536) != text.encode("utf-8"):
            refuse(code)


def admit(store, options):
    """Reopen trust and measurements using the controller clock before each release."""
    value, blobs, proof = mode_evidence(options)
    if sys.platform != "linux":
        refuse("campaign_host_unsupported")
    if options["producer"] == "codex":
        # This event dialect does not report its model. It cannot independently
        # establish which producer's bytes should be disclosed to the next route.
        refuse("campaign_producer_model_unobservable")
    installed_build(options["source"], options["dist"], value["source"])
    spec = value["task_spec"]
    steps = spec["steps"]
    if (len(steps[0]["scope"]["files"]) != 1 or len(steps[1]["scope"]["files"]) != 1
            or steps[0]["scope"]["files"] != [steps[0]["outputs"][0]["path"]]
            or steps[1]["outputs"] or any(step["import_scope"]["files"] for step in steps)
            or spec["budget"]["max_attempts"] < 2 or value["limits"]["provider_submissions"] < 2
            or "execute" not in spec["permissions"]["allowed_effects"]):
        refuse("campaign_scope_unsupported")
    routes = {r["route_id"]: r for r in value["routes"]}
    host = host_identity()
    configs = [check_route(store, routes[step["route_id"]], options[role], options[role + "_context"], host, spec)
               for step, role in zip(steps, ("producer", "consumer"))]
    if (sum(c["limits"]["attempt_seconds"] for c in configs)
            > min(value["limits"]["wall_seconds"], spec["budget"]["total_active_seconds"])
            or sum(c["limits"]["max_output_bytes"] for c in configs)
            > min(value["limits"]["capture_bytes"], spec["budget"]["max_output_bytes"])):
        refuse("campaign_budget_unsupported")
    fixture = loads(blobs[value["fixture"]["sha256"]])["files"]
    repository = store.repository(spec["repository"]["registration_id"])["path"]
    _check_fixture(repository, spec["repository"]["base_commit"], fixture)
    for step in steps:
        path = step["scope"]["files"][0]
        if ("modify" if path in fixture else "add") not in step["scope"]["operations"]:
            refuse("campaign_scope_unsupported")
    return value, configs, fixture, proof

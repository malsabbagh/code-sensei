"""Offline identity check for the published, separately installed POSIX reviewer."""
from __future__ import annotations

import base64
import csv
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path

from ..errors import CodeSenseiError
from ..validation import loads

RELEASE = "0.9.4"
CONTRACT = RELEASE + "/v1"
WHEEL_SHA256 = "83f64f830198ebb7f708762f9f2c8500353d978ea6f011d202c4056c16f21264"
# SHA-256 of compact sorted JSON {wheel_path: sha256(member)}, excluding
# RECORD (rewritten at installation). See the independent archive test.
PAYLOAD_SHA256 = "196fbda5b9de0dab180be8c9065c632511e337b272579902e5f5670ecc866126"
# Separate unreleased fixture build (ReviewSensei #765). Never admitted
# by the published route or selected via an operator-supplied digest.
TYPED_WHEEL = "22cdce4c28e4ba2a0b8bf092cd08908b5a39a935cda9b68972005a254df9d377"
TYPED_PAYLOAD = "bf93beffd39c7885beee6f26236c4802716c9c0e33952f9f0f7709ab89249252"
# pip generates the launcher locally; neither the wheel payload nor the
# rewritten RECORD independently pins it. Hash the POSIX entry point after
# separating its environment-specific shebang and optional UTF-8 declaration.
_LAUNCHER_BODIES = {
    "0faa30fe79a11bb067cfdf7a42fe2ac44d73d6a3eefd6ac9e2e58f154933c635",  # removesuffix
    "c2a79642d9d2601cb50ed7514261a65a64cc1f4e14c87f0d989ca10ec753af0d",  # legacy re.sub
}
_DIST = f"review_sensei-{RELEASE}.dist-info"
_METADATA = ("METADATA", "WHEEL", "entry_points.txt", "licenses/LICENSE", "top_level.txt")


def require_current_review(spec: dict) -> None:
    if spec["review"].get("contract") != CONTRACT:
        raise CodeSenseiError("review_contract_unsupported",
                              "This saved review policy is read-only. Submit a new revision for the qualified reviewer.",
                              exit_code=3)


def _read(path: Path, limit: int = 512 * 1024) -> bytes:
    if path.is_symlink() or not path.is_file() or path.stat().st_size > limit:
        raise ValueError("unsafe reviewer file")
    with path.open("rb") as stream:
        raw = stream.read(limit + 1)
    if len(raw) > limit:
        raise ValueError("oversized reviewer file")
    return raw


def _verify_launcher(site: Path, launcher: Path, python: Path, expected: str) -> None:
    script = _read(launcher, 8192)
    if not os.access(launcher, os.X_OK) or hashlib.sha256(script).hexdigest() != expected:
        raise ValueError("reviewer launcher changed")
    # Keep the environment path. Two venv interpreters may resolve to the
    # same system binary but use entirely different site-packages.
    shebang, _, body = script.partition(b"\n")
    body = body.removeprefix(b"# -*- coding: utf-8 -*-\n")
    if hashlib.sha256(body).hexdigest() not in _LAUNCHER_BODIES:
        raise ValueError("unsupported reviewer launcher")
    interpreter = Path(os.fsdecode(shebang.removeprefix(b"#!")))
    if (not script.startswith(b"#!") or not interpreter.is_absolute()
            or interpreter.parent.resolve() != python.parent.resolve() or not interpreter.samefile(python)):
        raise ValueError("reviewer interpreter changed")
    # RECORD checks local consistency only. The pip-generated script is not
    # in the wheel. A rewritten row cannot authorize a new body above.
    rows = csv.reader(_read(site / _DIST / "RECORD").decode("utf-8").splitlines(), strict=True)
    signature = base64.urlsafe_b64encode(hashlib.sha256(script).digest()).rstrip(b"=").decode()
    entries = [row[1:] for row in rows if row and row[0] == "../../../bin/review-sensei"]
    if entries != [["sha256=" + signature, str(len(script))]]:
        raise ValueError("reviewer launcher is not the installed script")


@dataclass(frozen=True)
class Installation:
    package: Path
    schemas: dict[str, dict]
    wheel_sha256: str


def _verify_payload(site: Path, *, typed=False) -> Installation:
    metadata = site / _DIST
    package = site / "review_sensei"
    if any(p.is_symlink() for p in (site, metadata, package, metadata / "licenses")):
        raise ValueError("indirect reviewer installation")
    # A version string or self-consistent, substituted RECORD is not a lock.
    # The operator installs the exact wheel by path/URL; index-only installs
    # do not preserve archive identity and must be reinstalled explicitly.
    origin = loads(_read(metadata / "direct_url.json", 16384))
    archive = origin.get("archive_info")
    wheel = TYPED_WHEEL if typed else WHEEL_SHA256
    if (type(archive) is not dict or type(archive.get("hashes")) is not dict
            or archive["hashes"].get("sha256") != wheel
            or archive.get("hash", "sha256=" + wheel) != "sha256=" + wheel):
        raise ValueError("wrong reviewer wheel")
    files = [metadata / name for name in _METADATA]
    for path in package.rglob("*"):
        if path.is_symlink():
            raise ValueError("symlink in reviewer")
        if path.is_dir() or (path.parent.name == "__pycache__" and path.suffix == ".pyc"):
            continue
        files.append(path)
        if len(files) > 197:
            raise ValueError("unexpected reviewer payload")
    payload = {p.relative_to(site).as_posix(): _read(p) for p in files}
    digests = {key: hashlib.sha256(value).hexdigest() for key, value in payload.items()}
    if not {"review_sensei/diff_inventory.py", "review_sensei/schemas/diff-inventory.schema.json"} <= digests.keys():
        raise CodeSenseiError("review_inventory_unavailable", "The required review inventory operation is missing.", exit_code=3)
    raw = json.dumps(digests, sort_keys=True, separators=(",", ":")).encode()
    if hashlib.sha256(raw).hexdigest() != (TYPED_PAYLOAD if typed else PAYLOAD_SHA256):
        raise ValueError("reviewer payload changed")
    names = ("diff-inventory", "review-result", "run-outcome", "review-transaction",
             "review-verdict", "publication-selection", "coverage-manifest")
    schemas = {name: json.loads(payload[f"review_sensei/schemas/{name}.schema.json"]) for name in names}
    return Installation(package, schemas, archive["hashes"]["sha256"])


def installed_review(executable: str, python_executable: str, executable_sha256: str) -> Installation:
    return _installed(executable, python_executable, executable_sha256, typed=False)


def installed_typed_review(python_executable: str, executable_sha256: str) -> Installation:
    """Only the isolated, offline Manager fixture uses the typed build."""
    launcher = Path(python_executable).with_name("review-sensei")
    return _installed(str(launcher), python_executable, executable_sha256, typed=True)


def _installed(executable: str, python_executable: str, executable_sha256: str, *, typed: bool) -> Installation:
    """Read only files. No subprocess, reservation, import, or model request."""
    try:
        launcher = Path(executable)
        python = Path(python_executable)
        binary_dir = python.parent.resolve(strict=True)
        if (launcher.name != "review-sensei" or launcher.parent.resolve() != binary_dir
                or binary_dir.name != "bin" or not python.is_file() or not os.access(python, os.X_OK)):
            raise ValueError("reviewer is not an installed entry point")
        (metadata,) = (binary_dir.parent / "lib").glob("python3.*/site-packages/review_sensei-*.dist-info")
        if metadata.name != _DIST:
            raise ValueError("unsupported review release")
        site = metadata.parent
        verified = _verify_payload(site, typed=typed)
        _verify_launcher(site, launcher, python, executable_sha256)
        return verified
    except CodeSenseiError as exc:
        if exc.code == "review_inventory_unavailable":
            raise
    except (OSError, ValueError, RuntimeError, csv.Error):
        pass
    raise CodeSenseiError("review_artifact_mismatch",
                          ("Install the qualified offline typed ReviewSensei fixture wheel." if typed else
                           "Install the exact published ReviewSensei wheel and select its matching Python and launcher."),
                          exit_code=3)

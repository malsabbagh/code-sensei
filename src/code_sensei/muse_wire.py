"""Version-one Muse native command and session framing primitives.

Callers own executable and context admission, process limits, and terminal
interpretation. Neither primitive authorizes a native provider operation.
"""

from __future__ import annotations

from pathlib import Path
import re
import time
import uuid
from typing import Any, Callable


def new_session_id_v1() -> str:
    """Produce a Muse UUIDv7-format session on all supported Python versions."""
    value = (int(time.time() * 1000) << 80) | (7 << 76) | (uuid.uuid4().int & ((1 << 76) - 1))
    return str(uuid.UUID(int=(value & ~(3 << 62)) | (2 << 62)))


def native_argv_v1(
    binary: str, *, provider: str, session: str, workspace: Path, prompt: Path,
    native_only: bool, model: str | None = None, effort: str | None = None,
    output_schema: Path | None = None,
) -> list[str]:
    argv = [binary, "exec", "--json", "--provider", provider, "--session-id", session,
            "--preset", "empty", "--permission-profile", ":read-only", "--workspace", str(workspace),
            "--prompt-file", str(prompt), "--max-model-steps", "1", "--disable-reminders", "--disable-web-tools",
            "--disable-write", "--disable-shell", "--disable-request-user-input", "--contributor-mode", "off"]
    if native_only:
        argv.append("--no-foreign-personal-context")
    if provider == "meta":
        if model is None or effort is None:
            raise ValueError("missing Meta model or effort")
        argv += ["--model", model, "--reasoning-effort", effort, "--no-parallel-tool-calls"]
    if output_schema is not None:
        argv += ["--output-schema", str(output_schema)]
    return argv


_SESSION_SEPARATORS = re.compile(rb"\r\n|[\r\n]")


def _session_lines(raw: bytes):
    """Mirror bytes.splitlines() without allocating every frame up front."""
    start = 0
    for separator in _SESSION_SEPARATORS.finditer(raw):
        yield raw[start:separator.start()]
        start = separator.end()
    if start < len(raw):
        yield raw[start:]


def session_records_v1(
    raw: bytes, session: str, *, max_records: int, load_record: Callable[[bytes], Any],
) -> tuple[list[dict[str, Any]], str]:
    if type(max_records) is not int or max_records not in (2048, 8192):
        raise ValueError("invalid native record bound")
    rows = []
    run = None
    sequence = 0
    for line in _session_lines(raw):
        if not line:
            continue
        if len(rows) >= max_records:
            raise ValueError("invalid native record count")
        row = load_record(line)
        rows.append(row)
        if (type(row) is not dict or type(row.get("schema_version")) is not int or row["schema_version"] != 1
                or row.get("stream") != {"kind": "session", "id": session}
                or type(row.get("sequence")) is not int or row["sequence"] <= sequence):
            raise ValueError("invalid native session frame")
        sequence = row["sequence"]
        payload = row.get("payload", {})
        if type(payload) is not dict or type(row.get("payload_type", "")) is not str:
            raise ValueError("invalid native session payload")
        reference = payload.get("run_stream")
        if reference is not None:
            if type(reference) is not dict or reference.get("kind") != "run" or type(reference.get("id")) is not str:
                raise ValueError("invalid native run reference")
            if run is None:
                run = reference["id"]
            if reference["id"] != run:
                raise ValueError("more than one native run reference")
    if run is None:
        raise ValueError("missing native run reference")
    return rows, run

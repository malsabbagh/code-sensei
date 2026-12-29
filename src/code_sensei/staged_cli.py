"""Staged Gemini and Muse native wire contracts, with live admission held.

Protocol implementation is intentionally separate from approval of a real
executable, account, context and upstream route. Nothing in a task packet,
local configuration or an installed binary can appoint a live binding.
"""
from __future__ import annotations

import hashlib
import re
import tempfile
from pathlib import Path
from typing import Any

from .errors import CodeSenseiError
from .muse_experimental import _argv as _muse_argv, _session_records
from .muse_experimental import _uuid7
from .muse_response_schema import FORMAT as _MUSE_SCHEMA_FORMAT
from .process import ProcessBoundaryError, fingerprint, minimal_environment, run_bounded
from .validation import MAX_STAGE_WIRE_BYTES, canonical_bytes, loads_stage_wire

CLI_PROFILES = {"gemini-cli": "gemini.cli.headless-json.v1", "muse": "muse.cli.staged-jsonl.v1"}
MUSE_MODEL = "muse-wonder-full-1.0"
# This is the existing prepared experimental schema invocation, not a claim
# about the loaded account context or the model service's internal requests.
GEMINI_INSTRUCTION = "Use the supplied stdin context only. Return one JSON object matching the supplied stage schema."


def _refuse(message: str, *, code: str = "stage_output_incomplete", outcome: str = "unknown") -> None:
    raise CodeSenseiError(code, message, exit_code=3, effect_outcome=outcome)


def validate_cli_contract(provider: str, model: str, effort: str | None) -> dict[str, str]:
    if provider == "muse" and (model != MUSE_MODEL or effort is None):
        _refuse("Select the exact Muse Wonder Full model and an explicit native effort.",
                code="llm_route_incompatible", outcome="not_sent")
    if provider == "gemini-cli" and not re.fullmatch(r"gemini-[0-9][A-Za-z0-9.-]{0,254}", model):
        _refuse("Select a concrete Gemini model, not an automatic router.",
                code="llm_route_incompatible", outcome="not_sent")
    return {"cli_profile": CLI_PROFILES[provider], "cli_live_admission": "held"}


def native_cli_binding(provider: str) -> tuple[str, str]:
    """Production admission stays closed; offline tests bind a counted fixture here."""
    if provider == "muse":
        _refuse("The native Muse route cannot prove full context exclusion for this staged run.",
                code="provider_context_exclusion_unsupported", outcome="not_sent")
    _refuse("Gemini CLI staged execution requires independent exact-route and context qualification.",
            code="stage_route_unavailable", outcome="not_sent")


def _check_pin(pin: tuple[str, str], *, after_launch: bool = False) -> None:
    try:
        if fingerprint(pin[0]) == pin[1]:
            return
    except (OSError, ProcessBoundaryError):
        pass
    _refuse("The staged CLI executable differs from its selected fingerprint.",
            code="stage_route_unavailable", outcome="unknown" if after_launch else "not_sent")


def preflight_cli_route(provider: str) -> None:
    _check_pin(native_cli_binding(provider))


def _record(value: Any) -> dict[str, Any]:
    if type(value) is not dict:
        _refuse("The staged native result contains an invalid record.")
    return value


def _count(value: Any) -> int | None:
    return value if type(value) is int and 0 <= value <= 2**53 - 1 else None


def _strict_text(text: Any) -> dict[str, Any]:
    if type(text) is not str:
        _refuse("The native CLI did not return one complete structured text response.")
    try:
        return loads_stage_wire(text.encode("utf-8"))
    except (CodeSenseiError, UnicodeError, RecursionError):
        _refuse("The native CLI response was not valid strict stage JSON.")


def _parse_gemini(raw: bytes, model: str) -> tuple[dict[str, Any], dict[str, int]]:
    try:
        whole = loads_stage_wire(raw)
    except CodeSenseiError:
        _refuse("Gemini CLI did not return one complete JSON envelope.")
    if (not {"response", "stats"} <= set(whole) or set(whole) - {"session_id", "response", "stats"}
            or ("session_id" in whole and type(whole["session_id"]) is not str)):
        _refuse("Gemini CLI returned an error, warning, or unknown envelope.")
    stats = _record(whole["stats"])
    models = _record(stats.get("models"))
    if set(models) != {model}:
        _refuse("Gemini CLI did not report only the selected model in its aggregate statistics.")
    metrics = _record(models[model])
    api = _record(metrics.get("api"))
    tools = _record(stats.get("tools"))
    files = _record(stats.get("files"))
    if (_count(api.get("totalRequests")) != 1 or _count(api.get("totalErrors")) != 0
            or _count(tools.get("totalCalls")) != 0 or tools.get("byName") != {}
            or any(key in tools and _count(tools[key]) != 0 for key in ("totalSuccess", "totalFail"))
            or any(_count(value) != 0 for value in _record(tools.get("totalDecisions", {})).values())
            or _count(files.get("totalLinesAdded")) != 0 or _count(files.get("totalLinesRemoved")) != 0
            or stats.get("roles") or stats.get("modelRoles")):
        _refuse("Gemini CLI did not report one request, no errors, no additional roles and no tool or file effects.")
    tokens = _record(metrics.get("tokens"))
    fields = {
        "prompt": "input_tokens", "candidates": "output_tokens", "cached": "cached_input_tokens",
        "total": "total_tokens", "thoughts": "reasoning_tokens",
    }
    usage = {}
    for source, target in fields.items():
        if source in tokens:
            count = _count(tokens[source])
            if count is None:
                _refuse("Gemini CLI reported an invalid token counter.")
            usage[target] = count
    # A telemetry row can echo the requested model; it is not observed identity.
    return _strict_text(whole.get("response")), usage


def _parse_muse(raw: bytes, session: str, model: str) -> dict[str, Any]:
    if not raw.endswith(b"\n"):
        _refuse("Muse CLI terminated without a complete native frame.")
    try:
        rows, run = _session_records(raw, session)
    except CodeSenseiError:
        _refuse("Muse CLI did not report an unambiguous native session and run.")
    links = 0
    completed = None
    for row in rows:
        kind = row.get("payload_type")
        payload = _record(row.get("payload"))
        reference = payload.get("run_stream")
        if completed is not None:
            _refuse("Muse CLI emitted extra output after its terminal result.")
        if kind == "session.run.linked":
            links += 1
            if links != 1 or reference != {"kind": "run", "id": run}:
                _refuse("Muse CLI did not bind one native run.")
        elif kind == "run.output.delta":
            if links != 1:
                _refuse("Muse CLI emitted output before binding the native run.")
        elif kind == "run.terminal.completed":
            if (links != 1 or reference != {"kind": "run", "id": run}
                    or payload.get("kind") != "run_terminal" or payload.get("terminal") != "completed"
                    or ("model" in payload and payload["model"] != model)):
                _refuse("Muse CLI did not report one matching completed run.")
            completed = payload
        else:
            _refuse("Muse CLI emitted a native event that this staged profile does not admit.")
    if completed is None:
        _refuse("Muse CLI did not report a completed run.")
    return _strict_text(completed.get("text"))


def dispatch_stage_cli(
    provider: str, model: str, prompt: str, schema: dict[str, Any], *, timeout_seconds: int,
    max_input_bytes: int, effort: str | None,
) -> dict[str, Any]:
    validate_cli_contract(provider, model, effort)
    pin = native_cli_binding(provider)
    _check_pin(pin)
    usage = "unknown"
    original_stdout_digest: bytes | None = None

    def capture_output_integrity(stdout: bytes, _stderr: bytes) -> None:
        # Never retain unredacted bytes in stage artifacts or diagnostics.
        nonlocal original_stdout_digest
        original_stdout_digest = hashlib.sha256(stdout).digest()

    with tempfile.TemporaryDirectory(prefix="cs-staged-cli-") as directory:
        root = Path(directory)
        workspace = root / "workspace"
        workspace.mkdir(mode=0o700)
        if provider == "gemini-cli":
            launch = [pin[0], "--model", model, "--output-format", "json", "-p", GEMINI_INSTRUCTION]
            stdin = (prompt + "\nJSON output schema:\n" + canonical_bytes(schema).decode("utf-8") + "\n").encode("utf-8")
            stdin_size = len(stdin)
        else:
            session = _uuid7()
            prompt_file, schema_file = root / "prompt.txt", root / "output-schema.json"
            prompt_bytes = prompt.encode("utf-8")
            schema_bytes = canonical_bytes(schema)
            stdin = b""
            stdin_size = len(prompt_bytes) + len(schema_bytes)
            if stdin_size > max_input_bytes:
                _refuse("The staged native input exceeds its byte limit.", code="stage_input_capacity", outcome="not_sent")
            prompt_file.write_bytes(prompt_bytes)
            schema_file.write_bytes(schema_bytes)
            prompt_file.chmod(0o400)
            schema_file.chmod(0o400)
            launch = _muse_argv(
                {"binary": {"path": pin[0]}, "context": "native-only", "model": model,
                 "reasoning_effort": effort, "format": _MUSE_SCHEMA_FORMAT},
                provider="meta", session=session, workspace=workspace, prompt=prompt_file, output_schema=schema_file,
            )
        if stdin_size > max_input_bytes:
            _refuse("The staged native input exceeds its byte limit.", code="stage_input_capacity", outcome="not_sent")
        try:
            proc = run_bounded(
                launch, cwd=workspace, stdin=stdin, env=minimal_environment(), timeout_seconds=timeout_seconds,
                max_stdin_bytes=max_input_bytes, max_output_bytes=MAX_STAGE_WIRE_BYTES,
                on_spawn=lambda _receipt: _check_pin(pin, after_launch=True),
                _capture_private_output=capture_output_integrity,
            )
        except (OSError, ProcessBoundaryError):
            _refuse("The staged CLI process could not be settled.", code="stage_provider_failed")
        _check_pin(pin, after_launch=True)
        if (proc.exit_code != 0 or proc.timed_out or proc.cancelled or proc.output_limited
                or not proc.termination_confirmed or not proc.group_termination_confirmed or proc.stderr.strip()):
            _refuse("The staged CLI did not end with a bounded clean result.", code="stage_provider_failed")
        if original_stdout_digest != hashlib.sha256(proc.stdout).digest():
            _refuse("The staged CLI response was not available unchanged after bounded capture.")
        if provider == "gemini-cli":
            output, observed = _parse_gemini(proc.stdout, model)
            usage = {"provider": provider, "usage": observed, "total_cost_usd": "unknown"}
        else:
            output = _parse_muse(proc.stdout, session, model)
    # One controller launch, not proof of one provider-side request or its cost.
    return {"output": output, "observed_route": "unknown", "usage_cost": usage, "finish_reason": "completed", "calls": 1}

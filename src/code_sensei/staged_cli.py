"""Staged Gemini and Muse native wire contracts, with live admission held.

Protocol implementation is intentionally separate from approval of a real
executable, account, context and upstream route. Nothing in a task packet,
local configuration or an installed binary can appoint a live binding.
"""
from __future__ import annotations

import hashlib
import tempfile
from pathlib import Path
from typing import Any

from .outbound_privacy import refuse_opaque_outbound
from .errors import CodeSenseiError
from .muse_wire import native_argv_v1, new_session_id_v1, session_records_v1
from .process import ProcessBoundaryError, fingerprint, minimal_environment, run_bounded
from .provider_contracts import integration_enabled, reserve, response_cap, timeout_cap
from .staged_cli_contract import CLI_PROFILES, validate_cli_contract
from .validation import MAX_STAGE_WIRE_BYTES, canonical_bytes, loads_stage_wire

# This is the existing prepared experimental schema invocation, not a claim
# about the loaded account context or the model service's internal requests.
GEMINI_INSTRUCTION = "Use the supplied stdin context only. Return one JSON object matching the supplied stage schema."


def _refuse(message: str, *, code: str = "stage_output_incomplete", outcome: str = "unknown") -> None:
    raise CodeSenseiError(code, message, exit_code=3, effect_outcome=outcome)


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
    if set(stats) != {"models", "tools", "files"} or set(models) != {model}:
        _refuse("Gemini CLI returned unsupported statistics or did not report only the selected model.")
    metrics = _record(models[model])
    api = _record(metrics.get("api"))
    tools = _record(stats.get("tools"))
    files = _record(stats.get("files"))
    decisions = _record(tools.get("totalDecisions", {}))
    tokens = _record(metrics.get("tokens"))
    fields = {
        "prompt": "input_tokens", "candidates": "output_tokens", "cached": "cached_input_tokens",
        "total": "total_tokens", "thoughts": "reasoning_tokens",
    }
    if (set(metrics) - {"api", "tokens", "roles"} or metrics.get("roles", {}) != {}
            or set(api) - {"totalRequests", "totalErrors", "totalLatencyMs"}
            or ("totalLatencyMs" in api and _count(api["totalLatencyMs"]) is None)
            or _count(api.get("totalRequests")) != 1 or _count(api.get("totalErrors")) != 0
            or set(tools) - {"totalCalls", "totalSuccess", "totalFail", "totalDurationMs", "totalDecisions", "byName"}
            or _count(tools.get("totalCalls")) != 0 or tools.get("byName") != {}
            or any(key in tools and _count(tools[key]) != 0
                   for key in ("totalSuccess", "totalFail", "totalDurationMs"))
            or set(decisions) - {"accept", "reject", "modify", "auto_accept"}
            or any(_count(value) != 0 for value in decisions.values())
            or set(files) != {"totalLinesAdded", "totalLinesRemoved"}
            or _count(files["totalLinesAdded"]) != 0 or _count(files["totalLinesRemoved"]) != 0
            or set(tokens) - (set(fields) | {"input", "tool"})
            or any(_count(value) is None for value in tokens.values())
            or ("tool" in tokens and _count(tokens["tool"]) != 0)):
        _refuse("Gemini CLI did not report a recognized single clean request without additional roles or effects.")
    usage = {target: tokens[source] for source, target in fields.items() if source in tokens}
    # A telemetry row can echo the requested model; it is not observed identity.
    return _strict_text(whole.get("response")), usage


def _parse_muse(raw: bytes, session: str, model: str) -> dict[str, Any]:
    # The staged profile admits only link + terminal JSONL, not the shared
    # standalone reader's legacy empty-frame or bare-CR separators.
    if not raw.endswith(b"\n") or raw.count(b"\n") != 2:
        _refuse("Muse CLI did not emit exactly two complete staged JSONL frames.")
    for record in raw[:-1].split(b"\n"):
        frame = record[:-1] if record.endswith(b"\r") else record
        if not frame.strip() or b"\r" in frame:
            _refuse("Muse CLI emitted an empty frame or an unsupported staged delimiter.")
    try:
        rows, run = session_records_v1(raw, session, max_records=2048, load_record=loads_stage_wire)
    except (CodeSenseiError, ValueError):
        _refuse("Muse CLI did not report an unambiguous native session and run.")
    if len(rows) != 2 or (rows[0]["sequence"], rows[1]["sequence"]) != (1, 2):
        _refuse("Muse CLI did not emit the first two staged session frames.")
    if not run.strip() or len(run) > 128 or not run.isprintable():
        _refuse("Muse CLI did not provide a usable linked run identity.")
    links = 0
    completed = None
    for row in rows:
        if set(row) != {"schema_version", "stream", "sequence", "payload_type", "payload"}:
            _refuse("Muse CLI returned an unknown staged frame shape.")
        kind = row.get("payload_type")
        payload = _record(row.get("payload"))
        reference = payload.get("run_stream")
        if completed is not None:
            _refuse("Muse CLI emitted extra output after its terminal result.")
        if kind == "session.run.linked":
            links += 1
            if links != 1 or set(payload) != {"run_stream"} or reference != {"kind": "run", "id": run}:
                _refuse("Muse CLI did not bind one native run.")
        elif kind == "run.terminal.completed":
            required = {"kind", "terminal", "run_stream", "text"}
            if (links != 1 or not required <= set(payload) or set(payload) - (required | {"model"})
                    or reference != {"kind": "run", "id": run}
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
    max_input_bytes: int, effort: str | None, provider_contract: dict | None = None,
) -> dict[str, Any]:
    refuse_opaque_outbound()
    validate_cli_contract(provider, model, effort)
    integrated = integration_enabled()
    timeout_seconds = timeout_cap(timeout_seconds)
    if integrated:
        expected = {"provider": provider, "model": model, "mode": "cli", "origin": "native",
                    "target": "owned-executable", "endpoint_profile": CLI_PROFILES[provider],
                    "options": {"reasoning_effort": effort}}
        if provider != "gemini-cli" or provider_contract is None or any(
            provider_contract.get(key) != value for key, value in expected.items()
        ):
            _refuse("The selected native fixture cannot use this provider contract.",
                    code="provider_contract_transport_unsupported", outcome="not_sent")
    pin = native_cli_binding(provider)
    _check_pin(pin)
    usage = "unknown"
    original_stdout_digest: bytes | None = None

    def capture_output_integrity(stdout: bytes, _stderr: bytes) -> None:
        # Never retain unredacted bytes in stage artifacts or diagnostics.
        nonlocal original_stdout_digest
        original_stdout_digest = hashlib.sha256(stdout).digest()

    owner_invoked = False
    owner_outcome = "not_sent"
    intent = None
    maximum = response_cap(MAX_STAGE_WIRE_BYTES)
    try:
        with tempfile.TemporaryDirectory(prefix="cs-staged-cli-") as directory:
            root = Path(directory)
            workspace = root / "workspace"
            workspace.mkdir(mode=0o700)
            if provider == "gemini-cli":
                launch = [pin[0], "--model", model, "--output-format", "json", "-p", GEMINI_INSTRUCTION]
                stdin = (prompt + "\nJSON output schema:\n" + canonical_bytes(schema).decode("utf-8") + "\n").encode("utf-8")
                input_size = len(stdin) + len(GEMINI_INSTRUCTION.encode("utf-8"))
            else:
                session = new_session_id_v1()
                prompt_file, schema_file = root / "prompt.txt", root / "output-schema.json"
                prompt_bytes = prompt.encode("utf-8")
                schema_bytes = canonical_bytes(schema)
                stdin = b""
                input_size = len(prompt_bytes) + len(schema_bytes)
                if input_size > max_input_bytes:
                    _refuse("The staged native input exceeds its byte limit.", code="stage_input_capacity", outcome="not_sent")
                prompt_file.write_bytes(prompt_bytes)
                schema_file.write_bytes(schema_bytes)
                prompt_file.chmod(0o400)
                schema_file.chmod(0o400)
                launch = native_argv_v1(
                    pin[0], provider="meta", session=session, workspace=workspace, prompt=prompt_file,
                    native_only=True, model=model, effort=effort, output_schema=schema_file,
                )
            if input_size > max_input_bytes:
                _refuse("The staged native input exceeds its byte limit.", code="stage_input_capacity", outcome="not_sent")
            env = minimal_environment()

            def native_launch():
                return {"argv": launch[1:], "executable_sha256": pin[1], "stdin": stdin.decode("utf-8"),
                        "workspace_sha256": hashlib.sha256(str(workspace).encode()).hexdigest(),
                        "environment_sha256": hashlib.sha256(canonical_bytes(env)).hexdigest(),
                        "timeout_seconds": timeout_seconds, "max_response_bytes": maximum}

            if integrated:
                original_workspace = workspace.lstat()
                intent = reserve(native_launch(), descriptor=provider_contract, input_bytes=input_size,
                                 timeout_seconds=timeout_seconds, response_bytes=maximum)

            def check_integrated_launch():
                _check_pin(pin)
                try:
                    current_workspace = workspace.lstat()
                    if ((current_workspace.st_dev, current_workspace.st_ino)
                            == (original_workspace.st_dev, original_workspace.st_ino)
                            and not any(workspace.iterdir())):
                        return
                except OSError:
                    pass
                _refuse("The native workspace changed before the release gate.",
                        code="provider_contract_request_changed", outcome="not_sent")

            def release(_receipt):
                if intent is None:
                    _check_pin(pin, after_launch=True)
                    return
                check_integrated_launch()
                intent.begin(native_launch())
                # The claim can wait for a ledger writer while the gate is closed.
                check_integrated_launch()

            owner_invoked = True
            owner_outcome = "unknown"
            try:
                proc = run_bounded(
                    launch, cwd=workspace, stdin=stdin, env=env, timeout_seconds=timeout_seconds,
                    max_stdin_bytes=max_input_bytes, max_output_bytes=maximum,
                    on_spawn=release,
                    _capture_private_output=capture_output_integrity,
                )
            except ProcessBoundaryError as exc:
                owner_outcome = "not_sent" if exc.effect_outcome == "not_sent" else "unknown"
                _refuse("The staged CLI process could not be settled.", code="stage_provider_failed",
                        outcome=owner_outcome)
            except OSError:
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
    except CodeSenseiError as exc:
        if intent is not None:
            intent.finish("not_sent" if exc.effect_outcome == "not_sent" else "unknown")
        raise
    except OSError:
        if intent is not None:
            intent.finish(owner_outcome)
        if owner_invoked:
            _refuse("The staged CLI workspace could not be cleaned after invoking the process owner.",
                    code="stage_provider_cleanup_failed", outcome=owner_outcome)
        _refuse("The staged CLI inputs could not be prepared.",
                code="stage_provider_staging_failed", outcome="not_sent")
    if intent is not None:
        intent.finish("acknowledged", usage)
    # One controller launch, not proof of one provider-side request or its cost.
    return {"output": output, "observed_route": "unknown", "usage_cost": usage, "finish_reason": "completed", "calls": 1}

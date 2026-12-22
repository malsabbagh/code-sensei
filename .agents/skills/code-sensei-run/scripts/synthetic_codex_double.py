"""Self-contained synthetic Codex local CLI double for offline skill verification.

Reads mode from `CS_DOUBLE_MODE` (`ok`, `invalid-path`, or `timeout`) and appends
one line per invocation to `CS_DOUBLE_LOG` when set. In `timeout` mode, optionally
writes a synchronization marker to `CS_DOUBLE_READY_FILE` and sleeps for
`CS_DOUBLE_SLEEP_SECONDS` (default 15s). Uses Python stdlib only.
"""

from __future__ import annotations

import json
import os
import re
import sys
import time
from pathlib import Path


def _extract_bundle_digest(prompt_text: str) -> str:
    match = re.search(r"bundle_digest[\"'=:\s]+([0-9a-f]{64})", prompt_text)
    if match:
        return match.group(1)
    match = re.search(r"\b([0-9a-f]{64})\b", prompt_text)
    return match.group(1) if match else "0" * 64


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    mode = os.environ.get("CS_DOUBLE_MODE", "ok")
    log_path = os.environ.get("CS_DOUBLE_LOG")
    if log_path:
        with Path(log_path).open("a", encoding="utf-8") as handle:
            handle.write(f"called mode={mode}\n")
            handle.flush()

    prompt_text = ""
    if not sys.stdin.isatty():
        prompt_text = sys.stdin.read()

    if mode == "timeout":
        ready_path = os.environ.get("CS_DOUBLE_READY_FILE")
        if ready_path:
            target = Path(ready_path)
            target.parent.mkdir(parents=True, exist_ok=True)
            with target.open("w", encoding="utf-8") as handle:
                handle.write("ready\n")
                handle.flush()
                os.fsync(handle.fileno())
        sleep_seconds = float(os.environ.get("CS_DOUBLE_SLEEP_SECONDS", "15"))
        time.sleep(sleep_seconds)
        return 0

    output_last_message: Path | None = None
    for idx, token in enumerate(args):
        if token in ("--output-last-message", "-o") and idx + 1 < len(args):
            output_last_message = Path(args[idx + 1])

    bundle_digest = _extract_bundle_digest(prompt_text)
    if mode == "invalid-path":
        proposal = {
            "bundle_digest": bundle_digest,
            "changes": {
                "check.py": "# unauthorized out-of-scope edit\n",
            },
        }
    else:
        proposal = {
            "bundle_digest": bundle_digest,
            "changes": {
                "arithmetic.py": "def add(a: int, b: int) -> int:\n    return a + b\n",
            },
        }

    text = json.dumps(proposal)
    if output_last_message is not None:
        output_last_message.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(output_last_message, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, text.encode("utf-8"))
        finally:
            os.close(fd)
        os.chmod(output_last_message, 0o600)

    # Emit minimal Codex JSONL event stream on stdout.
    print(json.dumps({"type": "thread.started", "thread_id": "synthetic-thread-1"}))
    print(json.dumps({"type": "item.completed", "item": {"type": "agent_message", "text": text}}))
    print(json.dumps({"type": "turn.completed", "usage": {"input_tokens": 10, "output_tokens": 10}}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

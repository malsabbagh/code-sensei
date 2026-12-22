#!/usr/bin/python3 -I
"""Pinned inert controller fixture. It operates only on synthetic stock rules."""
import json
import os
from pathlib import Path
import sys
import time


def main():
    root = Path(__file__).parent
    if any(key in os.environ for key in ("HOME", "GH_TOKEN", "GITHUB_TOKEN", "OPENAI_API_KEY",
                                         "ACTIONS_ID_TOKEN_REQUEST_TOKEN", "ACTIONS_ID_TOKEN_REQUEST_URL",
                                         "CODEX_HOME", "XDG_CACHE_HOME", "SYNTHETIC_CANARY")):
        return 7
    if "--ignore-user-config" not in sys.argv or sys.argv[-1] != "-":
        return 8
    task = json.loads(sys.stdin.buffer.read().splitlines()[-1])
    files = task["request"]["writable_outputs"]
    if list(files) != ["rules.json"] or task["request"]["model"] != "synthetic-model":
        return 9
    with (root / "calls").open("a") as log:
        log.write("one\n")
    for _ in range(300):
        if not (root / "pause").exists():
            break
        time.sleep(.05)
    content = files["rules.json"]["content"].replace('"limit": 1', '"limit": 2')
    target = Path(sys.argv[sys.argv.index("--output-last-message") + 1])
    target.write_text(json.dumps({"bundle_digest": task["bundle_digest"], "changes": {"rules.json": content}}))
    target.chmod(0o600)
    print(json.dumps({"type": "thread.started", "thread_id": "synthetic-host"}))
    print(json.dumps({"type": "turn.completed", "usage": {"input_tokens": 6, "output_tokens": 3}}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

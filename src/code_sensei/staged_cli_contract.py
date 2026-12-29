"""Dependency-light staged native CLI route metadata and offline validation."""

from __future__ import annotations

import re

from .errors import CodeSenseiError

CLI_PROFILES = {"gemini-cli": "gemini.cli.headless-json.v1", "muse": "muse.cli.staged-jsonl.v1"}
_MUSE_MODEL = "muse-wonder-full-1.0"


def validate_cli_contract(provider: str, model: str, effort: str | None) -> dict[str, str]:
    if provider == "muse" and (model != _MUSE_MODEL or effort is None):
        raise CodeSenseiError("llm_route_incompatible",
                              "Select the exact Muse Wonder Full model and an explicit native effort.",
                              exit_code=3, effect_outcome="not_sent")
    if provider == "gemini-cli" and not re.fullmatch(r"gemini-[0-9][A-Za-z0-9.-]{0,254}", model):
        raise CodeSenseiError("llm_route_incompatible", "Select a concrete Gemini model, not an automatic router.",
                              exit_code=3, effect_outcome="not_sent")
    return {"cli_profile": CLI_PROFILES[provider], "cli_live_admission": "held"}

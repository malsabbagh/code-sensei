"""Dependency-light staged native CLI route metadata and offline validation."""

from __future__ import annotations

import re

from .errors import CodeSenseiError
from .llm_routing import staged_adapter_efforts

CLI_PROFILES = {"gemini-cli": "gemini.cli.headless-json.v1", "muse": "muse.cli.staged-jsonl.v1"}
_MUSE_MODEL = "muse-wonder-full-1.0"


def validate_cli_contract(provider: str, model: str, effort: str | None) -> dict[str, str]:
    if provider not in CLI_PROFILES:
        raise CodeSenseiError("stage_route_unavailable", "Unknown staged CLI protocol.",
                              exit_code=3, effect_outcome="not_sent")
    if provider == "muse" and (model != _MUSE_MODEL or effort not in staged_adapter_efforts(provider)):
        raise CodeSenseiError("llm_route_incompatible",
                              "Select the exact Muse Wonder Full model and an explicitly supported native effort.",
                              exit_code=3, effect_outcome="not_sent")
    if provider == "gemini-cli" and (effort is not None or not re.fullmatch(r"gemini-[0-9][A-Za-z0-9.-]{0,254}", model)):
        raise CodeSenseiError("llm_route_incompatible", "Select a concrete Gemini model without a native effort setting.",
                              exit_code=3, effect_outcome="not_sent")
    return {"cli_profile": CLI_PROFILES[provider], "cli_live_admission": "held"}

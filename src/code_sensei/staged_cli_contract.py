"""Dependency-light staged native CLI route metadata and offline validation."""

from __future__ import annotations

from .errors import CodeSenseiError
from .llm_routing import is_model_id, staged_adapter_efforts

CLI_PROFILES = {"gemini-cli": "gemini.cli.headless-json.v1", "muse": "muse.cli.staged-jsonl.v1"}


def validate_cli_contract(provider: str, model: str, effort: str | None) -> dict[str, str]:
    if provider not in CLI_PROFILES:
        raise CodeSenseiError("stage_route_unavailable", "Unknown staged CLI protocol.",
                              exit_code=3, effect_outcome="not_sent")
    if not is_model_id(model):
        raise CodeSenseiError("llm_route_incompatible",
                              "Select an explicit model ID for the staged CLI profile.",
                              exit_code=3, effect_outcome="not_sent")
    if provider == "muse" and effort not in staged_adapter_efforts(provider):
        raise CodeSenseiError("llm_route_incompatible", "Select an explicitly supported native effort for Muse.",
                              exit_code=3, effect_outcome="not_sent")
    if provider == "gemini-cli" and effort is not None:
        raise CodeSenseiError("llm_route_incompatible", "The staged Gemini CLI profile does not support native effort.",
                              exit_code=3, effect_outcome="not_sent")
    return {"cli_profile": CLI_PROFILES[provider], "cli_live_admission": "held"}

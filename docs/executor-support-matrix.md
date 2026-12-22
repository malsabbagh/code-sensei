# Executor support matrix

This matrix records the exact implementation, qualification, and refusal
boundaries for every built-in executor and configured-provider route in
`code-sensei` as of 2026-12-21 (`origin/main` base `bbd049e4f1e2f4e4e50a0340623e5fe2cf69545e`).

See the [redacted two-harness campaign report](handoff-campaign-report.md) for
the live observations behind the `codex` and `claude-code` rows, and
[handoff campaign preparation](handoff-campaign.md) for the strict Linux
`code-sensei handoff-run` admission rules.

## Safety and authority invariants

```json
{
  "delivery_authorized": false,
  "publication": null,
  "fabricated_passes": 0,
  "production_dispatch_allowed": false,
  "remote_settlement": "unknown",
  "remote_cancellation": "unknown"
}
```

These limits apply to every row. Discovering a vendor binary never registers
it, admits execution, or qualifies a route.

## Drivers and routes

| Driver | Implemented registry / fixture contract | Configured local owner route | Real observed CLI probe (2026-12-21, macOS `darwin` `arm64`) | Two-harness handoff disposition | Explicit unqualified / unsupported boundaries |
| --- | --- | --- | --- | --- | --- |
| `codex` | `1.0` / `codex-v1`, `2.2` / `codex-v1-fixture/1` (`runtime_profile` `1.0`, `codex-cli`) | `codex` in `local_provider_adapters.PROVIDERS` (`configured-provider-profile/1..5`, `codex-local/1`, `codex-route/1`: `native-chatgpt` or `existing-ollama-proxy`) | `codex-cli 0.163.0` (ChatGPT account login). Completed fresh read-only `exec --json` turns with `gpt-5.6-luna` via `native-chatgpt` and `CodexEventDecoder`; `reported_model` omitted by dialect (`null`). | **Consumer:** bounded real handoff passed (`claude-code` -> `codex`, GREEN). **Producer:** bounded real handoff passed (`codex` -> `claude-code`, GREEN), **but strict `code-sensei handoff-run` refuses Codex as producer** (`campaign_producer_model_unobservable`). | Event dialect omits `reported_model`; `configured_handoff` holds Codex-as-consumer at `campaign_observed_model_unverified`. `native_resume` and `cross_harness_resume` unsupported. `existing-ollama-proxy` route unqualified for handoff. Mac full descendant cessation unknown. Remote cancellation/settlement and hard token/cost caps unsupported. |
| `claude-code` | `2.3` / `claude-print-fixture/1` (`driver_config` `2.3`) | `claude-code` in `local_provider_adapters.PROVIDERS` (`claude-local/1`, `backend: "anthropic"`, `auth_mode: "existing-account"`) | `2.1.220 (Claude Code)` (first-party account login). Completed fresh `--no-session-persistence --tools ""` turns with `--model sonnet` (`reported_model: "claude-sonnet-5"`, `stderr_bytes: 0`). Local cancel observed (`SIGTERM` after `system/init`, exit `143`). | **Producer & consumer:** bounded real handoffs passed in both directions (`claude-code` -> `codex` and `codex` -> `claude-code`, GREEN). Strict Linux `handoff-run` permits `claude-code` producing to `codex` consuming only with current M9 actual-provider trust receipts. | `context: "exclude"` unsupported (`native-only` is partial). Non-account API-key source unsupported by owner (`local_provider_auth_source_unsupported`). `native_resume` and `cross_harness_resume` unsupported. Mac full descendant cessation unknown. Remote cancellation/settlement and hard token/cost caps unsupported. |
| `ollama` | `2.4` / `claude-ollama-fixture/1` (`driver_config` `2.4`, via `ClaudeCode(..., contract=OLLAMA_FIXTURE)`) | `claude-code` backend `"ollama"` (`runtime_closure.kind: "ollama-launch"`, saved model in `$HOME/.ollama/config.json`) | `ollama 0.40.23` present locally with saved models; **no live coding handoff executed in this campaign**. | **Unsupported** by `handoff_admission` (`campaign_route_unsupported`). | No live coding handoff qualified. `ollama-launch` requires matching `integrations.claude.models[0]` and pinned `claude` on `PATH`; automatic pulls/setup (`--yes`) refused. `native_resume`, `cross_harness_resume`, hard caps, remote cancellation and settlement unsupported. |
| `muse` | `2.9` / `muse-plain-fixture/1` (`capture_config` `2.9`, `muse-execution-handoff/1`); `2.12` / `muse-production-plain/1` (`driver_config` `2.12`, `muse-production-execution-handoff/1`) | Separate experimental Muse lifecycle (`src/code_sensei/muse_experimental.py`, `muse_production.py`); **not** in `local_provider_adapters.PROVIDERS`. | Binary present locally (`1.4.10-R6427.1`). Prior single-route macOS proposal trial recorded in [PR #38](https://github.com/malsabbagh/code-sensei/pull/38); **not** rerun in this campaign. | **Unsupported** by two-harness `handoff_admission` (`campaign_harness_unsupported`). | Production `2.12` remains closed pending owner-approved Linux systemd/cgroupv2 containment proof ([muse-shutdown.md](muse-shutdown.md)). Single Muse trial does not satisfy M12/E1 v2. Model/session/usage remain unknown under `muse_capture`. `native_resume` and `cross_harness_resume` unsupported. |
| `cursor` | `2.5` / `cursor-print-fixture/1` (`driver_config` `2.5`, `CursorCLI`, `CursorStreamDecoder`) | **None** (not in `local_provider_adapters.PROVIDERS`). | Binary present locally (`cursor-agent` `2026.10.14-941492e`); **unqualified** (fixture contract only, no live turn executed). | **Unsupported** by two-harness `handoff_admission` (`campaign_harness_unsupported`). | Live protocol, tool isolation, auth routing, cessation, and billing unqualified. Nonempty stderr refuses in fixture contract. `native_resume`, `cross_harness_resume`, hard caps, remote cancellation and settlement unsupported. |
| `antigravity` | `2.6` / `antigravity-headless-fixture/1` (`driver_config` `2.6`, `AntigravityCLI`, `AntigravityStreamDecoder`) | `antigravity` in `local_provider_adapters.PROVIDERS` (`antigravity-native/1`, `NativeAntigravityDecoder`) | Binary present locally (`agy`); **unqualified** (no live turn executed in this campaign). | **Unsupported** by two-harness `handoff_admission` (`campaign_harness_unsupported`). | Live start, structured-output enforcement, context isolation, and conversation persistence unqualified. Only `context: "include"` admitted in `local_provider_adapters`. `native_resume`, `cross_harness_resume`, hard caps, remote cancellation and settlement unsupported. |

## Host and lifetime backend matrix

| Host / OS | Process lifetime backend | Status in this campaign | Notes |
| --- | --- | --- | --- |
| macOS (`darwin` `arm64`) | `darwin-foreground-experimental` | Live two-harness bounded turns & local `SIGTERM` cancel observed | Full descendant cessation remains `unknown_on_darwin`. Strict `code-sensei handoff-run` refuses with `campaign_host_unsupported`. |
| Linux (`linux/aarch64`, Docker `29.6.2`, kernel `6.12.76-linuxkit`, `python:3.12-slim`, `--network none`) | `linux-child-subreaper` (`PR_SET_CHILD_SUBREAPER`) | **Partial Linux evidence** from `test_linux_lifetime.py`. 24 passed, 1 non-Linux case skipped, 1 error. | The passing cases covered reaping, descendant uncertainty, descriptor handling, signals and the helper gate. The driver callbacks remain unverified in this run because the image lacked `jsonschema`. No vendor CLI ran inside Docker. |
| Linux with live M9 actual-provider trust receipts | `linux-child-subreaper` | **Not yet executed** | Required for strict `code-sensei handoff-run` live admission (`handoff_admission.admit`). |
| Windows and other hosts | None qualified | **Unsupported** | POSIX descriptor-relative safe reads and Linux subreaper lifetime are not qualified on Windows. |

## Cross-cutting unsupported capabilities

All drivers and routes explicitly refuse or leave unknown:

- `native_resume` (typed refusal; `cleanup.native_resume` must equal `"unsupported"`)
- `cross_harness_resume` (typed refusal; `cleanup.cross_harness_resume` must equal `"unsupported"`)
- Same-harness two-profile substitution (refused by `handoff_preparation.validate_manifest`)
- Hard token caps and hard cost caps (no vendor-enforced ceiling; reported counters are observations, not settlement)
- Remote cancellation and remote financial settlement (remain `"unknown"`)
- Automatic provider retry or fallback to another provider/model/account
- Worker-authored or self-attested qualification receipts (`proof_not_actual_provider`, `operator_trust_missing`)
- Native PR approval or publication (`publication: null`, `delivery_authorized: false`)

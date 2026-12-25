# Redacted two-harness handoff campaign report

Date: 2026-12-21
Source base: `bbd049e4f1e2f4e4e50a0340623e5fe2cf69545e` (`origin/main`)
Scope: `malsabbagh/code-sensei#12` and `malsabbagh/code-sensei#13`

## Safety and authority invariants

```json
{
  "delivery_authorized": false,
  "publication": null,
  "fabricated_passes": 0,
  "production_dispatch_allowed": false,
  "remote_settlement": "unknown",
  "remote_cancellation": "unknown",
  "public_repos_touched": false,
  "raw_provider_transcripts_committed": false
}
```

All identifiers below are SHA-256 digests, byte counts, exit codes, elapsed
times, or redacted protocol summaries. No local user paths, account emails,
organization IDs, credentials, or raw provider transcripts are included.

This report records a single campaign at the source revision above. The
[consistency tests](../tests/test_executor_support_matrix.py) check the public
documents and synthetic refusal cases. They cannot reproduce live sessions or
establish current provider support. To update the observations, repeat the
[campaign](handoff-campaign.md) with fresh authorization and record the new
revision, host, CLI versions and redacted outcomes separately.

## Environment and host separation

| Role | Host / OS | Runtime / CLI | Auth status (redacted) |
| --- | --- | --- | --- |
| Live two-harness bounded turns & local cancel | macOS (`darwin`, `arm64`) | `claude` `2.1.220` (Claude Code) | Signed in (`firstParty` account; explicit `--model sonnet`) |
| Live two-harness bounded turns | macOS (`darwin`, `arm64`) | `codex` `0.163.0` (`native-chatgpt`) | Signed in (ChatGPT account; explicit `-m gpt-5.6-luna`) |
| Local presence check only (no live turn) | macOS (`darwin`, `arm64`) | `ollama` `0.40.23`, `muse` `1.4.10-R6427.1`, `cursor-agent` `2026.10.14-941492e`, `agy` | Not invoked for campaign turns |
| Review diff inventory (no inference) | macOS (`darwin`, `arm64`) | `review-sensei` `0.8.15` | Offline `plan --diff ... --json --diff-inventory-only` |
| Partial `PR_SET_CHILD_SUBREAPER` checks | Linux (`linux/aarch64`, Docker `29.6.2`, kernel `6.12.76-linuxkit`, `python:3.12-slim`, `--network none`) | Python `3.12.15` | The driver callbacks remain unverified in this run. No vendor CLI ran in the container. |

The live macOS CLI turns recorded `descendant_cessation: "unknown_on_darwin"`.
The separate Docker checks cannot establish whether those descendants exited.

## Disposable nonsecret fixture

- Repository: disposable local Git repo (no remote, no secrets)
- Tracked files: `arithmetic.py` (intentional `return a - b` defect in `add`),
  `test_arithmetic.py` (2 unit tests)
- Base commit: `4eb96308f8057c59d49dae7bc89b7fd4c169e77e`
- RED baseline (`python3 -B -m unittest test_arithmetic.py -v`):
  - `exit_code: 1`
  - `summary: "FAILED (failures=2)"`

## Forward campaign: `claude-code` -> `codex`

Both steps ran in fresh, non-persistent sessions with closed JSON schemas
matching `file-replacements/1` (`additionalProperties: false`, exact
`bundle_digest` `const`).

| Field | Producer (`claude-code`) | Consumer (`codex`) |
| --- | --- | --- |
| CLI version | `2.1.220` | `0.163.0` (`native-chatgpt`) |
| Requested model | `sonnet` | `gpt-5.6-luna` |
| Reported model | `claude-sonnet-5` | `null` (omitted by Codex event dialect) |
| Session SHA-256 | `833db4cfd87e9dec9c312d2b34f99b8b10f0a6f4befd2fad096082751c0ce3de` | `fa93ae4faf367950667ddd838dd8cce291f22195aed99d2d7035908f5df9e200` |
| Distinct fresh session | n/a | `true` |
| Exit code / terminal | `0` / `success` (`is_error: false`) | `0` / `turn.completed` (`decoder_error: null`) |
| Elapsed ms | `6550` | `5566` |
| Stdout bytes / SHA-256 | `10344` / `35fd7e43d590fb73885bb476b14f1148d024b512cceaa483474e8912a38f7152` | `519` / `5a1d10e3fab7bf9dd139cc5499bf25c7a0fb95f717ecf0e08559f9135df71671` |
| Stderr bytes / SHA-256 | `0` / `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` | `0` / `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| Reported usage | `input_tokens: 2`, `output_tokens: 426`, `cache_creation_input_tokens: 9709`, `cache_read_input_tokens: 0` | `input_tokens: 13698`, `output_tokens: 91`, `cost_usd: null` |
| Descendant cessation | `unknown_on_darwin` | `unknown_on_darwin` |
| Remote settlement | `unknown` | `unknown` |

- Producer artifact (`plan.txt`, `text/plain`): `389` bytes, SHA-256
  `6896776622305139eef287bd66eecceae474748f8c15ffbd02b7f28d0e1ae43c`
  (passed UTF-8 and `screen_sensitive` before consumer dispatch).
- Consumer bundle digest matched; proposed `arithmetic.py` SHA-256:
  `b414e3e8a1cc84d091471727544c353f60db59fc2bea10ee562ece77410915be`.
- Independent deterministic check after writer exit: `exit_code: 0`, `summary: "OK"`.
- Unified diff: `198` bytes, SHA-256
  `13024e481d9edcbeb73eae16cd5ebe258dd1fecff6dae4e7c2f4c5a5473c389e`.
- ReviewSensei `0.8.15` offline inventory check (`plan --diff ... --json --diff-inventory-only`):
  `exit_code: 0`, `177` bytes, inventory SHA-256
  `19e834eddc400f2f40252f1031be2990dfd704f07e3b18e8baa1ac68bfbcf2c3`, keys
  `["diff_sha256", "hunks", "paths", "schema_version"]` (no inference performed;
  not a review verdict or GitHub App approval).

## Reverse campaign: `codex` -> `claude-code`

Both steps ran in fresh sessions distinct from each other and from the forward
campaign. Note: `code-sensei handoff-run` strictly refuses Codex as producer
with `campaign_producer_model_unobservable` because the Codex JSONL event
dialect omits `reported_model`. This reverse run documents the live CLI
interoperability separately from strict admission.

| Field | Producer (`codex`) | Consumer (`claude-code`) |
| --- | --- | --- |
| CLI version | `0.163.0` (`native-chatgpt`) | `2.1.220` |
| Requested model | `gpt-5.6-luna` | `sonnet` |
| Reported model | `null` (omitted by Codex event dialect) | `claude-sonnet-5` |
| Session SHA-256 | `3173f9a81df0beddcf930d5e1664828386e51ba2c9f8070ca0a0aaf4cd1656b1` | `1defd3414f7ad4040c36e9d066b8944b3f560214d515bd88a2742d126e076229` |
| Distinct fresh session | n/a | `true` |
| Exit code / terminal | `0` / `turn.completed` (`decoder_error: null`) | `0` / `success` (`is_error: false`) |
| Elapsed ms | `5391` | `4229` |
| Stdout bytes / SHA-256 | `659` / `77620bdc581d5d3ee9e771ff61452e2025dfeaec9f9b450d2bba3f3402c12b55` | `9576` / `cd52077234eb18aad3e4ecdb61d1d3d1c063675b468651f14949628d897d427c` |
| Stderr bytes / SHA-256 | `0` / `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` | `0` / `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| Reported usage | `input_tokens: 17122`, `output_tokens: 122`, `cost_usd: null` | `input_tokens: 2`, `output_tokens: 262`, `cache_creation_input_tokens: 9714`, `cache_read_input_tokens: 0` |
| Descendant cessation | `unknown_on_darwin` | `unknown_on_darwin` |
| Remote settlement | `unknown` | `unknown` |

- Producer artifact (`plan.txt`, `text/plain`): `197` bytes, SHA-256
  `ae30b73f1d1d005daf2e577839c9fb7c9acec384807e93d7e0b0e7899088105a`
  (passed UTF-8 and `screen_sensitive` before consumer dispatch).
- Consumer bundle digest matched; proposed `arithmetic.py` SHA-256:
  `b414e3e8a1cc84d091471727544c353f60db59fc2bea10ee562ece77410915be`
  (byte-identical to the forward campaign result).
- Independent deterministic check after writer exit: `exit_code: 0`, `summary: "OK"`.
- Unified diff: `198` bytes, SHA-256
  `13024e481d9edcbeb73eae16cd5ebe258dd1fecff6dae4e7c2f4c5a5473c389e`.

## E1 local cancel observation (macOS `darwin`)

A fresh `claude-code` `2.1.220` session was launched in its own process group,
observed via its `system/init` frame, and sent local `SIGTERM`:

- `saw_init_frame: true`
- `cancelled_local: true`
- `exit_code: 143`
- `elapsed_ms: 1234`
- `stdout_bytes: 4384`, `stdout_sha256: "fe1b793c3107efcc1e6107551a38c5816c4bef3cb26398d6acd92c312fdbc876"`
- `stderr_bytes: 0`
- `remote_cancellation: "unknown"`
- `descendant_cessation: "unknown_on_darwin"`

## Partial Linux `PR_SET_CHILD_SUBREAPER` checks (Docker `linux/aarch64`)

Executed inside local Docker `29.6.2` (`python:3.12-slim`, kernel
`6.12.76-linuxkit`, `--platform linux/arm64 --network none`, repository mounted
read-only):

- `prctl(PR_SET_CHILD_SUBREAPER, 1)` returned `0`; `PR_GET_CHILD_SUBREAPER`
  returned `enabled: 1`.
- `python3 -B -m unittest tests/test_linux_lifetime.py -v`:
  - `24` passed (including `test_all_exited_grandchildren_are_reaped`,
    `test_live_detached_descendant_is_uncertain`,
    `test_live_same_group_descendant_is_uncertain`,
    `test_cancel_reaches_owned_root_after_it_joins_wrapper_group`,
    `test_control_descriptors_are_closed_before_exec`,
    `test_same_uid_target_cannot_reopen_wrapper_status_descriptor`,
    `test_signal_forwarding_preserves_wrapper_final_receipt`,
    `test_stopped_wrapper_cannot_hold_cancellation_open`,
    `test_target_killing_wrapper_cannot_supply_final_receipt`, and
    `test_gate_prevents_target_before_ready_receipt_and_release`).
  - `1` skipped (`test_non_linux_helper_never_releases_target`).
  - `1` error (`test_real_closed_gate_driver_callbacks_pass_predetermined_repetitions`):
    `ModuleNotFoundError: No module named 'jsonschema'` inside the bare
    `python:3.12-slim` image (no packages installed into the container).

The error prevented the repeated Codex and Claude fixture callbacks from
running. The 24 passing tests cover the helper and protocol cases above.
Verifying cancellation through the drivers requires rerunning the
[Linux lifetime suite](../tests/test_linux_lifetime.py) with the
[locked dependencies](../requirements-dev.lock) installed.

## Negative campaign proofs

All negative cases blocked before any consumer submission:

| Case | Result | Code / field | `controller_submissions` |
| --- | --- | --- | --- |
| Tampered handoff artifact (1 byte appended) | Blocked | `artifact_tampered` | `0` |
| Unauthorized consumer destination | Blocked | `destination_not_authorized` | `0` |
| Cross-harness native resume (`cleanup.cross_harness_resume: "supported"`) | Refused | `campaign_manifest_invalid` (`cleanup`) | `0` |
| Native resume (`cleanup.native_resume: "supported"`) | Refused | `campaign_manifest_invalid` (`cleanup`) | `0` |
| Cross-session thread mismatch (`CodexEventDecoder(mode="native_resume")`) | Refused | `native_resume_thread_mismatch` | `0` |

## Remaining open criteria (explicitly not claimed)

The campaign recorded digest-bound handoffs in both directions, local
cancellation, an offline ReviewSensei diff inventory and pre-dispatch refusals.
The Docker run established subreaper activation and the behavior of the 24
passing cases. The following remain unverified by this campaign.

1. Strict Linux-hosted `code-sensei handoff-run` execution with an installed
   wheel, `site-packages` byte binding, and independent M9 `actual_provider`
   trust receipts for both routes.
2. Live ReviewSensei model inference or GitHub App approval on the generated
   fixture patch (only offline `diff-inventory-only` ran).
3. Real-bug E1 v2 trial PR merged by user (outside disposable fixture scope).
4. Live qualification of `ollama`, `muse` (production `2.12`), `cursor`, or
   `antigravity`; see [executor-support-matrix.md](executor-support-matrix.md).
5. Remote cancellation, remote financial settlement, hard token/cost caps, or
   full macOS descendant cessation.
6. End-to-end Linux driver callbacks for cancellation before gate release.

## 2026-12-25 installed-wheel qualification update

Source base: `6f1418b22766f21a7c9e272c85acd40f14be288e` (`origin/main`) plus
consolidated preservation suite [test_autofix_preservation.py](../tests/test_autofix_preservation.py).
All identifiers below remain redacted SHA-256 digests, byte counts, exit codes,
elapsed times, or protocol summaries. No raw prompts, transcripts, credentials,
account identifiers, or local paths are included.

### Exact candidate artifacts

- Wheel: `code_sensei-0.1.0a1-py3-none-any.whl`, `782367` bytes, SHA-256
  `7ded598dec9b066b9c7109442a680e71ee89ecc296cde8d1c054c51e74147682`.
- Normalized sdist (pre-doc-update): `code_sensei-0.1.0a1.tar.gz`, `1571322`
  bytes, SHA-256
  `ee074ee24dbbca33add1906d09cc07c3d01e35e20c5639e39d38b506089a352b`.
- Locked Linux `aarch64` runtime wheels installed offline from a temporary
  wheelhouse (`attrs==26.1.0`, `jsonschema==4.26.0`,
  `jsonschema-specifications==2025.9.1`, `referencing==0.37.0`,
  `rpds-py==2026.6.3`, `typing-extensions==4.16.0`).

### Linux Docker `PR_SET_CHILD_SUBREAPER` installed-wheel results (`--network none`)

Executed inside local Docker `29.6.2` (`linux/aarch64`, kernel
`6.12.76-linuxkit`, Python `3.12.15`, `git 2.47.3`, `--network none`, exact
wheel installed into `site-packages`, no source tree mounted):

- `prctl(PR_SET_CHILD_SUBREAPER, 1)` returned `0`; `PR_GET_CHILD_SUBREAPER`
  returned `1`.
- `test_linux_lifetime` (bare `python:3.12-slim` lacked `git`; with
  `local/sensei-244-open-qualification:python312` providing `git 2.47.3`):
  **`25` passed, `1` skipped (`test_non_linux_helper_never_releases_target`),
  `0` failures, `0` errors** (resolving the prior 2026-12-21 missing-`jsonschema`
  error). All 6 closed-gate driver callback repetitions
  (`CodexFixtureContractTests` x3 and `ClaudeFixtureContractTests` x3) passed
  with `effect_outcome: "not_sent"`, `release_attempted: false`,
  `dispatch_state: "not_released"`, `termination_confirmed: true`, and
  `unaccounted_descendants: false`.
- `test_handoff_campaign`, `test_configured_handoff`, `test_artifact_handoff`,
  `test_autofix_verify`, `test_autofix_publish`: **`169` passed, `2` skipped,
  `0` failures, `0` errors**.
- `test_autofix_host` and `test_autofix_preservation`: **`39` passed, `0`
  skipped, `0` failures, `0` errors** once the container's standard system
  `python3` path alias was linked (slim base images omit it by default, and
  `autofix_host_control.py` checks it strictly, returning
  `autofix_host_isolation_unqualified` when absent).
- Combined Linux Docker installed-wheel total: **`233` passed, `3` skipped,
  `0` failures, `0` errors** across 8 suites (`236` test methods). No vendor
  CLI ran inside Docker.

### macOS installed-wheel two-harness exchange & replay recovery (`darwin` `arm64`)

Executed against the exact wheel installed in a disposable virtual environment
outside the repo (`site-packages` verified):

- Disposable Git fixture base commit: `a5d13b14af03386b81bf32bb3a672ba20f3fbf68`
  (no remote, no secrets).
- RED baseline (`test_arithmetic.py`): `exit_code: 1`, `FAILED (failures=2)`.
- Installed owner probes (real live findings, fail-closed with zero retries):
  - `code-sensei run --provider claude-code` (`claude-local/1`, `anthropic`,
    `existing-account`, `sonnet`, `2.1.220`): failed closed with
    `protocol_errors: ["claude_local_tools_mismatch"]` because `2.1.220`
    emits built-in `["StructuredOutput"]` in `system/init.tools` when
    `--json-schema` is passed.
  - `code-sensei run --provider codex` (`configured-provider-profile/5`,
    `native-chatgpt`, `gpt-5.6-luna`, `codex-cli 0.163.0`):
    - `context: "include"` failed closed with `runtime_protocol_invalid`
      (`stderr_bytes: 238`, unrelated ambient user MCP OAuth refresh error;
      `session_id` started).
    - `context: "native-only"` eliminated stderr (`stderr_bytes: 0`,
      `config_sha256: 52a6fc669d6adb4221bc763e64c229e04a6f30efa760ee6d6b9e4b18eedeb266`)
      but still failed closed with `runtime_protocol_invalid`,
      `reported_model: null`, `controller_submissions: 1`, `elapsed_ms: 18057`,
      `session_sha256: 5ee0d3cb8098b4770a36e684184634883a5bdf162ab42651ffe05d78dce02120`,
      `descendant_cessation: "unknown"`.
- Zero-duplicate-submission replay recovery on the installed `code-sensei` CLI
  (`qualify-20261225-codex-native-only`):
  - `provider-operation` replay with exact same `--key`: `same_run_id: true`,
    `controller_submissions: 1`, `elapsed_ms: 305` (no relaunch).
  - `run` replay with exact same `--key`: `same_run_id: true`,
    `controller_submissions: 1`, `identical_digest: true`, `elapsed_ms: 332`
    (no relaunch).
  - Mutated request with same `--key`: both `provider-operation` and `run`
    refused with `exit_code: 3`, `operation_key_conflict`.
- Direct bounded two-harness exchange (`claude-code` -> `codex`, distinct fresh
  sessions `true`):
  - Producer (`claude` `2.1.220`, `--model sonnet`, `reported_model:
    "claude-sonnet-5"`, `init_tools: ["StructuredOutput"]`):
    `session_sha256: d356ddfa7e7bda407a738aceb79db71a5b1f6a765c343e08872f83caea6db7a6`,
    `exit_code: 0`, `terminal_status: "success"`, `elapsed_ms: 6451`,
    `stdout_bytes: 9696`,
    `stdout_sha256: 7af3544c2dbf7dacfd668c363833b305aad3ab618a02fa96b380281cb784991e`,
    `stderr_bytes: 0`,
    `stderr_sha256: e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`,
    usage `input_tokens: 2`, `output_tokens: 390`,
    `cache_creation_input_tokens: 9554`, `cache_read_input_tokens: 0`,
    `cost_usd: 0.0423725`, `descendant_cessation: "unknown_on_darwin"`.
    Artifact (`plan.txt`): `117` bytes, SHA-256
    `d6775d59bea55bf364f98b39e08c363de30eebea9a90f432b21fb46f7b4fc69f`.
  - Consumer (`codex-cli 0.163.0`, `-m gpt-5.6-luna`, `reported_model: null`):
    `session_sha256: af0ee6a19acc285ea59bb3cd95cacae72d6ed9be559bb46ce24a42ab7b885f7a`,
    `exit_code: 0`, `terminal_status: "turn.completed"`, `elapsed_ms: 26631`,
    `stdout_bytes: 2711`,
    `stdout_sha256: 16d0cb68ab9a5ed4eba212aa0264cae2387aa36c3d4a6ba3a2370ce638589301`,
    `stderr_bytes: 238`,
    `stderr_sha256: 77161fb1928f9b354773c0b6efbb37473dd216f75b17a71e6d829436cf45fa0f`,
    usage `input_tokens: 70937`, `cached_input_tokens: 47103`,
    `cache_write_input_tokens: 0`, `output_tokens: 426`,
    `reasoning_output_tokens: 77`, `cost_usd: "unknown"`,
    `descendant_cessation: "unknown_on_darwin"`.
    Proposed `arithmetic.py`: `49` bytes, SHA-256
    `b414e3e8a1cc84d091471727544c353f60db59fc2bea10ee562ece77410915be`
    (byte-identical to 2026-12-21 campaign).
- Independent GREEN check after writer exit: `exit_code: 0`, `summary: "OK"`.

### `#122` / `#123` / `#124` preservation boundaries

Consolidated in [test_autofix_preservation.py](../tests/test_autofix_preservation.py):
- Proposal and verification results never mix with publication (`publication: null`
  on verification results; no `publication` key on proposal results).
- `#122`: rejects disputed already-passing baseline, extra out-of-scope file,
  and swapped/forged receipts; replays stored proof with `0` extra checks.
- `#123`: hosted controller recovers the original operation across a simulated
  job restart with `0` extra provider calls.
- `#124`: expected-head publisher enforces atomic `expected_head_sha` (rejecting
  moved head) and idempotent readback without duplicate writes.

### Still-unmet boundaries after 2026-12-25 refresh

1. Strict Linux `code-sensei handoff-run` with live vendor CLIs and independent
   M9 `actual_provider` trust receipts inside Linux.
2. Live owner protocol alignment for `claude-local/1` (`StructuredOutput` tool
   reporting on Claude Code `2.1.220`) and `codex-cli 0.163.0` (`native-only`
   `runtime_protocol_invalid` and ambient MCP stderr under `include`).
3. Codex `reported_model: null` event-dialect limitation
   (`campaign_producer_model_unobservable` / `campaign_observed_model_unverified`).
4. Full macOS descendant cessation (`descendant_cessation: "unknown_on_darwin"`).
5. Real-bug E1 v2 native App review on a genuine non-disposable bug.
6. Live hosted Actions runtime/PAT provisioning for `#123` and `#124`.
7. Multi-story four-tool delivery in Manager `#106`.
8. Live qualification of `ollama`, `muse` (production `2.12`), `cursor`, and
   `antigravity`; remote cancellation, settlement, and hard token/cost caps.

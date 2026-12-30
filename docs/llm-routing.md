# Explicit Code Sensei model routes

Set just the global default if all calls can use the same route. Override the
tool or a stage only when it needs a different route. For an individual call the
first applicable source wins, in this order:

| Priority | Source | Code example |
| --- | --- | --- |
| 1 | Explicit invocation or already-sealed route | `run --provider codex --model MODEL`; an approved staged architecture plan; an original AutoFix request |
| 2 | Stage process environment | `SENSEI_CODE_CODER_PROVIDER`, `SENSEI_CODE_CODER_MODEL` |
| 3 | Tool process environment | `SENSEI_CODE_PROVIDER`, `SENSEI_CODE_MODEL` |
| 4 | Global process environment | `SENSEI_PROVIDER`, `SENSEI_MODEL` |
| 5 | Repository `.sensei.yml` | Code stage, Code default, then global default |
| 6 | Existing Code native configuration | Named stage override or configured tool profile |
| 7 | None | Typed error before dispatch, never a hidden provider or model |

A blank process variable is unset. Model-only overrides may use an explicitly
configured compatible provider. A provider change cannot inherit the previous
provider's model, executable binding, profile or capability evidence. Select a
provider/model pair supported by the installed product and bind that exact pair
to an existing Code route or an explicitly declared available capability.

## Repository configuration

Place `.sensei.yml` at the selected repository root. Use actual available model
IDs in place of these examples:

```yaml
schema: 1
llm:
  default: {provider: codex, model: general-model}
  tools:
    code:
      default: {provider: codex, model: implementation-model}
      stages:
        self-reviewer: {provider: claude-code, model: review-model}
        advisory-compatibility: {provider: codex, model: compatibility-model}
```

This project's checked-in [`.sensei.yml`](../.sensei.yml) prefers the
explicit `codex/gpt-6.2-sol` pair for Code-owned planning, coding, and
self-review. **The preference alone cannot dispatch a call.** A staged
provider or model selected by YAML or environment requires an exact native
profile with a `profile_id`, explicit `qualified: true` and the capabilities
for the role. This applies even if the environment repeats a YAML value.
A missing, mismatched or unavailable profile returns a typed error before
dispatch. Reusing a provider and model across roles does not share effort
settings or qualification between different profiles.
Standalone proposals and AutoFix retain their separately selected native
bindings; the file does not activate optional advisors, independent Review,
a reasoning tier, or the first-party OpenAI API. A repository checkout or
source distribution can provide the YAML; it is not baked into the runtime
wheel.

A local checkout and an installed CLI apply the same precedence. POSIX shells
use e.g. `export SENSEI_CODE_CODER_MODEL=implementation-model`; PowerShell uses
`$env:SENSEI_CODE_CODER_MODEL = 'implementation-model'`. Repository variables in
GitHub are not automatically process environment variables: a trusted caller
must map only the documented, non-secret variables it needs. A caller can map
`SENSEI_STAGE_ROUTES` as a non-secret JSON object, e.g.
`{"code":{"advisory-compatibility":{"model":"compatibility-model"}}}`. Conflicting
named and structured definitions are rejected. Never put API keys in these
variables or in the YAML. Code's own deterministic GitHub CI does not invoke
model routes. Its separate ReviewSensei workflow uses its own pinned reusable
Review consumer, not this Code configuration.

## Stage scopes

| Model-backed use | YAML stage key | Env suffix before `_PROVIDER` / `_MODEL` / `_REASONING` |
| --- | --- | --- |
| Planning | `implementation-planner` | `IMPLEMENTATION_PLANNER` |
| Coding, including repairs | `coder` | `CODER` |
| Code self-review (not independent ReviewSensei) | `self-reviewer` | `SELF_REVIEWER` |
| Registered additional advisory call | `advisory-<id>` | `ADVISORY_<NORMALIZED_ID>` |
| Standalone configured proposal | `proposal` | `PROPOSAL` |
| New AutoFix proposal binding | `autofix-proposal` | `AUTOFIX_PROPOSAL` |

Model-backed advisory roles come from the active persona overlay, including
custom IDs. Non-alphanumeric characters normalize to underscores and names
are uppercase in process variables. Two registered roles that normalize to
the same name, or settings for an unregistered role in an active workflow, are
errors. A persona that only changes a prompt inherits the owning stage's
route. Code's pinned independent ReviewSensei child remains separately
qualified, uses its own config, and never receives the parent Code stage's
route or authority.

Use `staged-workflow explain --repository REPO --config NATIVE.json --json`
to resolve all active stages without a call. `--config` is optional when
the selected route and capability metadata are supplied by other explicit
inputs. Standalone `run --request REQ.json` requires a provider selected by
a flag, a route variable, the repository YAML or the sealed request. An
installed/configured adapter alone does not select a default. The existing
Muse adapter requires explicit `model` and `reasoning_effort` values in its
configure-provider JSON. Both must agree with the supervised request or
bundle. An existing saved profile retains its original values.
Pass the provider to `provider-context`. For `provider-budget`, pass it
explicitly or use a supervised task that specifies it. Successor and recovery
commands can read the provider from the original run. Missing history
cannot select Muse or any other adapter.

For a new AutoFix request, `code-sensei --state-dir STATE autofix route
--repository REPO --json` selects an available exact profile and emits its
configuration digest, without dispatch. Use that binding when creating the new
immutable request. Once submitted, `propose`, `read`, and recovery continue to
use the sealed request and anchored native operation rather than current
environment variables. Offline projections and reads do not need a route.
Use the explicit staged replay command to read original receipts after model
configuration changes; interrupted runs with changed inputs cannot silently
reroute or repeat an uncertain call.

## Reasoning and adapter-specific options

Use `reasoning: low`, `medium`, or `high` with a provider/model that
actually supports it. `off` requests disabling reasoning; it is not
equivalent to leaving reasoning unspecified and is rejected when the profile
cannot turn reasoning off. Additional native levels are available only if the
selected adapter and exact profile declare support. For example, use
`SENSEI_REASONING=medium`, `SENSEI_CODE_REASONING=high`, or
`SENSEI_CODE_CODER_REASONING=xhigh`. A lower route's reasoning or native
options do not transfer to a different provider or model.

Optional provider-specific settings are scoped by provider in YAML or in an
explicit invocation, not supplied as arbitrary environment flags. Code accepts
`provider_options: {codex: {reasoning_effort: xhigh}}` for a qualified Codex
route; it rejects unknown selected options and conflicts with an explicit
`reasoning` intent. `run` and `autofix route` accept `--reasoning LEVEL`
and `--provider-options FILE.json`, where the JSON file contains the
provider-keyed map itself. A standalone or AutoFix selection must match the
existing sealed profile effort exactly; changing a model or effort does not
mutate a configured profile. Keyed replay observes the original effort.

### Staged execution budgets

Use `staged-workflow explain --workflow-version 2` to inspect each active route's `budget` before
running. Every field shows its requested value, source, default and effective
limit. An explicit invocation wins, followed by stage, tool and global
environment settings, the same three scopes in `.sensei.yml`, then native
stage and default routes. Selecting a new model preserves independent limits.
Use integer values in YAML and decimal integers in the environment.

| Field | Default and behavior |
| --- | --- |
| `max_source_bytes` | 262144 bytes of selected Git text. All stages reading source must have room for the entire selection. |
| `max_input_bytes` | 1048576 bytes for the full encoded stage prompt, including instructions, escaping and metadata. |
| `timeout_seconds` | 300 seconds per provider CLI launch. An explicit timeout must fit the platform timer. Use `task.check_timeout_seconds` for independent checks and `task.build.timeout_seconds` for the build. |
| `max_calls` | One launch per stage occurrence, including one for each permitted correction. A smaller ceiling limits repair passes. Zero blocks launch. |
| `max_retries` | Zero automatic provider retries. A higher ceiling never grants a replay. `--max-repairs` independently bounds corrections after a completed stage. |
| `max_output_tokens` | Unset. Explicit values map to the selected staged API’s native token field. Native staged CLIs have no qualified token control and refuse this setting before launch. |

For example, `SENSEI_CODE_MAX_SOURCE_BYTES=3145728` with
`SENSEI_CODE_MAX_INPUT_BYTES=4194304` allows up to 3 MiB of selected text
inside a 4 MiB prompt. `SENSEI_CODE_CODER_TIMEOUT_SECONDS=600` can give just
the coder a longer deadline. The CLI equivalents are `--max-source-bytes`,
`--max-input-bytes` and `--timeout-seconds`. Use stage-specific settings if
standalone proposals share the same environment. Those operations still
require their sealed native profiles.

The stage wire and process capture each have an 8 MiB local ceiling. Public
v1 documents, individual JSON strings and JSON arrays retain their 1 MiB,
1 MiB and 4096-item bounds respectively. Each source file is validated and
screened as one string [before paging](staged-workflow.md). Increasing
`max_source_bytes` allows more total source across files. Pages share one
executor request. These byte counts make no prediction about provider context
capacity. Set `provider_options.claude-code.max_turns`
on the exact selected profile for 1–64 Claude turns, default 3. Turns inside
the CLI are distinct from controller launches and confirmed billable calls.

The [staged adapter manifest](../src/code_sensei/resources/llm/staged-adapters-v1.json)
lists the effort levels each staged transport can express. It supplies no models or
defaults. For staged calls, the exact native route must declare a matching
`reasoning:<level>` capability, for example `reasoning:xhigh` alongside
`edit`. Code carries the validated setting into the known Codex or Claude
CLI parameter, or into the explicit first-party Responses profile for an exact
model and effort admitted by the bundled capability catalog. This is requested effort, not
independent proof of actual backend effort. Missing capability fails before
any model call; there is no downgrade. No override changes a pre-approved
architecture plan or already-sealed Muse/AutoFix request.

### Direct staged provider APIs

Direct model APIs are distinct from account-backed `codex` and other native
CLI profiles. For staged planner, coder, self-review and declared advisory
roles, an explicit named route with `qualified: true`, `route_mode:
live_provider` and the role's `plan`, `edit`, `review` or `structured_output`
capability is required. Mark only independently admitted model/stage tuples
qualified. An implementation or a fixture pass is not a live qualification.

| Provider | Exact protocol | Credential |
| --- | --- | --- |
| `openai` | First-party Responses at `api.openai.com/v1/responses` | `OPENAI_API_KEY` |
| `gemini` | Native Gemini `generateContent` at `generativelanguage.googleapis.com` | `GEMINI_API_KEY` |
| `openrouter` | OpenRouter Chat Completions at `openrouter.ai/api/v1/chat/completions`, with one explicit `provider_options.openrouter.upstream` slug | `OPENROUTER_API_KEY` |
| `cloud-ollama` | Direct Ollama Cloud `ollama.com/api/chat` | `OLLAMA_API_KEY` |

No profile or env override can redirect those built-in API hosts. A generic
`openai-compatible` endpoint is not a first-party route and remains unsupported
for staged execution. `local-ollama` is not admitted for staged execution;
this is not a claim about any existing standalone capabilities. This does not change standalone `run --provider`,
configured provider profiles or the separately qualified API fixture below.

For example, after qualifying the exact route, supply this as a staged
config v2; the example intentionally does not grant qualification.

```json
{
  "schema": "sensei.code.staged-workflow-config/2",
  "default_route": {
    "provider": "openai",
    "model": "gpt-6.2-sol",
    "profile_id": "team-openai-responses",
    "route_mode": "live_provider",
    "qualified": false,
    "capabilities": ["plan", "edit", "review", "structured_output"],
    "max_output_tokens": 4096
  }
}
```

`staged-workflow explain --workflow-version 2` reports the selected protocol,
profile, model and explicit upstream, without credentials or network traffic.
An omitted effort sends no reasoning setting. An unsupported effort, missing
mandatory API credential, or absent OpenRouter upstream refuses before an
earlier stage can dispatch. Do not put credentials in native config or YAML.

These APIs receive one bounded, sanitized text request per admitted stage call,
without tools, remote filesystem grants, prior conversation, implicit retries,
or provider fallback. Ollama Cloud receives JSON instructions and the same
schema as text, not a claim of server
schema enforcement. Every result must still pass the runner's original typed
schema, scope and independent checks. A provider-reported different model,
tool/refusal or incomplete terminal does not advance the workflow. Usage and
charge are preserved only where reported; replay never estimates or invents
missing values. After an ambiguous request, reconcile the original claim,
rather than replaying it against a different provider/account. The transport is
bounded by the same POSIX process supervision used by the staged CLI runner.

The OpenRouter staged route admits no model modifier suffixes or combined
presets, including `:online`, `:free` and `@preset/…`; a variant requires its
own contract and qualification.
The active API credential travels only in the authentication header. If the
final request fields or request target contain it, the stage refuses before
dispatch.
The HTTP response must fit the wire limit and use unambiguous framing. It must
fully match any declared body length. If process redaction changes the captured
body, the stage holds rather than decoding the changed bytes. The Gemini API
can attach [opaque metadata](https://ai.google.dev/gemini-api/docs/thought-signatures)
to its final text; staged requests are independent, so that metadata is not
retained or replayed. Hosted APIs use the installed Python runtime's normal
verified TLS trust.
For example, a Mac Python installation with an absent or broken CA bundle
must be repaired by the operator; `stage_api_tls_unavailable` never relaxes
certificate verification or switches to another provider.

### Staged Gemini and Muse CLI protocol previews (offline only)

`gemini-cli` and `muse` have explicit offline staged protocol profiles, distinct
from the `gemini` API and standalone Muse.
`staged-workflow explain --workflow-version 3` labels these profiles
`cli_live_admission: "held"`. Each stage takes its explicit model ID from the
configured named profile. The model ID is carried through unchanged, including
any revision suffix. Muse also requires a supported native effort declared by
that route. Earlier explanation versions (1 and 2) retain their original shape
for non-held routes and refuse held native CLI previews with a message directing
callers to `--workflow-version 3`.

Offline verification uses counted executable fixtures, not real account
auth. The [Gemini headless JSON](https://geminicli.com/docs/cli/headless/)
decoder accepts one strict stage result and rejects extra models, reported
requests, roles, errors, and tool or file effects. Gemini's model-statistics
key is not independent identity evidence. Muse's offline staged profile
expects two JSONL frames for a fresh synthetic session and run, with the link
at sequence 1 and the completed response at sequence 2. It validates that
response against the stage schema. Neither preview claims an observed
upstream model or cost from those records. If process redaction would
silently change a stage response, the preview holds.

A mandatory held route stops execution before an earlier stage can dispatch.
An installed CLI, account, or `qualified: true` setting cannot open this gate.
Live execution and isolation have not been qualified; Muse's unsupported
context exclusion stays a refusal. The existing standalone Muse, staged
Codex, and staged Claude routes are unchanged. Offline recovery reuses the
original receipts and never relaunches a completed or uncertain call.

### Offline first-party Responses fixture

The private `integrations.openai_proposal` seam has only an injected synthetic
transport. It takes a pinned `openai` Responses profile, an already shaped
Code proposal plan, and an explicit unified-diff representation. It does
not resolve gateway aliases, read API keys, connect to any endpoint, or
register with a runtime. Its proposal/patch codec and injected fixture
transport are not the staged Responses adapter described above; no standalone
CLI verb, GitHub Action, or native REVIEW integration invokes that fixture.

The shared [capability catalog](../src/code_sensei/resources/llm/capabilities.json)
is versioned, non-selecting adapter data. A specified effort needs both the
matching Responses model row and the fixture profile's exact capability.
An omitted effort does not select a level or reject an otherwise explicitly
selected model merely because the model is absent from this minimal
catalog. The fixture receipt binds the catalog version and digest.
Code does not have a Chat Completions proposal adapter.

The fixture wire uses the [Responses structured-output contract](https://developers.openai.com/api/docs/guides/structured-outputs?api-mode=responses):
`text.format` with exactly a bundle digest and patch, explicit
`max_output_tokens`, no sampling parameters, and no tool or previous-turn
inputs. Output tokens include [reported reasoning usage](https://developers.openai.com/api/docs/guides/reasoning);
the fixture does not prove real token costs, retention, service qualification,
or use of a configured account. Exactly one completed assistant proposal is
accepted. Errors, incomplete output, refusal, a different observed model, and
unsupported options stop without a fallback. The result is an immutable
proposal for manual review and application.

### One-use synthetic Responses proposals

The private [proposal owner](../src/code_sensei/integrations/openai_proposal_owner.py)
accepts only a controller-supplied test transport. `preview` resolves the
`proposal` role and binds an explicit model, capability catalog, profile,
request bytes, plan, store and operation to one digest. This path always
requires a catalog entry, even when reasoning is omitted. Explicit `off`
maps to `none` only for models that support it. The preview grants no authority.

If the prompt needs private labels, the controller must keep `preview` and
`run_once` inside the same `privacy_task()`. A fresh task generates different
labels, so the old grant fails before reservation or submission. An unchanged
request with no private labels works without a shared session. To check an
existing operation after a restart, call `inspect` with the original digest.

`run_once` requires an independent, expiring controller grant for that
digest and an exact proposal credential slot fingerprint. It reserves one
submission per intent, rechecks the grant and source before sending, and
checks the source again before retaining a validated patch. The test peer
must honor the request deadline, fixed endpoint and single-attempt limits.
The owner rejects late, oversized and incomplete responses.

`inspect` reads the original receipt without sending. An interrupted
exchange or missing settlement stays uncertain. A revoked grant after
reservation leaves a consumed, unsent operation. Neither state allows a
retry. No client, credential discovery, CLI, native or AutoFix integration
is enabled. Live provider qualification and independent human review
remain separate requirements.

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

| Model-backed use | YAML stage key | Env suffix before `_PROVIDER` / `_MODEL` |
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
Muse adapter requires an explicit model in its configure-provider JSON;
its supervised request or bundle already fixes the provider and model.

For a new AutoFix request, `code-sensei --state-dir STATE autofix route
--repository REPO --json` selects an available exact profile and emits its
configuration digest, without dispatch. Use that binding when creating the new
immutable request. Once submitted, `propose`, `read`, and recovery continue to
use the sealed request and anchored native operation rather than current
environment variables. Offline projections and reads do not need a route.
Use the explicit staged replay command to read original receipts after model
configuration changes; interrupted runs with changed inputs cannot silently
reroute or repeat an uncertain call.

Code's existing account-backed Codex CLI and separately qualified native
profiles are not a direct first-party OpenAI API-key adapter. Selecting
`openai-compatible` here does not create that adapter or authorize it.

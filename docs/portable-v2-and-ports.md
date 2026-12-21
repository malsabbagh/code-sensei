# Portable Candidate v2 and Passive Sensei Core Ports (`#79`)

This document records the additive `sensei.candidate/2.0` contract and the
passive `ProviderAdapter` / `ExecutionBackend` port evaluation for Code Sensei
(Slice 8, [Code #79](https://github.com/malsabbagh/code-sensei/issues/79)).

## Additive `sensei.candidate/2.0` Contract

Module: [`src/code_sensei/portable_candidate_v2.py`](../src/code_sensei/portable_candidate_v2.py)

`sensei.candidate/1.0`, [`src/code_sensei/candidate_receipt.py`](../src/code_sensei/candidate_receipt.py),
and the historical archive verification procedure from [Code #84](https://github.com/malsabbagh/code-sensei/issues/84)
([`tests/test_cutover_history.py`](../tests/test_cutover_history.py),
[`docs/operations.md`](operations.md#reproduce-the-synthetic-archive-check))
remain **unchanged**. Historical `urn:taskalong:*` identifiers and v1 receipts
continue to verify through their documented read-only archival procedure.

All digests use lowercase 64-hex SHA-256 over canonical UTF-8 JSON:

```python
json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
```

### Closed Schemas

| Schema | Closed keys | Digest |
| --- | --- | --- |
| `sensei.source-subject/2.0` | `schema`, `repository_id`, `base_commit`, `merge_base_commit`, `commit`, `tree`, `diff_sha256`, `dirty` (`false`), `untracked_sha256` (`sha256(b"[]")`) | `source_subject_sha256` |
| `sensei.verification-contract/2.0` | `schema`, `policy_sha256`, `suite_id`, `oracle_sha256`, `fixture_sha256`, `required_roles` (sorted unique nonempty subset of `["code", "manager", "qa", "review"]`) | `verification_contract_sha256` |
| `sensei.execution-binding/2.0` | `schema`, `component` (`"manager" \| "code" \| "qa" \| "review"`), `execution_id`, `workspace_digest`, `environment_sha256`, `tool_version`, `generation_profile` | `execution_binding_sha256` |
| `sensei.candidate/2.0` | `schema`, `source_subject`, `source_subject_sha256`, `verification_contract`, `verification_contract_sha256`, `portable_identity_sha256`, `execution_binding`, `execution_binding_sha256`, `v1_projection_sha256` (`64-hex \| null`) | `portable_identity_sha256 = sha256(canonical_json({"source_subject_sha256": ..., "verification_contract_sha256": ...}))` |

### Key Separation Guarantees

- `repository_id` accepts logical slugs or non-file remote URIs and rejects
  absolute POSIX/Windows paths, `~/`, `./`, `../`, traversal segments,
  backslashes, `file:` URIs, embedded credentials, queries, and fragments.
- Checkout location is hashed into `ExecutionBinding.workspace_digest` and
  never placed inside `SourceSubject`.
- Two clean workspaces with the same source and verification contract produce
  identical `source_subject_sha256` and `portable_identity_sha256` while
  keeping distinct `execution_binding_sha256` values.
- Changed source, candidate, verification contract, dirty tracked/staged/untracked
  worktrees, and tampered digests fail closed with typed `CodeSenseiError` codes.
- `project_from_v1_candidate(...)` records the exact canonical digest of the v1
  input in `v1_projection_sha256` without mutating or rewriting v1 bytes.

## Passive `ProviderAdapter` and `ExecutionBackend` Port Evaluation

Module: [`src/code_sensei/sensei_ports.py`](../src/code_sensei/sensei_ports.py)
Tests: [`tests/test_sensei_ports.py`](../tests/test_sensei_ports.py)

We evaluated the passive `ProviderAdapter` and `ExecutionBackend` protocols
against two working local consumers (`codex` and `claude-code`) across all four
required cases using existing [`src/code_sensei/local_provider_adapters.py`](../src/code_sensei/local_provider_adapters.py)
contracts and decoders (zero duplicate runtime logic, zero peer package imports):

| Case | Admission | Evidence | Usage shape | Recovery |
| --- | --- | --- | --- | --- |
| `supported` | Equivalent (`admitted`) | Equivalent (`proposal_observed`) | **Diverged** (`codex` reports `cost_usd,input_tokens,output_tokens`; `claude-code` reports `counter_scope`) | Equivalent (`await_independent_verification`) |
| `unsupported` | Equivalent (`refused:local_provider_guarantee_unsupported`) | Equivalent (`none`) | Equivalent (`not_sent`) | Equivalent (`none_not_sent`) |
| `conflicting` | Equivalent (`admitted`) | Equivalent (`conflict_rejected`) | Equivalent (`unchanged`) | Equivalent (`hold_and_reconcile`) |
| `interrupted` | Equivalent (`admitted`) | Equivalent (`missing`) | **Diverged** (same decoder usage-schema difference) | Equivalent (`hold_and_reconcile`) |

### Recorded Deferral Decisions

Sharing a helper across consumers is **deferred** until empirical equivalence
is proven across all four dimensions (`admission`, `evidence`, `usage`, `recovery`):

- **`ProviderAdapter` shared helper: `deferred` (`shared_helper_authorized: false`).**
  Admission, evidence, and recovery outcomes match, but reported usage schemas
  genuinely differ between `codex` and `claude-code` decoders
  (`supported:usage_diverged`, `interrupted:usage_diverged`).
- **`ExecutionBackend` shared helper: `deferred` (`shared_helper_authorized: false`).**
  Current configured-provider capability reports leave `remote_cancellation`,
  `native_retry_count`, `context_isolation`, and `tool_containment` as
  `unknown` or `unqualified`. Backend isolation remains owned by Code #30.

## Ownership and Global Invariants

The owning product retains:

- credentials and authentication sources
- provider selection and routing policy
- submission claims and idempotency keys
- workspace leases and locking
- retries and cancellation handling
- worker supervision and process lifetime
- independent acceptance policy

No legacy production shim and no shared mutable state are introduced. Across
both modules, `delivery_authorized` is `false`, `publication` is `null`, and
`fabricated_passes` is `0`.

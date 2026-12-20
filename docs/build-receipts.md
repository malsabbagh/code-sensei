# Build Receipts (`sensei.code.build-receipt/1.0`)

`code-sensei` publishes a versioned, closed build receipt contract compatible with `qa-sensei` v2 (`build-receipt.schema.json`) and `manager-sensei` Stage 2 verification.

## Schemas

- `src/code_sensei/resources/schemas/v2.12/build-receipt.schema.json` (`sensei.code.build-receipt/1.0`)
- `src/code_sensei/resources/schemas/v2.12/build-verification.schema.json` (`sensei.code.build-verification/1.0`)

## Commands

```sh
# Record a build receipt bound to an exact Git base, commit, tree, and diff (with optional attestation).
code-sensei --state-dir "$STATE" build-receipt --action record --request request.json --json

# Recover the original build receipt and attestation after restart without rebuilding.
code-sensei --state-dir "$STATE" build-receipt --action read --operation-id op-build-1 --json

# Verify a build receipt against QA's observed artifact without opening State or importing internals.
code-sensei build-receipt --action verify --receipt receipt.json --observation obs.json \
  --expected expected.json --attestation attestation.json --json
```

`build-receipt --action verify` exits `0` when `source_qualified` is `true` (`lineage_status == "verified"`) and `3` otherwise.

## Verification semantics

| Fact | Meaning |
| --- | --- |
| `artifact_match` | Compares `output_sha256` and QA's `observed_artifact_sha256` only when `output_kind`, `digest_algorithm`, and `digest_scope` match identically. `true` for equal digests, `false` for conflicting ones, `null` when comparison is not possible (never equates image tags, indexes, manifests, configs, or archives). |
| `lineage_status` | `verified` requires `artifact_match == true`, `authenticated == true`, matching attestation bound to the exact receipt fields and `attestation_ref`, and matching `expected` fields. `unverified` means proof is missing or insufficient (including caller-supplied `authenticated: true` without attestation). `mismatch` means a verified conflict in artifact, source, recipe, materials, builder, platform, stage, scope, or attestation. |

Candidate (`stage: "pre_merge"`) and local landing (`stage: "landed"`) builds always receive distinct `operation_id` and `receipt_id` values even when their Git tree and `output_sha256` bytes are identical. Fixture and actual build provenance are recorded separately (`evidence_mode`: `"fixture"` or `"actual"`).

This contract grants no deployment, publication, provider, or spending authority.

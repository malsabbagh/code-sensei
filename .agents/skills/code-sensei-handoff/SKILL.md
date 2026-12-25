---
name: code-sensei-handoff
description: Freeze an actual committed Git candidate for independent review, bind candidate receipts to retained runs, and record or verify build-receipt source lineage without preselecting hashes, fabricating independent acceptance, or approving releases. Use when preparing a committed change for independent review or verifying build lineage. Not for pre-run route selection, executing implementation attempts, or approving/merging PRs or releases.
---

# `code-sensei-handoff`

Freeze an actual committed Git candidate for independent review, bind candidate receipts to retained runs, and record or verify build-receipt source lineage.

## When to use / when not to use

Use this skill after implementation work is committed to a clean Git HEAD and you need to freeze the exact candidate for independent review or verify build-receipt lineage.

Example prompts that **should** select this skill:
- "Freeze this committed story change via `requirement-handoff` and verify it stayed within permitted write scope."
- "Record and verify a `build-receipt` for this candidate commit and check whether `source_qualified` is true."
- "Bind a `sensei.candidate/1.0` manifest to a retained run with `candidate-receipt`."

Example prompts that **should not** select this skill:
- "Check which Code Sensei routes can handle this story." (Pre-run inspection and route selection; use `code-sensei-prepare`.)
- "Run a Codex proposal attempt or reconcile a timed-out run." (Implementation execution and recovery; use `code-sensei-run`.)
- "Approve this PR or publish a release based on local build checks." (Independent review and release authority; out of scope.)

## Before you start

Verify the installed CLI and handoff policy without opening any state store:

```sh
code-sensei --version
code-sensei requirement-handoff-policy --json
```

Expected:
- `code-sensei --version` prints `code-sensei 0.1.0a1 (API/schema 1.0)` (exit `0`).
- `code-sensei requirement-handoff-policy --json` exits `0` and confirms preselected hashes are forbidden and `freeze` inspects actual Git state.

Prerequisites:
- Private, operator-owned `--state-dir` with no symlinks (`symlink_path` is refused).
- Target Git repository with committed changes on a clean working tree.
- Never supply preselected candidate hashes to `admit`, never fabricate `sensei.review/1.0` blobs, and never treat `candidate_observed` (`independently_accepted: false`) as independent acceptance.

## Effects and permissions

| Operation | Reads | Writes | Network / inference / external | Explicit permission required |
| --- | --- | --- | --- | --- |
| `--version`, `requirement-handoff-policy --json` | Installed package resources | None | None | No |
| `requirement-handoff read`, `build-receipt --action read\|verify` | Existing `--state-dir` (and observation JSON for `verify`) | None | None | No |
| `requirement-handoff admit --request REQ --json` | Repo base commit, request JSON | Persists admitted story handoff record in `--state-dir` | None | Yes |
| `requirement-handoff freeze --request REQ --json` | Repo HEAD, diff from `base_commit`, developer check | Consumes one submission at entry; persists frozen candidate or rejection in `--state-dir` | Runs declared local developer check if configured | Yes |
| `requirement-handoff settle --request REQ --json` | Retained `sensei.review/1.0` blobs in `--state-dir` | Settles handoff record in `--state-dir` | None | Yes (requires genuine retained review) |
| `candidate-receipt --repository REPO --candidate FILE --run-id RUN --json` | Repo, candidate manifest, store | Persists candidate receipt (`independently_accepted: false`) in `--state-dir` | None | Yes |
| `build-receipt --action record --request REQ --json` | Request JSON | Persists build receipt in `--state-dir` | None | Yes |

## Workflow

1. **Admit the story handoff (`requirement-handoff admit`).**
   - Pass the closed `permitted_write_scope`, `base_commit`, `max_submissions`, and `story_id`.
   - Do not include preselected candidate hashes; `admit` refuses them with `preselected_hashes_forbidden` (exit `2` or `3`).
2. **Freeze the actual committed candidate (`requirement-handoff freeze`).**
   - `freeze` consumes one submission at entry before inspecting Git or running developer checks.
   - Out-of-scope edits are rejected (`unauthorized_edit`).
   - Failed developer checks are rejected (`developer_check_failed`).
   - Exceeding `max_submissions` is rejected (`submission_limit_exceeded`).
   - On success, `freeze` records the actual `candidate_commit`, `candidate_tree`, and `diff_sha256` from Git.
3. **Recover or inspect across restarts (`requirement-handoff read`).**
   - Run `requirement-handoff read --run-id RUN --json` to recover the exact frozen candidate or rejection without consuming another submission.
4. **Bind candidate receipt (`candidate-receipt`) when linking to a configured run.**
   - `candidate-receipt --repository REPO --candidate MANIFEST --run-id RUN --json` records `candidate_observed` with `independently_accepted: false`.
5. **Record and verify build lineage (`build-receipt`).**
   - Record with `build-receipt --action record --request REQ --json`.
   - Inspect with `build-receipt --action read --operation-id OP_ID --json`.
   - Verify against an observation with `build-receipt --action verify --receipt RECEIPT --observation OBS [--attestation ATT] --json`:
     - Exits `0` when `source_qualified: true` and `lineage_status: "verified"`.
     - Exits `3` when `--attestation` is omitted / `source_qualified: false` (`unverified`) or when digests/commits do not match (`mismatch`).
6. **Settle only with genuine retained review (`requirement-handoff settle`).**
   - `settle` requires retained `sensei.review/1.0` blobs in `--state-dir` matching the exact frozen candidate and `settlement_target == "journal:<story_id>:review_candidate"`. Never fabricate review blobs.

## Staged workflow non-substitution invariant

When handing off output produced via the staged workflow (`code-sensei staged-workflow`, see `docs/staged-workflow.md`):
- `WorkerProposal/v1` always has `claims_are_evidence: false` and cannot substitute for committed Git state or developer checks.
- `RepairFindings/v1` produced by `SelfReviewer` always has `self_review_only: true`, `substitutes_for_review: false`, `substitutes_for_qa: false`, `delivery_authorized: false`, and `publication: null`.
- A clean `RepairFindings/v1` never substitutes for independent `ReviewSensei` or `QASensei`, and never authorizes delivery or publication.
- Check `staged-workflow status --run-id RUN --json` before freezing to confirm `ImplementationPlanner`, `Coder`, and `SelfReviewer` receipts are `valid` (not `invalidated` by an upstream revision).

## Stop conditions

Stop immediately and report a hold if:
- `admit` returns `preselected_hashes_forbidden`.
- `freeze` returns `unauthorized_edit`, `developer_check_failed`, or `submission_limit_exceeded`.
- `build-receipt --action verify` exits `3` (`unverified` or `mismatch`).
- `settle` is requested without genuine retained `sensei.review/1.0` review blobs.

## Examples

See [references/examples.md](references/examples.md) for runnable offline examples driven by `scripts/run_handoff_examples.py`.

## Install, update, remove

See [references/install.md](references/install.md) for copying this single folder from a reviewed commit SHA, checking for custom copies, updating, and removing without touching global settings.

# Requirement-Driven Story Handoff (`code-sensei.requirement-handoff/1`)

This opt-in profile implements Code `#101` without altering the existing pinned-hash fixture in `manager_handoff.py`. Final output file hashes are **forbidden at admission** and computed only from the committed regular-file Git blobs after implementation.

## Policy & Commands

```sh
# Inspect profile capabilities without opening State.
code-sensei requirement-handoff-policy --json

# 1. Admit a story with requirements, allowed paths, checks, profile, and single-submission limits.
code-sensei --state-dir "$STATE" requirement-handoff admit --request admit.json --json

# 2. Freeze the actual committed candidate (add/modify regular files only; recomputes observed_postimages).
code-sensei --state-dir "$STATE" requirement-handoff freeze --request freeze.json --json

# 3. Retain all five original inputs using the exactly qualified Review release.
code-sensei --state-dir "$STATE" review-envelope-import --request request-envelope.json \
  --result result-envelope.json --diff candidate.diff --result-bytes result.json \
  --outcome-bytes outcome.json --wheel-sha256 "$QUALIFIED_WHEEL_SHA256" \
  --import-key "$IMPORT_KEY" --json

# 4. Settle strictly against an independent story Review (zero new inference; publication stays null).
code-sensei --state-dir "$STATE" requirement-handoff settle --request settle.json --json

# 5. Recover the latest durable phase after restart.
code-sensei --state-dir "$STATE" requirement-handoff read --run-id "$RUN_ID" --json
```

## Guardrails

- Rejects `expectations`, `expected_hashes`, `expected_postimages`, `answer_patch`, and `expected_files` at admission (`preselected_hashes_forbidden`, zero dispatches). Rejects overbroad `.` entries in `allowed_paths` and unknown keys in `limits`.
- Restricts initial profile operations to regular-file `add` and `modify` inside `allowed_paths`; refuses deletions, renames, copies, symlinks, and mode changes (`unsupported_file_operation`, `unauthorized_edit`).
- Durably consumes one submission attempt at freeze entry before inspecting Git or checks, enforcing distinct `proposal_sha256` and `diff_sha256`, matching `model_profile`, single submission per approved attempt even after a failed freeze (`submission_limit_exceeded`), and bound passing `developer_check_results`.
- Before submitting the native task, set its `extensions["code-sensei:requirement-story"]` to the four original string bindings `workflow_id`, `story_id`, `handoff_id`, and `operation_key`. This binds the **story**, not an actor. The submitted task's criteria IDs, allowed files and required checks must match the handoff; each frozen check must reference an artifact of its actual passed check. In the thin Review request, `task_context_sha256` is the sealed native task's `digest`.
- Admit the same Code TaskRun ID, task ID and revision as the private verifier run, with `policy_sha256` equal to the submitted task's review-policy digest. Settlement requires the **current accepted** run for that same repository and its owned `review-sensei` verifier receipt. Use `--allow-legacy-fixture` only for an explicitly synthetic fixture. The verifier process and later CLI readers have their own invocation identities; they must reference the **same TaskRun ID** in the shared private State. An earlier or unrelated TaskRun, a different checkout, an operator-attested Manager journal, a standalone report or an import alone cannot identify that verifier.
- Set `review.import_key` in the settle request. `review_receipt_sha256` is the digest of the **exact result-envelope file bytes**, not the import receipt or canonical JSON hash. `result_sha256` and `outcome_sha256` select the original native report files. A digest-only historical import stays readable but cannot gain missing bytes by replay; if the genuine originals exist, use a separate import key.
- The supported native result schema has **no top-level `commit`**. Do not edit review output. The native outcome identifies exact base/head; the frozen Git commits supply the ancestral merge base, tree and binary diff. The validator checks those against the original inventory, ordered paths and hunks, passed owned verifier evidence, provider/model, observed stage, approved policy, and zero unresolved blockers. The required target is `journal:<story_id>:review_candidate`; a feature Review or publication claim cannot settle a story.
- Only the pinned published ReviewSensei `0.9.5` artifact is qualified here. `0.9.6` is **not** a substitute. A valid private synthetic fixture is proof of local interoperability, not live review or a GitHub App approval. Missing matching private evidence leaves `candidate_observed`; settlement does not run Review again. A past pilot that did not declare the story in its original native task cannot be retroactively settled by constructing a new envelope or editing its evidence.
- Grants no provider, spending, publication, or delivery authority. Synthetic protocol fixtures and live provider routes remain explicitly separated via `evidence_mode` (`"fixture"` vs `"actual"`).

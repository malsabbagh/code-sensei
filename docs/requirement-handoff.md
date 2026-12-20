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

# 3. Settle strictly against an independent story Review (zero new inference; publication stays null).
code-sensei --state-dir "$STATE" requirement-handoff settle --request settle.json --json

# 4. Recover the latest durable phase after restart.
code-sensei --state-dir "$STATE" requirement-handoff read --run-id "$RUN_ID" --json
```

## Guardrails

- Rejects `expectations`, `expected_hashes`, `expected_postimages`, `answer_patch`, and `expected_files` at admission (`preselected_hashes_forbidden`, zero dispatches). Rejects overbroad `.` entries in `allowed_paths` and unknown keys in `limits`.
- Restricts initial profile operations to regular-file `add` and `modify` inside `allowed_paths`; refuses deletions, renames, copies, symlinks, and mode changes (`unsupported_file_operation`, `unauthorized_edit`).
- Durably consumes one submission attempt at freeze entry before inspecting Git or checks, enforcing distinct `proposal_sha256` and `diff_sha256`, matching `model_profile`, single submission per approved attempt even after a failed freeze (`submission_limit_exceeded`), and bound passing `developer_check_results`.
- Story settlement resolves `review_receipt_sha256`, `result_sha256`, and `outcome_sha256` to retained content-addressed blobs in State and verifies the retained `sensei.review/1.0` receipt matches the frozen candidate (`base_sha`, `head_sha`, `diff_sha256`), `exit_code == 0`, `verification.status == "verified"`, zero unresolved blocking findings, settled `recovery_state`/`effect_certainty`/`publication_status`, unique exact `covered_paths`, positive `covered_hunks`, and `settlement_target == "journal:<story_id>:review_candidate"`. Feature Reviews (`settlement_target: null`) and unbound review dicts are rejected.
- Grants no provider, spending, publication, or delivery authority. Synthetic protocol fixtures and live provider routes remain explicitly separated via `evidence_mode` (`"fixture"` vs `"actual"`).

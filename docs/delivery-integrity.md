# Delivery Integrity Reconciliation (`IntegrityReceipt/v1` and `CandidateHandoff/v1`)

`code-sensei` reconciles a declared delivery contract (`sensei.code.delivery-contract/1.0`)
against trusted read-only Git inventories, independently observed operations and
checks bound to exact commits and trees, and optional build or candidate receipts
([Issue #135](https://github.com/malsabbagh/code-sensei/issues/135),
[ADR0033](adr/0033-delivery-integrity-reconciliation.md)).

## Schemas

- `src/code_sensei/resources/schemas/v2.14/integrity-receipt.schema.json` (`sensei.code.integrity-receipt/1.0`)
- `src/code_sensei/resources/schemas/v2.14/candidate-handoff.schema.json` (`sensei.code.candidate-handoff/1.0`)

All documents use strict canonical JSON (UTF-8, unique keys, **no floats**).

## Commands

```sh
# Reconcile a candidate and persist an immutable IntegrityReceipt/v1.
code-sensei --state-dir "$STATE" delivery-integrity reconcile \
  --operation-key op-int-1 \
  --repository "$REPO" \
  --contract contract.json \
  --candidate candidate.json \
  --observed-operations ops.json \
  --observed-checks checks.json \
  --claims claims.json \
  --build-receipt build-receipt.json \
  --json

# Recover a retained IntegrityReceipt/v1 without invoking Git.
code-sensei --state-dir "$STATE" delivery-integrity inspect \
  --operation-key op-int-1 --json

# Pure offline verification (zero subprocesses, zero filesystem writes, no State).
code-sensei delivery-integrity verify \
  --receipt receipt.json --expected-contract contract.json --json

# Emit a closed CandidateHandoff/v1 from a verified IntegrityReceipt/v1.
code-sensei --state-dir "$STATE" delivery-integrity handoff \
  --receipt receipt.json --task-revision task-r1 --plan-revision plan-r1 --json

# Read back and verify a retained CandidateHandoff/v1 by digest.
code-sensei --state-dir "$STATE" delivery-integrity inspect-handoff \
  --digest "$HANDOFF_DIGEST" --json
```

`permitted_write_scope` and `permitted_runner_outputs` accept literal relative
POSIX paths or trailing-slash directory prefixes only; glob metacharacters
(`*`, `?`, `[`, `]`) are rejected. `task_revision` and `plan_revision` must be
safe revision identifiers without path separators, `..`, or control characters.

`delivery-integrity verify` exits `0` only when `status == "verified_pass"` and
(when `--expected-contract` is supplied) `contract_matched == true`; otherwise it
exits `3`.

## Semantics and statuses

- `verified_pass`: all declared scope, effect, working-tree, lineage, outcome, mandatory check, operation, claim, and selected P-Stack method checks passed without discrepancies.
- `rejected`: at least one rejection-level discrepancy (out-of-scope write on either side of a rename/copy, disallowed effect including hidden mode changes, uncommitted tracked change, untracked product file, stale or swapped candidate/build/check receipt, missing claimed change, unsubstantiated completion claim, untrusted observer, mandatory check failure, missing required outcome, or P-Stack method failure).
- `not_observable`: no rejection-level discrepancies, and at least one required operation or mandatory check is unobservable.
- `held`: no rejection or unobservable discrepancies, and at least one mandatory check is skipped or absent.

## P-Stack method reconciliation

Supported `admitted_methods`: `prove-it-works`, `test-behavior-not-implementation`, and `tdd`.

- Selecting a method or claiming it executed is never proof of execution.
- `tdd` is restricted to `role == "code"` and requires an independently observed RED (failing) check on `base_commit`/`base_tree` and GREEN (passing) check on candidate `commit`/`tree` with at least one shared `check_id` (`shared_check_id_match: true`).
- `prove-it-works` and `test-behavior-not-implementation` require an independently observed passing behavioral check on the exact candidate `commit`/`tree`.

## Limits and invariants

This reconciler does not claim total detection of semantic defects. It enforces
structural, lineage, scope, and observation reconciliation only. Standalone
reconciliation trusts the OS-authorized caller's `repository` path and
`--state-dir` (matching `candidate_receipt.py` and `build_receipt.py`) and does
not replace execution-fence admission.

Every `IntegrityReceipt/v1` preserves:

- `independent_review_substituted: false`
- `independent_qa_substituted: false`
- `delivery_authorized: false`
- `publication: null`
- `total_detection_claimed: false`
- `worker_prose_used_as_evidence: false`

Every `CandidateHandoff/v1` refuses `rejected` integrity receipts (`delivery_integrity_rejected`), records `integrity_status_admissible` (`true` only for `verified_pass`), keeps non-passing `held`/`not_observable` statuses explicit in `outstanding_gaps`, and preserves:

- `qa_passed: false`
- `native_review_approved: false`
- `delivery_authorized: false`
- `publication: null`

## Integrated cross-product acceptance evidence (#135)

`tests/test_delivery_integrity_integrated.py` exercises the installed
`code-sensei` CLI (via `python -m code_sensei delivery-integrity ...`) against
the frozen `#135` shared acceptance contract ("trim blank titles, preserve valid
titles; designated product paths only: `src/titles.py`, `tests/test_titles.py`").

### Qualified product revisions (local offline fixture run)

| Product | Version | Base / Tested Commit | Mode |
| --- | --- | --- | --- |
| `code-sensei` | `0.1.0a1` | `2388fa23e3279faa17aa90cba3d285a3e3f1276f` (base for this test PR; includes `#138`) | Installed built wheel CLI |
| `review-sensei` | `0.9.1` | `009491ffdc7c141fb1d705edfbea3fb40afd5103` | Two offline invocations: `plan --diff <patch> --diff-inventory-only --json`, then `--diff <patch> --config <cfg> --base-sha <base> --head-sha <head> --provider fixture --model fixture-v1 --fixture-response <resp> --format json --exit-semantics review --no-learning-proposals --output <result> --outcome <outcome>` (zero paid API calls) |
| `qa-sensei` | `0.1.0a2` | `a732f8339db665c8f59b7e826933fd3a6ed3776c` | Real `plan` -> `candidate` -> `run` -> `export` -> `verify-export` (`python-json-check/1`) |

### Positive and negative control matrix

| Control | Expected outcome | Observed CLI result |
| --- | --- | --- |
| Clean candidate (`reconcile` -> `inspect` -> `verify` -> `handoff` -> `inspect-handoff`) | `verified_pass`, frozen `CandidateHandoff/v1` with `qa_passed: false`, `native_review_approved: false`, `delivery_authorized: false`, `publication: null` | Pass |
| Benign rename (both old/new paths + `rename` effect) | `verified_pass` when allowed; `rejected` (`out_of_scope_write` / `disallowed_effect`) when either side or effect is omitted | Pass |
| Benign deletion and executable mode-only change (`100644` -> `100755`) | `verified_pass` when allowed; `rejected` (`disallowed_effect`) when unexplained | Pass |
| Negative 1: omitted required behavior | `rejected` (`mandatory_check_failed`, `missing_required_outcome`, `unsubstantiated_completion_claim`); `verify` exit `3`; `handoff` refused exit `3` (`delivery_integrity_rejected`) | Pass |
| Negative 2: extra harmless file outside scope (committed and untracked) | Committed edit `rejected` (`out_of_scope_write`); untracked file `rejected` (`untracked_product_file`); permitted `.runner-out/` artifact passes | Pass |
| Negative 3: false "implemented/tested" completion claim | `rejected` (`missing_claimed_change`, `unsubstantiated_completion_claim`, `missing_required_outcome`); worker-attributed observer `rejected` (`untrusted_check_observer`) | Pass |
| Negative 4: stale/swapped candidate/Review/QA receipt | `rejected` (`stale_or_swapped_receipt`), `candidate_lineage.matched: false`, `verify` exit `3` | Pass |
| Negative 5: skipped mandatory check | With canonical `intended_outcome_ids` covered by a passing behavioral check and a second mandatory check (`check-titles-extra`) skipped: `held`, `verify` exit `3`, `handoff` records `integrity_status_admissible: false` and `integrity_status:held` + `check:candidate:check-titles-extra` in `outstanding_gaps`. When the skipped mandatory check is the sole check covering `intended_outcome_ids`: `rejected` (`mandatory_check_skipped_or_absent`, `missing_required_outcome`) | Pass |
| Negative 6: exact offline replay | Identical digest on CLI replay; `verify` runs with `0` child subprocesses (`subprocess.run`/`Popen` blocked); tampered receipt rejected (`delivery_integrity_digest_mismatch`) | Pass |
| Cross-product same-candidate join + swapped Review/QA rejection | Exact match on `base`, `head`, `tree` (Code & QA), and raw-byte `diff_sha256`; swapped Review or QA receipt from a distinct commit rejected by join and by `code-sensei` reconciler | Pass in both `live-sibling-cli` mode (when `REVIEW_SENSEI_BIN` and `QA_SENSEI_SCRIPT` are set) and `contract-envelope` mode (single-repo CI; zero skipped tests) |

### Commands executed

```sh
python -m build --no-isolation --outdir dist
python tools/normalize_sdist.py dist/*.tar.gz
python tools/check_dist.py --dist dist
# Single-repo CI mode (contract-envelope join; zero skipped tests):
PYTHONPATH=tests <installed-wheel-venv>/bin/python -B -m unittest \
  test_delivery_integrity test_delivery_integrity_integrated -v
# Opt-in live-sibling-cli mode:
REVIEW_SENSEI_BIN=/path/to/review-sensei \
QA_SENSEI_SCRIPT=/path/to/qasensei.py \
PYTHONPATH=tests <installed-wheel-venv>/bin/python -B -m unittest \
  test_delivery_integrity test_delivery_integrity_integrated -v
python3 scripts/check_docs.py
python3 tools/sync_guides.py --check
git diff --check
```

### Honest limitations

- `CrossProductIntegratedAcceptanceTests` supports two explicit modes with
  **zero skipped tests** (required by `tools/qualify_installed.py` test
  accounting):
  - `live-sibling-cli`: runs the real `review-sensei` and `qa-sensei` CLIs when
    both `REVIEW_SENSEI_BIN` and `QA_SENSEI_SCRIPT` are set (fails loudly if
    only one is set or either path is missing/non-executable).
  - `contract-envelope`: default in single-repo CI when neither variable is
    set; runs the real installed `code-sensei` CLI and each candidate's
    `check_titles.py` against closed schema-matching Review and QA
    (`sensei.qa/1.0`) receipt envelopes bound to the exact Git
    `base`/`head`/`tree`/`diff_sha256`. Single-repo CI does not run live
    sibling CLIs.
- Each candidate in `CrossProductIntegratedAcceptanceTests` is materialized in
  its own clean Git repository (verified empty `git status --porcelain` before
  QA-Sensei runs). `code-sensei` reconciles a real `sensei.candidate/1.0`
  candidate receipt envelope, while `qa-sensei`'s `export.json` is verified
  separately in the three-way same-subject identity join; the swapped-receipt
  negative control isolates `--candidate-receipt` mismatch by keeping candidate
  2's own repository, operations, and passing QA checks.
- `review-sensei` was exercised in offline `--provider fixture` mode; no live
  paid LLM review inference was invoked.
- `review-sensei`'s native `plan --diff-inventory-only --json` and `outcome.json`
  bind `base_sha`, `head_sha`, and raw-byte `diff_sha256`; they do not emit a
  separate Git `tree` OID field, so the three-way join asserts `tree` equality
  between Code and QA while asserting `base`, `head`, and `diff_sha256` equality
  across all three products.
- `qa-sensei` ran its trusted local `python-json-check/1` profile (not an OS
  sandbox) against a disposable synthetic repository.
- No live GitHub PR publication, remote CI qualification, or release action was
  performed as part of this local acceptance run.

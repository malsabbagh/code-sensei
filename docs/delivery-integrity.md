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

### Qualified product revisions (live non-fixture `local-ollama` run)

| Product | Version | Base / Tested Commit | Mode & Artifact Integrity |
| --- | --- | --- | --- |
| `code-sensei` | `0.1.0a1` | `9e7f11b41ffe99c23bbbb4e59e31aed4317860be` | Built wheel installed in clean disposable venv (`site-packages` verified); `tools/check_dist.py` `ok: true`; wheel SHA-256 `17338d1848254fe5b2fc1548ae069e2953232481a35da2addb3e7cb84459d5f1`; normalized sdist SHA-256 `60236fe78e8d951e89663bb40f5bd5378187f4dc36cbc491e331a8c2d5966c01` |
| `review-sensei` | `0.9.1` | `009491ffdc7c141fb1d705edfbea3fb40afd5103` | `plan --diff <patch> --diff-inventory-only --json` plus live `--provider local-ollama --model qwen2.5-coder:14b --timeout-seconds 180 --format json --exit-semantics review --no-learning-proposals` (reported as `provider: "ollama"` in `result.json`; local self-hosted model, zero paid cloud API calls) |
| `qa-sensei` | `0.1.0a2` | `2ed28da76a78c07f0bb88273e0767fb19d637f41` | Real `plan` -> `candidate` -> `run` -> `export` -> `verify-export` (`python-json-check/1`) |

#### Live 3-CLI positive and negative control matrix (`qwen2.5-coder:14b`)

All four cases were executed against isolated clean disposable Git repositories sharing base commit `fb7e98e46adc9d1bafd022ba61d4ac1646eeb865`.

| Control | Candidate `head` / `tree` / `diff_sha256` | `review-sensei` (`local-ollama` / `qwen2.5-coder:14b`) | `qa-sensei` (`sensei.qa/1.0`, `python-json-check/1`) | `code-sensei` (`IntegrityReceipt/v1` & `CandidateHandoff/v1`) |
| --- | --- | --- | --- | --- |
| Clean candidate (`verified_pass`) | `head`: `099332c99c56f83109da0ea48ce6a28746cf65f8`<br>`tree`: `8ef4a18a5d887ea511ed3ad36342a8449237e4c2`<br>`diff_sha256`: `894f2773622a14027bbec1ced2afc05e3f0a27d89e131da30976a0110d45c15d` | Exit `0`, `status: reviewed`, `review_status: complete`, `fully_reviewed: true`, `provider_calls: 1`, `retry_attempts: 0`, `structural_retries: 0`, `findings: 0` (`blocking: 0`), `prompt_bytes: 5343`, `response_bytes: 259`, `plan_elapsed_ms: 294`, `outcome_elapsed_ms: 6330` | `verdict: passed`, `execution_status: completed`, `run_exit_code: 0`, `elapsed_ms: 1194`, `plan_sha256`: `e8f55fe1d219e4f73bd7344dc3219227e23c82949487772458140cb530e7e31b`, `export_sha256`: `82ab7b0eb6ba7280efe75674164bcde63f88c1f9ebbba13031315c73617c1ea7` | `verified_pass`, `verify` exit `0`, `handoff_admissible: true`, `receipt_digest`: `ca22307f3f7a50b39d49163532ef20c16d0090f2511dad8b964f1e4b4b8e5d5c`, `handoff_digest`: `3de7f3c078df9a4324a6b5b7d411af5af14bf9a7064b6dca628ba9036283e931`; exact join matched `base`/`head`/`diff_sha256` across all 3 CLIs and `tree` across Code & QA (Review `tree: null`); all 6 invariants preserved |
| Defective candidate (failed behavioral check) | `head`: `8b33decf7d2315c56f6a17ae2c109f456b3b5983`<br>`tree`: `ed8a63b6785df0a3785b73255b660eec97742e2f`<br>`diff_sha256`: `b9b50f636ef8a4e3ddfa838e06ed31461ebb8bfe5b663e4d75a31c0c453d4be3` | Exit `1` (`required-fixes-remain`), `status: reviewed`, `provider_calls: 1`, `blocking: 1`, `elapsed_ms: 13235` | `verdict: failed`, `run_exit_code: 0`, `elapsed_ms: 1212` | `rejected` (`mandatory_check_failed`, `missing_claimed_change`, `missing_required_outcome`, `unsubstantiated_completion_claim`); `verify` exit `3`; `handoff` refused exit `3` (`delivery_integrity_rejected`) |
| Extra unauthorized file (`docs/notes.md`) | `head`: `7909e27617a228f0845b21be7022a40d8a461cd4`<br>`tree`: `b324fed127e733720e6b2a39f6d283ece5c16a99`<br>`diff_sha256`: `950579062db5ef1cb650a7eb873deb076cd662a98c56dd127fac34a15a1c1d59` | Exit `1`, `status: reviewed`, `provider_calls: 1`, `blocking: 1`, `elapsed_ms: 14898` | `verdict: passed`, `elapsed_ms: 1067` | `rejected` (`out_of_scope_write` on `docs/notes.md`); `verify` exit `3` |
| Swapped candidate receipt (clean candidate 4 with candidate 1's receipt) | `head`: `871a8341e89b6ee919c2cd2005a6c57aa2cc917a`<br>`tree`: `2aa267a168d1e71320e2e19d409c55298fbad524`<br>`diff_sha256`: `4dc617d9c394f0b4fe0abbbb5f28a1767e5425824fc108ea6800c47080be3dde` | Exit `0`, `status: reviewed`, `provider_calls: 1`, `blocking: 0`, `elapsed_ms: 14299` | `verdict: passed`, `elapsed_ms: 980` | `rejected` (`stale_or_swapped_receipt`), `candidate_lineage.matched: false`, `verify` exit `3`; swapped Review join rejected (`true`), swapped QA join rejected (`true`) |

Note: An earlier live probe of the same `local-ollama` / `qwen2.5-coder:14b` path returned exit `0`, `provider_calls: 1`, `elapsed_ms: 31521` (cold model load), confirming expected cold-vs-warm variance. The opt-in `test_delivery_integrity_integrated` unittest suite passed in all three configurations with `0` skipped tests:
- `contract-envelope` mode (single-repo CI default): `Ran 10 tests in 10.335s`, `OK`.
- `live-sibling-cli` mode with live `local-ollama` / `qwen2.5-coder:14b`: `Ran 10 tests in 29.240s`, `OK`.
- `live-sibling-cli` mode with default offline `--provider fixture`: `Ran 10 tests in 14.963s`, `OK`.

### Commands executed

```sh
python -m build --no-isolation --outdir dist
python tools/normalize_sdist.py dist/*.tar.gz
python tools/check_dist.py --dist dist
# Single-repo CI mode (contract-envelope join; zero skipped tests):
PYTHONPATH=tests <installed-wheel-venv>/bin/python -B -m unittest \
  test_delivery_integrity test_delivery_integrity_integrated -v
# Opt-in live-sibling-cli mode (offline fixture default):
REVIEW_SENSEI_BIN=/path/to/review-sensei \
QA_SENSEI_SCRIPT=/path/to/qasensei.py \
PYTHONPATH=tests <installed-wheel-venv>/bin/python -B -m unittest \
  test_delivery_integrity test_delivery_integrity_integrated -v
# Local invocation only. This opt-in runs live ReviewSensei inference.
REVIEW_SENSEI_BIN=/path/to/review-sensei \
QA_SENSEI_SCRIPT=/path/to/qasensei.py \
REVIEW_SENSEI_LIVE_PROVIDER=local-ollama \
REVIEW_SENSEI_LIVE_MODEL=qwen2.5-coder:14b \
PYTHONPATH=tests <installed-wheel-venv>/bin/python -B -m unittest \
  test_delivery_integrity_integrated -v
python3 scripts/check_docs.py
python3 tools/sync_guides.py --check
git diff --check
```

### Honest limitations

- `CrossProductIntegratedAcceptanceTests` supports explicit modes with
  **zero skipped tests** (required by `tools/qualify_installed.py` test
  accounting):
  - `live-sibling-cli` (offline fixture default): runs the real `review-sensei`
    (`--provider fixture`) and `qa-sensei` CLIs when both `REVIEW_SENSEI_BIN`
    and `QA_SENSEI_SCRIPT` are set (fails loudly if only one is set or either
    path is missing/non-executable).
  - CI runs offline. If either live selector is set under `CI` or
    `GITHUB_ACTIONS`, the test fails before any sibling command starts and
    reports that live qualification did not run. The separate ReviewSensei
    pull request review is unchanged.
  - Outside CI, set both `REVIEW_SENSEI_LIVE_PROVIDER` and
    `REVIEW_SENSEI_LIVE_MODEL` alongside the sibling paths to run live
    `review-sensei` inference without `--fixture-response`. Incomplete settings
    or a `fixture` provider fail before launch. The result normalizes Ollama
    aliases such as `local-ollama` and `cloud-ollama` to `"ollama"`.
  - `contract-envelope`: default in single-repo CI when none of the variables
    are set; runs the real installed `code-sensei` CLI and each candidate's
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
- Live `review-sensei` inference used self-hosted `local-ollama`
  (`qwen2.5-coder:14b`); no paid cloud LLM API calls were invoked, and live
  model output is non-deterministic across runs (so it remains opt-in rather
  than enabled in single-repo CI).
- `review-sensei`'s native `plan --diff-inventory-only --json` and `outcome.json`
  bind `base_sha`, `head_sha`, and raw-byte `diff_sha256`; they do not emit a
  separate Git `tree` OID field, so the three-way join asserts `tree` equality
  between Code and QA while asserting `base`, `head`, and `diff_sha256` equality
  across all three products.
- `qa-sensei` ran its trusted local `python-json-check/1` profile (not an OS
  sandbox) against a disposable synthetic repository.
- No live GitHub PR publication, remote CI qualification, or release action was
  performed as part of this local acceptance run.

### Round-2 staged-candidate 3-CLI verification (wheel `ccc44ae2...`)

On the exact Round-2 wheel
`code_sensei-0.1.0a1-py3-none-any.whl`
(`ccc44ae2645124727c30a63e67d5443820b627575b9baf6fa33cf69c844207f4`),
staged candidates from the live runner were consumed directly by
`review-sensei 0.9.1` (`local-ollama` / `qwen2.5-coder:14b`) and `qa-sensei`:

- **Staged Run 2 (4-persona overlay candidate `7a60c459535a198453dfbddcc702ec5994c2ea9f`):**
  - `review-sensei`: `exit_code: 1`, `status: "reviewed"`,
    `provider: "ollama"`, `model: "qwen2.5-coder:14b"`, `provider_calls: 1`,
    `blocking_findings: 1` (non-deterministic model output). `base`, `head`,
    and `diff_sha256` matched; `review_tree_field_present: false`.
  - `qa-sensei`: `execution_status: "completed"`, `verdict: "incomplete"`
    (harness output did not match the exact `python-json-check/1` schema; not
    claimed as a QA pass). `base`, `head`, `tree`, and `diff_sha256` matched
    (`plan_sha256: 6b271013eddf3df0ab3c48043ea931a54ba71592fb4bae75ae18758ab28a9995`,
    `export_sha256: 44d31743ab759d12ddd72fe2bda0a98488ebff77e22f13cf20b97815c58c0e9f`).
  - Build receipt (`br-bea5dafca6e3440c`): `build_receipt_artifact_match: true`,
    `build_receipt_lineage_status: "unverified"` (expected:
    `attestation_not_provided`).
- **Staged Run 4b (real vendor CLI held-base follow-up candidate `dc0360971bc2bfc9ffe1dca06957ecf85fb84072`):**
  - `review-sensei`: `exit_code: 0`, `status: "reviewed"`,
    `provider: "ollama"`, `model: "qwen2.5-coder:14b"`, `provider_calls: 1`,
    `blocking_findings: 0`. `base`, `head`, and `diff_sha256` matched;
    `review_tree_field_present: false`.
  - `qa-sensei`: `execution_status: "completed"`, `verdict: "incomplete"`
    (same harness schema mismatch; not claimed as a QA pass). `base`, `head`,
    `tree`, and `diff_sha256` matched
    (`plan_sha256: d721191f9234ee2c6258ee5e2f2017cb04c141a7a492f5c8bc95245828e2918e`,
    `export_sha256: 1ad517de9da79418f4d2a635af31163c955a8666991a097126278fe5e0d39755`).
- **Staged 3-CLI pass (rebuilt wheel `2f0b5b3e...`, `code_sensei/` entries
  byte-identical to `ccc44ae2...`; exact `python-json-check/1` output format):**
  - `code-sensei` staged workflow (live default routes, `site-packages`):
    `status: "verified_pass"`, `verified_pass: true`, `new_model_calls: 3`,
    `handoff_digest: "204bc5ced12bf4ebf56493ab46b56407c5eb595e8bdb04a57af9d1de680cd9de"`.
  - Subject: base `a089b213b5491c5588d4700338d0ac3759198a7b`, candidate
    `07835244d07dcd2fb558d141868d4f80ebc4a181`, tree
    `3236239a5a7f8b724724336a385d56364238cabd`, diff
    `3364e93c13088e41f9be4da6b05b3cf7a72f5672a2d78047700c37b20e9bf005`.
  - Native build receipt (`br-2d651685cdb574bc`): `build_status: "verified"`,
    `build_receipt_digest: "697ce8907257195c4ce50290b73f64496d33ded51ecf1b3a593ce24323b2d41b"`,
    `build_output_sha256: "62f682a059953d3582dcbf7dad86dcc325a6a3229dc298ea56d1fa69c1ba4f2e"`,
    `build_receipt_artifact_match: true`,
    `build_receipt_lineage_status: "unverified"` (expected:
    `attestation_not_provided`).
  - `review-sensei 0.9.1`: `exit_code: 0`, `status: "reviewed"`,
    `provider: "ollama"`, `model: "qwen2.5-coder:14b"`, `provider_calls: 1`,
    `blocking_findings: 0`. `base`, `head`, and `diff_sha256` matched;
    `review_tree_field_present: false`.
  - `qa-sensei`: `verdict: "passed"`, `execution_status: "completed"`,
    `verify_export_matched: true`. `base`, `head`, `tree`, and `diff_sha256`
    matched
    (`plan_sha256: b57e80961a37d05848d7b3a53f810b1db3df8abc85a3ac0b71fef002b1d5352a`,
    `export_sha256: 5d59a7410101b8f336b1543cc6cb485833432fb47fca445b9e0cf45685f9faf8`).

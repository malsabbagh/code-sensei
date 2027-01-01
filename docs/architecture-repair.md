# One approved architecture repair

Use this opt-in profile for one confirmed ReviewSensei architecture finding on an exact Git snapshot. Code produces a detached candidate for manual inspection. The original checkout stays clean. The command never changes an architecture policy, schedules an audit, publishes, or settles a finding. See [ADR 0035](adr/0035-architecture-repair.md).

## Preview without State

For retry amplification, start with a standalone full audit. A comparison export cannot be replayed independently. Preview returns `architecture_standalone_audit_required` before dispatch if the report includes comparison history. Rerun `architecture-audit` without `--compare`. The pilot also rejects a `non_retryable` factor that claims more than one attempt, and rejects proven bounds using `shared` or `unknown` budget scopes or colliding `budget_id` values.

Use [ReviewSensei 0.9.11](https://github.com/malsabbagh/review-sensei/tree/9edf136d9387e802df6c7ef33f9a76f8a2e94340) or a compatible full-path producer. Name the `entry` point for each retry layer. The static analyzer needs those names to prove the calls. A report claiming a proven path without them returns `architecture_retry_entry_required`.

The analyzer version alone cannot establish coverage. Every aligned retry rule needs ordered source evidence for all its factors, including any peer service and client. The historical `r6/1.json` illustrates the v1 wire format. Its gateway-only row cannot be replayed as a current full-path audit. If Code reports `architecture_missing_endpoint` for that shape, regenerate the report from the pinned source trees.

Use an installed Code CLI on macOS or Linux. Keep State private and outside every source tree. Supply the current approved baseline file, its independently approved canonical digest, the exact request and report from Review, and a trusted report digest. Read the report pin from the trusted audit receipt or operator record. A digest copied from an untrusted submission establishes no provenance.

```bash
# Bash. REPO is the absolute, canonical path of a clean Git worktree.
inputs=(--repo "app=$REPO" --request request.json --report report.json
        --baseline baseline.json --approved-baseline "$BASELINE_SHA"
        --report-digest "$REPORT_DIGEST" --finding "$FINDING_ID")
# For Manager, append the independently checked export to the same array.
# inputs+=(--manager approved.json)
code-sensei architecture-repair preview "${inputs[@]}" --json > preview.json
```

Repeat `--repo ID=DIR` for **every** pinned repository. All pinned worktrees must be clean, including peer repositories. Version 1 requires complete static coverage, even for a local finding. It uses the packaged R1 schemas, rehashes the policy documents and inventory, verifies exact commit/tree/blob and line evidence and checks coverage against declared rule scopes. A contract edge needs both endpoints. An active exception, conflicting finding, unapproved baseline, changed source or crossed expiry requires clarification or a fresh audit. A disposition evaluated exactly at UTC expiry uses the new audit. The grant hashes the request, including its UTC evaluation time and exception expiries. Each admission rechecks elapsed expiries against the current clock. A historical read never reevaluates them. Partial, semantic, unsupported and inventory-only reports cannot admit work.

Manager's `sensei.manager.architecture.followup/1.0` binds the original file bytes, role, exact vector, baseline and singleton path. A proposal can be previewed. A coordinated run requires its matching approval plus the same explicit local grant as standalone. No Manager installation is needed. The request/report files must stay byte-identical for the wrapper.

## Prepare an exact grant

Inspect `.data.finding`, `.data.rule`, `.data.coverage` and `.data.proposed_scope`. Have the independent QA owner freeze the executable oracle and give you the raw frozen file SHA-256, pre-merge obligation ID and sorted mandatory IDs. Keep its materials outside product scope. Select a trusted, already qualified staged route and an existing, reviewed Python developer check. The check executes with the current interpreter and `-B` in the isolated worktree. It can execute product code. Use only trusted repositories and checks.

```bash
# Requires jq. Set ROUTE_JSON to a reviewed route file and CHECK to a tracked .py path.
# QA_IDS is a JSON array, e.g. '["CoreCLI","INT-Cold"]'. EXPIRES is UTC to seconds.
CHECK_SHA=$(shasum -a 256 "$REPO/$CHECK" | cut -d' ' -f1)
jq --slurpfile route "$ROUTE_JSON" --arg key "$KEY" --arg expiry "$EXPIRES" \
   --arg path "$CHECK" --arg hash "$CHECK_SHA" --arg frozen "$FROZEN_SHA" \
   --arg obligation "$OBLIGATION" --argjson ids "$QA_IDS" \
   '{schema:"sensei.code.architecture-plan/1.0",key:$key,expires_at:$expiry,
     evidence_mode:"actual",effect:"propose_only",scope:.data.proposed_scope,route:$route[0],
     checks:[{check_id:"ready",path:$path,sha256:$hash}],
     qa:{frozen_sha256:$frozen,obligation_id:$obligation,check_ids:$ids}}' preview.json > plan.json
inputs+=(--plan plan.json --key "$KEY")
code-sensei architecture-repair preview "${inputs[@]}" --json > grant.json
jq '.data' grant.json
```

A route has exactly the following shape. Replace the example identities with the operator-qualified provider, model, harness, route and profile. Setting a JSON flag cannot qualify a provider. Supported staged transports are `codex` and `claude-code` with matching harness name. The effective backend and billing remain provider-owned.

```json
{"provider":"codex","model":"MODEL","harness":"codex","profile_id":"PROFILE",
 "route_id":"ROUTE","qualified":true,"health":"healthy","route_mode":"live_provider",
 "capabilities":["plan","edit","review"]}
```

The preview resolves every staged route against its required capability and pins the executable path and digest. The operator attests current qualification and health through the exact grant. Code repeats this resolution before admission and each outbound stage without probing a live vendor. The runner invokes the approved absolute path and checks its SHA-256 immediately before and after each provider process. Keep the binary and its parent directories trusted throughout. These checks do not lock the filesystem. Guarded runs reject base-run reuse before invoking any guard. Code verifies the native staged replay, handoff subject, resolved routes and developer checks before freezing a candidate. Review the executable identity, exact preimage, scope, checks, QA commitments and expiry before granting authority. Only the operator supplies `APPROVAL`, the approved `.data.approval_sha256`. Keep this step separate from generating the preview. The OS user and private Store are the trust boundary. `evidence_mode` labels provenance only. **Both modes invoke the selected executable.** The test harness puts a synthetic executable first on a private PATH and never authorizes a live vendor.

```bash
code-sensei --state-dir "$STATE" architecture-repair run "${inputs[@]}" \
  --approve "$APPROVAL" --json > candidate.json
jq '.data | {state,subject,portable,developer_checks}' candidate.json
jq '.data.review' candidate.json > review-handoff.json
jq '.data.qa' candidate.json > qa-handoff.json
```

One [story route](story-routing.md) reserves one attempt of three controller call units. The [staged runner](staged-workflow.md) plans, codes once and self-reviews with a 120-second limit per call and zero repair iterations. These limits do not cap vendor retries, tokens or charges. The gate rechecks the approved input and source before each outbound stage. Only one literal, existing text file up to 64 KiB can be modified. No add, move, delete, rename, path alias, policy document or declared check edit. Use a separately authorized policy process for intentional evolution. The [portable inventory](portable-v2-and-ports.md) holds sources above 4,096 entries, 8 MiB per file or 64 MiB total, and rejects unsupported modes and dirty files. Strict JSON inputs have a 1 MiB bound. Nothing is silently truncated.

## Opt-in retry feasibility

Select `--retry-mode full --retry-evidence retry-evidence.json` alongside the
same preview and run inputs shown above. An authorized local adapter can supply
the evidence as a closed JSON record:

```json
{
  "schema": "sensei.code.retry-evidence/1.0",
  "rule_id": "RESILIENCE-001",
  "policy_sha256": "<canonical retry policy SHA-256>",
  "report_digest": "<standalone report_digest>",
  "snapshot_sha256": "<canonical request snapshot vector SHA-256>",
  "expires_at": "2099-01-01T00:00:00Z",
  "ordered_attempts": [
    {"layer": "gateway", "normalized_attempts": 3},
    {"layer": "service", "normalized_attempts": 3},
    {"layer": "http-client", "normalized_attempts": 3}
  ]
}
```

Use a short expiry for a real grant. Canonical hashes use sorted compact
UTF-8 JSON with no trailing newline, as implemented by
`code_sensei.architecture_evidence.h`. Pass the approved full baseline,
standalone report, and every repository pin to the native reader. Code
compares each factor against the Git-anchored report and independently
recalculates the projected bound and obligations. Attempts include the
initial call. The evidence document conveys facts. The plan, exact preview
approval and repository checks still grant and constrain the work.

A full preview with 27 → 9 under limit 3 holds before route selection, attempt
reservation or any provider launch. The preview identifies the gateway and
the requirement for separate authority. An unknown bound or a missing peer
factor asks for evidence rather than authorizing a retry. A 9 → 3 projection
can proceed through the normal plan and approval. To check an aligned rule
for a no-change recommendation, omit `--finding` and supply its exact
report and retry evidence. A verified 3 → 3 complete path returns `no_change`
with an empty proposed scope. The operator preview omits local repository
paths and peer source.

For a separately approved service-only experiment, use `--retry-mode partial`
on a new key, with the same evidence and a normal plan. Review its preview,
including the residual obligations, then supply **both** the ordinary
`--approve` digest and `--approve-partial PARTIAL_INTENT_SHA256` from that
partial preview. Code admits only the original target file. It retains the
remaining obligations and requires the original developer checks and frozen
QA oracle. A failed end-to-end check can still reject the partial candidate.
Independent Review and QA remain required for any compliance claim.

The planner, coder and self-reviewer receive the approved operation, owner,
layer counts, limit and projected bound in the existing task goal. The
worker's read and write scopes remain the one target file. The approved
snapshot, finding, report, policy, mode and evidence file are bound to the
run. Exact run replay checks the original input bytes and approval digests
and returns the retained result with zero new calls, even after expiry or
checkout changes. Fresh admissions still check evidence, scope and route
against the current source. Use `read` for offline history when the original
input files are unavailable. Omit both retry flags for new jobs to use the existing
standalone repair workflow. This adapter and its conformance tests work
without installing another package.

## Observe independent results

ReviewSensei's `--verify` rebuilds one snapshot at a time. Code compares the two standalone reports, including each retry layer's evidence and the attempt bound. All required QA check IDs and expected values must match across phases.

For a retry repair, include `FinalError`, `RetryBound` and `SuccessfulCall` in the plan's sorted `qa.check_ids` before approving an attempt. Preview rejects a missing check before dispatch. In both phases, each check's expected and observed values must identify the policy's `operation` and `dependency`, the edited `repair_repo_id` and `repair_path`, and the repaired layer's named `entry`.

- `RetryBound` records `proven_bound` or `total_attempts` with the frozen `policy_digest`, `scenario_sha256`, and `max_total_attempts` or `limit`. Measure the named path in each phase. The original count must match the frozen original bound even when only original QA is available. The candidate count must match the projected bound confirmed by a fresh standalone Review. An observed count above the limit can demonstrate a failure. An expected count above the limit is a policy conflict. A count on another check cannot replace this one, and other checks compare their own scenario-specific counts against their frozen expectations.
- `FinalError` records the same frozen `scenario_sha256` and `attempts` as `RetryBound`, plus the original caller-visible `error` class and stable `error_code`. The oracle must also copy those two fields into `injected_failure` at the final downstream failure and into `outgoing_failure` as the exception leaves the edited layer. Capture the values at each boundary because the service can change an exception in place. Freeze both expected snapshots to the injected class and code. The original service must match the frozen `FinalError` expectation (except `attempts` matching the counted before-phase run) before repair, and a passing candidate must preserve both that value and object identity (`propagated_last_failure` is true), even when a gateway translates the exception.
- `SuccessfulCall` supplies a known request and an immediately successful dependency response. Freeze `calls` at 1 and set `request_sha256` and `result_sha256` to the canonical JSON digests of those two values. Observe the actual call count, the request received by the dependency and the result returned to the caller. The original must pass this check. Changing the request or discarding the response leaves the candidate incomplete even if the retry count and final exception are correct.

For a retry repair, record `runtime_service` (`commit`, `tree`, `artifact_sha256`) on each of `RetryBound`, `FinalError`, and `SuccessfulCall` matching the edited repository's phase-specific build receipt and pinned commit/tree. For a cross-repository retry path, freeze `runtime_peers` in each of those three checks. Key it by every repository on the path except the edited one. Each value contains the unchanged peer's `commit` and `tree`. For a built peer, include `artifact_sha256` from its wheel receipt as well. Record what each probe actually loaded independently of the declared snapshot. The verifier compares the observations and expectations with the pinned QA context, clean source candidates and any corresponding wheel receipts. Missing peer or service evidence keeps the observation incomplete. The edited repository still needs its own build receipt in both phases.

The CodeSensei retry test uses an offline QA protocol double. It measures the imported gateway and client from separate Git checkouts and rejects either substituted peer even when the declared snapshot and service receipt stay fixed. The installed single-repository pilot below covers a different rule. Native cross-repository retry QA remains unverified.

Use the exported `before` and `after` vectors and the unchanged baseline. Run a fresh full Review audit at the candidate revision. Build separate exact wheels and run QA on the original and candidate with the **same** independently frozen obligation. Use the original base for both build receipts and the actual binary diff for each. Keep both QA export directories intact. Use the exact Review report bytes when preparing each QA index. The native build lineage is checked at observation. The initial freeze has no build claim.

```bash
code-sensei --state-dir "$STATE" architecture-repair observe --key "$KEY" \
  --baseline baseline.json --approved-baseline "$BASELINE_SHA" \
  --review-bin "$REVIEW_BIN" --request candidate.request.json --report candidate.report.json \
  --report-digest "$CANDIDATE_REPORT_DIGEST" --qa-bin "$QA_BIN" \
  --original-index "$ORIGINAL_INDEX" --original-sha256 "$ORIGINAL_INDEX_SHA" \
  --candidate-index "$CANDIDATE_INDEX" --candidate-sha256 "$CANDIDATE_INDEX_SHA" --json
```

Select trusted absolute paths for the compatible Review and QA executables. Code invokes only their read-only native replay commands. It compares the original and candidate reports, mandatory check IDs, exact expected and observed values, oracle, build receipt, artifact and subject. A candidate with the original confirmed finding or newly introduced drift stays blocked, including drift moved to another scope. Omitted QA stays missing. Supplying candidate QA without a verified candidate report returns an explicit incomplete re-audit error. A mismatched original requires an actual observed value. Missing, manual, unsupported, incomplete and failed signals remain distinct. Both the build artifacts and QA receipts must have distinct digests across phases. A matching pair records `observed` with `resolved: false`. No Code command can approve delivery or resolve cross-repository obligations. Each repository needs its own candidate and Manager must reconcile all pinned parties.

## Holds and replay

```bash
code-sensei --state-dir "$STATE" architecture-repair read --key "$KEY" --json
code-sensei --state-dir "$STATE" architecture-repair read --key "$KEY" \
  --observation "$OBSERVATION_SHA" --json
```

A successful historical read exits zero and preserves the recorded state, including holds. An attempted run that replays a hold still exits 3. Exact run replay returns the retained candidate with zero new model calls. Changed inputs under the same key conflict. Use `read` for offline history if inputs moved. Preserve the detached candidate and State. Never clear a reservation to retry. An incomplete observation (exit 3) can be supplemented with a fresh complete evidence pair without another coding attempt. A refused or held run confers no publication rights.

After interruption, inspect the exact run and attempt using `story-routing read --run-id` and `staged-workflow status --run-id` with the same State. Unknown dispatch (exit 5 on interruption) blocks overlapping work. Only after independent cessation confirmation may the OS operator supply a closed `sensei.code.architecture-cessation/1.0` JSON document containing `schema`, `run_id`, `attempt_id`, `approval_sha256`, `authority_ref`, `evidence_ref` and `resolution` (`confirmed_ceased_failed` or `confirmed_ceased_cancelled`). Verify the raw proof SHA separately.

```bash
code-sensei --state-dir "$STATE" architecture-repair reconcile --key "$KEY" \
  --cessation cessation.json --confirm "$PROOF_SHA" --json
```

Reconciliation closes the consumed attempt without resuming it. Completed or uncertain external work cannot be declared cancelled. Preserve such evidence for its owning coordinator. New work needs a new key and explicit approval.

## Reproduce installed qualification

From the matching source distribution use a clean Code environment, a build interpreter with setuptools, wheel and build, and separate trusted Review and QA installations. QA requires pip and venv. The frozen synthetic QA design must have SHA-256 `1c73f1ff6b4f7cee3b1facddca962fe54daaedf305a48648346a04c23d5ce262`. The normal standalone tests require no sibling packages.

```bash
FROZEN=tests/fixtures/architecture/qa-frozen.json
PYTHONPATH=tests ARCHITECTURE_CODE_BIN="$CODE_BIN" "$CODE_PYTHON" -B -m unittest test_architecture_repair
"$CODE_PYTHON" -B tests/architecture_pilot.py --root "$NEW_ABSOLUTE_DIR" \
  --code "$CODE_BIN" --review "$REVIEW_BIN" --qa "$QA_BIN" \
  --build-python "$BUILD_PYTHON" --frozen "$FROZEN"
# For coordinated replay use a fresh root and append --manager "$MANAGER_EXPORT_DIR".
```

The installed pilot uses the disposable Git package `layer-pilot`, a local coding protocol double, real detached Git changes, actual installed wheel checks and native Review and QA verification. Review replay on Darwin invokes Git. Process group exit can be confirmed while descendant cessation remains unknown. The observation retains both facts. This is experimental local evidence, with zero live vendor inference, remote CI or GitHub publication.

### Local pilot evidence

At Code commit `e66d9647723e9eeb2edc39b2811e332c6c696370` on macOS ARM64 with Python 3.13.12, both installed paths emitted identical Git tree `a85f3a460a6079b92f6c9647ad4bd688b84453d6` and diff SHA-256 `bba4c000a0fa0cee58d7e70a956f1f43cd998cb9c6412cfd96400bcaa7624345`. Each ran three local protocol calls (one coding pass), zero extra calls on replay, zero live inference calls and zero GitHub mutations.

| Installed wheel | Source commit | SHA-256 |
| --- | --- | --- |
| Code 0.1.0a1 | e66d9647723e9eeb2edc39b2811e332c6c696370 | 06295c357ae6c7d0542bd94418a19fc019f2a710b387487564efc14d1c04b9ea |
| Review 0.9.11 | 97bd7fa2c1f64363731d74bfc360129783a8568c | 967a478e7301424887066846f31c32763e2c9ff172beddec35110b960d6cc35a |
| QA 0.1.0a2 | e5537916a80ed2f2076040409df33a22bfd8d8e1 | 10ffa484f5b1e3ad650d998a5df38260939e5b9bbaf216e9f4a93603ba3593cc |
| Manager 0.1.0a1 (export only) | cfbc00a00946c11cc73aba1104740b87251ccb8f | 21042857c6daa889dfdcc32350154977ec4ad09b83e4ca7e11ea08a33f6ad90e |

The original `641a15a3c95c809713a954b0a6273c2a937c92f2` had confirmed drift at line 3 of `core/service.py`. The standalone candidate was `36b26c4ab690db64cb310113ed3b362927343bae` and the Manager-coordinated candidate was `8f7921c14764b895fac9c70f0ea8ead7edd2d5f9`. Both re-audits assessed the same required scope and found no drift. QA observed `ready` change from false to true for both CoreCLI and INT-Cold. Oracle SHA-256 stayed `6b5a409b9c1c385812171ca89017ee530c2e9724d5e85be893002565423a5dd0`.

The coordinated QA indexes were `43e61df1a1458d2ef022955b6e36ad5bef63d327afb1156f6c479fcf644724e8` and `a29ca83076c69aae07b383215f06bdf3591a5be6e7cff161b39274c08017518f`. Installed QA Q4 (commit `59db69e2e999dfa48ed6466ada2936feae4d886a`, wheel SHA-256 `c7598397d2587e01fefa7550388c5a7c688259114d855a62bf97fe5d8faa6871`) reverified both indexes. Swapping indexes, changing expected JSON, substituting the original report and changing baseline were all refused. These results cover the synthetic pre-merge fixture only.

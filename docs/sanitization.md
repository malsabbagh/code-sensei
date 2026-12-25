# Local Outbound Model-Context Sanitization

Code Sensei enforces **per-call local offline sanitization** on outbound model
contexts before any prompt, workspace snapshot, repair packet, or cross-CLI
handoff leaves the controller boundary (Issue #136,
[ADR 0032](adr/0032-local-model-context-sanitization.md)).

## Policy: Sanitize-and-Continue (Fail Closed on Error)

- **Per-call, not one-time intake:** sanitization runs across every outbound
  context part: persona instructions, selected AGENTS/skill guidance, approved
  story/context, fresh source excerpts, diffs, test output, retry diagnostics,
  tool results, newly fetched evidence, disposable harness workspace files,
  autofix repair prompts, and cross-CLI `sanitized-handoff` payloads.
- **Task-scoped opaque placeholders:** detected personal data and credentials
  are replaced locally with deterministic, task-scoped placeholders such as
  `<<CS_SECRET_1>>`, `<<CS_EMAIL_1>>`, `<<CS_PHONE_1>>`, `<<CS_SSN_1>>`,
  `<<CS_IPV4_1>>`, `<<CS_CRED_URL_1>>`, `<<CS_AUTH_1>>`,
  `<<CS_PRIVATE_KEY_1>>`, and `<<CS_SENSITIVE_FIELD_1>>`. Repeated occurrences
  of the same value inside a task receive the same placeholder so code and
  diagnostic relationships remain intact.
- **In-memory mapping only:** the original-to-placeholder mapping stays strictly
  in memory on `SanitizationSession`. It is never emitted in model payloads,
  `str`/`repr`, logs, diagnostics, run records, or exported receipts.
- **Whole-field and whole-section replacement:** when a sensitive span cannot be
  isolated safely, the containing field or section is replaced and counted in
  `whole_field_replacements`. This covers PEM private key blocks (closed or
  unclosed), sensitive structured object keys (`password`, `secret`, `api_key`,
  `access_token`, `client_secret`, `token`, `authorization`, `cookie`,
  `private_key`, `ssn`, `credit_card`, `tax_id`, and related variants), and
  unisolatable dense secret blocks.
- **Continue by default:** clean and sanitized contexts proceed with
  `continue_allowed: true` and `review_hold_introduced: false`.
  Note: `sanitize-and-continue` is opt-in (`sanitization_mode="reject"` remains
  the default for backward compatibility with legacy callers).
- **Fail closed:** if the sanitizer backend or an external restriction hook is
  unavailable, raises an unexpected error, or returns an invalid shape, Code
  Sensei raises `CodeSenseiError("sanitization_unavailable", ..., exit_code=3,
  effect_outcome="not_sent")` and never falls back to sending unsanitized text.

## Covered Data Categories

| Category | Examples | Placeholder |
| --- | --- | --- |
| `PRIVATE_KEY` | Closed or truncated PEM private key blocks | `<<CS_PRIVATE_KEY_N>>` |
| `CRED_URL` | `http(s)://user:pass@host/...` URLs | `<<CS_CRED_URL_N>>` |
| `AUTH` | `Authorization: Bearer/Basic/Token ...` headers and standalone Bearer values | `<<CS_AUTH_N>>` |
| `SECRET` | Well-known API keys/tokens (GitHub, OpenAI/Anthropic/Stripe-like, AWS access keys, Google API keys, Slack tokens, JWTs) and inline secret assignments | `<<CS_SECRET_N>>` |
| `SENSITIVE_FIELD` | Sensitive object keys (non-empty) and unisolatable dense base64/token blocks | `<<CS_SENSITIVE_FIELD_N>>` |
| `EMAIL` | Email addresses | `<<CS_EMAIL_N>>` |
| `CREDIT_CARD` | Luhn-valid payment card numbers (with separators or standard PAN length/prefix) | `<<CS_CREDIT_CARD_N>>` |
| `PHONE` | US and international E.164 phone numbers | `<<CS_PHONE_N>>` |
| `SSN` | US Social Security Number format | `<<CS_SSN_N>>` |
| `IPV4` | Dotted-quad IPv4 addresses | `<<CS_IPV4_N>>` |

## Contract and CLI

Every session emits a closed strict-JSON report validated against
`src/code_sensei/resources/schemas/v2.14/local-sanitization.schema.json`:

- `schema`: `"sensei.local-sanitization/1.0"`
- `sanitizer_version`: `"code-sensei.local-sanitizer/1.0"`
- `mode`: `"local-offline"`
- `backend`: active local backend identifier (default `"builtin-offline/1.0"`)
- `status`: `"clean"` or `"sanitized"`
- `continue_allowed`: `true`
- `review_hold_introduced`: `false`
- `redaction_count` and `whole_field_replacements`: non-negative integers
- `categories_detected`, `covered_paths`, and `limitations` (`covered_paths`
  carries caller-supplied path labels and must not contain sensitive data)

Standalone CLI check (never outputs the mapping):

```sh
code-sensei sanitize-context --input context.json --json
```

## Integration Paths

- **`local_provider_tasks.py`:** `prepare_task(...)` defaults to
  `sanitization_mode="reject"` (backward-compatible `screen_sensitive` error on
  credentials) and supports `sanitization_mode="sanitize-and-continue"` with an
  optional `sanitization_session`. `render_prompt(plan, *, sanitization_session=None)`
  sanitizes outbound prompt payload data while keeping clean inputs byte-identical.
- **`local_provider_workspace.py`:** `prepare_owned_workspace(...)` and
  `verify_owned_workspace(...)` accept optional `sanitization_session=None` so
  disposable harness-visible files carry sanitized bytes while the source
  repository remains untouched. Receipts bind `original_plan_digest` (and
  backward-compatible `plan_digest`) alongside `effective_plan_digest` so
  provenance between the approved original plan and sanitized workspace bytes
  is independently verifiable.
- **`local_provider_runtime.py`:** validates `sanitization_mode` strictly
  before any reservation or claim, runs `sanitize-and-continue` once during
  `prepare(...)` (never double-sanitizing in `render_prompt` / workspace staging
  or invoking caller backends in `reject` mode), verifies raw repository
  provenance in `verify_task(...)` without re-calling backends, and records the
  non-sensitive `sanitization` report on the run record. Provider
  `adapter_configuration` is not rewritten by this layer (out of scope).
- **`autofix.py`:** exposes `sanitize_repair_context(...)` and passes
  `_sanitization_mode="sanitize-and-continue"` plus a task-scoped
  `SanitizationSession` to `owner.prepare` / `owner.run_once` while preserving
  original repository bytes for tree verification and keeping the closed
  `sensei.autofix-result/1` envelope unchanged.
- **`session_sharing.py`:** provides `sanitize_handoff_context(...)` and opt-in
  `sanitize_and_continue=True` on `export_selected(...)` for cross-CLI
  `sanitized-handoff` exports, keeping a defense-in-depth `screen_sensitive`
  check after sanitization so missed credentials are never exported.

## External Local Security Restrictions & `sensei-local-sanitizer/1` Interop

`SanitizationSession` accepts a pluggable local `SanitizerBackend` protocol
(`name`, `sanitize_text(text, *, field_name=None)`, and optional
`check_restriction(...)`) as well as a standalone `restriction_hook`.

For interoperability with Daybreak's `sensei-local-sanitizer/1` contract
(exposing `.text(value, field_name=...)` returning `.text`/`.replacements`/`.removed_fields`,
or `.project(value)`), use `adapt_local_sanitizer(sanitizer)` to wrap the
external sanitizer as a `SanitizerBackend` without duplicating or bypassing its
external security restriction. When composed with Daybreak or another
independently applied local security restriction:

- **Stricter action always wins:** `"block"` refuses dispatch with
  `sanitization_restricted` (`exit_code=3`, `effect_outcome="not_sent"`);
  `"redact"` forces whole-field placeholder replacement even when local regex
  checks report clean; `"allow"` retains locally sanitized output and never
  restores original values.
- **Standalone support:** works offline with no external restriction configured.

## Harness Boundary Qualification Rule

Local sanitization in the controller does not by itself prove that an external
vendor CLI harness cannot read unselected host files or bypass controller
staging. Only advertise a provider route as qualified for sanitized egress when
its outgoing harness data boundary has been independently verified.

## Candidate Evaluators and Limitations

- No new external runtime dependency is introduced by default.
- Candidate evaluators — **Presidio**, **detect-secrets**, and **Gitleaks** —
  are **under evaluation pending separate qualification**, not preapproved or
  bundled as runtime requirements.
- Heuristic local pattern matching cannot guarantee zero false negatives (novel
  or obfuscated secrets, free-form personal names/addresses, encoded payloads)
  or zero false positives (for example, test strings resembling IPv4 addresses or
  phone numbers).
- Live vendor harness egress boundary qualification remains separate from this
  local sanitizer implementation.

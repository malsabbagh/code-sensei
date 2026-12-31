"""Per-call local offline sanitization for outbound model contexts (Issue #136).

Replaces recognizable credentials and personal data with task-scoped opaque
placeholders (e.g. ``<<CS_SECRET_1>>``, ``<<CS_EMAIL_1>>``) while preserving
identity relationships across repeated occurrences inside the same task.

Design invariants:
  - Strict local offline execution; zero network calls and zero new runtime
    dependencies.
  - Original-value mappings stay strictly in memory on ``SanitizationSession``
    and never appear in model payloads, ``repr``/``str``, logs, diagnostics,
    or exported receipts.
  - Continue by default: ``continue_allowed`` is ``True`` and
    ``review_hold_introduced`` is ``False``.
  - Fail closed: if a backend or external restriction hook fails or returns
    invalid output, raises ``CodeSenseiError("sanitization_unavailable", ...,
    exit_code=3, effect_outcome="not_sent")`` without ever falling back to
    unsanitized text.
  - Composable with external local security restrictions (such as Daybreak):
    the stricter action always wins and external restrictions are never
    bypassed.
"""
from __future__ import annotations

import copy
import functools
from importlib import resources
import re
from typing import Any, Callable, Mapping, Protocol, runtime_checkable

from jsonschema import Draft202012Validator, FormatChecker

from .errors import CodeSenseiError
from .validation import canonical_bytes, digest, loads

SANITIZER_VERSION = "code-sensei.local-sanitizer/1.0"
REPORT_SCHEMA = "sensei.local-sanitization/1.0"
SANITIZATION_MODES = frozenset({"reject", "sanitize-and-continue"})
DEFAULT_BACKEND_NAME = "builtin-offline/1.0"

_SCHEMA_DIR = "v2.14"
_SCHEMA_FILE = "local-sanitization.schema.json"
_MAX_COVERED_PATHS = 4096
_MAX_PATH_LABEL_LEN = 512

DEFAULT_LIMITATIONS: tuple[str, ...] = (
    "Heuristic local detection cannot guarantee zero false negatives or zero false positives.",
    "Candidate evaluators (Presidio, detect-secrets, Gitleaks) remain under evaluation pending separate qualification.",
    "Vendor harness egress boundaries require separate route qualification before claiming end-to-end containment.",
)

# Normalized (lowercase, underscores) field keys whose entire value is replaced
# as a whole-field redaction when non-empty and not already a placeholder.
SENSITIVE_FIELD_KEYS: frozenset[str] = frozenset({
    "password",
    "passwd",
    "pwd",
    "secret",
    "secret_key",
    "master_key",
    "api_key",
    "apikey",
    "access_token",
    "refresh_token",
    "client_secret",
    "id_token",
    "token",
    "auth_token",
    "bearer_token",
    "session_token",
    "csrf_token",
    "authorization",
    "cookie",
    "set_cookie",
    "private_key",
    "ssh_key",
    "encryption_key",
    "signing_key",
    "service_account_key",
    "webhook_secret",
    "aws_secret_access_key",
    "ssn",
    "social_security",
    "social_security_number",
    "credit_card",
    "card_number",
    "cc_number",
    "cvv",
    "cvc",
    "iban",
    "routing_number",
    "bank_account",
    "tax_id",
    "ein",
    "tin",
    "passport",
    "passport_number",
    "driver_license",
    "drivers_license",
    "date_of_birth",
})

_PLACEHOLDER_RE = re.compile(r"<<CS_[A-Z0-9_]+_[1-9]\d*>>")
_PLACEHOLDER_SEARCH_RE = re.compile(r"<<CS_[A-Z0-9_]+_[1-9]\d*>>")

# 1. PEM private keys (closed block first, then truncated/unclosed header to end).
_PEM_CLOSED_RE = re.compile(
    r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----.*?-----END (?:[A-Z0-9 ]+ )?PRIVATE KEY-----",
    re.DOTALL,
)
_PEM_UNCLOSED_RE = re.compile(
    r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----.*$",
    re.DOTALL,
)

# 2. Credentialed URLs (scheme://user:pass@host..., excluding trailing sentence punctuation).
_CRED_URL_RE = re.compile(r"\bhttps?://[^\s/@:'\"`]+:[^\s/@'\"`]+@[^\s'\"`<>)\]]+(?<![.,;:!?])")

# 3. Authorization headers and standalone Bearer credentials.
_AUTH_HEADER_RE = re.compile(
    r"(?i)(\bauthorization\s*:\s*)(?:bearer|basic|token|digest)\s+([^\s'\",;)}\]]+)"
)
_BEARER_STANDALONE_RE = re.compile(r"(?i)(\bbearer\s+)([A-Za-z0-9._\-+/=]{12,})")

# 4. Well-known token / key formats.
_TOKEN_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"),
    re.compile(r"\b(?:sk-(?:ant-|proj-)?[A-Za-z0-9_-]{16,}|pk_live_[A-Za-z0-9]{16,}|rk_live_[A-Za-z0-9]{16,})\b"),
    re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
    re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
)

# Inline strong secret key assignments (key=value, key: value, "key": "value").
_STRONG_ASSIGN_RE = re.compile(
    r"""(?i)(\b(?:password|passwd|pwd|api[_-]?key|apikey|access[_-]?token|refresh[_-]?token|"""
    r"""client[_-]?secret|secret[_-]?key|auth[_-]?token|private[_-]?key|aws_secret_access_key|"""
    r"""database_url|ssn|credit[_-]?card|tax[_-]?id|cookie|set[_-]?cookie)["']?\s*[:=]\s*)"""
    r"""(?:"([^"\r\n]{4,})"|'([^'\r\n]{4,})'|([^\s"',;)}\]]{8,}))"""
)

# Ambiguous keys (`secret`, `token`) only when quoted as JSON/string assignments.
_QUOTED_SENSITIVE_ASSIGN_RE = re.compile(
    r"""(?i)(["'](?:secret|token)["']\s*[:=]\s*)(?:"([^"\r\n]{4,})"|'([^'\r\n]{4,})')"""
)

# 5. Unisolatable dense secret blocks:
#    - 3+ consecutive lines of base64-like payload (>= 40 chars each), OR
#    - single contiguous mixed-class base64/token blob >= 128 chars (avoids SHA-1/SHA-256).
_DENSE_MULTILINE_RE = re.compile(r"(?:^[A-Za-z0-9+/=_-]{40,}\r?\n){2,}[A-Za-z0-9+/=_-]{40,}", re.MULTILINE)
_DENSE_SINGLE_RE = re.compile(r"(?<![A-Za-z0-9+/=_-])[A-Za-z0-9+/=_-]{128,}(?![A-Za-z0-9+/=_-])")

# 6. Personal data patterns.
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_SSN_RE = re.compile(r"\b(?!000|666|9\d{2})\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b")
_PHONE_US_RE = re.compile(
    r"(?<![A-Za-z0-9_])(?:\+?1[-.\s]?)?(?:\(\d{3}\)|\d{3})[-.\s]\d{3}[-.\s]\d{4}(?![A-Za-z0-9_])"
)
_PHONE_E164_RE = re.compile(r"(?<![A-Za-z0-9_])\+[1-9]\d{6,14}(?![A-Za-z0-9_])")
_CARD_CANDIDATE_RE = re.compile(r"(?<![A-Za-z0-9_])(?:\d(?:[ -]?\d){12,18})(?![A-Za-z0-9_])")
_IPV4_RE = re.compile(
    r"(?<![A-Za-z0-9_.])(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?![A-Za-z0-9_])(?!\.\d)"
)

_HEX_ONLY_RE = re.compile(r"^[0-9a-fA-F]+$")
_VALID_CATEGORIES = frozenset({
    "SECRET",
    "EMAIL",
    "PHONE",
    "SSN",
    "IPV4",
    "CRED_URL",
    "AUTH",
    "PRIVATE_KEY",
    "CREDIT_CARD",
    "SENSITIVE_FIELD",
})


def _luhn_valid(digits: str) -> bool:
    """Return True if ``digits`` passes the Luhn mod-10 checksum."""
    if not digits.isdigit() or not 13 <= len(digits) <= 19:
        return False
    if len(set(digits)) == 1:
        return False
    total = 0
    for idx, ch in enumerate(reversed(digits)):
        num = ord(ch) - 48
        if idx % 2 == 1:
            num *= 2
            if num > 9:
                num -= 9
        total += num
    return total % 10 == 0


def _looks_like_card_number(raw: str) -> bool:
    """Check card-number shape (avoiding epoch-ms false positives) plus Luhn."""
    digits = re.sub(r"[ -]", "", raw)
    if not 13 <= len(digits) <= 19:
        return False
    has_separator = ("-" in raw) or (" " in raw)
    # Require separators or standard card length/IIN prefix to avoid 13-digit epoch timestamps.
    if not has_separator and len(digits) not in {15, 16} and digits[0] not in "3456":
        return False
    if not has_separator and len(digits) == 13 and digits.startswith(("16", "17", "18", "19")):
        return False
    return _luhn_valid(digits)


def _unavailable(message: str = "Local sanitization failed or is unavailable; outbound text was not sent.") -> CodeSenseiError:
    return CodeSenseiError("sanitization_unavailable", message, exit_code=3, effect_outcome="not_sent")


def _restricted(message: str = "Outbound content blocked by external local security restriction.") -> CodeSenseiError:
    return CodeSenseiError("sanitization_restricted", message, exit_code=3, effect_outcome="not_sent")


def _normalize_key(key: str) -> str:
    return key.strip().lower().replace("-", "_").replace(" ", "_")


def _is_placeholder(value: str) -> bool:
    return bool(_PLACEHOLDER_RE.fullmatch(value.strip()))


def _truncate_label(label: str) -> str:
    cleaned = label.strip() if isinstance(label, str) and label.strip() else "unnamed"
    if len(cleaned) > _MAX_PATH_LABEL_LEN:
        return cleaned[:_MAX_PATH_LABEL_LEN]
    return cleaned


@functools.lru_cache(maxsize=1)
def _report_validator() -> Draft202012Validator:
    raw = resources.files("code_sensei.resources").joinpath("schemas", _SCHEMA_DIR, _SCHEMA_FILE).read_bytes()
    schema_doc = loads(raw)
    return Draft202012Validator(schema_doc, format_checker=FormatChecker())


def validate_sanitization_report(report: Any) -> dict[str, Any]:
    """Validate a sanitization report against the closed v2.14 schema and strict JSON."""
    canonical_bytes(report)
    if type(report) is not dict:
        raise _unavailable("Sanitization report must be a strict JSON object.")
    error = next(_report_validator().iter_errors(report), None)
    if error is not None:
        raise _unavailable("Sanitization report does not match the v2.14 schema.")
    expected_status = "sanitized" if report["redaction_count"] > 0 or report["whole_field_replacements"] > 0 else "clean"
    if report["status"] != expected_status:
        raise _unavailable("Sanitization report status disagrees with redaction counters.")
    return report


@runtime_checkable
class SanitizerBackend(Protocol):
    """Pluggable local offline sanitizer backend protocol.

    Implementations may optionally expose
    ``check_restriction(*, text: str, path_label: str, field_name: str | None)``
    returning ``None`` or a mapping with ``action`` in ``{"allow", "redact", "block"}``.
    """

    name: str

    def sanitize_text(
        self,
        text: str,
        *,
        field_name: str | None = None,
    ) -> tuple[str, list[dict[str, Any]]]:
        """Sanitize ``text`` locally and return ``(sanitized_text, findings)``."""
        ...


class _PlaceholderAllocator:
    """Task-scoped in-memory bidirectional placeholder registry."""

    def __init__(self) -> None:
        self.namespace = "CS"
        self._by_value: dict[str, str] = {}
        self._whole_field_values: set[str] = set()
        self._counts: dict[str, int] = {}
        self.categories: set[str] = set()
        self.redaction_count: int = 0
        self.whole_field_replacements: int = 0

    def placeholder_for(
        self,
        raw_value: str,
        category: str,
        *,
        whole_field: bool = False,
    ) -> str:
        cat = category.upper() if isinstance(category, str) and category.upper() in _VALID_CATEGORIES else "SENSITIVE_FIELD"
        existing = self._by_value.get(raw_value)
        if existing is None:
            next_index = self._counts.get(cat, 0) + 1
            self._counts[cat] = next_index
            existing = f"<<{self.namespace}_{cat}_{next_index}>>"
            self._by_value[raw_value] = existing
            self.redaction_count += 1
        self.categories.add(cat)
        if whole_field and raw_value not in self._whole_field_values:
            self._whole_field_values.add(raw_value)
            self.whole_field_replacements += 1
        return existing

    def record_external_finding(self, category: str, *, whole_field: bool = False) -> None:
        cat = category.upper() if isinstance(category, str) and category.upper() in _VALID_CATEGORIES else "SENSITIVE_FIELD"
        self.categories.add(cat)
        self.redaction_count += 1
        if whole_field:
            self.whole_field_replacements += 1

    def replace_known_values(self, text: str) -> str:
        """Replace repeated occurrences of already-pseudonymized values within this task."""
        if not self._by_value:
            return text
        result = text
        for raw_value in sorted(self._by_value, key=len, reverse=True):
            if len(raw_value) < 6 or raw_value not in result:
                continue
            placeholder = self._by_value[raw_value]
            if _is_placeholder(raw_value):
                continue
            if raw_value in result:
                result = result.replace(raw_value, placeholder)
        return result


class _BuiltinOfflineBackend:
    """Default local offline regex/structural sanitizer (no external deps)."""

    name = DEFAULT_BACKEND_NAME

    def __init__(self, allocator: _PlaceholderAllocator) -> None:
        self._allocator = allocator

    def _looks_like_dense_secret(self, value: str) -> bool:
        if _is_placeholder(value):
            return False
        stripped = value.strip()
        if len(stripped) < 128:
            return False
        if _HEX_ONLY_RE.fullmatch(stripped):
            return False
        has_upper = any(c.isupper() for c in stripped)
        has_lower = any(c.islower() for c in stripped)
        has_digit = any(c.isdigit() for c in stripped)
        return (has_upper and has_lower) or (has_digit and (has_upper or has_lower))

    def _replace_span(self, match: re.Match[str], category: str, *, whole_field: bool = False) -> str:
        raw = match.group(0)
        if _is_placeholder(raw):
            return raw
        return self._allocator.placeholder_for(raw, category, whole_field=whole_field)

    def _replace_prefix_and_value(self, match: re.Match[str], category: str) -> str:
        prefix = match.group(1)
        raw = match.group(2)
        if _is_placeholder(raw):
            return match.group(0)
        return prefix + self._allocator.placeholder_for(raw, category)

    def _replace_assignment(self, match: re.Match[str]) -> str:
        prefix = match.group(1)
        quoted_double = match.group(2)
        quoted_single = match.group(3)
        bare = match.group(4) if match.lastindex and match.lastindex >= 4 else None
        if quoted_double is not None:
            raw, quote = quoted_double, '"'
        elif quoted_single is not None:
            raw, quote = quoted_single, "'"
        else:
            raw, quote = bare or "", ""
        if not raw or _is_placeholder(raw):
            return match.group(0)
        return prefix + quote + self._allocator.placeholder_for(raw, "SECRET") + quote

    def sanitize_text(
        self,
        text: str,
        *,
        field_name: str | None = None,
    ) -> tuple[str, list[dict[str, Any]]]:
        if type(text) is not str:
            raise _unavailable("Sanitizer backend expects text strings.")
        if not text:
            return text, []

        # Whole-field replacement when called with a known sensitive field name.
        if field_name is not None and _normalize_key(field_name) in SENSITIVE_FIELD_KEYS:
            if not text.strip() or _is_placeholder(text):
                return text, []
            category = "PRIVATE_KEY" if "BEGIN " in text and "PRIVATE KEY-----" in text else "SENSITIVE_FIELD"
            token = self._allocator.placeholder_for(text, category, whole_field=True)
            return token, [{"category": category, "whole_field": True}]

        before_count = self._allocator.redaction_count
        before_whole = self._allocator.whole_field_replacements
        before_cats = set(self._allocator.categories)

        result = text
        # 1. PEM private keys (whole-section replacement).
        result = _PEM_CLOSED_RE.sub(
            lambda m: self._replace_span(m, "PRIVATE_KEY", whole_field=True),
            result,
        )
        result = _PEM_UNCLOSED_RE.sub(
            lambda m: self._replace_span(m, "PRIVATE_KEY", whole_field=True),
            result,
        )
        # 2. Credentialed URLs.
        result = _CRED_URL_RE.sub(lambda m: self._replace_span(m, "CRED_URL"), result)
        # 3. Authorization headers and standalone Bearer tokens.
        result = _AUTH_HEADER_RE.sub(lambda m: self._replace_prefix_and_value(m, "AUTH"), result)
        result = _BEARER_STANDALONE_RE.sub(lambda m: self._replace_prefix_and_value(m, "AUTH"), result)
        # 4. Well-known API tokens and JWTs.
        for pattern in _TOKEN_PATTERNS:
            result = pattern.sub(lambda m: self._replace_span(m, "SECRET"), result)
        # 4b. Inline strong and quoted sensitive key assignments.
        result = _STRONG_ASSIGN_RE.sub(self._replace_assignment, result)
        result = _QUOTED_SENSITIVE_ASSIGN_RE.sub(self._replace_assignment, result)
        # 5. Unisolatable dense secret blocks (whole-section replacement).
        result = _DENSE_MULTILINE_RE.sub(
            lambda m: self._replace_span(m, "SENSITIVE_FIELD", whole_field=True),
            result,
        )
        result = _DENSE_SINGLE_RE.sub(
            lambda m: self._allocator.placeholder_for(m.group(0), "SENSITIVE_FIELD", whole_field=True)
            if self._looks_like_dense_secret(m.group(0))
            else m.group(0),
            result,
        )
        # 6. Personal data (credit card via Luhn, email, SSN, phone, IPv4).
        result = _CARD_CANDIDATE_RE.sub(
            lambda m: self._replace_span(m, "CREDIT_CARD")
            if _looks_like_card_number(m.group(0))
            else m.group(0),
            result,
        )
        result = _EMAIL_RE.sub(lambda m: self._replace_span(m, "EMAIL"), result)
        result = _SSN_RE.sub(lambda m: self._replace_span(m, "SSN"), result)
        result = _PHONE_US_RE.sub(lambda m: self._replace_span(m, "PHONE"), result)
        result = _PHONE_E164_RE.sub(lambda m: self._replace_span(m, "PHONE"), result)
        result = _IPV4_RE.sub(lambda m: self._replace_span(m, "IPV4"), result)
        # 7. Replay already-pseudonymized task values so repeated bare occurrences keep placeholders.
        result = self._allocator.replace_known_values(result)

        added = self._allocator.redaction_count - before_count
        findings: list[dict[str, Any]] = []
        if added > 0:
            new_cats = sorted(self._allocator.categories - before_cats) or sorted(self._allocator.categories)
            findings.append({
                "count": added,
                "whole_field": (self._allocator.whole_field_replacements - before_whole) > 0,
                "categories": new_cats,
            })
        return result, findings


def _check_restriction_decision(
    hook: Callable[..., Any],
    *,
    text: str,
    path_label: str,
    field_name: str | None,
) -> dict[str, Any] | None:
    try:
        decision = hook(text=text, path_label=path_label, field_name=field_name)
    except CodeSenseiError as exc:
        if exc.code == "sanitization_restricted":
            raise
        raise _unavailable() from exc
    except Exception as exc:
        raise _unavailable() from exc
    if decision is None:
        return None
    if type(decision) is not dict:
        raise _unavailable("External security restriction hook returned an invalid decision.")
    action = decision.get("action")
    if action not in {"allow", "redact", "block"}:
        raise _unavailable("External security restriction hook returned an unknown action.")
    return decision


class SanitizationSession:
    """Task-scoped local sanitization session holding mappings strictly in memory.

    Never expose internal mappings through ``repr``, ``str``, logs, diagnostics,
    or ``report()``.
    """

    @classmethod
    def for_check_evidence(cls, *, task_scope: str) -> SanitizationSession:
        """Allocate diagnostic labels separately from source substitutions."""
        session = cls(task_scope=task_scope)
        session._allocator.namespace = "CK"
        return session

    def check_label_counts(self) -> dict[str, int]:
        """Return only the category high-water marks, never a value mapping."""
        if self._allocator.namespace != "CK":
            raise _unavailable("Expected a check evidence session.")
        return self._allocator._counts.copy()

    def __init__(
        self,
        *,
        task_scope: str,
        backend: SanitizerBackend | None = None,
        restriction_hook: Callable[..., Any] | None = None,
        limitations: tuple[str, ...] | None = None,
    ) -> None:
        if type(task_scope) is not str or not task_scope.strip():
            raise _unavailable("Sanitization session requires a non-empty task scope.")
        self._task_scope_digest = digest({"task_scope": task_scope})
        self._allocator = _PlaceholderAllocator()
        if backend is None:
            self._backend: SanitizerBackend = _BuiltinOfflineBackend(self._allocator)
            self._is_builtin = True
        else:
            name = getattr(backend, "name", None)
            if type(name) is not str or not name.strip() or not callable(getattr(backend, "sanitize_text", None)):
                raise _unavailable("Configured sanitizer backend does not implement the required protocol.")
            self._backend = backend
            self._is_builtin = False
        self._backend_name = self._backend.name
        if restriction_hook is not None and not callable(restriction_hook):
            raise _unavailable("Configured restriction hook must be callable.")
        self._restriction_hook = restriction_hook
        self._covered_paths: set[str] = set()
        self._limitations = list(DEFAULT_LIMITATIONS if limitations is None else limitations)
        # In-memory cache keyed by (path_label, field_name, raw_text) so repeated
        # internal passes do not double-count or mutate non-idempotent custom backends.
        self._result_cache: dict[tuple[str, str | None, str], str] = {}

    def __repr__(self) -> str:
        return (
            f"<SanitizationSession task_scope={self._task_scope_digest[:12]!r} "
            f"backend={self._backend_name!r} redactions={self._allocator.redaction_count}>"
        )

    __str__ = __repr__

    def preview_copy(self) -> SanitizationSession:
        """Fork the built-in task state without advancing its live allocator."""
        if not self._is_builtin or self._restriction_hook is not None:
            raise _unavailable("This sanitization backend does not support isolated stage previews.")
        preview = copy.copy(self)
        preview._allocator = copy.deepcopy(self._allocator)
        preview._backend = _BuiltinOfflineBackend(preview._allocator)
        preview._covered_paths = self._covered_paths.copy()
        preview._limitations = self._limitations.copy()
        preview._result_cache = self._result_cache.copy()
        return preview

    @property
    def backend_name(self) -> str:
        return self._backend_name

    def _record_path(self, path_label: str) -> str:
        label = _truncate_label(path_label)
        if len(self._covered_paths) < _MAX_COVERED_PATHS:
            self._covered_paths.add(label)
        return label

    def _apply_restriction(self, *, text: str, path_label: str, field_name: str | None) -> str | None:
        """Apply optional backend or external restriction hooks; stricter action wins."""
        hooks: list[Callable[..., Any]] = []
        backend_hook = getattr(self._backend, "check_restriction", None)
        if backend_hook is not None:
            if not callable(backend_hook):
                raise _unavailable("Backend check_restriction attribute is not callable.")
            hooks.append(backend_hook)
        if self._restriction_hook is not None:
            hooks.append(self._restriction_hook)

        forced_replacement: str | None = None
        for hook in hooks:
            decision = _check_restriction_decision(
                hook,
                text=text,
                path_label=path_label,
                field_name=field_name,
            )
            if decision is None:
                continue
            action = decision["action"]
            if action == "block":
                raise _restricted("Outbound content blocked by external local security restriction.")
            if action == "redact":
                category = decision.get("category", "SENSITIVE_FIELD")
                if type(category) is not str:
                    category = "SENSITIVE_FIELD"
                forced_replacement = self._allocator.placeholder_for(text, category, whole_field=True)
        return forced_replacement

    def sanitize_text(
        self,
        text: str,
        *,
        path_label: str,
        field_name: str | None = None,
    ) -> str:
        """Sanitize a single text payload locally; never return raw text on failure."""
        if type(text) is not str:
            raise _unavailable("Sanitization input must be a string.")
        label = self._record_path(path_label)

        # Always evaluate external local security restrictions BEFORE consulting
        # the cache so a dynamic restriction hook can never be bypassed.
        forced = self._apply_restriction(text=text, path_label=label, field_name=field_name)
        if forced is not None:
            return forced

        cache_key = (label, field_name, text)
        if cache_key in self._result_cache:
            return self._result_cache[cache_key]

        try:
            outcome = self._backend.sanitize_text(text, field_name=field_name)
        except CodeSenseiError as exc:
            if exc.code in {"sanitization_unavailable", "sanitization_restricted"}:
                raise
            raise _unavailable() from exc
        except Exception as exc:
            raise _unavailable() from exc

        if (
            type(outcome) is not tuple
            or len(outcome) != 2
            or type(outcome[0]) is not str
            or type(outcome[1]) is not list
        ):
            raise _unavailable("Sanitizer backend returned an invalid result shape.")

        sanitized, findings = outcome
        if not self._is_builtin:
            for item in findings:
                if type(item) is not dict:
                    raise _unavailable("Sanitizer backend returned invalid finding metadata.")
                category = item.get("category", "SENSITIVE_FIELD")
                if type(category) is not str:
                    category = "SENSITIVE_FIELD"
                whole_field = item.get("whole_field") is True
                count = item.get("count", 1)
                if type(count) is not int or count < 0:
                    raise _unavailable("Sanitizer backend returned an invalid finding count.")
                for _ in range(count):
                    self._allocator.record_external_finding(category, whole_field=whole_field)
            # If a custom backend did not report findings but altered text, still account for it.
            if not findings and sanitized != text:
                self._allocator.record_external_finding("SENSITIVE_FIELD", whole_field=False)

        self._result_cache[cache_key] = sanitized
        return sanitized

    def rehydrate_text(self, text: str) -> str:
        """Restore task-scoped placeholders using the strictly in-memory mapping.

        Raises ``CodeSenseiError("sanitization_rehydration_failed", ...)`` if an
        unmapped or ambiguous ``<<CS_...>>`` placeholder is present. Never logs,
        returns, or exports the underlying mapping table.
        """
        if type(text) is not str:
            raise _unavailable("Rehydration input must be a string.")
        if "<<CS_" not in text:
            return text
        inverse: dict[str, str] = {}
        for raw_value, placeholder in self._allocator._by_value.items():
            existing = inverse.get(placeholder)
            if existing is not None and existing != raw_value:
                raise CodeSenseiError(
                    "sanitization_rehydration_failed",
                    "Ambiguous placeholder mapping prevented safe rehydration.",
                    exit_code=3,
                    effect_outcome="not_sent",
                )
            inverse[placeholder] = raw_value

        def _replace(match: re.Match[str]) -> str:
            token = match.group(0)
            if token not in inverse:
                raise CodeSenseiError(
                    "sanitization_rehydration_failed",
                    f"Unmapped sanitization placeholder {token!r} cannot be safely written back.",
                    exit_code=3,
                    effect_outcome="not_sent",
                )
            return inverse[token]

        return _PLACEHOLDER_SEARCH_RE.sub(_replace, text)

    def sanitize_structure(
        self,
        value: Any,
        *,
        path_label: str,
        _field_name: str | None = None,
        _depth: int = 0,
    ) -> Any:
        """Recursively sanitize nested JSON-compatible structures."""
        if _depth > 64:
            raise _unavailable("Structure exceeds sanitization nesting limit.")
        label = self._record_path(path_label)

        if _field_name is not None and _normalize_key(_field_name) in SENSITIVE_FIELD_KEYS:
            if value is None or type(value) is bool:
                return value
            if type(value) is str:
                return self.sanitize_text(value, path_label=label, field_name=_field_name)
            # Non-string value under a sensitive key: honor restriction hooks, then replace whole field.
            serialized = canonical_bytes(value).decode("utf-8")
            forced = self._apply_restriction(text=serialized, path_label=label, field_name=_field_name)
            if forced is not None:
                return forced
            return self._allocator.placeholder_for(serialized, "SENSITIVE_FIELD", whole_field=True)

        if value is None or type(value) is bool or type(value) is int:
            return value
        if type(value) is float:
            # Strict JSON forbids floats; leave numeric handling to schema checks.
            return value
        if type(value) is str:
            return self.sanitize_text(value, path_label=label, field_name=_field_name)
        if type(value) is bytes:
            try:
                decoded = value.decode("utf-8", errors="strict")
            except UnicodeError as exc:
                raise _unavailable("Non-UTF-8 bytes cannot be sanitized safely as text.") from exc
            return self.sanitize_text(decoded, path_label=label, field_name=_field_name).encode("utf-8")
        if type(value) is list:
            return [
                self.sanitize_structure(item, path_label=f"{label}[{index}]", _depth=_depth + 1)
                for index, item in enumerate(value)
            ]
        if type(value) is tuple:
            return tuple(
                self.sanitize_structure(item, path_label=f"{label}[{index}]", _depth=_depth + 1)
                for index, item in enumerate(value)
            )
        if type(value) is dict:
            result: dict[Any, Any] = {}
            for key, item in value.items():
                if type(key) is not str:
                    raise _unavailable("Object keys must be strings during sanitization.")
                child_label = f"{label}.{key}" if label else key
                result[key] = self.sanitize_structure(
                    item,
                    path_label=child_label,
                    _field_name=key,
                    _depth=_depth + 1,
                )
            return result
        raise _unavailable("Unsupported value type encountered during sanitization.")

    def report(self) -> dict[str, Any]:
        """Return a closed, strict-JSON, non-sensitive sanitization report."""
        total = self._allocator.redaction_count
        whole = self._allocator.whole_field_replacements
        status = "sanitized" if total > 0 or whole > 0 else "clean"
        payload = {
            "schema": REPORT_SCHEMA,
            "sanitizer_version": SANITIZER_VERSION,
            "mode": "local-offline",
            "backend": self._backend_name,
            "status": status,
            "continue_allowed": True,
            "review_hold_introduced": False,
            "redaction_count": total,
            "whole_field_replacements": whole,
            "categories_detected": sorted(self._allocator.categories),
            "covered_paths": sorted(self._covered_paths),
            "limitations": list(self._limitations),
        }
        return validate_sanitization_report(payload)


def sanitize_outbound_call(
    parts: Mapping[str, Any],
    *,
    session: SanitizationSession,
    call_label: str,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Sanitize every part of an outbound model call using ``session``.

    Returns ``(sanitized_parts, session_report)``. Fails closed if ``session``
    is missing or invalid.
    """
    if not isinstance(session, SanitizationSession):
        raise _unavailable("Outbound call sanitization requires an active SanitizationSession.")
    if not isinstance(parts, Mapping):
        raise _unavailable("Outbound call parts must be a mapping.")
    sanitized: dict[str, Any] = {}
    for name, value in parts.items():
        if type(name) is not str or not name.strip():
            raise _unavailable("Outbound call part names must be non-empty strings.")
        sanitized[name] = session.sanitize_structure(value, path_label=f"{call_label}:{name}")
    return sanitized, session.report()


class _DaybreakLocalSanitizerAdapter:
    """Adapter exposing a Daybreak ``sensei-local-sanitizer/1`` object as ``SanitizerBackend``."""

    def __init__(self, sanitizer: Any, *, name: str | None = None) -> None:
        text_fn = getattr(sanitizer, "text", None)
        project_fn = getattr(sanitizer, "project", None)
        if not callable(text_fn) and not callable(project_fn):
            raise _unavailable(
                "Local sanitizer does not expose a compatible sensei-local-sanitizer/1 text() or project() method."
            )
        self._sanitizer = sanitizer
        self._text_fn = text_fn if callable(text_fn) else None
        self._project_fn = project_fn if callable(project_fn) else None
        derived_name = getattr(sanitizer, "name", None) or getattr(sanitizer, "schema", None)
        self.name = (
            name
            if type(name) is str and name.strip()
            else derived_name
            if type(derived_name) is str and derived_name.strip()
            else "sensei-local-sanitizer/1"
        )
        restriction = getattr(sanitizer, "check_restriction", None)
        if restriction is not None:
            if not callable(restriction):
                raise _unavailable("Wrapped local sanitizer check_restriction attribute is not callable.")
            self.check_restriction = restriction  # type: ignore[assignment]

    def _count_value(self, value: Any) -> int:
        if type(value) is int and value >= 0:
            return value
        if type(value) in (list, tuple, set, dict):
            return len(value)
        return 0

    def sanitize_text(
        self,
        text: str,
        *,
        field_name: str | None = None,
    ) -> tuple[str, list[dict[str, Any]]]:
        if type(text) is not str:
            raise _unavailable("Sanitizer adapter expects text strings.")
        try:
            if self._text_fn is not None:
                try:
                    outcome = self._text_fn(text, field_name=field_name)
                except TypeError:
                    outcome = self._text_fn(text)
            else:
                assert self._project_fn is not None
                outcome = self._project_fn(text)
        except CodeSenseiError as exc:
            if exc.code in {"sanitization_unavailable", "sanitization_restricted"}:
                raise
            raise _unavailable() from exc
        except Exception as exc:
            raise _unavailable() from exc

        if type(outcome) is str:
            findings = (
                [{"category": "SENSITIVE_FIELD", "whole_field": False, "count": 1}]
                if outcome != text
                else []
            )
            return outcome, findings

        if type(outcome) is dict:
            sanitized = outcome.get("text")
            replacements = self._count_value(outcome.get("replacements", 0))
            removed = self._count_value(outcome.get("removed_fields", 0))
        else:
            sanitized = getattr(outcome, "text", None)
            replacements = self._count_value(getattr(outcome, "replacements", 0))
            removed = self._count_value(getattr(outcome, "removed_fields", 0))

        if type(sanitized) is not str:
            raise _unavailable("Wrapped sensei-local-sanitizer/1 returned an invalid text result.")

        findings_out: list[dict[str, Any]] = []
        if replacements > 0:
            findings_out.append({
                "category": "SENSITIVE_FIELD",
                "whole_field": False,
                "count": replacements,
            })
        if removed > 0:
            findings_out.append({
                "category": "SENSITIVE_FIELD",
                "whole_field": True,
                "count": removed,
            })
        return sanitized, findings_out


def adapt_local_sanitizer(sanitizer: Any, *, name: str | None = None) -> SanitizerBackend:
    """Adapt a Daybreak ``sensei-local-sanitizer/1`` instance to ``SanitizerBackend``.

    Never duplicates or bypasses external local security restrictions; if the
    wrapped sanitizer provides ``check_restriction``, it is preserved directly.
    """
    return _DaybreakLocalSanitizerAdapter(sanitizer, name=name)


def _decode_bytes_for_json(value: Any, _depth: int = 0) -> Any:
    if _depth > 64:
        raise _unavailable("Structure exceeds sanitization nesting limit.")
    if type(value) is bytes:
        try:
            return value.decode("utf-8", errors="strict")
        except UnicodeError as exc:
            raise _unavailable("Binary bytes must be valid UTF-8 before JSON context sanitization.") from exc
    if type(value) is list:
        return [_decode_bytes_for_json(item, _depth + 1) for item in value]
    if type(value) is tuple:
        return [_decode_bytes_for_json(item, _depth + 1) for item in value]
    if type(value) is dict:
        out: dict[Any, Any] = {}
        for k, v in value.items():
            if type(k) is not str:
                raise _unavailable("Object keys must be strings during context sanitization.")
            out[k] = _decode_bytes_for_json(v, _depth + 1)
        return out
    return value


def sanitize_context_payload(
    payload: Any,
    *,
    task_scope: str | None = None,
    path_label: str = "cli-context",
    backend: SanitizerBackend | None = None,
    restriction_hook: Callable[..., Any] | None = None,
) -> dict[str, Any]:
    """Sanitize an arbitrary JSON-compatible payload and return ``{sanitized, report}``."""
    scope = task_scope or f"context:{path_label}"
    session = SanitizationSession(
        task_scope=scope,
        backend=backend,
        restriction_hook=restriction_hook,
    )
    decoded = _decode_bytes_for_json(payload)
    sanitized = session.sanitize_structure(decoded, path_label=path_label)
    canonical_bytes(sanitized)
    return {"sanitized": sanitized, "report": session.report()}

"""Secret redaction for logs, audit rows, command output, and tool results.

Phase 2 requires secrets to be scrubbed before they reach PostgreSQL or SSE.
The helpers here are intentionally deterministic and dependency-free so they
can run in the API process, the ARQ worker, and tests without configuration.
"""

from __future__ import annotations

import base64
import binascii
import re
from collections.abc import Callable
from typing import Any

REDACTED = "[REDACTED]"
Replacement = str | Callable[[re.Match[str]], str]

# Key-based redaction uses exact names or suffix segments so ordinary numeric
# fields such as ``token_count`` are preserved while real credentials are not.
_SENSITIVE_KEY = re.compile(
    r"(?i)(^|[_-])("
    r"password|passwd|passphrase|secret|token|api[_-]?key|authorization|auth|"
    r"cookie|set[_-]cookie|credential|credentials|private[_-]key|access[_-]key|"
    r"secret[_-]?key|client[_-]secret"
    r")$"
)

_KEY_VALUE_NAMES = (
    r"password|passwd|passphrase|secret|secret[_-]?key|token|api[_-]?key|"
    r"access[_-]?key|private[_-]?key|client[_-]?secret|authorization|auth|cookie|"
    r"set[_-]?cookie|credential|credentials"
)
_KEY_VALUE_PATTERN = re.compile(
    r"(?i)"
    r"(?P<prefix>"
    r"(?P<keyquote>[\"']?)"
    r"(?P<key>"
    r"(?<![A-Za-z0-9_-])"
    r"(?:[A-Za-z0-9]+[_-])*"
    r"(?:" + _KEY_VALUE_NAMES + r")"
    r"(?![A-Za-z0-9_-])"
    r")"
    r"(?P=keyquote)"
    r"(?P<sep>\s*[:=]\s*)"
    r")"
    r"(?P<value>\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*'|[^\s,;}\"']+)"
)
_BASIC_TOKEN_PATTERN = re.compile(r"(?i)\bBasic\s+([A-Za-z0-9+/]{8,}={0,2})\b")


def _is_basic_credential_token(token: str) -> bool:
    """Return whether a ``Basic`` token decodes to ``user:password`` data."""

    padded = token + "=" * (-len(token) % 4)
    try:
        decoded = base64.b64decode(padded, validate=True)
    except (binascii.Error, ValueError):
        return False
    return b":" in decoded


def _redact_key_value(match: re.Match[str]) -> str:
    value = match.group("value")
    key = match.group("key").lower()
    # Avoid double-redacting the scheme token in ``Authorization: Bearer ...``
    # after the dedicated header pattern has already scrubbed the credential.
    if key in {"authorization", "cookie", "set-cookie"} and value.strip("\"'").lower() in {
        "bearer",
        "basic",
        "token",
    }:
        return match.group(0)
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
        if value[1:-1] == REDACTED:
            return match.group(0)
        return f"{match.group('prefix')}{value[0]}{REDACTED}{value[0]}"
    if value == REDACTED:
        return match.group(0)
    return f"{match.group('prefix')}{REDACTED}"


def _redact_basic_token(match: re.Match[str]) -> str:
    if _is_basic_credential_token(match.group(1)):
        return f"Basic {REDACTED}"
    return match.group(0)


_TEXT_PATTERNS: tuple[tuple[re.Pattern[str], Replacement], ...] = (
    # Authorization headers and bearer/basic tokens.
    (
        re.compile(r"(?i)\b(authorization\s*[:=]\s*)(bearer|basic|token)\s+[^\s,;\"']+"),
        rf"\1\2 {REDACTED}",
    ),
    (re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{8,}"), f"Bearer {REDACTED}"),
    # Cookie/header values through end of line.
    (re.compile(r"(?im)^(\s*(?:set-)?cookie\s*:\s*).+$"), rf"\1{REDACTED}"),
    # Key/value pairs in env dumps, URLs, JSON-ish text, and headers. Quoted
    # JSON keys and values are supported while preserving key/quote syntax.
    (_KEY_VALUE_PATTERN, _redact_key_value),
    # Standalone HTTP Basic credentials (base64 user:password payload).
    (_BASIC_TOKEN_PATTERN, _redact_basic_token),
    # URL userinfo (scheme://user:password@host).
    (re.compile(r"(?i)([a-z][a-z0-9+.-]*://[^/\s:@]+:)([^@\s/]+)(@)"), rf"\1{REDACTED}\3"),
    # Common provider/cloud token prefixes.
    (re.compile(r"\bsk-[A-Za-z0-9_-]{12,}\b"), REDACTED),
    (re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{12,}\b"), REDACTED),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), REDACTED),
    (re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"), REDACTED),
    # JWTs (three base64url segments) and PEM private key bodies.
    (re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"), REDACTED),
    (
        re.compile(
            r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----",
            re.DOTALL,
        ),
        REDACTED,
    ),
)


def is_sensitive_key(key: str) -> bool:
    """Return whether a JSON/header key should have its value redacted."""

    return bool(_SENSITIVE_KEY.search(key.strip()))


def redact_text(value: str) -> str:
    """Scrub secret patterns from free-form text."""

    redacted = value
    for pattern, replacement in _TEXT_PATTERNS:
        redacted = pattern.sub(replacement, redacted)
    return redacted


def contains_plaintext_secret(value: str) -> bool:
    """Return whether free-form text contains a recognized plaintext secret."""

    return redact_text(value) != value


def redact_data(value: Any) -> Any:
    """Recursively redact secret-like values from JSON-compatible data."""

    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, dict):
        result: dict[str, Any] = {}
        for key, item in value.items():
            if isinstance(key, str) and is_sensitive_key(key):
                result[key] = REDACTED
            else:
                result[key] = redact_data(item)
        return result
    if isinstance(value, list):
        return [redact_data(item) for item in value]
    if isinstance(value, tuple):
        return [redact_data(item) for item in value]
    return value


def redact_headers(headers: dict[str, Any]) -> dict[str, Any]:
    """Redact HTTP headers, including Authorization and Cookie values."""

    redacted = redact_data(headers)
    return redacted if isinstance(redacted, dict) else {}


__all__ = [
    "REDACTED",
    "contains_plaintext_secret",
    "is_sensitive_key",
    "redact_data",
    "redact_headers",
    "redact_text",
]

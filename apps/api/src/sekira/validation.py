"""Shared input validation helpers for Phase 1 API boundaries.

These helpers keep validation deterministic and independent from PostgreSQL
error handling so malformed text (NUL bytes, non-finite JSON), scope patterns,
and target asset values are rejected with a 422 instead of surfacing as a 500.
"""

from __future__ import annotations

import ipaddress
import json
import math
import re
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlparse

from sekira.errors import AppError

# Hostname labels are ASCII letters/digits with internal hyphens. This rejects
# paths, whitespace, wildcards, and shell/URL metacharacters.
_HOSTNAME_LABEL = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")
_SECRET_SEGMENT = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")


def ensure_no_nul(value: str, field: str) -> str:
    """Reject PostgreSQL-incompatible NUL bytes with a validation error."""

    if "\x00" in value:
        raise AppError(
            "validation_error",
            f"{field} must not contain NUL bytes",
            status_code=422,
        )
    return value


def normalize_utc_datetime(value: datetime | None, field: str) -> datetime | None:
    """Normalize API datetimes to UTC-aware values.

    Pydantic accepts both naive and offset-aware datetimes; PostgreSQL
    ``timestamptz`` comparisons and Python comparisons must not mix the two.
    Naive values are interpreted as UTC.
    """

    if value is None:
        return None
    ensure_no_nul(str(value), field)
    if value.tzinfo is None or value.utcoffset() is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def sanitize_untrusted_text(value: str) -> str:
    """Remove NUL bytes from untrusted LLM/provider text before persistence."""

    return value.replace("\x00", "")


def sanitize_untrusted_json(value: Any) -> Any:
    """Recursively strip NUL bytes from JSON-like LLM output."""

    if isinstance(value, str):
        return sanitize_untrusted_text(value)
    if isinstance(value, dict):
        return {
            sanitize_untrusted_text(key) if isinstance(key, str) else key: (
                sanitize_untrusted_json(item)
            )
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [sanitize_untrusted_json(item) for item in value]
    return value


def ensure_json_safe(value: Any, field: str = "value") -> Any:
    """Reject NUL bytes and non-finite numbers anywhere in a JSON-like value."""

    if isinstance(value, str):
        return ensure_no_nul(value, field)
    if isinstance(value, float) and not math.isfinite(value):
        raise AppError(
            "validation_error",
            f"{field} must contain finite JSON",
            status_code=422,
        )
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str):
                raise AppError(
                    "validation_error",
                    f"{field} keys must be strings",
                    status_code=422,
                )
            ensure_no_nul(key, f"{field} key")
            ensure_json_safe(item, f"{field}.{key}")
        return value
    if isinstance(value, list | tuple):
        for index, item in enumerate(value):
            ensure_json_safe(item, f"{field}[{index}]")
        return value
    try:
        json.dumps(value, allow_nan=False)
    except (TypeError, ValueError) as exc:
        raise AppError(
            "validation_error",
            f"{field} must contain finite JSON",
            status_code=422,
        ) from exc
    return value


def validate_hostname(value: str, field: str = "host") -> str:
    """Validate and normalize a DNS hostname (without a trailing dot)."""

    normalized = ensure_no_nul(value.strip(), field).rstrip(".")
    if not normalized or len(normalized) > 253:
        raise AppError("validation_error", f"{field} must be a valid hostname", status_code=422)
    labels = normalized.split(".")
    if any(not label or len(label) > 63 or not _HOSTNAME_LABEL.match(label) for label in labels):
        raise AppError("validation_error", f"{field} must be a valid hostname", status_code=422)
    return normalized.lower()


def validate_target_pattern(value: str) -> str:
    """Validate a scope pattern as a hostname, IP address, or non-catch-all CIDR."""

    raw = ensure_no_nul(value.strip(), "target_pattern")
    if not raw or raw == "*" or any(character.isspace() for character in raw):
        raise AppError(
            "validation_error",
            "target_pattern must be a host, IP address, or CIDR",
            status_code=422,
        )
    if "/" in raw:
        try:
            network = ipaddress.ip_network(raw, strict=True)
        except ValueError as exc:
            raise AppError(
                "validation_error",
                "target_pattern must be a valid CIDR",
                status_code=422,
            ) from exc
        if network.prefixlen == 0:
            raise AppError(
                "validation_error",
                "target_pattern must not be a catch-all network",
                status_code=422,
            )
        return str(network)
    try:
        return str(ipaddress.ip_address(raw))
    except ValueError:
        pass
    if any(character in raw for character in "/?#@\\"):
        raise AppError(
            "validation_error",
            "target_pattern must be a host, IP address, or CIDR",
            status_code=422,
        )
    return validate_hostname(raw, "target_pattern")


def validate_target_asset_value(kind: str, value: str) -> str:
    """Validate a target asset value against its declared ``kind``."""

    raw = ensure_no_nul(value.strip(), "value")
    if not raw:
        raise AppError("validation_error", "value must not be empty", status_code=422)
    if kind == "ip":
        try:
            return str(ipaddress.ip_address(raw))
        except ValueError as exc:
            raise AppError(
                "validation_error",
                "value must be a valid IP address",
                status_code=422,
            ) from exc
    if kind == "cidr":
        try:
            network = ipaddress.ip_network(raw, strict=False)
        except ValueError as exc:
            raise AppError(
                "validation_error",
                "value must be a valid CIDR",
                status_code=422,
            ) from exc
        if network.prefixlen == 0:
            raise AppError(
                "validation_error",
                "value must not be a catch-all network",
                status_code=422,
            )
        return str(network)
    if kind == "url":
        if any(character.isspace() for character in raw):
            raise AppError("validation_error", "value must be a valid URL", status_code=422)
        # urlparse/parsed.port raise ValueError for malformed IPv6, non-numeric
        # ports, and out-of-range ports; return 422 instead of a 500.
        try:
            parsed = urlparse(raw)
            host = parsed.hostname
            port = parsed.port
        except ValueError as exc:
            raise AppError(
                "validation_error", "value must be a valid URL", status_code=422
            ) from exc
        if parsed.scheme not in {"http", "https"} or not parsed.netloc or not host:
            raise AppError("validation_error", "value must be a valid http(s) URL", status_code=422)
        if port is not None and not 1 <= port <= 65535:
            raise AppError("validation_error", "URL port is invalid", status_code=422)
        return raw
    if kind in {"host", "domain"}:
        try:
            return str(ipaddress.ip_address(raw))
        except ValueError:
            pass
        return validate_hostname(raw, "value")
    if kind == "service":
        if any(character.isspace() for character in raw):
            raise AppError(
                "validation_error",
                "service value must not contain whitespace",
                status_code=422,
            )
        return raw
    # ``other`` remains free-form but still NUL/whitespace-checked above.
    return raw


def validate_secret_path_segment(segment: str) -> bool:
    """Return whether a single OpenBao path segment is safe and unambiguous."""

    return bool(_SECRET_SEGMENT.match(segment))

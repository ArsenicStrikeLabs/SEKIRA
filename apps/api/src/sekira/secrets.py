"""OpenBao KV v2 secret storage adapter.

PostgreSQL only stores OpenBao paths (``api_key_ref`` / ``secret_refs``).
This module is the single runtime boundary that reads and writes secret values
over the OpenBao HTTP API. It never logs tokens or secret payloads.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol
from urllib.parse import quote

import httpx

from sekira.validation import validate_secret_path_segment

OPENBAO_REF_PREFIX = "openbao://"
PROFILE_SECRET_MOUNT = "kv"
PROFILE_SECRET_PREFIX = "sekira/llm"
MCP_SECRET_PREFIX = "sekira/mcp"


class SecretStoreError(RuntimeError):
    """Raised when OpenBao cannot be reached or a secret is missing/invalid."""


class SecretStore(Protocol):
    """Minimal interface used by LLM profile and test-connection code."""

    async def read_secret(self, ref: str) -> dict[str, Any]: ...

    async def write_secret(self, ref: str, data: dict[str, Any]) -> None: ...


@dataclass(frozen=True, slots=True)
class ParsedSecretRef:
    """Parsed ``openbao://<mount>/<path>`` reference."""

    mount: str
    path: str
    canonical: str


def parse_scoped_secret_ref(
    ref: str, *, allowed_prefix: str, field_name: str = "secret_ref"
) -> ParsedSecretRef:
    """Validate an ``openbao://kv/<prefix>/...`` reference for one secret class."""

    raw = ref.strip()
    if "\x00" in raw:
        raise ValueError(f"{field_name} is invalid")
    if not raw.startswith(OPENBAO_REF_PREFIX):
        raise ValueError(f"{field_name} must start with openbao://")
    if any(character in raw for character in "?#"):
        raise ValueError(f"{field_name} must not contain query or fragment")
    remainder = raw[len(OPENBAO_REF_PREFIX) :].strip("/")
    mount, separator, path = remainder.partition("/")
    if not separator or not mount or not path:
        raise ValueError(f"{field_name} must use openbao://<mount>/<path>")
    if mount != PROFILE_SECRET_MOUNT:
        raise ValueError(f"{field_name} mount must be {PROFILE_SECRET_MOUNT}")
    segments = path.split("/")
    if not segments or any(segment in {"", ".", ".."} for segment in segments):
        raise ValueError(f"{field_name} path is invalid")
    if any(not validate_secret_path_segment(segment) for segment in segments):
        raise ValueError(f"{field_name} path is invalid")
    normalized_path = "/".join(segments)
    if not normalized_path.startswith(f"{allowed_prefix}/"):
        raise ValueError(f"{field_name} path must be under {allowed_prefix}/")
    return ParsedSecretRef(
        mount=mount,
        path=normalized_path,
        canonical=f"{OPENBAO_REF_PREFIX}{mount}/{normalized_path}",
    )


def parse_secret_ref(ref: str) -> ParsedSecretRef:
    """Validate and split an LLM profile ``openbao://`` KV v2 reference.

    LLM profiles may only reference their dedicated ``kv`` mount under the
    ``sekira/llm/`` prefix. Restricting mount/path shape prevents profile input
    from addressing arbitrary OpenBao secrets or injecting URL syntax.
    """

    return parse_scoped_secret_ref(
        ref, allowed_prefix=PROFILE_SECRET_PREFIX, field_name="api_key_ref"
    )


def parse_mcp_secret_ref(ref: str) -> ParsedSecretRef:
    """Validate an MCP credential reference under ``kv/sekira/mcp/``."""

    return parse_scoped_secret_ref(ref, allowed_prefix=MCP_SECRET_PREFIX, field_name="secret_ref")


def profile_secret_ref(profile_id: object) -> str:
    """Return the deterministic OpenBao path for a profile's API key."""

    return f"{OPENBAO_REF_PREFIX}{PROFILE_SECRET_MOUNT}/{PROFILE_SECRET_PREFIX}/{profile_id}"


class OpenBaoSecretStore:
    """Async OpenBao KV v2 client using the token or token file from settings."""

    def __init__(
        self,
        *,
        addr: str,
        token: str = "",
        token_file: str = "",
        timeout_seconds: float = 5.0,
    ) -> None:
        self._addr = addr.rstrip("/")
        self._token = token
        self._token_file = token_file
        self._timeout = timeout_seconds

    def _resolve_token(self) -> str:
        if self._token.strip():
            return self._token.strip()
        if self._token_file:
            try:
                token = Path(self._token_file).read_text(encoding="utf-8").strip()
            except OSError as exc:
                raise SecretStoreError("OpenBao token file could not be read") from exc
            if token:
                return token
        raise SecretStoreError("OpenBao token is not configured")

    def _url(self, parsed: ParsedSecretRef) -> str:
        # Mount is validated to ``kv``, but quote it as well so future mounts
        # cannot inject extra URL path segments.
        encoded_mount = quote(parsed.mount, safe="")
        encoded_path = quote(parsed.path, safe="/")
        return f"{self._addr}/v1/{encoded_mount}/data/{encoded_path}"

    async def _request(
        self,
        method: str,
        parsed: ParsedSecretRef,
        *,
        json_body: dict[str, Any] | None = None,
    ) -> httpx.Response:
        token = await asyncio.to_thread(self._resolve_token)
        headers = {"X-Vault-Token": token}
        try:
            async with httpx.AsyncClient(timeout=self._timeout) as client:
                return await client.request(
                    method,
                    self._url(parsed),
                    headers=headers,
                    json=json_body,
                )
        except httpx.HTTPError as exc:
            raise SecretStoreError("OpenBao request failed") from exc

    @staticmethod
    def _parse_any_scoped_ref(ref: str) -> ParsedSecretRef:
        """Accept only the documented LLM and MCP OpenBao secret namespaces."""

        try:
            return parse_secret_ref(ref)
        except ValueError:
            return parse_mcp_secret_ref(ref)

    async def read_secret(self, ref: str) -> dict[str, Any]:
        try:
            parsed = self._parse_any_scoped_ref(ref)
        except ValueError as exc:
            raise SecretStoreError(str(exc)) from exc
        response = await self._request("GET", parsed)
        if response.status_code == 404:
            raise SecretStoreError("secret not found in OpenBao")
        if response.status_code >= 400:
            raise SecretStoreError(f"OpenBao returned HTTP {response.status_code}")
        try:
            payload = response.json()
            data = payload["data"]["data"]
        except (ValueError, KeyError, TypeError) as exc:
            raise SecretStoreError("OpenBao returned an invalid KV v2 response") from exc
        if not isinstance(data, dict):
            raise SecretStoreError("OpenBao secret payload must be an object")
        return data

    async def write_secret(self, ref: str, data: dict[str, Any]) -> None:
        try:
            parsed = self._parse_any_scoped_ref(ref)
        except ValueError as exc:
            raise SecretStoreError(str(exc)) from exc
        if not isinstance(data, dict) or not data:
            raise SecretStoreError("secret payload must be a non-empty object")
        response = await self._request("POST", parsed, json_body={"data": data})
        if response.status_code >= 400:
            raise SecretStoreError(f"OpenBao returned HTTP {response.status_code}")

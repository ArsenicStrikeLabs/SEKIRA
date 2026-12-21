"""Artifact storage backed by an S3-compatible object store.

Phase 3 evidence and report inputs live in the object store; PostgreSQL only
keeps immutable metadata, hashes, and storage keys. The production backend is
the S3-compatible store configured in compose (SeaweedFS mini). ``memory`` is a
deterministic test-only backend and is rejected by production settings.
"""

from __future__ import annotations

import asyncio
import base64
import binascii
import contextlib
import hashlib
import re
import uuid
from datetime import UTC, datetime
from typing import Any, Protocol
from urllib.parse import quote

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from sekira.config import Settings
from sekira.errors import AppError
from sekira.models import Artifact
from sekira.validation import ensure_json_safe, ensure_no_nul

_CONTENT_TYPE = re.compile(
    r"^[A-Za-z0-9][A-Za-z0-9!#$&^_.+-]{0,63}/[A-Za-z0-9][A-Za-z0-9!#$&^_.+-]{0,127}$"
)
_FILENAME_ALLOWED = re.compile(r'^[^/\\\x00-\x1f\x7f";]+$')


class ObjectStoreError(RuntimeError):
    """Raised when the artifact object store cannot read/write an object."""


class ObjectStore(Protocol):
    """Minimal async object-store surface used by artifact services."""

    async def put(self, *, key: str, data: bytes, content_type: str) -> None: ...

    async def get(self, *, key: str) -> bytes: ...

    async def delete(self, *, key: str) -> None: ...


class InMemoryObjectStore:
    """Deterministic in-memory store for tests and local contract checks."""

    def __init__(self) -> None:
        self._objects: dict[str, tuple[bytes, str]] = {}

    async def put(self, *, key: str, data: bytes, content_type: str) -> None:
        self._objects[key] = (bytes(data), content_type)

    async def get(self, *, key: str) -> bytes:
        if key not in self._objects:
            raise ObjectStoreError("artifact object not found")
        return self._objects[key][0]

    async def delete(self, *, key: str) -> None:
        self._objects.pop(key, None)


class S3ObjectStore:
    """Boto3-backed S3-compatible client (path-style, SigV4)."""

    def __init__(
        self,
        *,
        endpoint_url: str,
        access_key: str,
        secret_key: str,
        bucket: str,
        region: str = "us-east-1",
    ) -> None:
        self._endpoint_url = endpoint_url
        self._access_key = access_key
        self._secret_key = secret_key
        self._bucket = bucket
        self._region = region
        self._client: Any = None

    def _get_client(self) -> Any:
        if self._client is not None:
            return self._client
        if not self._access_key or not self._secret_key:
            raise ObjectStoreError("object store credentials are not configured")
        try:
            import boto3
            from botocore.config import Config
        except ImportError as exc:  # pragma: no cover - dependency is packaged
            raise ObjectStoreError("boto3 is not installed") from exc
        self._client = boto3.client(
            "s3",
            endpoint_url=self._endpoint_url,
            aws_access_key_id=self._access_key,
            aws_secret_access_key=self._secret_key,
            region_name=self._region,
            config=Config(
                signature_version="s3v4",
                s3={"addressing_style": "path"},
                connect_timeout=5,
                read_timeout=30,
                retries={"max_attempts": 2, "mode": "standard"},
            ),
        )
        return self._client

    def _put_sync(self, key: str, data: bytes, content_type: str) -> None:
        client = self._get_client()
        client.put_object(
            Bucket=self._bucket,
            Key=key,
            Body=data,
            ContentType=content_type,
            Metadata={"sha256": hashlib.sha256(data).hexdigest()},
        )

    def _get_sync(self, key: str) -> bytes:
        client = self._get_client()
        try:
            response = client.get_object(Bucket=self._bucket, Key=key)
            return bytes(response["Body"].read())
        except Exception as exc:
            raise ObjectStoreError("artifact object could not be read") from exc

    def _delete_sync(self, key: str) -> None:
        client = self._get_client()
        client.delete_object(Bucket=self._bucket, Key=key)

    async def put(self, *, key: str, data: bytes, content_type: str) -> None:
        try:
            await asyncio.to_thread(self._put_sync, key, data, content_type)
        except ObjectStoreError:
            raise
        except Exception as exc:
            raise ObjectStoreError("artifact object could not be stored") from exc

    async def get(self, *, key: str) -> bytes:
        try:
            return await asyncio.to_thread(self._get_sync, key)
        except ObjectStoreError:
            raise
        except Exception as exc:
            raise ObjectStoreError("artifact object could not be read") from exc

    async def delete(self, *, key: str) -> None:
        try:
            await asyncio.to_thread(self._delete_sync, key)
        except Exception as exc:
            raise ObjectStoreError("artifact object could not be deleted") from exc


def build_object_store(settings: Settings) -> ObjectStore:
    """Build the configured artifact store; production rejects memory."""

    if settings.artifact_store_backend == "memory":
        return InMemoryObjectStore()
    return S3ObjectStore(
        endpoint_url=settings.minio_endpoint,
        access_key=settings.objectstore_access_key,
        secret_key=settings.objectstore_secret_key,
        bucket=settings.objectstore_bucket,
        region=settings.objectstore_region,
    )


def _validate_filename(value: str) -> str:
    normalized = ensure_no_nul(value, "filename").strip()
    if not normalized or len(normalized) > 255:
        raise AppError(
            "validation_error", "filename must be between 1 and 255 characters", status_code=422
        )
    if not _FILENAME_ALLOWED.match(normalized) or normalized in {".", ".."} or ".." in normalized:
        raise AppError(
            "validation_error",
            "filename must be a plain file name without path segments",
            status_code=422,
        )
    return normalized


def _validate_content_type(value: str | None) -> str:
    normalized = (value or "application/octet-stream").strip().lower()
    if not _CONTENT_TYPE.match(normalized):
        raise AppError("validation_error", "content_type is invalid", status_code=422)
    return normalized


def content_disposition_header(filename: str) -> str:
    """Build an injection-safe RFC 5987 Content-Disposition attachment header."""

    fallback = filename.encode("ascii", "ignore").decode("ascii")
    fallback = re.sub(r"[^A-Za-z0-9._-]+", "_", fallback).strip("._") or "artifact"
    encoded = quote(filename, safe="")
    return f"attachment; filename=\"{fallback}\"; filename*=UTF-8''{encoded}"


def decode_artifact_content(content_base64: str, *, max_bytes: int) -> bytes:
    """Decode bounded base64 upload content and reject malformed input."""

    try:
        raw = base64.b64decode(content_base64, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise AppError(
            "validation_error", "content_base64 is not valid base64", status_code=422
        ) from exc
    if len(raw) > max_bytes:
        raise AppError(
            "payload_too_large",
            "artifact exceeds the configured size limit",
            status_code=413,
            details={"max_bytes": max_bytes},
        )
    return raw


async def create_artifact(
    db: AsyncSession,
    *,
    engagement_id: uuid.UUID,
    filename: str,
    content_type: str | None,
    data: bytes,
    store: ObjectStore,
    created_by: uuid.UUID | None = None,
    max_bytes: int = 524_288,
) -> Artifact:
    """Store artifact bytes and persist immutable metadata with a SHA-256 hash."""

    if len(data) > max_bytes:
        raise AppError(
            "payload_too_large",
            "artifact exceeds the configured size limit",
            status_code=413,
            details={"max_bytes": max_bytes},
        )
    normalized_filename = _validate_filename(filename)
    normalized_type = _validate_content_type(content_type)
    artifact_id = uuid.uuid4()
    storage_key = f"engagements/{engagement_id}/artifacts/{artifact_id}"
    digest = hashlib.sha256(data).hexdigest()
    try:
        await store.put(key=storage_key, data=data, content_type=normalized_type)
    except ObjectStoreError as exc:
        raise AppError(
            "artifact_store_unavailable",
            "artifact store is unavailable",
            status_code=503,
        ) from exc
    artifact = Artifact(
        id=artifact_id,
        engagement_id=engagement_id,
        sha256=digest,
        filename=normalized_filename,
        content_type=normalized_type,
        size_bytes=len(data),
        storage_key=storage_key,
        created_by=created_by,
        created_at=datetime.now(UTC),
    )
    db.add(artifact)
    try:
        await db.flush()
    except Exception:
        with contextlib.suppress(ObjectStoreError):
            # Best-effort cleanup keeps the object store consistent if the
            # metadata insert rolls back.
            await store.delete(key=storage_key)
        raise
    return artifact


async def load_artifact(
    db: AsyncSession, artifact_id: uuid.UUID, *, engagement_id: uuid.UUID | None = None
) -> Artifact:
    query = select(Artifact).where(Artifact.id == artifact_id)
    if engagement_id is not None:
        query = query.where(Artifact.engagement_id == engagement_id)
    artifact = (await db.execute(query)).scalar_one_or_none()
    if artifact is None:
        raise AppError("not_found", "artifact not found", status_code=404)
    return artifact


async def download_artifact(artifact: Artifact, *, store: ObjectStore) -> bytes:
    """Download artifact bytes and verify their stored SHA-256 digest."""

    try:
        data = await store.get(key=artifact.storage_key)
    except ObjectStoreError as exc:
        raise AppError(
            "artifact_store_unavailable",
            "artifact object could not be read",
            status_code=503,
        ) from exc
    if len(data) != artifact.size_bytes or hashlib.sha256(data).hexdigest() != artifact.sha256:
        raise AppError(
            "artifact_corrupt",
            "artifact integrity check failed",
            status_code=500,
        )
    return data


async def list_artifacts(
    db: AsyncSession,
    engagement_id: uuid.UUID,
    *,
    limit: int = 100,
    offset: int = 0,
) -> list[Artifact]:
    rows = await db.execute(
        select(Artifact)
        .where(Artifact.engagement_id == engagement_id)
        .order_by(Artifact.created_at.desc(), Artifact.id.desc())
        .limit(max(1, min(limit, 500)))
        .offset(max(0, offset))
    )
    return list(rows.scalars())


def artifact_summary(artifact: Artifact) -> dict[str, Any]:
    """Return a JSON-safe redacted metadata view for APIs and SSE payloads."""

    summary = ensure_json_safe(
        {
            "id": str(artifact.id),
            "engagement_id": str(artifact.engagement_id),
            "filename": artifact.filename,
            "content_type": artifact.content_type,
            "size_bytes": artifact.size_bytes,
            "sha256": artifact.sha256,
            "created_by": str(artifact.created_by) if artifact.created_by else None,
            "created_at": artifact.created_at.isoformat() if artifact.created_at else None,
        },
        "artifact",
    )
    if not isinstance(summary, dict):
        raise AppError("validation_error", "artifact summary must be an object", status_code=500)
    return summary


__all__ = [
    "InMemoryObjectStore",
    "ObjectStore",
    "ObjectStoreError",
    "S3ObjectStore",
    "artifact_summary",
    "build_object_store",
    "content_disposition_header",
    "create_artifact",
    "decode_artifact_content",
    "download_artifact",
    "list_artifacts",
    "load_artifact",
]

"""Append-only traffic capture records (HTTP(S), DNS, PCAP metadata).

``traffic_records`` is a monthly range-partitioned append-only table; this
service only inserts and reads. Headers and body previews are redacted before
storage, and each insert publishes ``traffic.record`` in the caller's
transaction. The mitmproxy/tcpdump capture adapters are deployment-side; the
API contract accepts already-captured metadata from the sandbox or a trusted
importer.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any

from sekira_core.domain import TRAFFIC_KIND_VALUES, TrafficKind
from sekira_core.events import EventType
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from sekira.config import Settings
from sekira.errors import AppError
from sekira.events.service import publish_event
from sekira.models import Artifact, TrafficRecord
from sekira.redaction import redact_data, redact_headers, redact_text
from sekira.validation import ensure_json_safe, ensure_no_nul, normalize_utc_datetime

MAX_PATH_LENGTH = 4_096
MAX_HOST_LENGTH = 253
MAX_METHOD_LENGTH = 16


def _validate_kind(kind: str) -> str:
    try:
        return TrafficKind(kind).value
    except ValueError as exc:
        raise AppError(
            "validation_error",
            f"invalid traffic kind: {kind!r}",
            status_code=422,
            details={"allowed": list(TRAFFIC_KIND_VALUES)},
        ) from exc


def _clean_optional(value: str | None, field: str, *, limit: int) -> str | None:
    if value is None:
        return None
    normalized = ensure_no_nul(value, field).strip()
    if not normalized:
        return None
    if len(normalized) > limit:
        raise AppError(
            "validation_error", f"{field} must be at most {limit} characters", status_code=422
        )
    return normalized


def _redacted_headers(headers: dict[str, Any] | None) -> dict[str, Any]:
    if headers is None:
        return {}
    if not isinstance(headers, dict):
        raise AppError("validation_error", "headers must be an object", status_code=422)
    safe = ensure_json_safe(headers, "headers")
    if not isinstance(safe, dict):
        raise AppError("validation_error", "headers must be an object", status_code=422)
    return redact_headers(safe)


def _truncate_preview(text_value: str | None, *, max_chars: int) -> str | None:
    if text_value is None:
        return None
    redacted = redact_text(ensure_no_nul(text_value, "preview"))
    return redacted[:max_chars]


async def _validate_artifact_refs(
    db: AsyncSession, *, engagement_id: uuid.UUID, artifact_ids: list[uuid.UUID]
) -> None:
    if not artifact_ids:
        return
    found = set(
        (
            await db.execute(
                select(Artifact.id).where(
                    Artifact.id.in_(artifact_ids), Artifact.engagement_id == engagement_id
                )
            )
        ).scalars()
    )
    missing = [str(item) for item in artifact_ids if item not in found]
    if missing:
        raise AppError(
            "not_found",
            "traffic record references an artifact not found in this engagement",
            status_code=404,
            details={"artifact_ids": missing},
        )


async def ensure_traffic_partitions(db: AsyncSession, *, months_ahead: int) -> None:
    """Ensure monthly partitions exist before inserting a record."""

    await db.execute(
        text("SELECT sekira_ensure_traffic_partitions(:months_ahead)"),
        {"months_ahead": max(0, months_ahead)},
    )


async def create_traffic_record(
    db: AsyncSession,
    *,
    engagement_id: uuid.UUID,
    kind: str,
    method: str | None = None,
    host: str | None = None,
    path: str | None = None,
    status_code: int | None = None,
    request_size: int = 0,
    response_size: int = 0,
    duration_ms: int = 0,
    started_at: datetime | None = None,
    request_headers: dict[str, Any] | None = None,
    response_headers: dict[str, Any] | None = None,
    request_preview: str | None = None,
    response_preview: str | None = None,
    run_id: uuid.UUID | None = None,
    tool_call_id: uuid.UUID | None = None,
    c2_session_id: uuid.UUID | None = None,
    finding_id: uuid.UUID | None = None,
    req_artifact_id: uuid.UUID | None = None,
    resp_artifact_id: uuid.UUID | None = None,
    pcap_artifact_id: uuid.UUID | None = None,
    metadata: dict[str, Any] | None = None,
    settings: Settings,
) -> TrafficRecord:
    """Insert one redacted traffic record and publish ``traffic.record``."""

    normalized_kind = _validate_kind(kind)
    normalized_method = _clean_optional(method, "method", limit=MAX_METHOD_LENGTH)
    if normalized_method is not None:
        normalized_method = normalized_method.upper()
    normalized_host = _clean_optional(host, "host", limit=MAX_HOST_LENGTH)
    if normalized_host is not None:
        normalized_host = normalized_host.lower()
    normalized_path = _clean_optional(path, "path", limit=MAX_PATH_LENGTH)
    if status_code is not None and not (100 <= status_code <= 599):
        raise AppError(
            "validation_error", "status_code must be between 100 and 599", status_code=422
        )
    for field, value in (
        ("request_size", request_size),
        ("response_size", response_size),
        ("duration_ms", duration_ms),
    ):
        if value < 0:
            raise AppError("validation_error", f"{field} must be non-negative", status_code=422)
    moment = normalize_utc_datetime(started_at, "started_at") or datetime.now(UTC)
    normalized_metadata = ensure_json_safe(metadata or {}, "metadata")
    if not isinstance(normalized_metadata, dict):
        raise AppError("validation_error", "metadata must be an object", status_code=422)
    normalized_metadata = redact_data(normalized_metadata)
    if not isinstance(normalized_metadata, dict):
        normalized_metadata = {}
    max_chars = settings.traffic_max_preview_chars
    if request_preview is not None:
        normalized_metadata.setdefault(
            "request_preview", _truncate_preview(request_preview, max_chars=max_chars)
        )
    if response_preview is not None:
        normalized_metadata.setdefault(
            "response_preview", _truncate_preview(response_preview, max_chars=max_chars)
        )
    artifact_ids = [
        item for item in (req_artifact_id, resp_artifact_id, pcap_artifact_id) if item is not None
    ]
    await _validate_artifact_refs(db, engagement_id=engagement_id, artifact_ids=artifact_ids)
    await ensure_traffic_partitions(db, months_ahead=settings.traffic_partition_months_ahead)
    record = TrafficRecord(
        engagement_id=engagement_id,
        run_id=run_id,
        tool_call_id=tool_call_id,
        c2_session_id=c2_session_id,
        finding_id=finding_id,
        kind=normalized_kind,
        method=normalized_method,
        host=normalized_host,
        path=normalized_path,
        status_code=status_code,
        request_size=request_size,
        response_size=response_size,
        duration_ms=duration_ms,
        started_at=moment,
        request_headers=_redacted_headers(request_headers),
        response_headers=_redacted_headers(response_headers),
        req_artifact_id=req_artifact_id,
        resp_artifact_id=resp_artifact_id,
        pcap_artifact_id=pcap_artifact_id,
        record_metadata=normalized_metadata,
    )
    db.add(record)
    await db.flush()
    await publish_event(
        db,
        EventType.TRAFFIC_RECORD,
        {
            "traffic_id": str(record.id),
            "request": {
                "method": record.method,
                "host": record.host,
                "path": record.path,
            },
            "response": {"status_code": record.status_code},
        },
        engagement_id=engagement_id,
        run_id=run_id,
    )
    return record


async def list_traffic_records(
    db: AsyncSession,
    *,
    engagement_id: uuid.UUID,
    run_id: uuid.UUID | None = None,
    host: str | None = None,
    method: str | None = None,
    c2_session_id: uuid.UUID | None = None,
    kind: str | None = None,
    limit: int = 100,
) -> list[TrafficRecord]:
    query = select(TrafficRecord).where(TrafficRecord.engagement_id == engagement_id)
    if run_id is not None:
        query = query.where(TrafficRecord.run_id == run_id)
    if host is not None:
        query = query.where(TrafficRecord.host == host.strip().lower())
    if method is not None:
        query = query.where(TrafficRecord.method == method.strip().upper())
    if c2_session_id is not None:
        query = query.where(TrafficRecord.c2_session_id == c2_session_id)
    if kind is not None:
        query = query.where(TrafficRecord.kind == _validate_kind(kind))
    rows = await db.execute(
        query.order_by(TrafficRecord.started_at.desc(), TrafficRecord.id.desc()).limit(limit)
    )
    return list(rows.scalars())


async def load_traffic_record(db: AsyncSession, traffic_id: int) -> TrafficRecord:
    record = (
        await db.execute(select(TrafficRecord).where(TrafficRecord.id == traffic_id))
    ).scalar_one_or_none()
    if record is None:
        raise AppError("not_found", "traffic record not found", status_code=404)
    return record


__all__ = [
    "create_traffic_record",
    "ensure_traffic_partitions",
    "list_traffic_records",
    "load_traffic_record",
]

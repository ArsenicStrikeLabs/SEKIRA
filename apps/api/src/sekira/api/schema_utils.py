"""Shared Pydantic validators for API request models."""

from __future__ import annotations

from pydantic import BaseModel


def _reject_explicit_nulls(model: BaseModel, fields: tuple[str, ...]) -> None:
    """Reject PATCH bodies that explicitly send null for non-nullable fields."""

    for field in fields:
        if field in model.model_fields_set and getattr(model, field) is None:
            raise ValueError(f"{field} must not be null")

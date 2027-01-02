"""Append-only audit records for security-relevant service mutations."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any
from uuid import UUID

from sqlalchemy.ext.asyncio import AsyncSession

from .models import AuditEvent

_BLOCKED_DETAIL_PARTS = (
    "token",
    "secret",
    "password",
    "authorization",
    "cookie",
    "verifier",
    "code",
)


def sanitize_detail(detail: Mapping[str, Any] | None) -> dict[str, Any]:
    """Keep a small scalar map and drop anything that could carry a credential."""
    if not detail:
        return {}
    clean: dict[str, Any] = {}
    for key, value in detail.items():
        lowered = key.lower()
        if any(part in lowered for part in _BLOCKED_DETAIL_PARTS):
            continue
        if isinstance(value, str):
            cleaned = " ".join(value.split())
            if cleaned:
                clean[key] = cleaned[:300]
        elif isinstance(value, (bool, int)):
            clean[key] = value
        elif value is None:
            clean[key] = None
    return clean


async def record_audit(
    session: AsyncSession,
    *,
    actor: str,
    action: str,
    resource_type: str,
    resource_id: str | None = None,
    tenant_id: UUID | None = None,
    detail: Mapping[str, Any] | None = None,
) -> AuditEvent:
    """Stage an audit row. The caller commits it with the mutation."""
    event = AuditEvent(
        tenant_id=tenant_id,
        actor=actor[:200],
        action=action[:64],
        resource_type=resource_type[:64],
        resource_id=None if resource_id is None else resource_id[:200],
        detail=sanitize_detail(detail),
    )
    session.add(event)
    return event

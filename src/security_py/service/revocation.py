"""JWT revocation for logged-out or compromised bearer tokens.

Revocation is recorded in PostgreSQL by ``jti`` until the token's natural
expiry. Tokens without a ``jti`` claim remain valid until they expire, so
issuers should include a unique identifier.
"""

from __future__ import annotations

from datetime import UTC, datetime

from sqlalchemy import delete, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from .auth import Principal
from .models import RevokedToken


class RevocationError(RuntimeError):
    """Raised when a principal cannot be revoked."""


def token_jti(principal: Principal) -> str | None:
    """Return the token identifier when the issuer supplied one."""
    value = principal.claims.get("jti")
    if not isinstance(value, str):
        return None
    stripped = value.strip()
    if not stripped or len(stripped) > 255:
        return None
    return stripped


def token_expiry(principal: Principal) -> datetime:
    """Return the token expiry as an aware UTC timestamp."""
    value = principal.claims.get("exp")
    if not isinstance(value, (int, float)):
        raise RevocationError("Token has no numeric exp claim")
    return datetime.fromtimestamp(float(value), tz=UTC)


async def is_token_revoked(session: AsyncSession, jti: str | None) -> bool:
    """Return whether ``jti`` was revoked and has not expired."""
    if jti is None:
        return False
    found = await session.scalar(
        select(RevokedToken.jti).where(
            RevokedToken.jti == jti,
            RevokedToken.expires_at > datetime.now(UTC),
        )
    )
    return found is not None


async def revoke_principal(session: AsyncSession, principal: Principal) -> None:
    """Record the principal's token as revoked, pruning expired rows first."""
    jti = token_jti(principal)
    if jti is None:
        raise RevocationError("Token has no jti claim and cannot be revoked")
    expires_at = token_expiry(principal)
    now = datetime.now(UTC)
    await session.execute(delete(RevokedToken).where(RevokedToken.expires_at <= now))
    session.add(
        RevokedToken(
            jti=jti,
            subject=principal.subject[:200],
            expires_at=expires_at,
            revoked_at=now,
        )
    )
    try:
        await session.commit()
    except IntegrityError:
        # Revocation is idempotent: the same token may be logged out twice.
        await session.rollback()


async def prune_revocations(session: AsyncSession, *, now: datetime | None = None) -> int:
    """Delete revocation records whose tokens have expired."""
    result = await session.execute(
        delete(RevokedToken).where(RevokedToken.expires_at <= (now or datetime.now(UTC)))
    )
    await session.commit()
    return int(getattr(result, "rowcount", 0) or 0)


__all__ = [
    "RevocationError",
    "is_token_revoked",
    "prune_revocations",
    "revoke_principal",
    "token_expiry",
    "token_jti",
]

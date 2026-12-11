"""JWT authentication for the shared service.

Supports a shared HS256 secret for local development and RS256/JWKS for an OIDC
provider. Tokens must carry ``exp`` and ``sub`` claims.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from functools import lru_cache
from typing import Any, cast

import jwt
from jwt import PyJWKClient
from jwt.types import Options
from starlette.concurrency import run_in_threadpool

from .config import ServiceSettings


class AuthenticationError(RuntimeError):
    """Raised when a bearer token cannot be trusted."""


@dataclass(frozen=True)
class Principal:
    """The authenticated caller derived from a verified token."""

    subject: str
    claims: Mapping[str, Any]

    @property
    def email(self) -> str | None:
        value = self.claims.get("email")
        return value if isinstance(value, str) else None


@lru_cache(maxsize=8)
def _jwks_client(url: str) -> PyJWKClient:
    return PyJWKClient(url, cache_keys=True)


def _decode_sync(token: str, settings: ServiceSettings) -> Mapping[str, Any]:
    options: Options = {"require": ["exp", "sub"]}
    try:
        if settings.jwt_secret is not None:
            claims = jwt.decode(
                token,
                settings.jwt_secret,
                algorithms=list(settings.algorithms),
                audience=settings.jwt_audience,
                issuer=settings.jwt_issuer,
                options=options,
            )
        else:
            jwks_url = settings.jwks_url
            if not jwks_url:
                raise AuthenticationError("No JWT verification material configured")
            signing_key = _jwks_client(jwks_url).get_signing_key_from_jwt(token)
            claims = jwt.decode(
                token,
                signing_key.key,
                algorithms=list(settings.algorithms),
                audience=settings.jwt_audience,
                issuer=settings.jwt_issuer,
                options=options,
            )
    except jwt.PyJWTError as exc:
        raise AuthenticationError("Invalid or expired bearer token") from exc
    except OSError as exc:
        raise AuthenticationError("Unable to fetch JWKS signing keys") from exc

    return cast(Mapping[str, Any], claims)


async def authenticate_token(token: str, settings: ServiceSettings) -> Principal:
    """Validate a bearer token off the event loop and return its principal."""
    claims = await run_in_threadpool(_decode_sync, token, settings)
    subject = claims.get("sub")
    if not isinstance(subject, str) or not subject.strip():
        raise AuthenticationError("Token is missing a valid subject")
    return Principal(subject=subject, claims=claims)

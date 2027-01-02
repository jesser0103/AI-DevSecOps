"""CSRF protection for browser-authenticated routes.

Bearer-token API calls are not vulnerable to browser CSRF. Browser requests
authenticated by the HttpOnly session cookie use a double-submit token stored
in a second HttpOnly cookie: the legacy dashboard echoes it in a hidden form
field and the SPA echoes it in the ``X-CSRF-Token`` request header.
"""

from __future__ import annotations

import secrets
from urllib.parse import parse_qs

from fastapi import HTTPException, status
from starlette.requests import Request

from ..service.config import ServiceSettings

CSRF_HEADER = "X-CSRF-Token"
COOKIE_MAX_AGE_SECONDS = 86_400


def cookie_name(settings: ServiceSettings) -> str:
    return f"{settings.session_cookie_name}_csrf"


def issue_token(request: Request, settings: ServiceSettings) -> tuple[str, bool]:
    """Return the current token and whether a new cookie must be set."""
    existing = request.cookies.get(cookie_name(settings))
    if existing:
        return existing, False
    return secrets.token_urlsafe(32), True


def parse_form(body: bytes) -> dict[str, str]:
    """Parse an urlencoded form without adding python-multipart."""
    try:
        decoded = body.decode("utf-8")
    except UnicodeDecodeError:
        return {}
    values = parse_qs(decoded, keep_blank_values=True)
    return {key: items[0] for key, items in values.items() if items}


def _verify_tokens(expected: str | None, provided: str | None) -> None:
    if not expected or not provided or not secrets.compare_digest(expected, provided):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Invalid CSRF token",
        )


def verify(request: Request, body: bytes, settings: ServiceSettings) -> None:
    """Validate a legacy dashboard form submission."""
    _verify_tokens(
        request.cookies.get(cookie_name(settings)),
        parse_form(body).get("csrf_token"),
    )


def verify_header(request: Request, settings: ServiceSettings) -> None:
    """Validate the CSRF header used by the SPA and cookie API calls."""
    _verify_tokens(
        request.cookies.get(cookie_name(settings)),
        request.headers.get(CSRF_HEADER),
    )


__all__ = [
    "COOKIE_MAX_AGE_SECONDS",
    "CSRF_HEADER",
    "cookie_name",
    "issue_token",
    "parse_form",
    "verify",
    "verify_header",
]

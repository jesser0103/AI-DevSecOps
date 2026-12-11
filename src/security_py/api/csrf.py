"""CSRF protection for the server-rendered dashboard.

API mutations use bearer tokens and are not vulnerable to browser form CSRF.
The dashboard member forms use a double-submit cookie: the token is stored in an
HttpOnly, SameSite=Lax cookie and echoed in a hidden form field.
"""

from __future__ import annotations

import secrets
from urllib.parse import parse_qs

from fastapi import HTTPException, status
from starlette.requests import Request

from ..service.config import ServiceSettings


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


def verify(request: Request, body: bytes, settings: ServiceSettings) -> None:
    expected = request.cookies.get(cookie_name(settings))
    provided = parse_form(body).get("csrf_token")
    if not expected or not provided or not secrets.compare_digest(expected, provided):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Invalid CSRF token",
        )


__all__ = ["cookie_name", "issue_token", "parse_form", "verify"]

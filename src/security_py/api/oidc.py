"""Backend OIDC Authorization Code + PKCE login.

The browser only ever sees a short-lived transaction cookie and, after a
successful callback, the service session cookie. Provider tokens stay in this
process for the token exchange and are not written to URLs, HTML, or logs.
"""

from __future__ import annotations

import base64
import hashlib
import secrets
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any, cast
from urllib.parse import urlencode

import httpx
import jwt
from fastapi import Request
from fastapi.responses import RedirectResponse

from ..service.config import ServiceSettings

TXN_MAX_AGE_SECONDS = 300
_TXN_TYPE = "oidc-txn"
_ALLOWED_ID_TOKEN_ALGS = frozenset({"RS256", "ES256", "PS256"})
_DISCOVERY_CACHE: dict[str, tuple[float, dict[str, Any]]] = {}
_DISCOVERY_TTL_SECONDS = 300.0


class OidcError(Exception):
    """Stable login failure that is safe to show as an error code."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


@dataclass(frozen=True)
class OidcLogin:
    """First-party session material derived from a verified identity."""

    token: str
    subject: str
    email: str | None
    expires_at: int | None


def txn_cookie_name(settings: ServiceSettings) -> str:
    return f"{settings.session_cookie_name}_oidc"


def redirect_uri(request: Request, settings: ServiceSettings) -> str:
    if settings.oidc_redirect_url:
        return settings.oidc_redirect_url
    base = str(request.base_url).rstrip("/")
    return f"{base}/api/v1/auth/oidc/callback"


def open_client(request: Request) -> httpx.AsyncClient:
    factory = getattr(request.app.state, "oidc_client_factory", None)
    if factory is not None:
        return cast(httpx.AsyncClient, factory())
    return httpx.AsyncClient(timeout=httpx.Timeout(10.0), follow_redirects=False)


async def start_login(
    request: Request,
    settings: ServiceSettings,
    client: httpx.AsyncClient,
) -> tuple[RedirectResponse, str]:
    """Build the provider redirect and the signed transaction cookie value."""
    discovery = await _discovery(client, settings)
    verifier = secrets.token_urlsafe(64)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=")
    state = secrets.token_urlsafe(32)
    nonce = secrets.token_urlsafe(32)
    now = datetime.now(UTC)
    txn = jwt.encode(
        {
            "typ": _TXN_TYPE,
            "state": state,
            "nonce": nonce,
            "verifier": verifier,
            "iat": now,
            "exp": now + timedelta(seconds=TXN_MAX_AGE_SECONDS),
        },
        settings.oidc_state_key(),
        algorithm="HS256",
    )
    query = urlencode(
        {
            "response_type": "code",
            "client_id": settings.oidc_client_id,
            "redirect_uri": redirect_uri(request, settings),
            "scope": settings.oidc_scopes,
            "state": state,
            "nonce": nonce,
            "code_challenge": challenge.decode("ascii"),
            "code_challenge_method": "S256",
        }
    )
    location = f"{discovery['authorization_endpoint']}?{query}"
    return RedirectResponse(url=location, status_code=302), txn


async def finish_login(
    request: Request,
    settings: ServiceSettings,
    client: httpx.AsyncClient,
) -> OidcLogin:
    """Exchange the authorization code and return a service session token."""
    if request.query_params.get("error"):
        raise OidcError("oidc_denied")
    txn = _read_txn(request, settings)
    state = request.query_params.get("state")
    code = request.query_params.get("code")
    if not _same(state, txn.get("state")) or not isinstance(code, str) or not code:
        raise OidcError("invalid_state")
    verifier = txn.get("verifier")
    nonce = txn.get("nonce")
    if not isinstance(verifier, str) or not isinstance(nonce, str):
        raise OidcError("invalid_state")

    discovery = await _discovery(client, settings)
    id_token = await _exchange_code(
        client,
        settings,
        token_endpoint=str(discovery["token_endpoint"]),
        code=code,
        verifier=verifier,
        redirect=redirect_uri(request, settings),
    )
    claims = await _verify_id_token(
        client,
        settings,
        id_token=id_token,
        jwks_uri=str(discovery["jwks_uri"]),
        issuer=str(discovery["issuer"]),
        nonce=nonce,
    )
    return _session_from_claims(settings, claims, id_token)


def clear_discovery_cache() -> None:
    _DISCOVERY_CACHE.clear()


async def _discovery(client: httpx.AsyncClient, settings: ServiceSettings) -> dict[str, Any]:
    issuer = (settings.oidc_issuer or "").rstrip("/")
    cached = _DISCOVERY_CACHE.get(issuer)
    now = datetime.now(UTC).timestamp()
    if cached is not None and cached[0] > now:
        return cached[1]
    try:
        response = await client.get(f"{issuer}/.well-known/openid-configuration")
    except httpx.HTTPError as exc:
        raise OidcError("oidc_unavailable") from exc
    if response.status_code != 200:
        raise OidcError("oidc_unavailable")
    try:
        document = response.json()
    except ValueError as exc:
        raise OidcError("oidc_unavailable") from exc
    if not isinstance(document, dict):
        raise OidcError("oidc_unavailable")
    required = ("issuer", "authorization_endpoint", "token_endpoint", "jwks_uri")
    if any(not isinstance(document.get(key), str) or not document[key] for key in required):
        raise OidcError("oidc_unavailable")
    if str(document["issuer"]).rstrip("/") != issuer:
        raise OidcError("oidc_unavailable")
    _DISCOVERY_CACHE[issuer] = (now + _DISCOVERY_TTL_SECONDS, document)
    return document


def _read_txn(request: Request, settings: ServiceSettings) -> dict[str, Any]:
    raw = request.cookies.get(txn_cookie_name(settings))
    if not raw:
        raise OidcError("invalid_state")
    try:
        claims = jwt.decode(
            raw,
            settings.oidc_state_key(),
            algorithms=["HS256"],
            options={"require": ["exp"]},
        )
    except jwt.PyJWTError as exc:
        raise OidcError("invalid_state") from exc
    if not isinstance(claims, dict) or claims.get("typ") != _TXN_TYPE:
        raise OidcError("invalid_state")
    return claims


async def _exchange_code(
    client: httpx.AsyncClient,
    settings: ServiceSettings,
    *,
    token_endpoint: str,
    code: str,
    verifier: str,
    redirect: str,
) -> str:
    data = {
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": redirect,
        "client_id": settings.oidc_client_id or "",
        "code_verifier": verifier,
    }
    try:
        if settings.oidc_client_secret:
            response = await client.post(
                token_endpoint,
                data=data,
                auth=(settings.oidc_client_id or "", settings.oidc_client_secret),
            )
        else:
            response = await client.post(token_endpoint, data=data)
    except httpx.HTTPError as exc:
        raise OidcError("invalid_token") from exc
    if response.status_code != 200:
        raise OidcError("invalid_token")
    try:
        payload = response.json()
    except ValueError as exc:
        raise OidcError("invalid_token") from exc
    id_token = payload.get("id_token") if isinstance(payload, dict) else None
    if not isinstance(id_token, str) or id_token.count(".") != 2:
        raise OidcError("invalid_token")
    return id_token


async def _verify_id_token(
    client: httpx.AsyncClient,
    settings: ServiceSettings,
    *,
    id_token: str,
    jwks_uri: str,
    issuer: str,
    nonce: str,
) -> dict[str, Any]:
    try:
        header = jwt.get_unverified_header(id_token)
    except jwt.PyJWTError as exc:
        raise OidcError("invalid_token") from exc
    algorithm = header.get("alg")
    if algorithm not in _ALLOWED_ID_TOKEN_ALGS:
        raise OidcError("invalid_token")
    jwks = await _jwks(client, jwks_uri)
    key = _select_key(jwks, header.get("kid"))
    try:
        claims = jwt.decode(
            id_token,
            key,
            algorithms=[algorithm],
            audience=settings.oidc_client_id,
            issuer=issuer,
            options={"require": ["exp", "iat", "sub", "nonce"]},
        )
    except jwt.PyJWTError as exc:
        raise OidcError("invalid_token") from exc
    if not isinstance(claims, dict) or not _same(claims.get("nonce"), nonce):
        raise OidcError("invalid_nonce")
    return claims


async def _jwks(client: httpx.AsyncClient, url: str) -> dict[str, Any]:
    try:
        response = await client.get(url)
    except httpx.HTTPError as exc:
        raise OidcError("invalid_token") from exc
    if response.status_code != 200:
        raise OidcError("invalid_token")
    try:
        document = response.json()
    except ValueError as exc:
        raise OidcError("invalid_token") from exc
    if not isinstance(document, dict) or not isinstance(document.get("keys"), list):
        raise OidcError("invalid_token")
    return document


def _select_key(jwks: dict[str, Any], kid: object) -> Any:
    keys = jwks["keys"]
    selected = None
    for item in keys:
        if not isinstance(item, dict):
            continue
        if kid is None or item.get("kid") == kid:
            selected = item
            if kid is not None:
                break
    if not isinstance(selected, dict):
        raise OidcError("invalid_token")
    try:
        return jwt.PyJWK.from_dict(selected).key
    except (jwt.PyJWTError, ValueError, KeyError) as exc:
        raise OidcError("invalid_token") from exc


def _session_from_claims(
    settings: ServiceSettings,
    claims: dict[str, Any],
    id_token: str,
) -> OidcLogin:
    subject = claims.get("sub")
    if not isinstance(subject, str) or not subject.strip():
        raise OidcError("invalid_token")
    subject = subject.strip()[:200]
    email_claim = claims.get("email")
    email = (
        email_claim.strip()[:200] if isinstance(email_claim, str) and email_claim.strip() else None
    )
    if settings.jwt_secret:
        now = datetime.now(UTC)
        expires = now + timedelta(hours=8)
        session_claims: dict[str, Any] = {
            "sub": subject,
            "iat": now,
            "exp": expires,
            "jti": secrets.token_urlsafe(16),
        }
        if email is not None:
            session_claims["email"] = email
        if settings.jwt_issuer:
            session_claims["iss"] = settings.jwt_issuer
        if settings.jwt_audience:
            session_claims["aud"] = settings.jwt_audience
        token = jwt.encode(session_claims, settings.jwt_secret, algorithm="HS256")
        return OidcLogin(
            token=token,
            subject=subject,
            email=email,
            expires_at=int(expires.timestamp()),
        )
    # JWKS-only deployments already verify this issuer. Keep the provider
    # token in the HttpOnly cookie and out of JavaScript-readable storage.
    exp = claims.get("exp")
    expires_at = int(exp) if isinstance(exp, (int, float)) else None
    return OidcLogin(token=id_token, subject=subject, email=email, expires_at=expires_at)


def _same(left: object, right: object) -> bool:
    if not isinstance(left, str) or not isinstance(right, str):
        return False
    left_bytes = left.encode()
    right_bytes = right.encode()
    if len(left_bytes) != len(right_bytes):
        return False
    return secrets.compare_digest(left_bytes, right_bytes)

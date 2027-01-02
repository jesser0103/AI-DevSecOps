"""Mocked OIDC sign-in, session, and audit-event tests."""

from __future__ import annotations

import base64
import hashlib
import os
from collections.abc import AsyncIterator, Iterator
from contextlib import asynccontextmanager
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from security_py.api import oidc
from security_py.api.app import create_app
from security_py.service.audit import record_audit, sanitize_detail
from security_py.service.config import ConfigurationError, ServiceSettings
from security_py.service.models import AuditEvent, Membership, Tenant
from tests.service.conftest import TEST_SECRET, ServiceContext

OIDC_ISSUER = "https://idp.example.test"
OIDC_CLIENT_ID = "aida-service"
OIDC_CLIENT_SECRET = "oidc-client-secret-value"
PROVIDER_ACCESS_TOKEN = "provider-access-token-must-not-leak"
TENANT_SLUG = "oidc-tenant"


@dataclass
class MockIdentityProvider:
    private_key: Any
    public_jwk: dict[str, Any]
    authorize_requests: list[dict[str, str]]
    token_requests: list[httpx.Request]
    next_id_token_override: str | None = None
    next_id_token_claims: dict[str, Any] | None = None
    next_nonce: str = ""

    def _id_token(self, nonce: str, **overrides: Any) -> str:
        now = datetime.now(UTC)
        claims: dict[str, Any] = {
            "iss": OIDC_ISSUER,
            "aud": OIDC_CLIENT_ID,
            "sub": "oidc-user",
            "email": "oidc@example.test",
            "iat": now,
            "exp": now + timedelta(minutes=5),
            "nonce": nonce,
        }
        claims.update(overrides)
        return jwt.encode(
            claims,
            self.private_key,
            algorithm="RS256",
            headers={"kid": "idp-key-1"},
        )

    def transport(self) -> httpx.MockTransport:
        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/.well-known/openid-configuration":
                return httpx.Response(
                    200,
                    json={
                        "issuer": OIDC_ISSUER,
                        "authorization_endpoint": f"{OIDC_ISSUER}/authorize",
                        "token_endpoint": f"{OIDC_ISSUER}/token",
                        "jwks_uri": f"{OIDC_ISSUER}/jwks",
                    },
                )
            if request.url.path == "/jwks":
                return httpx.Response(200, json={"keys": [self.public_jwk]})
            if request.url.path == "/token":
                self.token_requests.append(request)
                form = parse_qs(request.content.decode())
                if form.get("code") != ["valid-code"]:
                    return httpx.Response(400, json={"error": "invalid_grant"})
                id_token = self.next_id_token_override or self._id_token(
                    self.next_nonce, **(self.next_id_token_claims or {})
                )
                return httpx.Response(
                    200,
                    json={
                        "token_type": "Bearer",
                        "access_token": PROVIDER_ACCESS_TOKEN,
                        "id_token": id_token,
                    },
                )
            return httpx.Response(404)

        return httpx.MockTransport(handler)

    def client_factory(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(
            transport=self.transport(),
            follow_redirects=False,
            timeout=5.0,
        )


@dataclass
class OidcHarness:
    client: httpx.AsyncClient
    app: Any
    session_factory: async_sessionmaker[AsyncSession]
    provider: MockIdentityProvider


def _make_provider() -> MockIdentityProvider:
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_jwk = jwt.algorithms.RSAAlgorithm.to_jwk(private_key.public_key(), as_dict=True)
    public_jwk.update({"kid": "idp-key-1", "use": "sig", "alg": "RS256"})
    return MockIdentityProvider(
        private_key=private_key,
        public_jwk=public_jwk,
        authorize_requests=[],
        token_requests=[],
    )


@pytest.fixture(autouse=True)
def _clear_oidc_cache() -> Iterator[None]:
    oidc.clear_discovery_cache()
    yield
    oidc.clear_discovery_cache()


def _settings(tmp_path: Path, *, oidc_enabled: bool = True) -> ServiceSettings:
    dist = tmp_path / "dist"
    dist.mkdir(exist_ok=True)
    (dist / "index.html").write_text("<!doctype html><div id='root'></div>", encoding="utf-8")
    scan_root = tmp_path / "scan-root"
    scan_root.mkdir(exist_ok=True)
    values: dict[str, Any] = {
        "database_url": f"sqlite+aiosqlite:///{(tmp_path / 'oidc.db').as_posix()}",
        "jwt_secret": TEST_SECRET,
        "jwt_issuer": "test-issuer",
        "scan_root": scan_root,
        "auto_create_schema": True,
        "session_cookie_secure": False,
        "frontend_dist": dist,
        "rate_limit_enabled": False,
        "artifact_root": tmp_path / "artifacts",
        "workspace_root": tmp_path / "workspaces",
        "dev_login_enabled": False,
    }
    if oidc_enabled:
        values.update(
            {
                "oidc_issuer": OIDC_ISSUER,
                "oidc_client_id": OIDC_CLIENT_ID,
                "oidc_client_secret": OIDC_CLIENT_SECRET,
            }
        )
    return ServiceSettings(**values)


@asynccontextmanager
async def _oidc_service(tmp_path: Path) -> AsyncIterator[OidcHarness]:
    settings = _settings(tmp_path)
    app = create_app(settings)
    provider = _make_provider()
    app.state.oidc_client_factory = provider.client_factory
    async with app.router.lifespan_context(app):
        session_factory: async_sessionmaker[AsyncSession] = app.state.session_factory
        async with session_factory() as session:
            tenant = Tenant(slug=TENANT_SLUG, name="OIDC Tenant")
            session.add(tenant)
            await session.flush()
            session.add(Membership(tenant_id=tenant.id, subject="oidc-user", role="reviewer"))
            await session.commit()
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(
            transport=transport,
            base_url="http://testserver",
        ) as client:
            yield OidcHarness(
                client=client,
                app=app,
                session_factory=session_factory,
                provider=provider,
            )


def _code_challenge(verifier: str) -> str:
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


async def _start_login(
    client: httpx.AsyncClient,
    provider: MockIdentityProvider,
    *,
    next_claims: dict[str, Any] | None = None,
) -> tuple[dict[str, str], str]:
    response = await client.get("/api/v1/auth/oidc/login")
    assert response.status_code == 302, response.text
    assert response.headers["cache-control"] == "no-store"
    location = response.headers["location"]
    parsed = urlparse(location)
    assert f"{parsed.scheme}://{parsed.netloc}{parsed.path}" == f"{OIDC_ISSUER}/authorize"
    query = {key: values[0] for key, values in parse_qs(parsed.query).items()}
    provider.next_nonce = query["nonce"]
    provider.next_id_token_claims = next_claims
    provider.next_id_token_override = None
    provider.authorize_requests.append(query)
    assert query["response_type"] == "code"
    assert query["client_id"] == OIDC_CLIENT_ID
    assert query["code_challenge_method"] == "S256"
    assert "openid" in query["scope"].split()
    return query, location


async def test_oidc_config_and_local_login_disabled(
    service: ServiceContext,
) -> None:
    config = await service.client.get("/api/v1/auth/config")
    assert config.status_code == 200
    assert config.json() == {"oidc_enabled": False, "dev_login_enabled": True}
    assert "secret" not in config.text.lower()

    assert (await service.client.get("/api/v1/auth/oidc/login")).status_code == 404


async def test_oidc_successful_login_sets_httponly_cookie_and_audits(
    tmp_path: Path,
) -> None:
    async with _oidc_service(tmp_path) as harness:
        client = harness.client
        provider = harness.provider
        settings = _settings(tmp_path)

        config = await client.get("/api/v1/auth/config")
        assert config.json() == {"oidc_enabled": True, "dev_login_enabled": False}
        disabled_local = await client.post(
            "/api/v1/auth/session",
            json={"token": "a" * 40},
        )
        assert disabled_local.status_code == 404

        query, _ = await _start_login(client, provider)

        txn_cookie = client.cookies.get(oidc.txn_cookie_name(settings))
        assert txn_cookie
        assert OIDC_CLIENT_SECRET not in txn_cookie
        assert PROVIDER_ACCESS_TOKEN not in txn_cookie

        callback = await client.get(
            "/api/v1/auth/oidc/callback",
            params={"code": "valid-code", "state": query["state"]},
        )
        assert callback.status_code == 302, callback.text
        assert callback.headers["location"] == "/app/"
        assert callback.headers["cache-control"] == "no-store"
        assert client.cookies.get(settings.session_cookie_name)
        assert not client.cookies.get(oidc.txn_cookie_name(settings))

        set_cookie_headers = callback.headers.get_list("set-cookie")
        session_headers = [
            header
            for header in set_cookie_headers
            if header.startswith(settings.session_cookie_name + "=") and "Max-Age=0" not in header
        ]
        assert len(session_headers) == 1
        lowered = session_headers[0].lower()
        assert "httponly" in lowered
        assert "samesite=lax" in lowered
        assert "path=/" in lowered

        provider_request = provider.token_requests[-1]
        form = parse_qs(provider_request.content.decode())
        assert form["grant_type"] == ["authorization_code"]
        assert form["code"] == ["valid-code"]
        assert form["redirect_uri"] == ["http://testserver/api/v1/auth/oidc/callback"]
        assert _code_challenge(form["code_verifier"][0]) == query["code_challenge"]
        assert provider_request.headers["authorization"].startswith("Basic ")

        # Provider tokens and client secrets never leak through API responses,
        # redirect locations, or cookies.
        for response in (config, callback):
            for value in response.headers.values():
                assert OIDC_CLIENT_SECRET not in value
                assert PROVIDER_ACCESS_TOKEN not in value
        assert OIDC_CLIENT_SECRET not in callback.headers["location"]

        me = await client.get("/api/v1/me")
        assert me.status_code == 200
        assert me.json() == {"subject": "oidc-user", "email": "oidc@example.test"}

        tenants = await client.get("/api/v1/me/tenants")
        assert tenants.status_code == 200
        assert tenants.json() == [{"slug": TENANT_SLUG, "name": "OIDC Tenant", "role": "reviewer"}]

        audit = await client.get(f"/api/v1/tenants/{TENANT_SLUG}/audit")
        assert audit.status_code == 200
        items = audit.json()["items"]
        assert any(
            item["action"] == "auth.sign_in"
            and item["actor"] == "oidc-user"
            and item["detail"] == {"method": "oidc"}
            for item in items
        )
        assert PROVIDER_ACCESS_TOKEN not in audit.text
        assert OIDC_CLIENT_SECRET not in audit.text

        csrf = await client.get("/api/v1/auth/csrf")
        assert csrf.status_code == 200
        csrf_token = csrf.json()["csrf_token"]

        # Cookie-authenticated mutations require the CSRF header; a matching
        # header still does not bypass tenant RBAC.
        missing_csrf = await client.post(
            f"/api/v1/tenants/{TENANT_SLUG}/members",
            json={"subject": "someone", "role": "administrator"},
        )
        assert missing_csrf.status_code == 403
        forbidden = await client.post(
            f"/api/v1/tenants/{TENANT_SLUG}/members",
            json={"subject": "someone", "role": "administrator"},
            headers={"X-CSRF-Token": csrf_token},
        )
        assert forbidden.status_code == 403
        assert "member:manage" in forbidden.json()["detail"]

        logged_out = await client.post(
            "/api/v1/auth/logout",
            headers={"X-CSRF-Token": csrf_token},
        )
        assert logged_out.status_code == 204
        assert (await client.get("/api/v1/me")).status_code == 401

        async with harness.session_factory() as session:
            events = list(await session.scalars(select(AuditEvent)))
        sign_out = next(event for event in events if event.action == "auth.sign_out")
        assert sign_out.actor == "oidc-user"
        assert sign_out.detail == {"method": "browser"}

        # The logged-out service session cannot be replayed after logout.
        assert not client.cookies.get(settings.session_cookie_name)


@pytest.mark.parametrize(
    ("failure", "expected_code"),
    [
        ("bad_state", "invalid_state"),
        ("missing_cookie", "invalid_state"),
        ("expired_cookie", "invalid_state"),
        ("bad_nonce", "invalid_nonce"),
        ("expired_id_token", "invalid_token"),
        ("denied", "oidc_denied"),
    ],
)
async def test_oidc_callback_failures_redirect_with_stable_code(
    tmp_path: Path,
    failure: str,
    expected_code: str,
) -> None:
    async with _oidc_service(tmp_path) as harness:
        client = harness.client
        provider = harness.provider
        settings = _settings(tmp_path)

        query, _ = await _start_login(client, provider)

        params = {"code": "valid-code", "state": query["state"]}
        if failure == "bad_state":
            params["state"] = "wrong-state"
        elif failure == "missing_cookie":
            client.cookies.clear()
        elif failure == "expired_cookie":
            expired = datetime.now(UTC) - timedelta(minutes=1)
            token = jwt.encode(
                {
                    "typ": "oidc-txn",
                    "state": query["state"],
                    "nonce": query["nonce"],
                    "verifier": "verifier",
                    "exp": expired,
                },
                TEST_SECRET,
                algorithm="HS256",
            )
            client.cookies.clear()
            client.cookies.set(
                oidc.txn_cookie_name(settings),
                token,
                domain="testserver.local",
                path="/",
            )
        elif failure == "bad_nonce":
            provider.next_nonce = "different-nonce"
        elif failure == "expired_id_token":
            expired = datetime.now(UTC) - timedelta(minutes=1)
            provider.next_id_token_override = provider._id_token(
                query["nonce"],
                exp=expired,
                iat=expired - timedelta(minutes=1),
            )
        elif failure == "denied":
            params = {"error": "access_denied"}

        response = await client.get("/api/v1/auth/oidc/callback", params=params)
        assert response.status_code == 302
        assert response.headers["location"] == f"/app/sign-in?error={expected_code}"
        assert response.headers["cache-control"] == "no-store"
        assert not client.cookies.get(settings.session_cookie_name)
        assert not client.cookies.get(oidc.txn_cookie_name(settings))
        assert (await client.get("/api/v1/me")).status_code == 401

        async with harness.session_factory() as session:
            assert list(await session.scalars(select(AuditEvent))) == []


async def test_oidc_user_without_membership_gets_no_tenant_access(tmp_path: Path) -> None:
    async with _oidc_service(tmp_path) as harness:
        client = harness.client
        provider = harness.provider
        query, _ = await _start_login(
            client,
            provider,
            next_claims={"sub": "outsider", "email": "outsider@example.test"},
        )
        callback = await client.get(
            "/api/v1/auth/oidc/callback",
            params={"code": "valid-code", "state": query["state"]},
        )
        assert callback.status_code == 302
        assert callback.headers["location"] == "/app/"

        me = await client.get("/api/v1/me")
        assert me.json()["subject"] == "outsider"
        assert (await client.get("/api/v1/me/tenants")).json() == []
        denied = await client.get(f"/api/v1/tenants/{TENANT_SLUG}/dashboard")
        assert denied.status_code == 404


def test_from_env_disables_dev_login_by_default(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    for key in list(os.environ):
        if key.startswith("SECURITY_SERVICE_"):
            monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv(
        "SECURITY_SERVICE_DATABASE_URL",
        f"sqlite+aiosqlite:///{(tmp_path / 'env.db').as_posix()}",
    )
    monkeypatch.setenv("SECURITY_SERVICE_JWT_SECRET", TEST_SECRET)
    monkeypatch.setenv("SECURITY_SERVICE_SCAN_ROOT", str(tmp_path))
    monkeypatch.setenv("SECURITY_SERVICE_OIDC_ISSUER", "")
    monkeypatch.setenv("SECURITY_SERVICE_OIDC_CLIENT_ID", "")
    monkeypatch.setenv("SECURITY_SERVICE_OIDC_CLIENT_SECRET", "")

    settings = ServiceSettings.from_env()
    assert settings.dev_login_enabled is False
    assert settings.oidc_issuer is None
    assert settings.oidc_client_id is None
    assert settings.oidc_client_secret is None
    assert settings.oidc_enabled is False

    monkeypatch.setenv("SECURITY_SERVICE_DEV_LOGIN", "true")
    assert ServiceSettings.from_env().dev_login_enabled is True


def test_oidc_settings_validation(tmp_path: Path) -> None:
    disabled = _settings(tmp_path, oidc_enabled=False)
    with pytest.raises(ConfigurationError, match="both OIDC_ISSUER and OIDC_CLIENT_ID"):
        replace(disabled, oidc_issuer=OIDC_ISSUER).validate()

    with pytest.raises(ConfigurationError, match="OIDC_SCOPES must include openid"):
        replace(_settings(tmp_path), oidc_scopes="profile email").validate()

    with pytest.raises(ConfigurationError, match="OIDC_COOKIE_SECRET"):
        ServiceSettings(
            database_url=f"sqlite+aiosqlite:///{(tmp_path / 'jwks.db').as_posix()}",
            jwks_url="https://idp.example.test/jwks",
            oidc_issuer=OIDC_ISSUER,
            oidc_client_id=OIDC_CLIENT_ID,
            scan_root=tmp_path,
        ).validate()


async def test_audit_events_are_tenant_scoped_filtered_and_sanitized(
    service: ServiceContext,
) -> None:
    tenant_url = f"/api/v1/tenants/{service.tenant}"
    admin = service.headers("admin-user")

    # Local sign-in records a global auth event visible to tenant members later.
    login = await service.client.post(
        "/api/v1/auth/session",
        json={"token": service.token("dev-user")},
    )
    assert login.status_code == 200
    service.client.cookies.clear()

    created = await service.client.post(
        f"{tenant_url}/members",
        json={"subject": "audit-member", "role": "reviewer"},
        headers=admin,
    )
    assert created.status_code == 201, created.text
    member_id = created.json()["id"]

    updated = await service.client.patch(
        f"{tenant_url}/members/{member_id}",
        json={"role": "developer"},
        headers=admin,
    )
    assert updated.status_code == 200

    deleted = await service.client.delete(
        f"{tenant_url}/members/{member_id}",
        headers=admin,
    )
    assert deleted.status_code == 204

    audit = await service.client.get(f"{tenant_url}/audit", headers=admin)
    assert audit.status_code == 200, audit.text
    payload = audit.json()
    actions = [item["action"] for item in payload["items"]]
    assert "member.created" in actions
    assert "member.updated" in actions
    assert "member.deleted" in actions
    assert "auth.sign_in" in actions
    member_event = next(item for item in payload["items"] if item["action"] == "member.created")
    assert member_event["detail"] == {"subject": "audit-member", "role": "reviewer"}
    assert "audit-member" in audit.text
    assert "dev-user" in audit.text

    filtered = await service.client.get(
        f"{tenant_url}/audit",
        params={"action": "member.created"},
        headers=admin,
    )
    assert filtered.status_code == 200
    assert [item["action"] for item in filtered.json()["items"]] == ["member.created"]

    paged = await service.client.get(
        f"{tenant_url}/audit",
        params={"limit": 1},
        headers=admin,
    )
    assert paged.status_code == 200
    assert len(paged.json()["items"]) == 1
    assert paged.json()["has_more"] is True

    # Non-members cannot read another tenant's audit trail, and auth events
    # only include members of the requested tenant.
    assert (
        await service.client.get(f"{tenant_url}/audit", headers=service.headers("other-admin"))
    ).status_code == 404
    other_audit = await service.client.get(
        f"/api/v1/tenants/{service.other_tenant}/audit",
        headers=service.headers("other-admin"),
    )
    assert other_audit.status_code == 200
    assert all(event["actor"] != "dev-user" for event in other_audit.json()["items"])

    # Direct recording strips credential-like keys, keeps only scalar values,
    # normalizes whitespace, and bounds strings.
    async with service.session_factory() as session:
        event = await record_audit(
            session,
            actor="  actor  " + "x" * 300,
            action="member.updated",
            resource_type="member",
            resource_id="r" * 300,
            tenant_id=None,
            detail={
                "token": "do-not-store",
                "client_secret": "do-not-store",
                "password": "do-not-store",
                "authorization": "Bearer do-not-store",
                "cookie": "do-not-store",
                "verifier": "do-not-store",
                "code": "do-not-store",
                "summary": "  spaced\n text  ",
                "long": "y" * 400,
                "count": 3,
                "enabled": True,
                "missing": None,
                "nested": {"hidden": "object"},
                "ratio": 1.5,
            },
        )
        await session.commit()
        await session.refresh(event)
        assert len(event.actor) == 200
        assert len(event.resource_id or "") == 200
        assert event.detail == {
            "summary": "spaced text",
            "long": "y" * 300,
            "count": 3,
            "enabled": True,
            "missing": None,
        }

    assert sanitize_detail({"token": "x", "safe": " value "}) == {"safe": "value"}

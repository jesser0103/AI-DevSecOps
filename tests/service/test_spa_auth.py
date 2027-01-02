"""SPA delivery, cookie authentication, and CSRF behavior tests."""

from __future__ import annotations

from tests.service.conftest import ServiceContext


async def _login(service: ServiceContext, subject: str) -> None:
    response = await service.client.post(
        "/api/v1/auth/session",
        json={"token": service.token(subject)},
    )
    assert response.status_code == 200, response.text


async def _csrf_token(service: ServiceContext) -> str:
    response = await service.client.get("/api/v1/auth/csrf")
    assert response.status_code == 200, response.text
    assert response.headers["cache-control"] == "no-store"
    return str(response.json()["csrf_token"])


async def test_spa_is_served_same_origin_with_caching_and_security_headers(
    service: ServiceContext,
) -> None:
    redirect = await service.client.get("/app")
    assert redirect.status_code == 308
    assert redirect.headers["location"] == "/app/"

    index = await service.client.get("/app/")
    assert index.status_code == 200
    assert index.headers["content-type"].startswith("text/html")
    assert index.headers["cache-control"] == "no-store"
    assert index.headers["x-content-type-options"] == "nosniff"
    assert index.headers["x-frame-options"] == "DENY"
    assert index.headers["referrer-policy"] == "no-referrer"
    assert index.headers["cross-origin-opener-policy"] == "same-origin"
    csp = index.headers["content-security-policy"]
    assert "default-src 'self'" in csp
    assert "script-src 'self'" in csp
    assert "object-src 'none'" in csp
    assert "frame-ancestors 'none'" in csp
    assert "/app/assets/app-abc123.js" in index.text

    asset = await service.client.get("/app/assets/app-abc123.js")
    assert asset.status_code == 200
    assert asset.headers["cache-control"] == "public, max-age=31536000, immutable"
    assert "javascript" in asset.headers["content-type"]
    assert asset.headers["content-security-policy"] == csp

    font = await service.client.get("/app/assets/ui-font.woff2")
    assert font.status_code == 200
    assert font.headers["content-type"] == "font/woff2"
    assert font.headers["cache-control"] == "public, max-age=31536000, immutable"
    assert font.headers["x-content-type-options"] == "nosniff"

    # Client-side routes fall back to index.html without caching it.
    route = await service.client.get("/app/scans/12345")
    assert route.status_code == 200
    assert route.headers["cache-control"] == "no-store"
    assert 'id="root"' in route.text

    # Missing assets and traversal attempts must not return index.html.
    missing = await service.client.get("/app/assets/missing.js")
    assert missing.status_code == 404
    secret = service.frontend_dist.parent / "secret.txt"
    secret.write_text("must not be served", encoding="utf-8")
    traversal = await service.client.get("/app/%2e%2e/secret.txt")
    assert traversal.status_code == 404
    assert "must not be served" not in traversal.text

    # Existing service routes are not intercepted by the SPA fallback.
    assert (await service.client.get("/healthz")).status_code == 200
    openapi = await service.client.get("/openapi.json")
    assert openapi.status_code == 200
    assert "/app/{path}" not in openapi.json()["paths"]


async def test_cookie_api_auth_requires_csrf_for_mutations(
    service: ServiceContext,
) -> None:
    project = service.make_checkout({"app.py": "print('safe')\n"})
    await _login(service, "security-user")

    me = await service.client.get("/api/v1/me")
    assert me.status_code == 200, me.text
    assert me.json()["subject"] == "security-user"

    tenants = await service.client.get("/api/v1/me/tenants")
    assert tenants.status_code == 200, tenants.text
    assert tenants.json() == [
        {
            "slug": service.tenant,
            "name": "Test Tenant",
            "role": "security_engineer",
        }
    ]

    url = f"/api/v1/tenants/{service.tenant}/repositories"
    body = {"slug": "cookie-repo", "source_path": str(project)}

    missing = await service.client.post(url, json=body)
    assert missing.status_code == 403
    assert missing.json()["detail"] == "Invalid CSRF token"

    wrong = await service.client.post(url, json=body, headers={"X-CSRF-Token": "wrong"})
    assert wrong.status_code == 403

    token = await _csrf_token(service)
    created = await service.client.post(url, json=body, headers={"X-CSRF-Token": token})
    assert created.status_code == 201, created.text
    assert created.json()["slug"] == "cookie-repo"


async def test_bearer_mutations_do_not_require_csrf(service: ServiceContext) -> None:
    project = service.make_checkout({"app.py": "print('safe')\n"})
    await _login(service, "dev-user")

    # Even with a session cookie in the jar, a valid bearer token is the
    # authenticating credential and must not require CSRF.
    created = await service.client.post(
        f"/api/v1/tenants/{service.tenant}/repositories",
        json={"slug": "bearer-repo", "source_path": str(project)},
        headers=service.headers("admin-user"),
    )
    assert created.status_code == 201, created.text


async def test_logout_requires_csrf_for_cookie_sessions_and_clears_cookies(
    service: ServiceContext,
) -> None:
    await _login(service, "dev-user")
    token = await _csrf_token(service)

    denied = await service.client.post("/api/v1/auth/logout")
    assert denied.status_code == 403

    logged_out = await service.client.post(
        "/api/v1/auth/logout",
        headers={"X-CSRF-Token": token},
    )
    assert logged_out.status_code == 204, logged_out.text
    assert service.settings.session_cookie_name not in service.client.cookies
    assert f"{service.settings.session_cookie_name}_csrf" not in service.client.cookies
    assert (await service.client.get("/api/v1/me")).status_code == 401
    assert (await service.client.get("/api/v1/auth/csrf")).status_code == 401


async def test_spa_reports_missing_frontend_bundle(tmp_path) -> None:
    from security_py.api.app import create_app
    from security_py.service.config import ServiceSettings
    from tests.service.conftest import TEST_SECRET

    settings = ServiceSettings(
        database_url=f"sqlite+aiosqlite:///{(tmp_path / 'empty.db').as_posix()}",
        jwt_secret=TEST_SECRET,
        scan_root=tmp_path,
        frontend_dist=tmp_path / "missing-dist",
        rate_limit_enabled=False,
    )
    app = create_app(settings)
    import httpx

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        response = await client.get("/app/")
    assert response.status_code == 503
    assert response.json()["detail"] == "Frontend bundle is not built"
    assert "content-security-policy" in response.headers

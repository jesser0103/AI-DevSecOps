"""Authentication, RBAC, and tenant-isolation tests."""

from __future__ import annotations

from security_py.service.rbac import Permission, Role, has_permission, permissions_for
from tests.service.conftest import ServiceContext


async def test_api_requires_bearer_token(service: ServiceContext) -> None:
    response = await service.client.get(f"/api/v1/tenants/{service.tenant}/scans")
    assert response.status_code == 401
    assert response.headers["www-authenticate"] == "Bearer"


async def test_invalid_token_is_rejected(service: ServiceContext) -> None:
    response = await service.client.get(
        f"/api/v1/tenants/{service.tenant}/scans",
        headers={"Authorization": "Bearer not-a-jwt"},
    )
    assert response.status_code == 401


async def test_non_member_cannot_see_tenant(service: ServiceContext) -> None:
    response = await service.client.get(
        f"/api/v1/tenants/{service.tenant}/scans",
        headers=service.headers("outsider"),
    )
    assert response.status_code == 404


async def test_cross_tenant_access_is_404(service: ServiceContext) -> None:
    response = await service.client.get(
        f"/api/v1/tenants/{service.other_tenant}/scans",
        headers=service.headers("admin-user"),
    )
    assert response.status_code == 404

    response = await service.client.get(
        f"/api/v1/tenants/{service.tenant}/scans",
        headers=service.headers("other-admin"),
    )
    assert response.status_code == 404


async def test_dashboard_cookie_authenticates_read_api(service: ServiceContext) -> None:
    token = service.token("dev-user")
    response = await service.client.post("/api/v1/auth/session", json={"token": token})
    assert response.status_code == 200, response.text
    assert response.json()["subject"] == "dev-user"
    assert service.settings.session_cookie_name in service.client.cookies

    page = await service.client.get(f"/dashboard/{service.tenant}")
    assert page.status_code == 200
    assert service.tenant in page.text

    # The browser session cookie authenticates safe API reads; mutations also
    # require the CSRF header (covered in test_spa_auth.py).
    api = await service.client.get(f"/api/v1/tenants/{service.tenant}/scans")
    assert api.status_code == 200, api.text
    assert api.json()["items"] == []


async def test_role_permission_matrix() -> None:
    assert has_permission(Role.DEVELOPER, Permission.SCAN_CREATE)
    assert not has_permission(Role.DEVELOPER, Permission.OVERRIDE_MANAGE)
    assert has_permission(Role.REVIEWER, Permission.OVERRIDE_MANAGE)
    assert has_permission(Role.SECURITY_ENGINEER, Permission.REPOSITORY_MANAGE)
    assert not has_permission(Role.SECURITY_ENGINEER, Permission.MEMBER_MANAGE)
    assert has_permission(Role.ADMINISTRATOR, Permission.MEMBER_MANAGE)

    administrator = permissions_for(Role.ADMINISTRATOR)
    assert permissions_for(Role.DEVELOPER) < administrator


async def test_repository_path_cannot_escape_scan_root(service: ServiceContext, tmp_path) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    response = await service.client.post(
        f"/api/v1/tenants/{service.tenant}/repositories",
        json={"slug": "escape", "source_path": str(outside)},
        headers=service.headers("admin-user"),
    )
    assert response.status_code == 422
    assert "SCAN_ROOT" in response.json()["detail"]

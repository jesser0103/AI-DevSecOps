"""Tenant member management and dashboard form tests."""

from __future__ import annotations

import re

from tests.service.conftest import ServiceContext


def _csrf_token(html: str) -> str:
    match = re.search(r'name="csrf_token" value="([^"]+)"', html)
    assert match is not None
    return match.group(1)


async def test_member_management_api(service: ServiceContext) -> None:
    url = f"/api/v1/tenants/{service.tenant}/members"
    admin = service.headers("admin-user")

    listed = await service.client.get(url, headers=admin)
    assert listed.status_code == 200, listed.text
    subjects = {member["subject"] for member in listed.json()["items"]}
    assert subjects == {"dev-user", "reviewer-user", "security-user", "admin-user"}

    forbidden = await service.client.get(url, headers=service.headers("security-user"))
    assert forbidden.status_code == 403

    other_tenant = await service.client.get(url, headers=service.headers("other-admin"))
    assert other_tenant.status_code == 404

    created = await service.client.post(
        url,
        json={"subject": "new-user", "role": "reviewer"},
        headers=admin,
    )
    assert created.status_code == 201, created.text
    member = created.json()
    assert member["subject"] == "new-user"
    assert member["role"] == "reviewer"

    updated = await service.client.post(
        url,
        json={"subject": "new-user", "role": "developer"},
        headers=admin,
    )
    assert updated.status_code == 200
    assert updated.json()["id"] == member["id"]
    assert updated.json()["role"] == "developer"

    changed = await service.client.patch(
        f"{url}/{member['id']}",
        json={"role": "security_engineer"},
        headers=admin,
    )
    assert changed.status_code == 200
    assert changed.json()["role"] == "security_engineer"

    invalid = await service.client.patch(
        f"{url}/{member['id']}",
        json={"role": "superuser"},
        headers=admin,
    )
    assert invalid.status_code == 422

    deleted = await service.client.delete(f"{url}/{member['id']}", headers=admin)
    assert deleted.status_code == 204

    missing = await service.client.patch(
        f"{url}/{member['id']}",
        json={"role": "reviewer"},
        headers=admin,
    )
    assert missing.status_code == 404

    other_members = await service.client.get(
        f"/api/v1/tenants/{service.other_tenant}/members",
        headers=service.headers("other-admin"),
    )
    assert other_members.status_code == 200
    foreign_id = other_members.json()["items"][0]["id"]
    cross_tenant = await service.client.patch(
        f"{url}/{foreign_id}",
        json={"role": "developer"},
        headers=admin,
    )
    assert cross_tenant.status_code == 404


async def test_last_administrator_is_protected(service: ServiceContext) -> None:
    url = f"/api/v1/tenants/{service.tenant}/members"
    admin = service.headers("admin-user")

    members = (await service.client.get(url, headers=admin)).json()["items"]
    only_admin = next(member for member in members if member["role"] == "administrator")

    demote = await service.client.patch(
        f"{url}/{only_admin['id']}",
        json={"role": "developer"},
        headers=admin,
    )
    assert demote.status_code == 409

    remove = await service.client.delete(f"{url}/{only_admin['id']}", headers=admin)
    assert remove.status_code == 409

    second = await service.client.post(
        url,
        json={"subject": "second-admin", "role": "administrator"},
        headers=admin,
    )
    assert second.status_code == 201

    demote = await service.client.patch(
        f"{url}/{only_admin['id']}",
        json={"role": "developer"},
        headers=admin,
    )
    assert demote.status_code == 200
    assert demote.json()["role"] == "developer"

    # The second administrator is now the only one and cannot be removed.
    # admin-user has lost member:manage, so removing must be attempted by the
    # remaining administrator.
    remove = await service.client.delete(
        f"{url}/{second.json()['id']}",
        headers=service.headers("second-admin"),
    )
    assert remove.status_code == 409


async def test_dashboard_member_forms(service: ServiceContext) -> None:
    session = await service.client.post(
        "/api/v1/auth/session",
        json={"token": service.token("admin-user")},
    )
    assert session.status_code == 200

    page = await service.client.get(f"/dashboard/{service.tenant}")
    assert page.status_code == 200
    token = _csrf_token(page.text)
    assert "Members" in page.text
    assert "admin-user" in page.text

    missing_csrf = await service.client.post(
        f"/dashboard/{service.tenant}/members",
        data={"subject": "form-user", "role": "reviewer"},
    )
    assert missing_csrf.status_code == 403

    added = await service.client.post(
        f"/dashboard/{service.tenant}/members",
        data={"subject": "form-user", "role": "reviewer", "csrf_token": token},
    )
    assert added.status_code == 303

    members = (
        await service.client.get(
            f"/api/v1/tenants/{service.tenant}/members",
            headers=service.headers("admin-user"),
        )
    ).json()["items"]
    created = next(member for member in members if member["subject"] == "form-user")
    assert created["role"] == "reviewer"

    changed = await service.client.post(
        f"/dashboard/{service.tenant}/members/{created['id']}",
        data={"action": "update", "role": "security_engineer", "csrf_token": token},
    )
    assert changed.status_code == 303

    removed = await service.client.post(
        f"/dashboard/{service.tenant}/members/{created['id']}",
        data={"action": "delete", "role": "developer", "csrf_token": token},
    )
    assert removed.status_code == 303

    members = (
        await service.client.get(
            f"/api/v1/tenants/{service.tenant}/members",
            headers=service.headers("admin-user"),
        )
    ).json()["items"]
    assert all(member["subject"] != "form-user" for member in members)


async def test_dashboard_member_forms_require_administrator(
    service: ServiceContext,
) -> None:
    session = await service.client.post(
        "/api/v1/auth/session",
        json={"token": service.token("security-user")},
    )
    assert session.status_code == 200

    page = await service.client.get(f"/dashboard/{service.tenant}")
    assert page.status_code == 200
    assert "Members" not in page.text

    response = await service.client.post(
        f"/dashboard/{service.tenant}/members",
        data={"subject": "nope", "role": "developer", "csrf_token": "anything"},
    )
    assert response.status_code == 403

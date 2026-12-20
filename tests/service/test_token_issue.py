"""Tests for issuing tenant-scoped automation tokens."""

from __future__ import annotations

from dataclasses import replace

import jwt
import pytest

from security_py.service.bootstrap import BootstrapError, issue_token
from tests.service.conftest import ServiceContext


async def test_issue_token_authenticates_existing_member(service: ServiceContext) -> None:
    assert service.settings.jwt_secret is not None
    token = await issue_token(
        service.settings,
        tenant_slug=service.tenant,
        subject="security-user",
        ttl_seconds=120,
    )

    claims = jwt.decode(
        token,
        service.settings.jwt_secret,
        algorithms=["HS256"],
        issuer=service.settings.jwt_issuer,
    )
    assert claims["sub"] == "security-user"
    assert claims["iss"] == "test-issuer"
    assert 60 <= claims["exp"] - claims["iat"] <= 121

    response = await service.client.get(
        f"/api/v1/tenants/{service.tenant}/policy-reports",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert response.status_code == 200, response.text


async def test_issue_token_includes_configured_audience(service: ServiceContext) -> None:
    assert service.settings.jwt_secret is not None
    settings = replace(service.settings, jwt_audience="aida-automation")
    token = await issue_token(
        settings,
        tenant_slug=service.tenant,
        subject="security-user",
        ttl_seconds=60,
    )

    claims = jwt.decode(
        token,
        service.settings.jwt_secret,
        algorithms=["HS256"],
        issuer=service.settings.jwt_issuer,
        audience="aida-automation",
    )
    assert claims["aud"] == "aida-automation"


async def test_issue_token_rejects_unknown_member_and_invalid_ttl(service: ServiceContext) -> None:
    with pytest.raises(BootstrapError, match="does not exist"):
        await issue_token(
            service.settings,
            tenant_slug="missing-tenant",
            subject="security-user",
            ttl_seconds=60,
        )

    with pytest.raises(BootstrapError, match="not a member"):
        await issue_token(
            service.settings,
            tenant_slug=service.tenant,
            subject="not-a-member",
            ttl_seconds=60,
        )

    for ttl in (59, 30 * 24 * 60 * 60 + 1):
        with pytest.raises(BootstrapError, match="token TTL"):
            await issue_token(
                service.settings,
                tenant_slug=service.tenant,
                subject="security-user",
                ttl_seconds=ttl,
            )

    with pytest.raises(BootstrapError, match="subject"):
        await issue_token(
            service.settings,
            tenant_slug=service.tenant,
            subject="bad\nsubject",
            ttl_seconds=60,
        )


async def test_issue_token_requires_shared_hs256_secret(service: ServiceContext) -> None:
    jwks_settings = replace(
        service.settings,
        jwt_secret=None,
        jwks_url="https://idp.example.test/.well-known/jwks.json",
    )
    with pytest.raises(BootstrapError, match="shared JWT_SECRET"):
        await issue_token(
            jwks_settings,
            tenant_slug=service.tenant,
            subject="security-user",
            ttl_seconds=60,
        )

    algorithm_settings = replace(service.settings, jwt_algorithms=("RS256",))
    with pytest.raises(BootstrapError, match="HS256"):
        await issue_token(
            algorithm_settings,
            tenant_slug=service.tenant,
            subject="security-user",
            ttl_seconds=60,
        )

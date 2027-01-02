"""Fixtures for service integration tests.

The default backend is a temporary SQLite database so the offline suite runs
without external services. CI additionally runs the same tests against
PostgreSQL by setting ``SECURITY_SERVICE_TEST_DATABASE_URL``.
"""

from __future__ import annotations

import os
import uuid
from collections.abc import AsyncIterator, Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import jwt
import pytest
from fastapi import FastAPI
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from security_py.api.app import create_app
from security_py.service.config import ServiceSettings
from security_py.service.models import Membership, Tenant
from security_py.workers.runner import ScanWorker

TEST_SECRET = "unit-test-secret-" + "0" * 32
TEST_METRICS_TOKEN = "unit-test-metrics-token"

ROLE_BY_SUBJECT = {
    "dev-user": "developer",
    "reviewer-user": "reviewer",
    "security-user": "security_engineer",
    "admin-user": "administrator",
}


@dataclass
class ServiceContext:
    app: FastAPI
    client: httpx.AsyncClient
    settings: ServiceSettings
    session_factory: async_sessionmaker[AsyncSession]
    scan_root: Path
    frontend_dist: Path
    tenant: str
    other_tenant: str

    def token(self, subject: str) -> str:
        now = datetime.now(UTC)
        return jwt.encode(
            {
                "sub": subject,
                "jti": uuid.uuid4().hex,
                "iat": now,
                "exp": now + timedelta(hours=1),
                "iss": "test-issuer",
            },
            TEST_SECRET,
            algorithm="HS256",
        )

    def headers(self, subject: str) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.token(subject)}"}

    def make_checkout(self, files: dict[str, str]) -> Path:
        root = self.scan_root / "checkouts" / f"repo-{uuid.uuid4().hex[:10]}"
        root.mkdir(parents=True)
        for name, content in files.items():
            target = root / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content, encoding="utf-8")
        return root

    async def create_repository(
        self,
        project: Path,
        *,
        slug: str = "demo",
        subject: str = "admin-user",
    ) -> dict[str, Any]:
        response = await self.client.post(
            f"/api/v1/tenants/{self.tenant}/repositories",
            json={"slug": slug, "source_path": str(project)},
            headers=self.headers(subject),
        )
        assert response.status_code == 201, response.text
        payload: dict[str, Any] = response.json()
        return payload

    async def submit_scan(
        self,
        *,
        repository: str = "demo",
        commit_sha: str = "a" * 40,
        subject: str = "dev-user",
        idempotency_key: str | None = None,
        model: dict[str, Any] | None = None,
    ) -> httpx.Response:
        headers = self.headers(subject)
        if idempotency_key is not None:
            headers["Idempotency-Key"] = idempotency_key
        body: dict[str, Any] = {"commit_sha": commit_sha}
        if model is not None:
            body["model"] = model
        return await self.client.post(
            f"/api/v1/tenants/{self.tenant}/repositories/{repository}/scans",
            json=body,
            headers=headers,
        )

    async def run_worker(self, *, times: int = 1) -> bool:
        processed = 0
        worker = ScanWorker(
            self.settings,
            worker_id="test-worker",
            metrics=self.app.state.metrics,
        )
        try:
            for _ in range(times):
                if await worker.run_once():
                    processed += 1
        finally:
            await worker.close()
        return processed > 0


@pytest.fixture
async def service(tmp_path: Path) -> AsyncIterator[ServiceContext]:
    database_url = os.environ.get("SECURITY_SERVICE_TEST_DATABASE_URL")
    if not database_url:
        database_url = f"sqlite+aiosqlite:///{(tmp_path / 'service.db').as_posix()}"

    scan_root = tmp_path / "scan-root"
    scan_root.mkdir()
    frontend_dist = tmp_path / "frontend-dist"
    assets = frontend_dist / "assets"
    assets.mkdir(parents=True)
    (frontend_dist / "index.html").write_text(
        '<!doctype html><html><body><div id="root"></div>'
        '<script type="module" src="/app/assets/app-abc123.js"></script></body></html>',
        encoding="utf-8",
    )
    (assets / "app-abc123.js").write_text("console.log('spa');\n", encoding="utf-8")
    (assets / "ui-font.woff2").write_bytes(b"wOF2\x00\x01\x00\x00")
    settings = ServiceSettings(
        database_url=database_url,
        jwt_secret=TEST_SECRET,
        jwt_issuer="test-issuer",
        scan_root=scan_root,
        auto_create_schema=True,
        session_cookie_secure=False,
        dev_login_enabled=True,
        frontend_dist=frontend_dist,
        worker_poll_seconds=0.01,
        worker_visibility_timeout_seconds=60,
        worker_max_attempts=3,
        rate_limit_enabled=False,
        artifact_backend="filesystem",
        artifact_root=tmp_path / "artifacts",
        max_artifact_bytes=1_000_000,
        workspace_root=tmp_path / "workspaces",
        allow_local_git=True,
        metrics_enabled=True,
        metrics_token=TEST_METRICS_TOKEN,
    )
    app = create_app(settings)

    tenant_slug = f"tenant-{uuid.uuid4().hex[:10]}"
    other_tenant_slug = f"other-{uuid.uuid4().hex[:10]}"

    async with app.router.lifespan_context(app):
        session_factory: async_sessionmaker[AsyncSession] = app.state.session_factory
        async with session_factory() as session:
            tenant = Tenant(slug=tenant_slug, name="Test Tenant")
            other = Tenant(slug=other_tenant_slug, name="Other Tenant")
            session.add_all([tenant, other])
            await session.flush()
            for subject, role in ROLE_BY_SUBJECT.items():
                session.add(
                    Membership(
                        tenant_id=tenant.id,
                        subject=subject,
                        role=role,
                    )
                )
            session.add(
                Membership(
                    tenant_id=other.id,
                    subject="other-admin",
                    role="administrator",
                )
            )
            await session.commit()

        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(
            transport=transport,
            base_url="http://testserver",
        ) as client:
            yield ServiceContext(
                app=app,
                client=client,
                settings=settings,
                session_factory=session_factory,
                scan_root=scan_root,
                frontend_dist=frontend_dist,
                tenant=tenant_slug,
                other_tenant=other_tenant_slug,
            )


@pytest.fixture
def vulnerable_source() -> Callable[[], str]:
    def build() -> str:
        return "def run(user_input: str) -> object:\n    return eval(user_input)\n"

    return build

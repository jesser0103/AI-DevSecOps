"""FastAPI application factory."""

from __future__ import annotations

import asyncio
import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from importlib.metadata import PackageNotFoundError
from importlib.metadata import version as package_version
from typing import cast

from fastapi import FastAPI, HTTPException, Request, status
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine

from ..service.artifacts import create_artifact_store
from ..service.bootstrap import run_migrations
from ..service.config import ServiceSettings
from ..service.db import create_engine, create_session_factory
from ..service.telemetry import configure_telemetry
from .routes import page_router, router

logger = logging.getLogger(__name__)


def _package_version() -> str:
    try:
        return package_version("security_py")
    except PackageNotFoundError:
        return "0.0.0"


def create_app(settings: ServiceSettings | None = None) -> FastAPI:
    """Build the API application.

    Passing settings explicitly is the supported test path; production uses
    ``SECURITY_SERVICE_*`` environment variables.
    """
    resolved = settings or ServiceSettings.from_env()
    resolved.validate()

    @asynccontextmanager
    async def lifespan(application: FastAPI) -> AsyncIterator[None]:
        engine = create_engine(resolved)
        if resolved.auto_create_schema:
            await asyncio.to_thread(run_migrations, resolved)
        application.state.settings = resolved
        application.state.engine = engine
        application.state.session_factory = create_session_factory(engine)
        application.state.artifact_store = create_artifact_store(resolved)

        provider = configure_telemetry(resolved)
        if provider is not None:
            try:
                from opentelemetry.instrumentation.fastapi import FastAPIInstrumentor

                FastAPIInstrumentor.instrument_app(application, tracer_provider=provider)
            except Exception:
                logger.exception("Unable to instrument FastAPI with OpenTelemetry")
        try:
            yield
        finally:
            await engine.dispose()
            if provider is not None:
                provider.shutdown()

    application = FastAPI(
        title="AI DevSecOps Service",
        version=_package_version(),
        description=(
            "Tenant-scoped scan orchestration and evidence service. "
            "The scanner and receipt verifier remain the source of truth."
        ),
        lifespan=lifespan,
    )
    application.include_router(router)
    application.include_router(page_router)

    @application.get("/healthz", tags=["health"])
    async def healthz() -> dict[str, str]:
        return {"status": "ok"}

    @application.get("/readyz", tags=["health"])
    async def readyz(request: Request) -> dict[str, str]:
        engine = cast(AsyncEngine, request.app.state.engine)
        try:
            async with engine.connect() as connection:
                await connection.execute(text("SELECT 1"))
        except Exception as exc:  # readiness must not leak query details
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="database unavailable",
            ) from exc
        return {"status": "ready"}

    return application

"""FastAPI application factory."""

from __future__ import annotations

import asyncio
import logging
import secrets
import time
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from importlib.metadata import PackageNotFoundError
from importlib.metadata import version as package_version
from typing import cast

from fastapi import FastAPI, HTTPException, Request, Response, status
from fastapi.middleware.gzip import GZipMiddleware
from fastapi.responses import JSONResponse
from prometheus_client import CONTENT_TYPE_LATEST
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from ..service.artifacts import create_artifact_store
from ..service.bootstrap import run_migrations
from ..service.config import ServiceSettings
from ..service.db import create_engine, create_session_factory
from ..service.metrics import (
    ServiceMetrics,
    refresh_queue_metrics,
    refresh_retention_metrics,
)
from ..service.ratelimit import SlidingWindowRateLimiter, rate_limit_key
from ..service.telemetry import configure_telemetry
from .routes import page_router, router
from .spa import install_spa

logger = logging.getLogger(__name__)
_RATE_LIMIT_EXEMPT = frozenset({"/metrics", "/healthz", "/readyz"})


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
        title="SentinelChain Service",
        version=_package_version(),
        description=(
            "SentinelChain tenant-scoped scan orchestration and evidence service. "
            "The scanner and receipt verifier remain the source of truth."
        ),
        lifespan=lifespan,
    )
    service_metrics = ServiceMetrics()
    application.state.metrics = service_metrics
    limiter = (
        SlidingWindowRateLimiter(
            limit=resolved.rate_limit_requests,
            window_seconds=resolved.rate_limit_window_seconds,
        )
        if resolved.rate_limit_enabled
        else None
    )
    host_limiter = (
        SlidingWindowRateLimiter(
            limit=resolved.rate_limit_requests * resolved.rate_limit_host_multiplier,
            window_seconds=resolved.rate_limit_window_seconds,
        )
        if resolved.rate_limit_enabled
        else None
    )
    application.state.rate_limiter = limiter
    application.state.host_rate_limiter = host_limiter

    @application.middleware("http")
    async def http_rate_limit(
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        if limiter is None or host_limiter is None or request.url.path in _RATE_LIMIT_EXEMPT:
            return await call_next(request)
        client_host = request.client.host if request.client else None
        host_key = rate_limit_key(
            client_host=client_host,
            authorization=None,
            session_cookie=None,
        )
        decision = host_limiter.check(host_key)
        if decision.allowed:
            identity_key = rate_limit_key(
                client_host=client_host,
                authorization=request.headers.get("authorization"),
                session_cookie=request.cookies.get(resolved.session_cookie_name),
            )
            if identity_key != host_key:
                decision = limiter.check(identity_key)
        if not decision.allowed:
            service_metrics.http_rate_limited.inc()
            return JSONResponse(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                content={"detail": "Rate limit exceeded"},
                headers={"Retry-After": str(decision.retry_after)},
            )
        return await call_next(request)

    @application.middleware("http")
    async def http_metrics(
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        if request.url.path == "/metrics":
            return await call_next(request)
        started = time.perf_counter()
        status_code = status.HTTP_500_INTERNAL_SERVER_ERROR
        try:
            response = await call_next(request)
            status_code = response.status_code
            return response
        finally:
            route = request.scope.get("route")
            route_path = getattr(route, "path", "unmatched")
            service_metrics.http_requests.labels(
                method=request.method,
                route=route_path,
                status=str(status_code),
            ).inc()
            service_metrics.http_duration.labels(
                method=request.method,
                route=route_path,
            ).observe(time.perf_counter() - started)

    application.include_router(router)
    application.include_router(page_router)
    application.add_middleware(GZipMiddleware, minimum_size=1024)
    install_spa(application, resolved)

    @application.get("/metrics", include_in_schema=False)
    async def metrics(request: Request) -> Response:
        if not resolved.metrics_enabled:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Metrics are disabled",
            )
        if resolved.metrics_token is not None:
            expected = f"Bearer {resolved.metrics_token}"
            supplied = request.headers.get("authorization", "")
            if not secrets.compare_digest(supplied, expected):
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Metrics authorization required",
                    headers={"WWW-Authenticate": "Bearer"},
                )
        sessions = cast(
            async_sessionmaker[AsyncSession],
            request.app.state.session_factory,
        )
        try:
            async with sessions() as session:
                await refresh_queue_metrics(session, service_metrics)
                await refresh_retention_metrics(session, service_metrics)
        except Exception:
            service_metrics.scrape_errors.inc()
            logger.exception("Unable to refresh queue metrics")
        return Response(content=service_metrics.render(), media_type=CONTENT_TYPE_LATEST)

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

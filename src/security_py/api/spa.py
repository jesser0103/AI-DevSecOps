"""Same-origin serving for the built React/TypeScript SPA.

Only ``frontend/dist`` is exposed at ``/app/``. Hashed Vite assets are cached
for a year, the HTML entry point is never cached, and unknown client-side
routes fall back to ``index.html`` without intercepting API, docs, metrics, or
health endpoints.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request, Response, status
from fastapi.responses import FileResponse, RedirectResponse

from ..service.config import ServiceSettings

CONTENT_SECURITY_POLICY = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self'; "
    "img-src 'self' data:; "
    "font-src 'self'; "
    "connect-src 'self'; "
    "object-src 'none'; "
    "base-uri 'none'; "
    "form-action 'self'; "
    "frame-ancestors 'none'"
)

SPA_SECURITY_HEADERS = {
    "Content-Security-Policy": CONTENT_SECURITY_POLICY,
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
}

_IMMUTABLE_CACHE = "public, max-age=31536000, immutable"
_NO_STORE = "no-store"
_REVALIDATE = "no-cache"
# Python's mimetypes database does not map .woff2 on every platform; browsers
# verify it under nosniff, so serve the registered font media type explicitly.
_MEDIA_TYPES = {".woff2": "font/woff2"}


def _is_spa_path(path: str) -> bool:
    return path == "/app" or path.startswith("/app/")


def _frontend_dist(settings: ServiceSettings) -> Path:
    return settings.frontend_dist.expanduser().resolve()


def install_spa(application: FastAPI, settings: ServiceSettings) -> None:
    """Register the SPA security headers and ``/app/`` routes."""

    @application.middleware("http")
    async def spa_security_headers(
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        response = await call_next(request)
        if _is_spa_path(request.url.path):
            for name, value in SPA_SECURITY_HEADERS.items():
                response.headers.setdefault(name, value)
        return response

    @application.get("/app", include_in_schema=False)
    async def spa_root() -> RedirectResponse:
        return RedirectResponse(
            url="/app/",
            status_code=status.HTTP_308_PERMANENT_REDIRECT,
        )

    @application.api_route(
        "/app/{path:path}",
        methods=["GET", "HEAD"],
        include_in_schema=False,
    )
    async def spa_route(path: str) -> Response:
        dist = _frontend_dist(settings)
        index = dist / "index.html"
        if not index.is_file():
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Frontend bundle is not built",
            )

        relative = path.lstrip("/")
        if not relative:
            return FileResponse(index, headers={"Cache-Control": _NO_STORE})

        try:
            candidate = (dist / relative).resolve(strict=False)
        except OSError as exc:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Not found",
            ) from exc
        if not candidate.is_relative_to(dist):
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Not found",
            )

        if candidate.is_file():
            if relative == "index.html":
                cache_control = _NO_STORE
            elif relative.startswith("assets/"):
                cache_control = _IMMUTABLE_CACHE
            else:
                cache_control = _REVALIDATE
            return FileResponse(
                candidate,
                media_type=_MEDIA_TYPES.get(candidate.suffix.lower()),
                headers={"Cache-Control": cache_control},
            )

        # Missing asset-like paths must be 404 rather than a misleading HTML
        # response. Extensionless paths are React Router client routes.
        if "." in Path(relative).name:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Not found",
            )
        return FileResponse(index, headers={"Cache-Control": _NO_STORE})


__all__ = [
    "CONTENT_SECURITY_POLICY",
    "SPA_SECURITY_HEADERS",
    "install_spa",
]

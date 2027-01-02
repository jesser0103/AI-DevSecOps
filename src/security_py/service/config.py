"""Runtime configuration for the shared security service.

Settings come from ``SECURITY_SERVICE_*`` environment variables. The service is
designed for PostgreSQL; SQLite is supported only so the offline test suite can
exercise the same SQLAlchemy models without an external database.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


class ConfigurationError(RuntimeError):
    """Raised when the service configuration is invalid."""


class ScanPathError(ValueError):
    """Raised when a repository path escapes the configured scan root."""


def _env(name: str, default: str | None = None) -> str | None:
    return os.environ.get(f"SECURITY_SERVICE_{name}", default)


def _env_bool(name: str, default: bool) -> bool:
    raw = _env(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _env_int(name: str, default: int) -> int:
    raw = _env(name)
    if raw is None:
        return default
    try:
        return int(raw)
    except ValueError as exc:
        raise ConfigurationError(f"SECURITY_SERVICE_{name} must be an integer") from exc


def _env_float(name: str, default: float) -> float:
    raw = _env(name)
    if raw is None:
        return default
    try:
        return float(raw)
    except ValueError as exc:
        raise ConfigurationError(f"SECURITY_SERVICE_{name} must be a number") from exc


def _env_tuple(name: str) -> tuple[str, ...]:
    raw = _env(name)
    if not raw:
        return ()
    return tuple(item.strip() for item in raw.split(",") if item.strip())


@dataclass(frozen=True)
class ServiceSettings:
    """Validated configuration for the API and worker processes."""

    database_url: str
    jwt_secret: str | None = None
    jwks_url: str | None = None
    jwt_issuer: str | None = None
    jwt_audience: str | None = None
    jwt_algorithms: tuple[str, ...] = ()
    scan_root: Path = Path(".")
    auto_create_schema: bool = False
    session_cookie_name: str = "security_session"
    session_cookie_secure: bool = True
    frontend_dist: Path = Path("frontend/dist")
    worker_poll_seconds: float = 2.0
    worker_visibility_timeout_seconds: int = 300
    worker_max_attempts: int = 3
    rate_limit_enabled: bool = True
    rate_limit_requests: int = 300
    rate_limit_window_seconds: int = 60
    rate_limit_host_multiplier: int = 10
    max_source_file_bytes: int = 1_000_000
    otel_enabled: bool = False
    otel_service_name: str = "ai-devsecops-service"
    otel_exporter_endpoint: str | None = None
    metrics_enabled: bool = False
    metrics_token: str | None = None
    worker_metrics_address: str = "127.0.0.1"
    worker_metrics_port: int = 9101
    artifact_backend: str = "filesystem"
    artifact_root: Path = Path("artifacts")
    s3_bucket: str | None = None
    s3_prefix: str = ""
    s3_endpoint_url: str | None = None
    s3_region: str | None = None
    max_artifact_bytes: int = 25_000_000
    workspace_root: Path = Path("workspaces")
    allow_local_git: bool = False
    allow_insecure_git: bool = False
    git_timeout_seconds: int = 120
    sandbox_backend: str = "process"
    sandbox_image: str | None = None
    sandbox_timeout_seconds: int = 300
    sandbox_memory_mb: int = 512
    sandbox_cpus: float = 1.0
    sandbox_max_output_bytes: int = 50_000_000
    llm_enabled: bool = False
    llm_model: str = "deepseek-r1:14b"
    llm_base_url: str = "http://127.0.0.1:11434"
    llm_timeout_seconds: float = 60.0
    llm_max_files: int = 25
    llm_policy_version: str | None = None
    oidc_issuer: str | None = None
    oidc_client_id: str | None = None
    oidc_client_secret: str | None = None
    oidc_redirect_url: str | None = None
    oidc_scopes: str = "openid profile email"
    oidc_cookie_secret: str | None = None
    dev_login_enabled: bool = False

    @property
    def normalized_database_url(self) -> str:
        """Return an async SQLAlchemy URL for the configured database."""
        url = self.database_url
        if url.startswith("postgres://"):
            return "postgresql+asyncpg://" + url[len("postgres://") :]
        if url.startswith("postgresql://"):
            return "postgresql+asyncpg://" + url[len("postgresql://") :]
        return url

    @property
    def is_postgres(self) -> bool:
        return self.normalized_database_url.startswith("postgresql+asyncpg://")

    @property
    def algorithms(self) -> tuple[str, ...]:
        if self.jwt_algorithms:
            return self.jwt_algorithms
        return ("HS256",) if self.jwt_secret is not None else ("RS256",)

    @classmethod
    def from_env(cls) -> ServiceSettings:
        """Build settings from ``SECURITY_SERVICE_*`` variables."""
        database_url = _env("DATABASE_URL")
        if not database_url:
            raise ConfigurationError("SECURITY_SERVICE_DATABASE_URL is required")

        scan_root = Path(_env("SCAN_ROOT", ".") or ".").expanduser()
        settings = cls(
            database_url=database_url,
            jwt_secret=_env("JWT_SECRET"),
            jwks_url=_env("JWKS_URL"),
            jwt_issuer=_env("JWT_ISSUER"),
            jwt_audience=_env("JWT_AUDIENCE"),
            jwt_algorithms=_env_tuple("JWT_ALGORITHMS"),
            scan_root=scan_root,
            auto_create_schema=_env_bool("AUTO_CREATE_SCHEMA", False),
            session_cookie_name=_env("SESSION_COOKIE_NAME", "security_session")
            or "security_session",
            session_cookie_secure=_env_bool("SESSION_COOKIE_SECURE", True),
            frontend_dist=Path(
                _env("FRONTEND_DIST", "frontend/dist") or "frontend/dist"
            ).expanduser(),
            worker_poll_seconds=_env_float("WORKER_POLL_SECONDS", 2.0),
            worker_visibility_timeout_seconds=_env_int("WORKER_VISIBILITY_TIMEOUT_SECONDS", 300),
            worker_max_attempts=_env_int("WORKER_MAX_ATTEMPTS", 3),
            rate_limit_enabled=_env_bool("RATE_LIMIT_ENABLED", True),
            rate_limit_requests=_env_int("RATE_LIMIT_REQUESTS", 300),
            rate_limit_window_seconds=_env_int("RATE_LIMIT_WINDOW_SECONDS", 60),
            rate_limit_host_multiplier=_env_int("RATE_LIMIT_HOST_MULTIPLIER", 10),
            max_source_file_bytes=_env_int("MAX_SOURCE_FILE_BYTES", 1_000_000),
            otel_enabled=_env_bool("OTEL_ENABLED", False),
            otel_service_name=_env("OTEL_SERVICE_NAME", "ai-devsecops-service")
            or "ai-devsecops-service",
            otel_exporter_endpoint=_env("OTEL_EXPORTER_ENDPOINT"),
            metrics_enabled=_env_bool("METRICS_ENABLED", False),
            metrics_token=_env("METRICS_TOKEN"),
            worker_metrics_address=_env("WORKER_METRICS_ADDRESS", "127.0.0.1") or "127.0.0.1",
            worker_metrics_port=_env_int("WORKER_METRICS_PORT", 9101),
            artifact_backend=(_env("ARTIFACT_BACKEND", "filesystem") or "filesystem").lower(),
            artifact_root=Path(_env("ARTIFACT_ROOT", "artifacts") or "artifacts").expanduser(),
            s3_bucket=_env("S3_BUCKET"),
            s3_prefix=_env("S3_PREFIX", "") or "",
            s3_endpoint_url=_env("S3_ENDPOINT_URL"),
            s3_region=_env("S3_REGION"),
            max_artifact_bytes=_env_int("MAX_ARTIFACT_BYTES", 25_000_000),
            workspace_root=Path(_env("WORKSPACE_ROOT", "workspaces") or "workspaces").expanduser(),
            allow_local_git=_env_bool("ALLOW_LOCAL_GIT", False),
            allow_insecure_git=_env_bool("ALLOW_INSECURE_GIT", False),
            git_timeout_seconds=_env_int("GIT_TIMEOUT_SECONDS", 120),
            sandbox_backend=(_env("SANDBOX_BACKEND", "process") or "process").lower(),
            sandbox_image=_env("SANDBOX_IMAGE"),
            sandbox_timeout_seconds=_env_int("SANDBOX_TIMEOUT_SECONDS", 300),
            sandbox_memory_mb=_env_int("SANDBOX_MEMORY_MB", 512),
            sandbox_cpus=_env_float("SANDBOX_CPUS", 1.0),
            sandbox_max_output_bytes=_env_int("SANDBOX_MAX_OUTPUT_BYTES", 50_000_000),
            llm_enabled=_env_bool("LLM_ENABLED", False),
            llm_model=_env("LLM_MODEL", "deepseek-r1:14b") or "deepseek-r1:14b",
            llm_base_url=_env("LLM_BASE_URL", "http://127.0.0.1:11434") or "http://127.0.0.1:11434",
            llm_timeout_seconds=_env_float("LLM_TIMEOUT_SECONDS", 60.0),
            llm_max_files=_env_int("LLM_MAX_FILES", 25),
            llm_policy_version=_env("LLM_POLICY_VERSION"),
            oidc_issuer=_env("OIDC_ISSUER") or None,
            oidc_client_id=_env("OIDC_CLIENT_ID") or None,
            oidc_client_secret=_env("OIDC_CLIENT_SECRET") or None,
            oidc_redirect_url=_env("OIDC_REDIRECT_URL") or None,
            oidc_scopes=_env("OIDC_SCOPES", "openid profile email") or "openid profile email",
            oidc_cookie_secret=_env("OIDC_COOKIE_SECRET") or None,
            dev_login_enabled=_env_bool("DEV_LOGIN", False),
        )
        settings.validate()
        return settings

    def validate(self) -> None:
        """Fail fast on unsafe or incomplete settings."""
        url = self.normalized_database_url
        if not url.startswith(("postgresql+asyncpg://", "sqlite+aiosqlite://")):
            raise ConfigurationError(
                "SECURITY_SERVICE_DATABASE_URL must use PostgreSQL "
                "(postgresql+asyncpg://) or the SQLite test backend (sqlite+aiosqlite://)"
            )
        if (self.jwt_secret is None) == (self.jwks_url is None):
            raise ConfigurationError("Configure exactly one of JWT_SECRET or JWKS_URL")

        if self.jwt_secret is not None and len(self.jwt_secret) < 32:
            raise ConfigurationError("JWT_SECRET must be at least 32 characters")
        if self.jwks_url is not None and not self.jwks_url.startswith(("https://", "http://")):
            raise ConfigurationError("JWKS_URL must be an http(s) URL")
        if self.scan_root and not self.scan_root.exists():
            raise ConfigurationError(f"SCAN_ROOT does not exist: {self.scan_root}")
        if self.worker_poll_seconds <= 0:
            raise ConfigurationError("WORKER_POLL_SECONDS must be positive")
        if self.worker_visibility_timeout_seconds <= 0:
            raise ConfigurationError("WORKER_VISIBILITY_TIMEOUT_SECONDS must be positive")
        if self.worker_max_attempts <= 0:
            raise ConfigurationError("WORKER_MAX_ATTEMPTS must be positive")
        if self.rate_limit_requests <= 0:
            raise ConfigurationError("RATE_LIMIT_REQUESTS must be positive")
        if self.rate_limit_window_seconds <= 0:
            raise ConfigurationError("RATE_LIMIT_WINDOW_SECONDS must be positive")
        if self.rate_limit_host_multiplier <= 0:
            raise ConfigurationError("RATE_LIMIT_HOST_MULTIPLIER must be positive")
        if self.artifact_backend not in {"filesystem", "s3"}:
            raise ConfigurationError("ARTIFACT_BACKEND must be 'filesystem' or 's3'")
        if self.artifact_backend == "s3" and not self.s3_bucket:
            raise ConfigurationError("S3_BUCKET is required when ARTIFACT_BACKEND=s3")
        if self.max_artifact_bytes <= 0:
            raise ConfigurationError("MAX_ARTIFACT_BYTES must be positive")
        if self.git_timeout_seconds <= 0:
            raise ConfigurationError("GIT_TIMEOUT_SECONDS must be positive")
        if self.sandbox_backend not in {"process", "docker"}:
            raise ConfigurationError("SANDBOX_BACKEND must be 'process' or 'docker'")
        if self.sandbox_backend == "docker" and not self.sandbox_image:
            raise ConfigurationError("SANDBOX_IMAGE is required when SANDBOX_BACKEND=docker")
        if self.sandbox_timeout_seconds <= 0:
            raise ConfigurationError("SANDBOX_TIMEOUT_SECONDS must be positive")
        if self.sandbox_memory_mb <= 0:
            raise ConfigurationError("SANDBOX_MEMORY_MB must be positive")
        if self.sandbox_cpus <= 0:
            raise ConfigurationError("SANDBOX_CPUS must be positive")
        if self.sandbox_max_output_bytes <= 0:
            raise ConfigurationError("SANDBOX_MAX_OUTPUT_BYTES must be positive")
        if self.llm_timeout_seconds <= 0:
            raise ConfigurationError("LLM_TIMEOUT_SECONDS must be positive")
        if self.llm_max_files <= 0:
            raise ConfigurationError("LLM_MAX_FILES must be positive")
        if not self.llm_model.strip() or len(self.llm_model) > 120:
            raise ConfigurationError("LLM_MODEL must be between 1 and 120 characters")
        if self.llm_policy_version is not None and (
            not self.llm_policy_version.strip() or len(self.llm_policy_version) > 120
        ):
            raise ConfigurationError("LLM_POLICY_VERSION must be between 1 and 120 characters")
        if self.llm_enabled and not self.llm_base_url.startswith(("https://", "http://")):
            raise ConfigurationError("LLM_BASE_URL must be an http(s) URL")
        if self.metrics_token is not None and len(self.metrics_token) < 16:
            raise ConfigurationError("METRICS_TOKEN must be at least 16 characters")
        if not self.worker_metrics_address.strip():
            raise ConfigurationError("WORKER_METRICS_ADDRESS must not be blank")
        if not 1 <= self.worker_metrics_port <= 65535:
            raise ConfigurationError("WORKER_METRICS_PORT must be between 1 and 65535")
        self._validate_oidc()

    @property
    def oidc_enabled(self) -> bool:
        """Return whether the Authorization Code + PKCE login routes are active."""
        return bool(self.oidc_issuer and self.oidc_client_id)

    def oidc_state_key(self) -> str:
        """Return the key that signs the short-lived OIDC transaction cookie."""
        if self.jwt_secret:
            return self.jwt_secret
        if self.oidc_cookie_secret:
            return self.oidc_cookie_secret
        raise ConfigurationError("OIDC transaction cookies require a signing secret")

    def _validate_oidc(self) -> None:
        if bool(self.oidc_issuer) != bool(self.oidc_client_id):
            raise ConfigurationError("Configure both OIDC_ISSUER and OIDC_CLIENT_ID")
        if not self.oidc_issuer:
            return
        if not self.oidc_issuer.startswith(("https://", "http://")):
            raise ConfigurationError("OIDC_ISSUER must be an http(s) URL")
        if self.oidc_redirect_url and not self.oidc_redirect_url.startswith(
            ("https://", "http://")
        ):
            raise ConfigurationError("OIDC_REDIRECT_URL must be an http(s) URL")
        if "openid" not in self.oidc_scopes.split():
            raise ConfigurationError("OIDC_SCOPES must include openid")
        if self.oidc_client_secret is not None and len(self.oidc_client_secret) < 8:
            raise ConfigurationError("OIDC_CLIENT_SECRET must be at least 8 characters")
        if self.jwt_secret is None and (
            self.oidc_cookie_secret is None or len(self.oidc_cookie_secret) < 32
        ):
            raise ConfigurationError(
                "OIDC_COOKIE_SECRET must be at least 32 characters when JWT_SECRET is not set"
            )

    def resolve_scan_path(self, source_path: str) -> Path:
        """Resolve a repository path and require it to stay under ``scan_root``."""
        root = self.scan_root.expanduser().resolve(strict=True)
        candidate = Path(source_path)
        if not candidate.is_absolute():
            candidate = root / candidate
        resolved = candidate.resolve(strict=True)
        if not resolved.is_dir():
            raise ScanPathError(f"Repository path is not a directory: {resolved}")
        try:
            resolved.relative_to(root)
        except ValueError as exc:
            raise ScanPathError(f"Repository path escapes SCAN_ROOT: {resolved}") from exc
        return resolved

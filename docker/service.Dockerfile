# Multi-stage image for the Phase 4 API and worker.
#
#   docker build -f docker/service.Dockerfile -t aida-service:local .
#
# The Python base, uv installer, and PostgreSQL image used by Compose are
# digest-pinned. Update the digests deliberately and re-run the image scan.

FROM node:22-bookworm-slim@sha256:c88745c2d38bc82ba20d2bdfdb18423b1d2b8968dbcfc6dbae140044ed14b31e AS frontend-builder

WORKDIR /frontend

# Install locked frontend dependencies first for layer caching. The Node image
# is build-time only; the runtime stage receives static files, not Node.js.
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci --no-audit --no-fund

COPY frontend/index.html frontend/tsconfig.json frontend/vite.config.ts ./
COPY frontend/public ./public
COPY frontend/src ./src
RUN npm run build

FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016 AS builder

COPY --from=ghcr.io/astral-sh/uv:0.9.29@sha256:db9370c2b0b837c74f454bea914343da9f29232035aa7632a1b14dc03add9edb /uv /uvx /bin/

ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PYTHON_DOWNLOADS=never

WORKDIR /app

COPY pyproject.toml uv.lock ./
COPY src ./src

# Install the service extra and the project into the image, non-editable so the
# runtime layer does not need a compiler or the source tree.
RUN uv sync --locked --no-dev --extra service --no-editable

FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016 AS runtime

ARG UID=65532
ARG GID=65532

LABEL org.opencontainers.image.title="SentinelChain service" \
      org.opencontainers.image.description="Tenant-scoped scan API and worker" \
      org.opencontainers.image.source="https://github.com/jesser0103/AI-DevSecOps" \
      org.opencontainers.image.licenses="MIT"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH="/app/.venv/bin:${PATH}" \
    HOME=/home/aida \
    SECURITY_SERVICE_FRONTEND_DIST=/app/frontend/dist \
    SECURITY_SERVICE_SCAN_ROOT=/data/checkouts \
    SECURITY_SERVICE_ARTIFACT_ROOT=/data/artifacts \
    SECURITY_SERVICE_WORKSPACE_ROOT=/data/workspaces

ENV DEBIAN_FRONTEND=noninteractive

RUN groupadd --gid "${GID}" aida \
    && useradd --uid "${UID}" --gid aida --create-home --home-dir /home/aida aida

# The Kubernetes PostgreSQL StatefulSet and backup CronJob pin the 16.x
# server/client line. Debian trixie only ships a 17 client, so add the official
# PGDG repository and install the matching 16 client for pg_restore drills.
RUN install -d /usr/share/postgresql-common/pgdg \
    && python -c 'import urllib.request; urllib.request.urlretrieve("https://www.postgresql.org/media/keys/ACCC4CF8.asc", "/usr/share/postgresql-common/pgdg/apt.postgresql.org.asc")' \
    && codename="$(. /etc/os-release; printf '%s' "${VERSION_CODENAME:-trixie}")" \
    && printf '%s\n' "deb [signed-by=/usr/share/postgresql-common/pgdg/apt.postgresql.org.asc] https://apt.postgresql.org/pub/repos/apt ${codename}-pgdg main" > /etc/apt/sources.list.d/pgdg.list \
    && apt-get update \
    && apt-get upgrade --yes --no-install-recommends \
    && apt-get install --yes --no-install-recommends \
        ca-certificates \
        git \
        openssh-client \
        postgresql-client-16 \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /data/checkouts /data/artifacts /data/workspaces \
    && chown -R "${UID}:${GID}" /data

WORKDIR /app

COPY --from=builder --chown=${UID}:${GID} /app/.venv /app/.venv
COPY --from=frontend-builder --chown=${UID}:${GID} /frontend/dist /app/frontend/dist
COPY --chown=${UID}:${GID} pyproject.toml uv.lock /app/
COPY --chown=${UID}:${GID} scripts/forward_policy_reports.py /app/scripts/forward_policy_reports.py

USER ${UID}:${GID}

EXPOSE 8080

CMD ["security-service", "--host", "0.0.0.0", "--port", "8080"]

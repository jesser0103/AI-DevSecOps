# Scanner image for the Docker sandbox.
#
#   docker build -f docker/scanner.Dockerfile -t aida-scanner:local .
#
# Phase 5 replaces the floating base tag with a digest-pinned image and adds
# SBOM/provenance/signature steps.

FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN groupadd --gid 65532 scanner \
    && useradd --uid 65532 --gid scanner --create-home scanner

WORKDIR /app

COPY pyproject.toml /app/pyproject.toml
COPY src /app/src

RUN pip install --no-cache-dir .

USER 65532:65532

CMD ["python", "-m", "security_py.service.scan_cli", "--root", "/workspace"]

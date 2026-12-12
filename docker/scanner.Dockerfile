# Scanner image for the Docker sandbox.
#
#   docker build -f docker/scanner.Dockerfile -t aida-scanner:local .
#
# Update the base digest deliberately and rebuild the image before use.

FROM python:3.13-slim@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7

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

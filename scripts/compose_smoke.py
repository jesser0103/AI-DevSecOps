#!/usr/bin/env python3
"""End-to-end smoke test for the local Docker Compose stack.

Prerequisites:
  * `docker compose up -d --build`
  * `docker compose --profile tools run --rm bootstrap`
  * the smoke fixture is mounted at /data/checkouts/smoke

The script only needs Python 3.12+ and its standard library, so it can run
against the Compose host port without installing project dependencies.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
import os
import sys
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any


class SmokeError(RuntimeError):
    """Raised when an end-to-end smoke step fails."""


def read_dotenv() -> dict[str, str]:
    """Read the repository's .env without depending on python-dotenv."""
    path = Path(__file__).resolve().parents[1] / ".env"
    if not path.is_file():
        return {}
    values: dict[str, str] = {}
    for raw_line in path.read_text(encoding="utf-8-sig").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        values[key.strip()] = value.strip().strip("'\"")
    return values


@dataclass(frozen=True)
class Response:
    status: int
    body: bytes
    headers: dict[str, str]

    def json(self) -> Any:
        try:
            return json.loads(self.body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise SmokeError(f"Expected JSON response, got: {self.body[:300]!r}") from exc


def _base64url(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def make_token(secret: str, subject: str, *, ttl_seconds: int = 3600) -> str:
    """Create an HS256 JWT without depending on PyJWT."""
    now = int(time.time())
    header = {"alg": "HS256", "typ": "JWT"}
    payload = {
        "sub": subject,
        "iat": now,
        "exp": now + ttl_seconds,
        "iss": "compose-smoke",
    }
    encoded_header = _base64url(json.dumps(header, separators=(",", ":")).encode())
    encoded_payload = _base64url(json.dumps(payload, separators=(",", ":")).encode())
    signing_input = f"{encoded_header}.{encoded_payload}"
    signature = hmac.new(
        secret.encode("utf-8"),
        signing_input.encode("ascii"),
        hashlib.sha256,
    ).digest()
    return f"{signing_input}.{_base64url(signature)}"


def request(
    method: str,
    url: str,
    *,
    token: str | None = None,
    payload: dict[str, Any] | None = None,
) -> Response:
    data = None
    headers = {"Accept": "application/json", "User-Agent": "compose-smoke"}
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=30) as response:
            return Response(
                status=response.status,
                body=response.read(),
                headers=dict(response.headers.items()),
            )
    except urllib.error.HTTPError as exc:
        return Response(
            status=exc.code,
            body=exc.read(),
            headers=dict(exc.headers.items()) if exc.headers else {},
        )
    except urllib.error.URLError as exc:
        raise SmokeError(f"Cannot reach {url}: {exc.reason}") from exc


def expect(response: Response, expected: set[int], action: str) -> Response:
    if response.status not in expected:
        detail = response.body.decode("utf-8", errors="replace")[:500]
        raise SmokeError(f"{action} failed with HTTP {response.status}: {detail}")
    return response


def wait_for_http(url: str, *, timeout: float) -> Response:
    """Poll an endpoint until it returns 200 or the timeout expires."""
    deadline = time.monotonic() + timeout
    last_error = "no response"
    while time.monotonic() < deadline:
        try:
            response = request("GET", url)
            if response.status == 200:
                return response
            last_error = f"HTTP {response.status}"
        except SmokeError as exc:
            last_error = str(exc)
        time.sleep(1)
    raise SmokeError(f"Timed out waiting for {url}: {last_error}")


def wait_for_scan(
    base_url: str,
    tenant: str,
    job_id: str,
    token: str,
    *,
    timeout: float,
) -> dict[str, Any]:
    url = f"{base_url}/api/v1/tenants/{tenant}/scans/{job_id}"
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        response = expect(request("GET", url, token=token), {200}, "Poll scan")
        job = response.json()
        status = job.get("status")
        if status in {"succeeded", "failed", "cancelled"}:
            return job
        time.sleep(1)
    raise SmokeError(f"Scan {job_id} did not finish within {timeout:.0f}s")


def main() -> int:
    dotenv = read_dotenv()
    settings = {**dotenv, **os.environ}

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--base-url",
        default=settings.get("AIDA_SMOKE_BASE_URL", "http://127.0.0.1:8080"),
    )
    parser.add_argument(
        "--tenant",
        default=settings.get("AIDA_TENANT", "demo"),
    )
    parser.add_argument(
        "--subject",
        default=settings.get("AIDA_ADMIN_SUBJECT", "demo-admin"),
    )
    parser.add_argument(
        "--repository",
        default=settings.get("AIDA_SMOKE_REPOSITORY", "smoke"),
    )
    parser.add_argument(
        "--source-path",
        default=settings.get("AIDA_SMOKE_SOURCE_PATH", "/data/checkouts/smoke"),
    )
    parser.add_argument(
        "--commit-sha",
        default=settings.get("AIDA_SMOKE_COMMIT_SHA", "0" * 40),
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=float(settings.get("AIDA_SMOKE_TIMEOUT", "180")),
    )
    args = parser.parse_args()

    secret = settings.get("JWT_SECRET") or settings.get("SECURITY_SERVICE_JWT_SECRET")
    if not secret:
        raise SmokeError(
            "Set JWT_SECRET (or SECURITY_SERVICE_JWT_SECRET) in .env or the environment"
        )

    base_url = args.base_url.rstrip("/")
    tenant_url = f"{base_url}/api/v1/tenants/{args.tenant}"
    token = make_token(secret, args.subject)

    print(f"1. Health checks ({base_url})")
    wait_for_http(f"{base_url}/healthz", timeout=30)
    wait_for_http(f"{base_url}/readyz", timeout=30)

    print(f"2. Repository {args.repository!r}")
    repository = request(
        "POST",
        f"{tenant_url}/repositories",
        token=token,
        payload={"slug": args.repository, "source_path": args.source_path},
    )
    if repository.status == 409:
        print("   already registered")
    else:
        expect(repository, {201}, "Create repository")
        print("   created")

    print(f"3. Submit scan for commit {args.commit_sha}")
    scan = expect(
        request(
            "POST",
            f"{tenant_url}/repositories/{args.repository}/scans",
            token=token,
            payload={"commit_sha": args.commit_sha},
        ),
        {200, 201},
        "Submit scan",
    ).json()
    job_id = str(scan["id"])
    print(f"   job {job_id}")

    print("4. Wait for the worker")
    job = wait_for_scan(base_url, args.tenant, job_id, token, timeout=args.timeout)
    if job["status"] != "succeeded":
        raise SmokeError(
            f"Scan ended as {job['status']!r}: {job.get('error') or 'no error message'}"
        )
    if job.get("decision") != "BLOCK":
        raise SmokeError(f"Expected BLOCK for the vulnerable fixture, got {job.get('decision')!r}")
    if job.get("evidence_verified") is not True:
        raise SmokeError("Scan succeeded but evidence_verified is not true")
    print(f"   decision={job.get('decision')} evidence_verified=true")

    print("5. Verify stored evidence")
    verification = expect(
        request("GET", f"{tenant_url}/receipts/{job_id}/verify", token=token),
        {200},
        "Verify receipt",
    ).json()
    if verification.get("valid") is not True:
        raise SmokeError(f"Evidence verification failed: {verification.get('errors')}")

    print("6. List and download the SARIF artifact")
    artifacts = expect(
        request(
            "GET",
            f"{tenant_url}/scans/{job_id}/artifacts?limit=50",
            token=token,
        ),
        {200},
        "List artifacts",
    ).json()["items"]
    sarif = next((item for item in artifacts if item.get("kind") == "sarif"), None)
    if sarif is None:
        raise SmokeError("No SARIF artifact was recorded")
    download = expect(
        request("GET", f"{tenant_url}/artifacts/{sarif['id']}", token=token),
        {200},
        "Download SARIF",
    )
    if not download.body:
        raise SmokeError("Downloaded SARIF artifact is empty")
    print(f"   {len(download.body)} bytes, digest={sarif['digest'][:19]}...")

    print("\nCompose smoke test passed.")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except SmokeError as exc:
        print(f"Smoke test failed: {exc}", file=sys.stderr)
        sys.exit(1)

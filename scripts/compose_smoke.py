#!/usr/bin/env python3
"""End-to-end smoke test for the local Docker Compose stack.

Prerequisites:
  * `docker compose up -d --build`
  * `docker compose --profile tools run --rm bootstrap`
  * the smoke fixture is mounted at /data/checkouts/smoke
  * a Chromium-based browser (Chrome, Chromium, or Edge) on the smoke host
    for the browser-driven SPA flow; override discovery with AIDA_BROWSER_BIN
    or `--browser`

The script only needs Python 3.12+, its standard library, and the browser, so
it can run against the Compose host port without installing project
dependencies.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
import os
import re
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from dataclasses import dataclass
from http.cookiejar import CookieJar
from pathlib import Path
from typing import Any, Self
from urllib.request import HTTPCookieProcessor, build_opener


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
    set_cookies: tuple[str, ...] = ()

    def json(self) -> Any:
        try:
            return json.loads(self.body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise SmokeError(f"Expected JSON response, got: {self.body[:300]!r}") from exc


def _response(status: int, body: bytes, headers: Any) -> Response:
    set_cookies: tuple[str, ...] = ()
    if headers is not None and hasattr(headers, "get_all"):
        set_cookies = tuple(headers.get_all("Set-Cookie") or ())
    return Response(
        status=status,
        body=body,
        headers={str(key).lower(): value for key, value in headers.items()} if headers else {},
        set_cookies=set_cookies,
    )


class BrowserSession:
    """Minimal cookie-jar HTTP client for browser-style flow checks."""

    def __init__(self) -> None:
        self._opener = build_opener(HTTPCookieProcessor(CookieJar()))

    def request(
        self,
        method: str,
        url: str,
        *,
        payload: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
    ) -> Response:
        data = None
        request_headers = {"Accept": "application/json", "User-Agent": "compose-smoke"}
        if payload is not None:
            data = json.dumps(payload).encode("utf-8")
            request_headers["Content-Type"] = "application/json"
        if headers:
            request_headers.update(headers)
        req = urllib.request.Request(url, data=data, headers=request_headers, method=method)
        try:
            with self._opener.open(req, timeout=30) as response:
                return _response(response.status, response.read(), response.headers)
        except urllib.error.HTTPError as exc:
            return _response(exc.code, exc.read(), exc.headers)
        except urllib.error.URLError as exc:
            raise SmokeError(f"Cannot reach {url}: {exc.reason}") from exc


def _set_cookie(response: Response, name: str) -> str:
    prefix = f"{name}="
    for header in response.set_cookies:
        if header.startswith(prefix):
            return header
    raise SmokeError(f"Response did not set the {name} cookie")


def _assert_cookie_security(header: str, description: str) -> None:
    lowered = header.lower()
    for attribute in ("httponly", "samesite=lax", "path=/"):
        if attribute not in lowered:
            raise SmokeError(f"{description} cookie is missing {attribute}")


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
            return _response(response.status, response.read(), response.headers)
    except urllib.error.HTTPError as exc:
        return _response(exc.code, exc.read(), exc.headers)
    except urllib.error.URLError as exc:
        raise SmokeError(f"Cannot reach {url}: {exc.reason}") from exc


def expect(
    response: Response,
    expected: set[int],
    action: str,
    *,
    redact: bool = False,
) -> Response:
    if response.status not in expected:
        if redact:
            raise SmokeError(f"{action} failed with HTTP {response.status}")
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


BROWSER_CANDIDATES = (
    "google-chrome",
    "google-chrome-stable",
    "chromium",
    "chromium-browser",
    "msedge",
    "microsoft-edge",
    "chrome",
)

BROWSER_PATHS = (
    r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
    r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
    r"C:\Program Files\Google\Chrome\Application\chrome.exe",
    r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
)


def find_browser(explicit: str | None) -> str:
    """Locate a Chromium-based browser for the SPA browser flow."""
    for candidate in (explicit, os.environ.get("AIDA_BROWSER_BIN")):
        if not candidate:
            continue
        resolved = shutil.which(candidate)
        if resolved:
            return resolved
        if Path(candidate).is_file():
            return candidate
        raise SmokeError(f"Browser binary not found: {candidate}")
    for name in BROWSER_CANDIDATES:
        resolved = shutil.which(name)
        if resolved:
            return resolved
    for path in BROWSER_PATHS:
        if Path(path).is_file():
            return path
    raise SmokeError(
        "No Chromium-based browser found for the SPA browser flow; install "
        "Chrome/Chromium/Edge or set AIDA_BROWSER_BIN"
    )


class _WebSocketError(RuntimeError):
    """Raised when the local DevTools WebSocket connection fails."""


class _WebSocket:
    """Minimal RFC 6455 client for the Chrome DevTools Protocol (stdlib only)."""

    def __init__(self, url: str, *, timeout: float = 30.0) -> None:
        parsed = urllib.parse.urlsplit(url)
        if parsed.scheme != "ws" or parsed.hostname is None or parsed.port is None:
            raise _WebSocketError("Unsupported DevTools WebSocket URL")
        self._sock = socket.create_connection((parsed.hostname, parsed.port), timeout=timeout)
        self._buffer = bytearray()
        key = base64.b64encode(os.urandom(16)).decode("ascii")
        path = parsed.path or "/"
        if parsed.query:
            path = f"{path}?{parsed.query}"
        request = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {parsed.hostname}:{parsed.port}\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\n"
            "Sec-WebSocket-Version: 13\r\n"
            "\r\n"
        )
        try:
            self._sock.sendall(request.encode("ascii"))
            response = self._read_until(b"\r\n\r\n")
        except (OSError, _WebSocketError):
            self._sock.close()
            raise
        status_line = response.split(b"\r\n", 1)[0]
        if b" 101 " not in status_line:
            self._sock.close()
            raise _WebSocketError(f"DevTools WebSocket upgrade failed: {status_line!r}")

    def _read_until(self, delimiter: bytes) -> bytes:
        while True:
            index = self._buffer.find(delimiter)
            if index >= 0:
                end = index + len(delimiter)
                chunk = bytes(self._buffer[:end])
                del self._buffer[:end]
                return chunk
            self._fill()

    def _fill(self) -> None:
        try:
            chunk = self._sock.recv(65536)
        except OSError as exc:
            raise _WebSocketError("DevTools WebSocket connection failed") from exc
        if not chunk:
            raise _WebSocketError("DevTools WebSocket connection closed")
        self._buffer.extend(chunk)

    def _read_exact(self, length: int) -> bytes:
        while len(self._buffer) < length:
            self._fill()
        data = bytes(self._buffer[:length])
        del self._buffer[:length]
        return data

    def _send_frame(self, opcode: int, payload: bytes) -> None:
        header = bytearray([0x80 | opcode])
        length = len(payload)
        if length < 126:
            header.append(0x80 | length)
        elif length < 65536:
            header.append(0x80 | 126)
            header.extend(struct.pack("!H", length))
        else:
            header.append(0x80 | 127)
            header.extend(struct.pack("!Q", length))
        mask = os.urandom(4)
        header.extend(mask)
        masked = bytes(byte ^ mask[index % 4] for index, byte in enumerate(payload))
        try:
            self._sock.sendall(bytes(header) + masked)
        except OSError as exc:
            raise _WebSocketError("DevTools WebSocket send failed") from exc

    def send_text(self, text: str) -> None:
        self._send_frame(0x1, text.encode("utf-8"))

    def recv_text(self) -> str:
        fragments = bytearray()
        while True:
            first, second = self._read_exact(2)
            fin = bool(first & 0x80)
            opcode = first & 0x0F
            masked = bool(second & 0x80)
            length = second & 0x7F
            if length == 126:
                length = struct.unpack("!H", self._read_exact(2))[0]
            elif length == 127:
                length = struct.unpack("!Q", self._read_exact(8))[0]
            mask = self._read_exact(4) if masked else None
            payload = self._read_exact(length)
            if mask is not None:
                payload = bytes(byte ^ mask[index % 4] for index, byte in enumerate(payload))
            if opcode == 0x8:
                raise _WebSocketError("DevTools WebSocket closed")
            if opcode == 0x9:
                self._send_frame(0xA, payload)
                continue
            if opcode == 0xA:
                continue
            if opcode in (0x0, 0x1):
                fragments.extend(payload)
                if fin:
                    return fragments.decode("utf-8")

    def close(self) -> None:
        try:
            self._send_frame(0x8, b"")
        except _WebSocketError:
            pass
        try:
            self._sock.close()
        except OSError:
            pass


class _DevTools:
    """Small Chrome DevTools Protocol client used by the browser smoke flow."""

    def __init__(self, ws_url: str) -> None:
        self._ws = _WebSocket(ws_url)
        self._next_id = 0
        self.exceptions: list[str] = []

    def send(self, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        self._next_id += 1
        request_id = self._next_id
        try:
            self._ws.send_text(
                json.dumps({"id": request_id, "method": method, "params": params or {}})
            )
            while True:
                message = json.loads(self._ws.recv_text())
                if message.get("id") == request_id:
                    if "error" in message:
                        detail = message["error"].get("message", "unknown error")
                        raise SmokeError(f"DevTools {method} failed: {detail}")
                    result = message.get("result", {})
                    return dict(result) if isinstance(result, dict) else {}
                self._record_event(message)
        except (ValueError, TimeoutError, OSError, _WebSocketError) as exc:
            raise SmokeError(f"DevTools {method} failed: {exc}") from exc

    def _record_event(self, message: dict[str, Any]) -> None:
        if message.get("method") != "Runtime.exceptionThrown":
            return
        details = message.get("params", {}).get("exceptionDetails", {})
        exception = details.get("exception", {})
        description = exception.get("description") if isinstance(exception, dict) else None
        text = description or details.get("text") or "uncaught exception"
        self.exceptions.append(str(text).splitlines()[0][:200])

    def evaluate(self, expression: str, *, sensitive: bool = False) -> Any:
        result = self.send(
            "Runtime.evaluate",
            {"expression": expression, "returnByValue": True, "awaitPromise": True},
        )
        if "exceptionDetails" in result:
            text = "browser evaluation failed"
            if not sensitive:
                details = result["exceptionDetails"]
                exception = details.get("exception", {})
                if isinstance(exception, dict) and exception.get("description"):
                    text = str(exception["description"]).splitlines()[0][:200]
                elif details.get("text"):
                    text = str(details["text"])[:200]
            raise SmokeError(text)
        return result.get("result", {}).get("value")

    def wait(self, description: str, expression: str, *, timeout: float = 30.0) -> Any:
        deadline = time.monotonic() + timeout
        last: Any = None
        while time.monotonic() < deadline:
            last = self.evaluate(expression)
            if last:
                return last
            time.sleep(0.2)
        raise SmokeError(f"Timed out waiting for {description} (last response: {last!r})")

    def navigate(self, url: str, *, timeout: float = 20.0) -> None:
        self.send("Page.navigate", {"url": url})
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                state = self.evaluate("({ href: location.href, ready: document.readyState })")
            except SmokeError:
                time.sleep(0.2)
                continue
            if (
                isinstance(state, dict)
                and state.get("href") == url
                and state.get("ready") == "complete"
            ):
                return
            time.sleep(0.2)
        raise SmokeError(f"Browser did not load {url}")

    def close(self) -> None:
        self._ws.close()


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _stop_process(process: subprocess.Popen[bytes]) -> None:
    if process.poll() is not None:
        return
    process.terminate()
    try:
        process.wait(timeout=10)
    except subprocess.TimeoutExpired:
        process.kill()
        try:
            process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            pass


def _launch_browser(
    browser_bin: str, port: int, profile: Path, headless_flag: str
) -> subprocess.Popen[bytes]:
    args = [
        browser_bin,
        headless_flag,
        "--disable-gpu",
        "--disable-dev-shm-usage",
        "--no-first-run",
        "--no-default-browser-check",
        "--disable-extensions",
        "--disable-sync",
        "--disable-background-networking",
        "--mute-audio",
        f"--remote-debugging-port={port}",
        f"--user-data-dir={profile}",
        "--window-size=1440,1000",
        "about:blank",
    ]
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        args.insert(1, "--no-sandbox")
    return subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def _wait_for_devtools_page(port: int, process: subprocess.Popen[bytes]) -> str:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    url = f"http://127.0.0.1:{port}/json/list"
    deadline = time.monotonic() + 15.0
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise SmokeError(
                f"Browser exited before DevTools was ready (code {process.returncode})"
            )
        try:
            with opener.open(url, timeout=2) as response:
                targets = json.loads(response.read().decode("utf-8"))
        except (OSError, ValueError):
            time.sleep(0.2)
            continue
        if isinstance(targets, list):
            for target in targets:
                if (
                    isinstance(target, dict)
                    and target.get("type") == "page"
                    and isinstance(target.get("webSocketDebuggerUrl"), str)
                ):
                    return str(target["webSocketDebuggerUrl"])
        time.sleep(0.2)
    raise SmokeError("Browser DevTools endpoint did not become ready")


class _Browser:
    """Headless Chromium browser process driven over the DevTools Protocol."""

    def __init__(self, browser_bin: str) -> None:
        self._browser_bin = browser_bin
        self._process: subprocess.Popen[bytes] | None = None
        self._profile: Path | None = None
        self.devtools: _DevTools | None = None

    def __enter__(self) -> Self:
        errors: list[str] = []
        for headless_flag in ("--headless=new", "--headless"):
            profile = Path(tempfile.mkdtemp(prefix="aida-browser-profile-"))
            self._profile = profile
            port = _free_port()
            process = _launch_browser(self._browser_bin, port, profile, headless_flag)
            self._process = process
            try:
                ws_url = _wait_for_devtools_page(port, process)
                self.devtools = _DevTools(ws_url)
                self.devtools.send("Runtime.enable")
                return self
            except (SmokeError, _WebSocketError) as exc:
                errors.append(str(exc))
                self._cleanup()
        raise SmokeError("Unable to start headless browser: " + "; ".join(errors))

    def _cleanup(self) -> None:
        if self.devtools is not None:
            self.devtools.close()
            self.devtools = None
        if self._process is not None:
            _stop_process(self._process)
            self._process = None
        if self._profile is not None:
            shutil.rmtree(self._profile, ignore_errors=True)
            self._profile = None

    def __exit__(self, *exc_info: object) -> None:
        self._cleanup()


def _button_js(label: str) -> str:
    return (
        "Array.from(document.querySelectorAll('button')).some((item) =>"
        f" item.textContent.replace(/\\s+/g, ' ').trim() === {json.dumps(label)}"
        " && !item.disabled)"
    )


def _click_button_js(label: str) -> str:
    return (
        "(() => {"
        f" const label = {json.dumps(label)};"
        " const button = Array.from(document.querySelectorAll('button')).find((item) =>"
        " item.textContent.replace(/\\s+/g, ' ').trim() === label);"
        " if (!button || button.disabled) return false;"
        " button.click();"
        " return true;"
        "})()"
    )


def _set_input_js(selector: str, value: str) -> str:
    return (
        "(() => {"
        f" const input = document.querySelector({json.dumps(selector)});"
        " if (!input) return false;"
        " const setter = Object.getOwnPropertyDescriptor("
        "HTMLInputElement.prototype, 'value').set;"
        f" setter.call(input, {json.dumps(value)});"
        " input.dispatchEvent(new Event('input', {bubbles: true}));"
        " input.dispatchEvent(new Event('change', {bubbles: true}));"
        " return input.value.length > 0;"
        "})()"
    )


def _set_select_js(selector: str, value: str) -> str:
    return (
        "(() => {"
        f" const select = document.querySelector({json.dumps(selector)});"
        " if (!select) return false;"
        " const desired = "
        f"{json.dumps(value)};"
        " if (!Array.from(select.options).some((option) => option.value === desired))"
        " return false;"
        " const setter = Object.getOwnPropertyDescriptor("
        "HTMLSelectElement.prototype, 'value').set;"
        " setter.call(select, desired);"
        " select.dispatchEvent(new Event('change', {bubbles: true}));"
        " return select.value === desired;"
        "})()"
    )


def _click_nav_link_js(label: str) -> str:
    return (
        "(() => {"
        " const nav = document.querySelector('nav[aria-label=\"Dashboard sections\"]');"
        " if (!nav) return false;"
        " const link = Array.from(nav.querySelectorAll('a')).find((item) =>"
        f" item.textContent.replace(/\\s+/g, ' ').trim() === {json.dumps(label)});"
        " if (!link) return false;"
        " link.click();"
        " return true;"
        "})()"
    )


def _wait_for_download(directory: Path, *, timeout: float) -> Path:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        entries = [
            path
            for path in directory.iterdir()
            if path.is_file() and not path.name.endswith((".crdownload", ".tmp"))
        ]
        if entries:
            candidate = entries[0]
            size = candidate.stat().st_size
            time.sleep(0.2)
            if candidate.is_file() and candidate.stat().st_size == size and size > 0:
                return candidate
        time.sleep(0.2)
    raise SmokeError("Browser did not complete the SARIF download")


def run_browser_flow(
    *,
    base_url: str,
    tenant: str,
    repository: str,
    commit_sha: str,
    token: str,
    timeout: float,
    browser_bin: str | None = None,
) -> dict[str, Any]:
    """Drive the built SPA in a real browser: sign in, scan, verify, download."""
    browser_path = find_browser(browser_bin)
    base = base_url.rstrip("/")
    tenant_path = f"/app/t/{urllib.parse.quote(tenant, safe='')}"
    with _Browser(browser_path) as browser:
        devtools = browser.devtools
        if devtools is None:
            raise SmokeError("Browser DevTools session is not available")

        devtools.navigate(f"{base}/app/sign-in")
        devtools.wait("SPA sign-in form", "Boolean(document.querySelector('#token'))")
        devtools.wait("enabled sign-in button", _button_js("Sign in securely"))
        if devtools.evaluate(_set_input_js("#token", token), sensitive=True) is not True:
            raise SmokeError("Could not enter the service token in the SPA sign-in form")
        time.sleep(0.2)
        if devtools.evaluate(_click_button_js("Sign in securely")) is not True:
            raise SmokeError("Could not submit the SPA sign-in form")
        devtools.wait(
            "workspace overview after SPA sign-in",
            f"location.pathname.startsWith({json.dumps(tenant_path)}) && "
            "Boolean(document.querySelector('nav[aria-label=\"Dashboard sections\"]'))",
            timeout=min(timeout, 30.0),
        )

        devtools.wait(
            "Scans navigation link",
            "Array.from(document.querySelectorAll('nav[aria-label=\"Dashboard sections\"] a'))"
            ".some((link) => link.textContent.replace(/\\s+/g, ' ').trim() === 'Scans')",
        )
        if devtools.evaluate(_click_nav_link_js("Scans")) is not True:
            raise SmokeError("Could not open the Scans page from the SPA navigation")
        devtools.wait(
            "Scans page",
            f"location.pathname === {json.dumps(tenant_path + '/scans')} && "
            + _button_js("Submit scan"),
        )
        if devtools.evaluate(_click_button_js("Submit scan")) is not True:
            raise SmokeError("Could not open the scan submission form")
        devtools.wait(
            "scan submission form",
            "Boolean(document.querySelector('#submit-scan-form'))",
        )
        devtools.wait(
            f"repository option {repository!r}",
            "(() => { const select = document.querySelector('#scan-repository');"
            " if (!select) return false;"
            " return Array.from(select.options).some((option) => "
            f"option.value === {json.dumps(repository)}); }})()",
        )
        if devtools.evaluate(_set_select_js("#scan-repository", repository)) is not True:
            raise SmokeError("Could not select the smoke repository in the scan form")
        if devtools.evaluate(_set_input_js("#scan-commit-sha", commit_sha)) is not True:
            raise SmokeError("Could not enter the commit SHA in the scan form")
        time.sleep(0.2)
        devtools.wait("enabled queue scan button", _button_js("Queue scan"))
        if devtools.evaluate(_click_button_js("Queue scan")) is not True:
            raise SmokeError("Could not submit the scan from the SPA form")
        job_id = devtools.wait(
            "scan detail route after SPA scan submission",
            "(() => { const prefix = "
            f"{json.dumps(tenant_path + '/scans/')};"
            " if (!location.pathname.startsWith(prefix)) return false;"
            " const rest = location.pathname.slice(prefix.length);"
            " return rest && !rest.includes('/') ? decodeURIComponent(rest) : false;"
            "})()",
            timeout=30.0,
        )
        if not isinstance(job_id, str):
            raise SmokeError("SPA scan submission did not navigate to the scan detail page")
        outcome = devtools.wait(
            "SPA scan decision BLOCK with verified evidence",
            "(() => {"
            " const badges = (label) => Array.from(document.querySelectorAll('span')).some("
            "  (item) => item.textContent.replace(/\\s+/g, ' ').trim() === label);"
            " if (badges('failed') || badges('cancelled')) return { state: 'failed' };"
            " if (badges('succeeded') && badges('BLOCK') && badges('Verified'))"
            "  return { state: 'blocked' };"
            " return false;"
            "})()",
            timeout=timeout,
        )
        if not isinstance(outcome, dict) or outcome.get("state") != "blocked":
            raise SmokeError(
                f"SPA scan did not complete with BLOCK and verified evidence: {outcome}"
            )

        devtools.wait("enabled Verify evidence button", _button_js("Verify evidence"))
        if devtools.evaluate(_click_button_js("Verify evidence")) is not True:
            raise SmokeError("Could not click Verify evidence in the SPA")
        devtools.wait(
            "evidence verification result",
            "document.body.innerText.includes('Evidence is valid') && "
            "document.body.innerText.includes('decision BLOCK')",
            timeout=30.0,
        )

        devtools.wait(
            "SARIF artifact download link",
            "Boolean(document.querySelector('a[aria-label=\"Download sarif artifact\"]'))",
        )
        download_dir = Path(tempfile.mkdtemp(prefix="aida-browser-downloads-"))
        try:
            try:
                devtools.send(
                    "Browser.setDownloadBehavior",
                    {
                        "behavior": "allow",
                        "downloadPath": str(download_dir),
                        "eventsEnabled": True,
                    },
                )
            except SmokeError:
                devtools.send(
                    "Page.setDownloadBehavior",
                    {"behavior": "allow", "downloadPath": str(download_dir)},
                )
            clicked = devtools.evaluate(
                "(() => {"
                " const link = document.querySelector("
                "'a[aria-label=\"Download sarif artifact\"]');"
                " if (!link) return false;"
                " link.click();"
                " return true;"
                "})()"
            )
            if clicked is not True:
                raise SmokeError("Could not click the SARIF download link in the SPA")
            downloaded = _wait_for_download(download_dir, timeout=30.0)
            payload = downloaded.read_bytes()
            if not payload:
                raise SmokeError("Downloaded SARIF artifact is empty")
            if "sarif" not in downloaded.name.lower():
                raise SmokeError(f"Unexpected artifact download filename: {downloaded.name}")
            try:
                sarif_document = json.loads(payload.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise SmokeError("Downloaded SARIF artifact is not valid JSON") from exc
            if not isinstance(sarif_document, dict) or not isinstance(
                sarif_document.get("runs"), list
            ):
                raise SmokeError("Downloaded file is not a SARIF report")
        finally:
            shutil.rmtree(download_dir, ignore_errors=True)

        if devtools.exceptions:
            raise SmokeError(
                f"SPA browser flow raised a JavaScript error: {devtools.exceptions[0]}"
            )
        return {
            "job_id": job_id,
            "commit_sha": commit_sha,
            "sarif_bytes": len(payload),
        }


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
    parser.add_argument(
        "--browser",
        default=settings.get("AIDA_BROWSER_BIN"),
        help="Chromium-based browser binary for the SPA browser flow",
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

    print("7. SPA shell, security headers, and static assets")
    spa = expect(request("GET", f"{base_url}/app/"), {200}, "Fetch SPA shell")
    spa_html = spa.body.decode("utf-8", errors="replace")
    if 'id="root"' not in spa_html:
        raise SmokeError("SPA shell does not contain the root mount")
    csp = spa.headers.get("content-security-policy", "")
    if "default-src 'self'" not in csp or "script-src 'self'" not in csp:
        raise SmokeError("SPA shell is missing the expected Content-Security-Policy")
    if "frame-ancestors 'none'" not in csp:
        raise SmokeError("SPA Content-Security-Policy must forbid framing")
    for name, expected_value in (
        ("x-content-type-options", "nosniff"),
        ("x-frame-options", "DENY"),
        ("referrer-policy", "no-referrer"),
    ):
        if spa.headers.get(name) != expected_value:
            raise SmokeError(f"SPA shell is missing {name}: {expected_value}")
    if "no-store" not in spa.headers.get("cache-control", ""):
        raise SmokeError("SPA shell must not be cached")
    asset_match = re.search(r'src="(/app/assets/[^"]+\.js)"', spa_html)
    if asset_match is None:
        raise SmokeError("SPA shell does not reference a built JavaScript asset")
    asset = expect(
        request("GET", f"{base_url}{asset_match.group(1)}"),
        {200},
        "Fetch SPA asset",
    )
    if "immutable" not in asset.headers.get("cache-control", ""):
        raise SmokeError("Hashed SPA assets must be cached immutably")
    deep_link = expect(request("GET", f"{base_url}/app/sign-in"), {200}, "Fetch SPA deep link")
    if 'id="root"' not in deep_link.body.decode("utf-8", errors="replace"):
        raise SmokeError("SPA deep link did not fall back to the app shell")
    missing_asset = request("GET", f"{base_url}/app/assets/does-not-exist.js")
    if missing_asset.status != 404:
        raise SmokeError(f"Missing SPA asset returned HTTP {missing_asset.status}, expected 404")
    print("   shell, deep link, headers, and cache policy verified")

    print("8. Browser sign-in, cookie session, and CSRF token")
    auth_config = expect(
        request("GET", f"{base_url}/api/v1/auth/config"),
        {200},
        "Read auth config",
    ).json()
    if auth_config.get("dev_login_enabled") is not True:
        raise SmokeError(
            "Local Compose sign-in is disabled; set DEV_LOGIN=true for the smoke stack"
        )
    browser = BrowserSession()
    session = expect(
        browser.request(
            "POST",
            f"{base_url}/api/v1/auth/session",
            payload={"token": token},
        ),
        {200},
        "Create browser session",
        redact=True,
    )
    if session.json().get("subject") != args.subject:
        raise SmokeError("Browser session returned an unexpected subject")
    session_cookie = _set_cookie(session, "security_session")
    _assert_cookie_security(session_cookie, "Session")

    me = expect(browser.request("GET", f"{base_url}/api/v1/me"), {200}, "Read /me")
    if me.json().get("subject") != args.subject:
        raise SmokeError("/api/v1/me did not return the signed-in subject")
    tenants = expect(
        browser.request("GET", f"{base_url}/api/v1/me/tenants"),
        {200},
        "List browser memberships",
    ).json()
    if not any(
        item.get("slug") == args.tenant and item.get("role") == "administrator" for item in tenants
    ):
        raise SmokeError("Browser session does not list the expected tenant membership")

    csrf_response = expect(
        browser.request("GET", f"{base_url}/api/v1/auth/csrf"),
        {200},
        "Fetch CSRF token",
        redact=True,
    )
    if "no-store" not in csrf_response.headers.get("cache-control", ""):
        raise SmokeError("CSRF response must not be cached")
    csrf_token = csrf_response.json().get("csrf_token")
    if not isinstance(csrf_token, str) or len(csrf_token) < 16:
        raise SmokeError("CSRF endpoint did not return a token")
    csrf_cookie = _set_cookie(csrf_response, "security_session_csrf")
    _assert_cookie_security(csrf_cookie, "CSRF")
    print("   HttpOnly cookies, /me/tenants, and CSRF lifecycle verified")

    print("9. Legacy /dashboard/{tenant} remains available")
    legacy = expect(
        browser.request("GET", f"{base_url}/dashboard/{args.tenant}"),
        {200},
        "Fetch legacy dashboard",
    )
    legacy_html = legacy.body.decode("utf-8", errors="replace")
    if "Members" not in legacy_html or args.subject not in legacy_html:
        raise SmokeError("Legacy dashboard did not render the tenant members")
    print("   legacy dashboard rendered")

    print("10. CSRF-protected mutation and audit trail")
    members_url = f"{tenant_url}/members"
    mutation_subject = f"smoke-csrf-{uuid.uuid4().hex[:8]}"
    no_csrf = browser.request(
        "POST",
        members_url,
        payload={"subject": mutation_subject, "role": "reviewer"},
    )
    if no_csrf.status != 403:
        raise SmokeError(
            f"Cookie mutation without CSRF header returned HTTP {no_csrf.status}, expected 403"
        )
    created = expect(
        browser.request(
            "POST",
            members_url,
            payload={"subject": mutation_subject, "role": "reviewer"},
            headers={"X-CSRF-Token": csrf_token},
        ),
        {201},
        "Create member with CSRF token",
        redact=True,
    )
    member_id = str(created.json().get("id", ""))
    if not member_id:
        raise SmokeError("Member creation did not return an id")

    audit = expect(
        browser.request("GET", f"{tenant_url}/audit?limit=50"),
        {200},
        "Read audit trail",
        redact=True,
    )
    audit_text = audit.body.decode("utf-8", errors="replace")
    if token in audit_text or csrf_token in audit_text:
        raise SmokeError("Audit response leaked a credential")
    audit_items = audit.json().get("items", [])
    if not any(
        item.get("action") == "member.created"
        and item.get("actor") == args.subject
        and item.get("detail", {}).get("subject") == mutation_subject
        for item in audit_items
    ):
        raise SmokeError("Audit trail is missing the member.created event")
    if not any(
        item.get("action") == "auth.sign_in"
        and item.get("actor") == args.subject
        and item.get("detail", {}).get("method") == "local"
        for item in audit_items
    ):
        raise SmokeError("Audit trail is missing the local auth.sign_in event")

    removed = browser.request(
        "DELETE",
        f"{members_url}/{member_id}",
        headers={"X-CSRF-Token": csrf_token},
    )
    if removed.status != 204:
        raise SmokeError(f"Member cleanup failed with HTTP {removed.status}")
    print("   CSRF enforcement, member mutation, and audit events verified")

    print("11. Logout requires CSRF and clears the session")
    no_csrf_logout = browser.request("POST", f"{base_url}/api/v1/auth/logout")
    if no_csrf_logout.status != 403:
        raise SmokeError(f"Logout without CSRF returned HTTP {no_csrf_logout.status}, expected 403")
    logged_out = browser.request(
        "POST",
        f"{base_url}/api/v1/auth/logout",
        headers={"X-CSRF-Token": csrf_token},
    )
    if logged_out.status != 204:
        raise SmokeError(f"Logout failed with HTTP {logged_out.status}")
    after_logout = browser.request("GET", f"{base_url}/api/v1/me")
    if after_logout.status != 401:
        raise SmokeError(
            f"Cookie session remained active after logout (HTTP {after_logout.status})"
        )
    print("   session revoked and cookies cleared")

    print("12. Browser-driven SPA flow: scan, BLOCK, evidence, SARIF download")
    browser_commit = uuid.uuid4().hex
    flow = run_browser_flow(
        base_url=base_url,
        tenant=args.tenant,
        repository=args.repository,
        commit_sha=browser_commit,
        token=token,
        timeout=args.timeout,
        browser_bin=args.browser,
    )
    print(f"   job {flow['job_id']} decision=BLOCK evidence verified via SPA")
    print(f"   downloaded SARIF artifact via SPA ({flow['sarif_bytes']} bytes)")

    print("\nCompose smoke test passed.")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except SmokeError as exc:
        print(f"Smoke test failed: {exc}", file=sys.stderr)
        sys.exit(1)

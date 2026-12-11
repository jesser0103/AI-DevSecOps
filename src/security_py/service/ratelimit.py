"""In-process sliding-window rate limiting for the HTTP API.

The limiter is intentionally dependency-free. It protects a single API process;
deployments with multiple replicas should also apply a shared edge limit (for
example at the ingress or service mesh) because counters are not shared.
"""

from __future__ import annotations

import hashlib
import math
import time
from dataclasses import dataclass
from typing import Final

_PRUNE_EVERY: Final = 1_000
_MAX_KEYS: Final = 20_000


@dataclass(frozen=True)
class RateLimitDecision:
    """Result of one limiter check."""

    allowed: bool
    remaining: int
    retry_after: int


class SlidingWindowRateLimiter:
    """Track request timestamps per key over a rolling window."""

    def __init__(self, *, limit: int, window_seconds: float) -> None:
        if limit <= 0 or window_seconds <= 0:
            raise ValueError("limit and window_seconds must be positive")
        self.limit = limit
        self.window_seconds = window_seconds
        self._events: dict[str, list[float]] = {}
        self._checks = 0

    def check(self, key: str, *, now: float | None = None) -> RateLimitDecision:
        """Record a request and report whether it is allowed."""
        timestamp = time.monotonic() if now is None else now
        cutoff = timestamp - self.window_seconds
        events = self._events.get(key)
        if events is None:
            events = []
            self._events[key] = events
        else:
            # Timestamps are appended in order, so trim from the front only.
            index = 0
            while index < len(events) and events[index] <= cutoff:
                index += 1
            if index:
                del events[:index]

        if len(events) >= self.limit:
            retry_after = max(1, math.ceil(events[0] + self.window_seconds - timestamp))
            return RateLimitDecision(allowed=False, remaining=0, retry_after=retry_after)

        events.append(timestamp)
        self._checks += 1
        if self._checks >= _PRUNE_EVERY:
            self._prune(cutoff)
        return RateLimitDecision(
            allowed=True,
            remaining=self.limit - len(events),
            retry_after=0,
        )

    def _prune(self, cutoff: float) -> None:
        self._checks = 0
        stale = [key for key, events in self._events.items() if not events or events[-1] <= cutoff]
        for key in stale:
            del self._events[key]
        if len(self._events) > _MAX_KEYS:
            # Bound memory under token churn: drop the least recently used keys.
            ordered = sorted(self._events.items(), key=lambda item: item[1][-1] if item[1] else 0.0)
            for key, _ in ordered[: len(self._events) - _MAX_KEYS]:
                del self._events[key]


def rate_limit_key(
    *,
    client_host: str | None,
    authorization: str | None,
    session_cookie: str | None,
) -> str:
    """Build a key without ever retaining the credential itself."""
    secret = ""
    if authorization:
        scheme, _, value = authorization.partition(" ")
        if scheme.lower() == "bearer" and value.strip():
            secret = value.strip()
    if not secret and session_cookie:
        secret = session_cookie
    credential_hash = hashlib.sha256(secret.encode("utf-8")).hexdigest()[:32] if secret else ""
    host = (client_host or "unknown").strip().lower()
    return f"{host}:{credential_hash}" if credential_hash else host


__all__ = ["RateLimitDecision", "SlidingWindowRateLimiter", "rate_limit_key"]

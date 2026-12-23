"""Security hardening helpers: transfer limits, handshake rate limiting, and Host-header validation."""

from collections import deque
from dataclasses import dataclass
import time
from typing import Callable


@dataclass(frozen=True, slots=True)
class TransferLimits:
    max_manifest_bytes: int = 64 * 1024
    max_files_per_manifest: int = 50
    max_file_size_bytes: int = 10 * 1024 * 1024 * 1024  # 10 GiB
    max_total_session_bytes: int = 20 * 1024 * 1024 * 1024  # 20 GiB
    mobile_receive_warn_bytes: int = 500 * 1024 * 1024  # 500 MiB
    max_text_bytes: int = 64 * 1024  # 64 KiB


class HandshakeRateLimiter:
    """Tracks failed handshake attempts per source IP and enforces cooldown windows."""

    def __init__(
        self,
        max_failures: int = 5,
        window_seconds: float = 60.0,
        cooldown_seconds: float = 300.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._max_failures = max_failures
        self._window_seconds = window_seconds
        self._cooldown_seconds = cooldown_seconds
        self._clock = clock
        self._failures: dict[str, deque[float]] = {}
        self._blocked_until: dict[str, float] = {}

    def is_blocked(self, ip: str) -> bool:
        until = self._blocked_until.get(ip)
        if until is None:
            return False
        if self._clock() >= until:
            del self._blocked_until[ip]
            self._failures.pop(ip, None)
            return False
        return True

    def record_failure(self, ip: str) -> bool:
        now = self._clock()
        if self.is_blocked(ip):
            return True
        bucket = self._failures.setdefault(ip, deque())
        cutoff = now - self._window_seconds
        while bucket and bucket[0] <= cutoff:
            bucket.popleft()
        bucket.append(now)
        if len(bucket) >= self._max_failures:
            self._blocked_until[ip] = now + self._cooldown_seconds
            return True
        return False

    def record_success(self, ip: str) -> None:
        self._failures.pop(ip, None)
        self._blocked_until.pop(ip, None)


def _strip_port(host_value: str) -> str:
    """Extract hostname (preserving brackets for IPv6) from a normalized lowercase Host header."""
    if host_value.startswith("["):
        end = host_value.find("]")
        if end == -1:
            return host_value
        return host_value[: end + 1]
    if ":" in host_value:
        return host_value.rsplit(":", 1)[0]
    return host_value


class HostHeaderMiddleware:
    """Pure ASGI middleware validating Host headers for both HTTP and WebSocket scopes."""

    def __init__(self, app, allowed_hosts: set[str]) -> None:
        self.app = app
        self.allowed_hosts = {h.strip().lower() for h in allowed_hosts if h.strip()}

    def _is_allowed(self, scope: dict) -> bool:
        raw_host = None
        for key, value in scope.get("headers", ()):
            if key.lower() == b"host":
                raw_host = value.decode("latin-1").strip().lower()
                break
        if not raw_host:
            return False
        if raw_host in self.allowed_hosts:
            return True
        hostname = _strip_port(raw_host)
        return hostname in self.allowed_hosts

    async def __call__(self, scope, receive, send) -> None:
        scope_type = scope.get("type")
        if scope_type not in ("http", "websocket"):
            await self.app(scope, receive, send)
            return

        if not self._is_allowed(scope):
            if scope_type == "http":
                body = b"Invalid Host header"
                await send(
                    {
                        "type": "http.response.start",
                        "status": 400,
                        "headers": [
                            (b"content-type", b"text/plain; charset=utf-8"),
                            (b"content-length", str(len(body)).encode("ascii")),
                        ],
                    }
                )
                await send({"type": "http.response.body", "body": body})
            else:
                await send({"type": "websocket.close", "code": 1008})
            return

        await self.app(scope, receive, send)

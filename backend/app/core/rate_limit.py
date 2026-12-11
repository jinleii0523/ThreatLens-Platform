import time
import uuid
from collections import defaultdict, deque
from threading import Lock
from typing import Deque, Dict

from fastapi import Request, Response
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware

from app.core.config import get_settings
from app.core.logging import correlation_id_ctx


class InMemoryRateLimiter:
    """Thread-safe sliding window rate limiter (used directly or as Redis fallback)."""

    def __init__(self) -> None:
        self._buckets: Dict[str, Deque[float]] = defaultdict(deque)
        self._lock = Lock()

    def allow(self, key: str, limit: int, window_seconds: int = 60) -> tuple[bool, int]:
        now = time.monotonic()
        cutoff = now - window_seconds
        with self._lock:
            bucket = self._buckets[key]
            while bucket and bucket[0] < cutoff:
                bucket.popleft()
            if len(bucket) >= limit:
                retry_after = max(1, int(window_seconds - (now - bucket[0])))
                return False, retry_after
            bucket.append(now)
            return True, 0

    def reset(self) -> None:
        with self._lock:
            self._buckets.clear()


rate_limiter = InMemoryRateLimiter()


class SecurityAndCorrelationMiddleware(BaseHTTPMiddleware):
    """Attach correlation IDs, enforce request size & rate limits, and set OWASP security headers."""

    async def dispatch(self, request: Request, call_next) -> Response:
        settings = get_settings()
        corr_id = request.headers.get("X-Correlation-ID") or str(uuid.uuid4())
        token = correlation_id_ctx.set(corr_id)
        request.state.correlation_id = corr_id

        try:
            content_length = request.headers.get("content-length")
            if content_length and int(content_length) > settings.max_request_body_bytes:
                return JSONResponse(
                    status_code=413,
                    content={
                        "error_code": "PAYLOAD_TOO_LARGE",
                        "message": "Request body exceeds maximum permitted size",
                        "correlation_id": corr_id,
                    },
                )

            # Skip rate limit for health/metrics probes
            path = request.url.path
            if path not in ("/health", "/ready", "/metrics"):
                client_ip = request.client.host if request.client else "unknown"
                auth_header = request.headers.get("authorization", "")
                rate_key = f"{client_ip}:{hash(auth_header) if auth_header else 'anon'}"
                allowed, retry_after = rate_limiter.allow(
                    rate_key, limit=settings.rate_limit_requests_per_minute
                )
                if not allowed:
                    return JSONResponse(
                        status_code=429,
                        headers={"Retry-After": str(retry_after), "X-Correlation-ID": corr_id},
                        content={
                            "error_code": "RATE_LIMIT_EXCEEDED",
                            "message": "Rate limit exceeded; retry after backoff",
                            "correlation_id": corr_id,
                        },
                    )

            response = await call_next(request)
            response.headers["X-Correlation-ID"] = corr_id
            response.headers["X-Content-Type-Options"] = "nosniff"
            response.headers["X-Frame-Options"] = "DENY"
            response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
            response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
            response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
            response.headers["Content-Security-Policy"] = (
                "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; "
                "script-src 'self' 'unsafe-inline'; frame-ancestors 'none'"
            )
            return response
        finally:
            correlation_id_ctx.reset(token)

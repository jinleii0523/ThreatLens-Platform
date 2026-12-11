import json
import time
from threading import Lock
from typing import Any, Dict, Optional

import redis

from app.core.config import get_settings


class EnrichmentCache:
    """
    Redis-backed enrichment cache (<300 ms cached response target) with in-memory
    fallback and provider rate-limit token bucket to stay within free-tier API quotas.
    """

    def __init__(self) -> None:
        self._memory_cache: Dict[str, tuple[float, Dict[str, Any]]] = {}
        self._provider_calls: Dict[str, list[float]] = {}
        self._lock = Lock()
        self._redis_client: Optional[redis.Redis] = None
        self._redis_checked = False

    def _get_redis(self) -> Optional[redis.Redis]:
        if self._redis_checked:
            return self._redis_client
        self._redis_checked = True
        settings = get_settings()
        try:
            client = redis.Redis.from_url(
                settings.redis_url,
                decode_responses=True,
                socket_connect_timeout=0.4,
                socket_timeout=0.4,
            )
            client.ping()
            self._redis_client = client
        except Exception:
            self._redis_client = None
        return self._redis_client

    def get(self, key: str) -> Optional[Dict[str, Any]]:
        client = self._get_redis()
        if client is not None:
            try:
                raw = client.get(f"enrich:{key}")
                if raw:
                    return json.loads(raw)
            except Exception:
                pass
        with self._lock:
            item = self._memory_cache.get(key)
            if not item:
                return None
            expires_at, payload = item
            if time.monotonic() > expires_at:
                del self._memory_cache[key]
                return None
            return payload

    def set(self, key: str, value: Dict[str, Any], ttl_seconds: Optional[int] = None) -> None:
        ttl = ttl_seconds or get_settings().enrichment_cache_ttl_seconds
        client = self._get_redis()
        if client is not None:
            try:
                client.setex(f"enrich:{key}", ttl, json.dumps(value, default=str))
            except Exception:
                pass
        with self._lock:
            self._memory_cache[key] = (time.monotonic() + ttl, value)

    def allow_provider_call(self, provider: str, max_per_minute: int = 30) -> bool:
        """Back-pressure guard to respect external enrichment provider rate limits."""
        now = time.monotonic()
        cutoff = now - 60.0
        with self._lock:
            calls = [t for t in self._provider_calls.get(provider, []) if t >= cutoff]
            if len(calls) >= max_per_minute:
                self._provider_calls[provider] = calls
                return False
            calls.append(now)
            self._provider_calls[provider] = calls
            return True

    def clear(self) -> None:
        with self._lock:
            self._memory_cache.clear()
            self._provider_calls.clear()


enrichment_cache = EnrichmentCache()

import asyncio
import json
from collections import defaultdict
from datetime import datetime, timezone
from typing import Any, Dict, Set

import redis
from fastapi import WebSocket

from app.core.config import get_settings
from app.db.models import Alert, IncidentTimeline, Indicator


class WebSocketHub:
    """Manages per-channel WebSocket subscribers and broadcasts real-time events."""

    def __init__(self) -> None:
        self._channels: Dict[str, Set[WebSocket]] = defaultdict(set)
        self._loop: asyncio.AbstractEventLoop | None = None

    def set_loop(self, loop: asyncio.AbstractEventLoop) -> None:
        self._loop = loop

    async def subscribe(self, channel: str, ws: WebSocket) -> None:
        await ws.accept()
        self._channels[channel].add(ws)

    def unsubscribe(self, channel: str, ws: WebSocket) -> None:
        self._channels[channel].discard(ws)

    async def broadcast(self, channel: str, payload: Dict[str, Any]) -> None:
        dead: list[WebSocket] = []
        message = json.dumps(payload, default=str)
        for ws in list(self._channels.get(channel, set())):
            try:
                await ws.send_text(message)
            except Exception:
                dead.append(ws)
        for ws in dead:
            self._channels[channel].discard(ws)

    def publish_sync(self, channel: str, payload: Dict[str, Any]) -> None:
        """Publish to Redis Pub/Sub (for multi-replica fanout) and local WS loop."""
        settings = get_settings()
        envelope = {
            "channel": channel,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "data": payload,
        }
        try:
            r = redis.Redis.from_url(settings.redis_url, socket_connect_timeout=0.3)
            r.publish(f"threatlens:{channel}", json.dumps(envelope, default=str))
        except Exception:
            pass

        if self._loop and self._loop.is_running():
            asyncio.run_coroutine_threadsafe(self.broadcast(channel, envelope), self._loop)


ws_hub = WebSocketHub()


def publish_alert_event(alert: Alert, indicator: Indicator | None = None) -> None:
    ws_hub.publish_sync(
        "alerts.stream",
        {
            "id": alert.id,
            "title": alert.title,
            "severity_score": alert.severity_score,
            "severity_label": alert.severity_label,
            "status": alert.status,
            "assignee_id": alert.assignee_id,
            "indicator_id": alert.indicator_id,
            "indicator_value": indicator.value if indicator else None,
            "correlation_count": alert.correlation_count,
        },
    )


def publish_high_severity_indicator(indicator: Indicator) -> None:
    threshold = get_settings().high_severity_threshold
    if indicator.severity_score < threshold:
        return
    ws_hub.publish_sync(
        "indicators.high_severity",
        {
            "id": indicator.id,
            "value": indicator.value,
            "type": indicator.type,
            "severity_score": indicator.severity_score,
            "category": indicator.category,
            "tlp": indicator.tlp,
        },
    )


def publish_incident_timeline(incident_id: str, entry: IncidentTimeline) -> None:
    ws_hub.publish_sync(
        f"incidents.{incident_id}",
        {
            "id": entry.id,
            "incident_id": incident_id,
            "event_type": entry.event_type,
            "summary": entry.summary,
            "source": entry.source,
            "occurred_at": entry.occurred_at.isoformat() if entry.occurred_at else None,
        },
    )


def publish_system_health(component: str, status: str, detail: str = "") -> None:
    ws_hub.publish_sync(
        "system.health",
        {"component": component, "status": status, "detail": detail},
    )

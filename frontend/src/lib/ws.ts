"use client";

import { useEffect, useState } from "react";
import { getStoredToken } from "@/lib/api";

export interface RealtimeNotification {
  id: string;
  channel: string;
  timestamp: string;
  title: string;
  severity?: string;
  read: boolean;
}

const WS_BASE =
  process.env.NEXT_PUBLIC_WS_URL || "ws://localhost:8000/api/v1/ws";

export function useThreatLensStream(enabled: boolean) {
  const [connected, setConnected] = useState(false);
  const [notifications, setNotifications] = useState<RealtimeNotification[]>([]);

  useEffect(() => {
    if (!enabled || typeof window === "undefined") return;
    const token = getStoredToken();
    const qs = token ? `?token=${encodeURIComponent(token)}` : "";
    let closed = false;
    let wsAlerts: WebSocket | null = null;
    let wsHigh: WebSocket | null = null;

    const pushNotif = (channel: string, data: Record<string, unknown>, ts: string) => {
      const title =
        (data.title as string) ||
        (data.value ? `High-Severity IOC ${String(data.value)} (${String(data.severity_score)})` : "Live Threat Event");
      setNotifications((prev) =>
        [
          {
            id: `${channel}-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
            channel,
            timestamp: ts || new Date().toISOString(),
            title,
            severity: (data.severity_label as string) || "high",
            read: false,
          },
          ...prev,
        ].slice(0, 30)
      );
    };

    try {
      wsAlerts = new WebSocket(`${WS_BASE}/alerts.stream${qs}`);
      wsAlerts.onopen = () => {
        if (!closed) setConnected(true);
      };
      wsAlerts.onclose = () => {
        if (!closed) setConnected(false);
      };
      wsAlerts.onmessage = (evt) => {
        try {
          const parsed = JSON.parse(evt.data);
          if (parsed.data) pushNotif("alerts.stream", parsed.data, parsed.timestamp);
        } catch {
          // ignore heartbeat
        }
      };

      wsHigh = new WebSocket(`${WS_BASE}/indicators.high_severity${qs}`);
      wsHigh.onmessage = (evt) => {
        try {
          const parsed = JSON.parse(evt.data);
          if (parsed.data) pushNotif("indicators.high_severity", parsed.data, parsed.timestamp);
        } catch {
          // ignore
        }
      };
    } catch {
      setConnected(false);
    }

    const pingTimer = setInterval(() => {
      if (wsAlerts && wsAlerts.readyState === WebSocket.OPEN) wsAlerts.send("ping");
      if (wsHigh && wsHigh.readyState === WebSocket.OPEN) wsHigh.send("ping");
    }, 25_000);

    return () => {
      closed = true;
      clearInterval(pingTimer);
      wsAlerts?.close();
      wsHigh?.close();
    };
  }, [enabled]);

  const markAllRead = () =>
    setNotifications((prev) => prev.map((n) => ({ ...n, read: true })));

  return {
    connected,
    notifications,
    unreadCount: notifications.filter((n) => !n.read).length,
    markAllRead,
  };
}

"use client";

import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Plus, Radio, RefreshCw, Send } from "lucide-react";
import { apiFetch, type FeedRecord } from "@/lib/api";

export function FeedsPanel() {
  const qc = useQueryClient();
  const [name, setName] = useState("");
  const [slug, setSlug] = useState("");
  const [transport, setTransport] = useState("json");
  const [url, setUrl] = useState("https://example.org/threat-feed.json");
  const [eventIp, setEventIp] = useState("185.220.101.4");
  const [eventAsset, setEventAsset] = useState("web-prod-01");
  const [eventNotice, setEventNotice] = useState<string | null>(null);

  const { data: feeds = [] } = useQuery({
    queryKey: ["feeds"],
    queryFn: () => apiFetch<FeedRecord[]>("/feeds"),
  });

  const toggleMut = useMutation({
    mutationFn: ({ id, enabled }: { id: string; enabled: boolean }) =>
      apiFetch<FeedRecord>(`/feeds/${id}`, {
        method: "PATCH",
        body: JSON.stringify({ enabled }),
      }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["feeds"] }),
  });

  const pollMut = useMutation({
    mutationFn: (id: string) =>
      apiFetch<{ processed: number; deduplicated: number }>(`/feeds/${id}/poll`, {
        method: "POST",
      }),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["feeds"] });
      qc.invalidateQueries({ queryKey: ["indicators"] });
      qc.invalidateQueries({ queryKey: ["overview"] });
    },
  });

  const createFeedMut = useMutation({
    mutationFn: () =>
      apiFetch<FeedRecord>("/feeds", {
        method: "POST",
        body: JSON.stringify({
          name,
          slug,
          transport,
          url,
          poll_interval_minutes: 60,
          default_tlp: "amber",
          source_reliability: 80,
        }),
      }),
    onSuccess: () => {
      setName("");
      setSlug("");
      qc.invalidateQueries({ queryKey: ["feeds"] });
    },
  });

  const ingestEventMut = useMutation({
    mutationFn: () =>
      apiFetch<{ event_id: string; correlated_matches: unknown[] }>("/events/ingest", {
        method: "POST",
        body: JSON.stringify({
          source_system: "siem-webhook",
          event_type: "outbound_connection",
          dst_ip: eventIp,
          asset_name: eventAsset,
          severity: "critical",
        }),
      }),
    onSuccess: (res) => {
      setEventNotice(
        `Event ${res.event_id.slice(0, 8)} ingested -> ${res.correlated_matches.length} IOC correlation match(es)!`
      );
      qc.invalidateQueries({ queryKey: ["alerts"] });
      qc.invalidateQueries({ queryKey: ["overview"] });
    },
  });

  return (
    <div className="space-y-6">
      <section className="rounded-xl border border-slate-200 bg-white p-4 dark:border-soc-border dark:bg-soc-surface">
        <div className="mb-3 flex items-center justify-between">
          <div>
            <h2 className="text-base font-bold text-slate-900 dark:text-white">
              Threat Intelligence Feed Connectors ({feeds.length} Configured)
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Manage JSON, CSV, STIX 2.1, and TAXII 2.1 sources without code changes.
            </p>
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-200 text-[11px] uppercase text-slate-500 dark:border-soc-border dark:text-slate-400">
              <tr>
                <th className="py-2 pr-3">Feed Name</th>
                <th className="py-2 pr-3">Transport</th>
                <th className="py-2 pr-3">TLP</th>
                <th className="py-2 pr-3">Reliability</th>
                <th className="py-2 pr-3">Ingested</th>
                <th className="py-2 pr-3">Status</th>
                <th className="py-2 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 dark:divide-soc-border">
              {feeds.map((f) => (
                <tr key={f.id}>
                  <td className="py-2.5 pr-3 font-semibold text-slate-900 dark:text-white">
                    {f.name}
                    <p className="font-mono text-[10px] text-slate-400">{f.slug}</p>
                  </td>
                  <td className="py-2.5 pr-3 font-mono uppercase text-sky-400">{f.transport}</td>
                  <td className="py-2.5 pr-3 uppercase">{f.default_tlp}</td>
                  <td className="py-2.5 pr-3 font-mono">{f.source_reliability}%</td>
                  <td className="py-2.5 pr-3 font-mono">{f.total_ingested}</td>
                  <td className="py-2.5 pr-3">
                    <span
                      className={`inline-flex items-center gap-1 rounded px-2 py-0.5 text-[10px] font-semibold uppercase ${
                        f.enabled
                          ? "bg-emerald-500/15 text-emerald-400"
                          : "bg-slate-500/15 text-slate-400"
                      }`}
                    >
                      <Radio className="h-3 w-3" />
                      {f.enabled ? f.last_status : "disabled"}
                    </span>
                  </td>
                  <td className="py-2.5 text-right space-x-2">
                    <button
                      type="button"
                      onClick={() => toggleMut.mutate({ id: f.id, enabled: !f.enabled })}
                      className="rounded border border-slate-300 px-2 py-1 text-[11px] hover:bg-slate-100 dark:border-soc-border dark:hover:bg-soc-elevated"
                    >
                      {f.enabled ? "Disable" : "Enable"}
                    </button>
                    <button
                      type="button"
                      onClick={() => pollMut.mutate(f.id)}
                      className="inline-flex items-center gap-1 rounded bg-sky-500 px-2.5 py-1 text-[11px] font-semibold text-slate-950 hover:bg-sky-400"
                    >
                      <RefreshCw className="h-3 w-3" />
                      Poll Now
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      <div className="grid grid-cols-1 gap-6 md:grid-cols-2">
        <section className="rounded-xl border border-slate-200 bg-white p-4 dark:border-soc-border dark:bg-soc-surface">
          <h3 className="text-sm font-bold text-slate-900 dark:text-white">
            Add Custom / TAXII 2.1 Feed
          </h3>
          <div className="mt-3 space-y-2.5 text-xs">
            <input
              type="text"
              placeholder="Feed Name (e.g. Custom MISP TAXII)"
              value={name}
              onChange={(e) => setName(e.target.value)}
              className="w-full rounded-lg border border-slate-300 bg-transparent px-3 py-1.5 dark:border-soc-border dark:bg-soc-elevated"
            />
            <div className="grid grid-cols-2 gap-2">
              <input
                type="text"
                placeholder="slug (lowercase-hyphen)"
                value={slug}
                onChange={(e) => setSlug(e.target.value)}
                className="rounded-lg border border-slate-300 bg-transparent px-3 py-1.5 dark:border-soc-border dark:bg-soc-elevated"
              />
              <select
                value={transport}
                onChange={(e) => setTransport(e.target.value)}
                className="rounded-lg border border-slate-300 bg-transparent px-3 py-1.5 dark:border-soc-border dark:bg-soc-elevated"
              >
                <option value="json">JSON</option>
                <option value="csv">CSV</option>
                <option value="stix">STIX 2.1</option>
                <option value="taxii">TAXII 2.1</option>
              </select>
            </div>
            <input
              type="url"
              value={url}
              onChange={(e) => setUrl(e.target.value)}
              className="w-full rounded-lg border border-slate-300 bg-transparent px-3 py-1.5 dark:border-soc-border dark:bg-soc-elevated"
            />
            <button
              type="button"
              disabled={!name.trim() || !slug.trim() || createFeedMut.isPending}
              onClick={() => createFeedMut.mutate()}
              className="inline-flex items-center gap-1.5 rounded-lg bg-sky-500 px-3 py-1.5 font-semibold text-slate-950 hover:bg-sky-400 disabled:opacity-50"
            >
              <Plus className="h-3.5 w-3.5" />
              Register Feed Source
            </button>
          </div>
        </section>

        <section className="rounded-xl border border-slate-200 bg-white p-4 dark:border-soc-border dark:bg-soc-surface">
          <h3 className="text-sm font-bold text-slate-900 dark:text-white">
            Inbound SIEM/EDR Telemetry Correlation Hook
          </h3>
          <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
            Simulate an inbound SIEM/EDR event to verify real-time IOC correlation &amp; WebSocket alerting.
          </p>
          <div className="mt-3 space-y-2.5 text-xs">
            <div className="grid grid-cols-2 gap-2">
              <input
                type="text"
                value={eventIp}
                onChange={(e) => setEventIp(e.target.value)}
                placeholder="Destination IP"
                className="rounded-lg border border-slate-300 bg-transparent px-3 py-1.5 font-mono dark:border-soc-border dark:bg-soc-elevated"
              />
              <input
                type="text"
                value={eventAsset}
                onChange={(e) => setEventAsset(e.target.value)}
                placeholder="Internal Asset"
                className="rounded-lg border border-slate-300 bg-transparent px-3 py-1.5 dark:border-soc-border dark:bg-soc-elevated"
              />
            </div>
            <button
              type="button"
              onClick={() => ingestEventMut.mutate()}
              disabled={ingestEventMut.isPending}
              className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-500 px-3 py-1.5 font-semibold text-slate-950 hover:bg-emerald-400"
            >
              <Send className="h-3.5 w-3.5" />
              Push Telemetry &amp; Correlate
            </button>
            {eventNotice && (
              <p className="rounded bg-emerald-500/10 px-3 py-1.5 text-emerald-300">{eventNotice}</p>
            )}
          </div>
        </section>
      </div>
    </div>
  );
}

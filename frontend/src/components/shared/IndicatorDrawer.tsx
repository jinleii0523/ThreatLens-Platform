"use client";

import { useEffect, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Activity, Database, RefreshCw, ShieldAlert, Tag, X } from "lucide-react";
import { apiFetch, type IndicatorRecord } from "@/lib/api";
import { canEnrichOrEdit } from "@/lib/rbac";
import { SeverityBadge, TlpBadge } from "@/components/shared/Badges";

export function IndicatorDrawer({
  indicatorId,
  userRole,
  onClose,
}: {
  indicatorId: string | null;
  userRole: string;
  onClose: () => void;
}) {
  const qc = useQueryClient();
  const [notes, setNotes] = useState("");
  const [tagInput, setTagInput] = useState("");
  const [tlp, setTlp] = useState("amber");
  const [status, setStatus] = useState("active");
  const editable = canEnrichOrEdit(userRole);

  const { data: indicator, isLoading } = useQuery({
    queryKey: ["indicator", indicatorId],
    queryFn: () => apiFetch<IndicatorRecord>(`/indicators/${indicatorId}`),
    enabled: Boolean(indicatorId),
  });

  const { data: sightings } = useQuery({
    queryKey: ["indicator-sightings", indicatorId],
    queryFn: () =>
      apiFetch<{
        sightings_count: number;
        events: {
          id: string;
          source_system: string;
          event_type: string;
          asset_name: string;
          severity: string;
          observed_at: string;
        }[];
      }>(`/indicators/${indicatorId}/sightings`),
    enabled: Boolean(indicatorId),
  });

  useEffect(() => {
    if (indicator) {
      setNotes(indicator.notes || "");
      setTagInput(indicator.tags.join(", "));
      setTlp(indicator.tlp);
      setStatus(indicator.status);
    }
  }, [indicator]);

  const enrichMut = useMutation({
    mutationFn: () =>
      apiFetch<{ cached: boolean; severity_score: number }>(
        `/indicators/${indicatorId}/enrich?force_refresh=true`,
        { method: "POST" }
      ),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["indicator", indicatorId] });
      qc.invalidateQueries({ queryKey: ["indicators"] });
      qc.invalidateQueries({ queryKey: ["alerts"] });
      qc.invalidateQueries({ queryKey: ["overview"] });
    },
  });

  const saveMut = useMutation({
    mutationFn: () =>
      apiFetch<IndicatorRecord>(`/indicators/${indicatorId}`, {
        method: "PATCH",
        body: JSON.stringify(
          userRole === "threat_hunter"
            ? {
                notes,
                tags: tagInput
                  .split(",")
                  .map((t) => t.trim())
                  .filter(Boolean),
              }
            : {
                notes,
                tlp,
                status,
                tags: tagInput
                  .split(",")
                  .map((t) => t.trim())
                  .filter(Boolean),
              }
        ),
      }),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["indicator", indicatorId] });
      qc.invalidateQueries({ queryKey: ["indicators"] });
    },
  });

  if (!indicatorId) return null;

  return (
    <div
      className="fixed inset-0 z-50 flex justify-end bg-black/60 backdrop-blur-sm"
      role="dialog"
      aria-modal="true"
      aria-label="Indicator detail drawer"
    >
      <div className="flex h-full w-full max-w-2xl flex-col overflow-y-auto border-l border-slate-200 bg-white p-6 shadow-2xl dark:border-soc-border dark:bg-soc-surface">
        <div className="flex items-start justify-between border-b border-slate-200 pb-4 dark:border-soc-border">
          <div>
            <span className="text-xs font-semibold uppercase tracking-wider text-sky-400">
              {indicator?.type || "IOC"} Intelligence Record
            </span>
            <h2 className="mt-1 break-all font-mono text-lg font-bold text-slate-900 dark:text-white">
              {indicator?.value || "Loading..."}
            </h2>
            {indicator && (
              <div className="mt-2 flex flex-wrap items-center gap-2">
                <SeverityBadge score={indicator.severity_score} label={indicator.severity_label} />
                <TlpBadge tlp={indicator.tlp} />
                <span className="rounded border border-slate-300 px-2 py-0.5 text-xs uppercase dark:border-soc-border">
                  {indicator.status}
                </span>
                {indicator.country_code && (
                  <span className="text-xs text-slate-500 dark:text-slate-400">
                    Geo: {indicator.country_code} {indicator.asn ? `(${indicator.asn})` : ""}
                  </span>
                )}
              </div>
            )}
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close drawer"
            className="rounded-lg p-1.5 text-slate-400 hover:bg-slate-100 dark:hover:bg-soc-elevated"
          >
            <X className="h-5 w-5" />
          </button>
        </div>

        {isLoading || !indicator ? (
          <div className="py-12 text-center text-sm text-slate-400">Loading indicator context...</div>
        ) : (
          <div className="mt-5 space-y-6">
            {/* One-click Enrichment Action */}
            {editable && (
              <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-sky-500/30 bg-sky-500/10 p-3">
                <div className="text-xs text-slate-700 dark:text-sky-200">
                  Confidence: <strong>{indicator.confidence}%</strong> · Sources:{" "}
                  <strong>{indicator.sources.length}</strong> · Sightings:{" "}
                  <strong>{indicator.sightings_count}</strong>
                </div>
                <button
                  type="button"
                  onClick={() => enrichMut.mutate()}
                  disabled={enrichMut.isPending}
                  className="inline-flex items-center gap-1.5 rounded-lg bg-sky-500 px-3 py-1.5 text-xs font-semibold text-slate-950 hover:bg-sky-400 disabled:opacity-50"
                >
                  <RefreshCw className={`h-3.5 w-3.5 ${enrichMut.isPending ? "animate-spin" : ""}`} />
                  {enrichMut.isPending ? "Enriching..." : "One-Click Enrich"}
                </button>
              </div>
            )}

            {/* Reproducible 0-100 Score Breakdown */}
            {indicator.score_breakdown && (
              <section>
                <h3 className="mb-2 flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400">
                  <ShieldAlert className="h-3.5 w-3.5 text-amber-400" />
                  Transparent Severity Score Breakdown (0–100)
                </h3>
                <div className="grid grid-cols-2 gap-2 rounded-lg border border-slate-200 bg-slate-50 p-3 text-xs dark:border-soc-border dark:bg-soc-elevated sm:grid-cols-3">
                  {[
                    ["Source Reputation", indicator.score_breakdown.source_reputation, 35],
                    ["Enrichment Verdict", indicator.score_breakdown.enrichment_verdict, 25],
                    ["Internal Sightings", indicator.score_breakdown.internal_sightings, 20],
                    ["Recency", indicator.score_breakdown.recency, 10],
                    ["Criticality / ATT&CK", indicator.score_breakdown.criticality, 10],
                  ].map(([label, val, max]) => (
                    <div key={String(label)}>
                      <div className="flex justify-between text-slate-600 dark:text-slate-300">
                        <span>{label}</span>
                        <span className="font-mono font-semibold">
                          {String(val ?? 0)}/{max}
                        </span>
                      </div>
                      <div className="mt-1 h-1.5 w-full overflow-hidden rounded-full bg-slate-200 dark:bg-slate-800">
                        <div
                          className="h-full bg-sky-400"
                          style={{
                            width: `${Math.min(100, (Number(val || 0) / Number(max)) * 100)}%`,
                          }}
                        />
                      </div>
                    </div>
                  ))}
                </div>
              </section>
            )}

            {/* Source Provenance */}
            <section>
              <h3 className="mb-2 flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400">
                <Database className="h-3.5 w-3.5 text-sky-400" />
                Deduplicated Source Provenance ({indicator.sources.length})
              </h3>
              <div className="space-y-1.5">
                {indicator.sources.map((src) => (
                  <div
                    key={src.feed_slug}
                    className="flex items-center justify-between rounded-md border border-slate-200 px-3 py-2 text-xs dark:border-soc-border dark:bg-soc-elevated"
                  >
                    <div>
                      <span className="font-semibold text-slate-900 dark:text-slate-100">
                        {src.feed_name}
                      </span>
                      {src.raw_reference && (
                        <p className="truncate font-mono text-[11px] text-slate-500 dark:text-slate-400">
                          {src.raw_reference}
                        </p>
                      )}
                    </div>
                    <span className="font-mono font-semibold text-sky-400">
                      Conf {src.source_confidence}%
                    </span>
                  </div>
                ))}
              </div>
            </section>

            {/* Internal Sightings Correlation Panel */}
            <section>
              <h3 className="mb-2 flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400">
                <Activity className="h-3.5 w-3.5 text-red-400" />
                Internal Sightings Correlation ({sightings?.sightings_count ?? indicator.sightings_count})
              </h3>
              {sightings && sightings.events.length > 0 ? (
                <div className="space-y-1.5">
                  {sightings.events.map((ev) => (
                    <div
                      key={ev.id}
                      className="flex items-center justify-between rounded-md border border-red-500/30 bg-red-500/5 px-3 py-2 text-xs"
                    >
                      <div>
                        <span className="font-semibold text-red-400">{ev.asset_name}</span>
                        <span className="ml-2 text-slate-400">
                          {ev.source_system} · {ev.event_type}
                        </span>
                      </div>
                      <span className="font-mono text-[11px] text-slate-400">
                        {new Date(ev.observed_at).toLocaleString()}
                      </span>
                    </div>
                  ))}
                </div>
              ) : (
                <p className="text-xs text-slate-500 dark:text-slate-400">
                  No internal telemetry sightings observed yet.
                </p>
              )}
            </section>

            {/* Enrichment Results */}
            {indicator.enrichments.length > 0 && (
              <section>
                <h3 className="mb-2 text-xs font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400">
                  Enrichment Provider Verdicts
                </h3>
                <div className="space-y-2">
                  {indicator.enrichments.map((enr) => (
                    <div
                      key={enr.id}
                      className="rounded-md border border-slate-200 p-3 text-xs dark:border-soc-border dark:bg-soc-elevated"
                    >
                      <div className="flex items-center justify-between">
                        <span className="font-semibold text-slate-900 dark:text-slate-100">
                          {enr.provider} ({enr.category})
                        </span>
                        <span className="rounded bg-slate-800 px-2 py-0.5 font-mono uppercase text-sky-300">
                          {enr.verdict} · {enr.confidence}%
                        </span>
                      </div>
                      <pre className="mt-2 max-h-28 overflow-auto rounded bg-slate-950 p-2 font-mono text-[11px] text-slate-300">
                        {JSON.stringify(enr.data, null, 2)}
                      </pre>
                    </div>
                  ))}
                </div>
              </section>
            )}

            {/* Tags, TLP & Analyst Notes */}
            <section className="space-y-3 border-t border-slate-200 pt-4 dark:border-soc-border">
              <h3 className="flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400">
                <Tag className="h-3.5 w-3.5" />
                Analyst Classification &amp; Notes
              </h3>
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="mb-1 block text-xs text-slate-500">TLP Marking</label>
                  <select
                    value={tlp}
                    disabled={!editable || userRole === "threat_hunter"}
                    onChange={(e) => setTlp(e.target.value)}
                    className="w-full rounded-md border border-slate-300 bg-transparent px-2.5 py-1.5 text-xs dark:border-soc-border dark:bg-soc-elevated"
                  >
                    <option value="clear">TLP:CLEAR</option>
                    <option value="green">TLP:GREEN</option>
                    <option value="amber">TLP:AMBER</option>
                    <option value="red">TLP:RED</option>
                  </select>
                </div>
                <div>
                  <label className="mb-1 block text-xs text-slate-500">Lifecycle Status</label>
                  <select
                    value={status}
                    disabled={!editable || userRole === "threat_hunter"}
                    onChange={(e) => setStatus(e.target.value)}
                    className="w-full rounded-md border border-slate-300 bg-transparent px-2.5 py-1.5 text-xs dark:border-soc-border dark:bg-soc-elevated"
                  >
                    <option value="active">Active</option>
                    <option value="under_review">Under Review</option>
                    <option value="whitelisted">Whitelisted</option>
                    <option value="expired">Expired</option>
                  </select>
                </div>
              </div>
              <div>
                <label className="mb-1 block text-xs text-slate-500">Tags (comma-separated)</label>
                <input
                  type="text"
                  value={tagInput}
                  disabled={!editable}
                  onChange={(e) => setTagInput(e.target.value)}
                  className="w-full rounded-md border border-slate-300 bg-transparent px-2.5 py-1.5 text-xs dark:border-soc-border dark:bg-soc-elevated"
                />
              </div>
              <div>
                <label className="mb-1 block text-xs text-slate-500">Analyst Notes</label>
                <textarea
                  rows={3}
                  value={notes}
                  disabled={!editable}
                  onChange={(e) => setNotes(e.target.value)}
                  placeholder="Document triage context, containment rationale, or false-positive evidence..."
                  className="w-full rounded-md border border-slate-300 bg-transparent px-2.5 py-1.5 text-xs dark:border-soc-border dark:bg-soc-elevated"
                />
              </div>
              {editable && (
                <button
                  type="button"
                  onClick={() => saveMut.mutate()}
                  disabled={saveMut.isPending}
                  className="rounded-lg bg-emerald-500 px-4 py-1.5 text-xs font-semibold text-slate-950 hover:bg-emerald-400"
                >
                  {saveMut.isPending ? "Saving..." : "Save Intelligence Updates"}
                </button>
              )}
            </section>
          </div>
        )}
      </div>
    </div>
  );
}

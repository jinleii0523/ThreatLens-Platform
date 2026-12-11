"use client";

import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { AlertTriangle, CheckCircle2, Flame, ShieldAlert, UserCheck } from "lucide-react";
import {
  apiFetch,
  type AlertRecord,
  type IndicatorRecord,
  type OverviewData,
  type UserProfile,
} from "@/lib/api";
import { canManageIncidents } from "@/lib/rbac";
import { SeverityBadge, TlpBadge } from "@/components/shared/Badges";

export function AnalystDashboard({
  user,
  onSelectIndicator,
  onNavigateIncident,
}: {
  user: UserProfile;
  onSelectIndicator: (id: string) => void;
  onNavigateIncident: () => void;
}) {
  const qc = useQueryClient();
  const [statusFilter, setStatusFilter] = useState<string>("");

  const { data: overview } = useQuery({
    queryKey: ["overview"],
    queryFn: () => apiFetch<OverviewData>("/analytics/overview"),
    refetchInterval: 10_000,
  });

  const { data: alertsPage, isLoading: loadingAlerts } = useQuery({
    queryKey: ["alerts", statusFilter],
    queryFn: () =>
      apiFetch<{ items: AlertRecord[]; meta: { total: number } }>(
        `/alerts?page_size=50${statusFilter ? `&status=${statusFilter}` : ""}`
      ),
    refetchInterval: 10_000,
  });

  const { data: indicatorsPage } = useQuery({
    queryKey: ["indicators"],
    queryFn: () =>
      apiFetch<{ items: IndicatorRecord[]; meta: { total: number } }>(
        "/indicators?page_size=20&sort_by=severity_score"
      ),
  });

  const updateAlertMut = useMutation({
    mutationFn: ({
      id,
      status,
      assignee_id,
    }: {
      id: string;
      status?: string;
      assignee_id?: string;
    }) =>
      apiFetch<AlertRecord>(`/alerts/${id}`, {
        method: "PATCH",
        body: JSON.stringify({ status, assignee_id }),
      }),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["alerts"] });
      qc.invalidateQueries({ queryKey: ["overview"] });
    },
  });

  const escalateMut = useMutation({
    mutationFn: (alertId: string) =>
      apiFetch<{ id: string }>(`/alerts/${alertId}/escalate`, {
        method: "POST",
        body: JSON.stringify({ kill_chain_stage: "Command and Control" }),
      }),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["alerts"] });
      qc.invalidateQueries({ queryKey: ["incidents"] });
      onNavigateIncident();
    },
  });

  const alerts = alertsPage?.items || [];
  const indicators = indicatorsPage?.items || [];

  return (
    <div className="space-y-6">
      {/* Live WebSocket-refreshed SOC Counters */}
      <div className="grid grid-cols-2 gap-4 md:grid-cols-4">
        <div className="rounded-xl border border-slate-200 bg-white p-4 dark:border-soc-border dark:bg-soc-surface">
          <div className="flex items-center justify-between text-xs text-slate-500 dark:text-slate-400">
            <span>New Alerts</span>
            <Flame className="h-4 w-4 text-red-400" />
          </div>
          <p className="mt-1 text-2xl font-bold text-red-400">
            {overview?.kpis.new_alerts ?? 0}
          </p>
        </div>
        <div className="rounded-xl border border-slate-200 bg-white p-4 dark:border-soc-border dark:bg-soc-surface">
          <div className="flex items-center justify-between text-xs text-slate-500 dark:text-slate-400">
            <span>Unassigned Queue</span>
            <AlertTriangle className="h-4 w-4 text-amber-400" />
          </div>
          <p className="mt-1 text-2xl font-bold text-amber-400">
            {overview?.kpis.unassigned_alerts ?? 0}
          </p>
        </div>
        <div className="rounded-xl border border-slate-200 bg-white p-4 dark:border-soc-border dark:bg-soc-surface">
          <div className="flex items-center justify-between text-xs text-slate-500 dark:text-slate-400">
            <span>My Queue</span>
            <UserCheck className="h-4 w-4 text-sky-400" />
          </div>
          <p className="mt-1 text-2xl font-bold text-sky-400">
            {overview?.kpis.my_queue_alerts ?? 0}
          </p>
        </div>
        <div className="rounded-xl border border-slate-200 bg-white p-4 dark:border-soc-border dark:bg-soc-surface">
          <div className="flex items-center justify-between text-xs text-slate-500 dark:text-slate-400">
            <span>Resolved Alerts</span>
            <CheckCircle2 className="h-4 w-4 text-emerald-400" />
          </div>
          <p className="mt-1 text-2xl font-bold text-emerald-400">
            {overview?.kpis.resolved_alerts ?? 0}
          </p>
        </div>
      </div>

      {/* Prioritized Alert Queue (<= 4 clicks workflow) */}
      <section className="rounded-xl border border-slate-200 bg-white p-4 dark:border-soc-border dark:bg-soc-surface">
        <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="text-sm font-bold text-slate-900 dark:text-white">
              Prioritized SOC Alert Queue (Sorted by Severity Score)
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Click any IOC to inspect provenance &amp; enrich, or acknowledge / escalate inline.
            </p>
          </div>
          <select
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value)}
            aria-label="Filter alerts by status"
            className="rounded-lg border border-slate-300 bg-transparent px-3 py-1.5 text-xs dark:border-soc-border dark:bg-soc-elevated"
          >
            <option value="">All Statuses</option>
            <option value="new">New</option>
            <option value="acknowledged">Acknowledged</option>
            <option value="in_progress">In Progress</option>
            <option value="resolved">Resolved</option>
          </select>
        </div>

        {loadingAlerts ? (
          <p className="py-8 text-center text-xs text-slate-400">Loading alert queue...</p>
        ) : alerts.length === 0 ? (
          <p className="py-8 text-center text-xs text-slate-400">No alerts matching filter.</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-200 text-[11px] uppercase text-slate-500 dark:border-soc-border dark:text-slate-400">
                <tr>
                  <th className="py-2 pr-3">Severity</th>
                  <th className="py-2 pr-3">Alert &amp; IOC</th>
                  <th className="py-2 pr-3">Sightings</th>
                  <th className="py-2 pr-3">Status</th>
                  <th className="py-2 pr-3">Assignee</th>
                  <th className="py-2 text-right">Inline Triage Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-soc-border">
                {alerts.map((a) => (
                  <tr key={a.id} className="hover:bg-slate-50 dark:hover:bg-soc-elevated/60">
                    <td className="py-2.5 pr-3 whitespace-nowrap">
                      <SeverityBadge score={a.severity_score} label={a.severity_label} />
                    </td>
                    <td className="py-2.5 pr-3">
                      <div className="font-semibold text-slate-900 dark:text-slate-100">
                        {a.title}
                      </div>
                      {a.indicator_id && (
                        <button
                          type="button"
                          onClick={() => onSelectIndicator(a.indicator_id!)}
                          className="mt-0.5 font-mono text-[11px] text-sky-400 hover:underline"
                        >
                          Inspect IOC: {a.indicator_value} →
                        </button>
                      )}
                    </td>
                    <td className="py-2.5 pr-3 font-mono">
                      {a.correlation_count > 0 ? (
                        <span className="rounded bg-red-500/15 px-2 py-0.5 text-red-400">
                          {a.correlation_count} internal
                        </span>
                      ) : (
                        <span className="text-slate-500">0</span>
                      )}
                    </td>
                    <td className="py-2.5 pr-3">
                      <span className="rounded border border-slate-300 px-2 py-0.5 font-mono text-[11px] uppercase dark:border-soc-border">
                        {a.status}
                      </span>
                    </td>
                    <td className="py-2.5 pr-3 text-slate-500 dark:text-slate-300">
                      {a.assignee_name || "Unassigned"}
                    </td>
                    <td className="py-2.5 text-right whitespace-nowrap space-x-1.5">
                      {a.status === "new" && (
                        <button
                          type="button"
                          onClick={() =>
                            updateAlertMut.mutate({
                              id: a.id,
                              status: "acknowledged",
                              assignee_id: user.id,
                            })
                          }
                          className="rounded bg-sky-500/20 px-2 py-1 font-semibold text-sky-300 hover:bg-sky-500/30"
                        >
                          Ack + Claim
                        </button>
                      )}
                      {a.status !== "resolved" && a.status !== "closed" && (
                        <button
                          type="button"
                          onClick={() =>
                            updateAlertMut.mutate({ id: a.id, status: "resolved" })
                          }
                          className="rounded bg-emerald-500/20 px-2 py-1 font-semibold text-emerald-300 hover:bg-emerald-500/30"
                        >
                          Resolve
                        </button>
                      )}
                      {canManageIncidents(user.role) && a.status !== "closed" && (
                        <button
                          type="button"
                          onClick={() => escalateMut.mutate(a.id)}
                          className="rounded bg-red-500/20 px-2 py-1 font-semibold text-red-300 hover:bg-red-500/30"
                        >
                          Escalate
                        </button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {/* Top Ranked Canonical Indicators */}
      <section className="rounded-xl border border-slate-200 bg-white p-4 dark:border-soc-border dark:bg-soc-surface">
        <div className="mb-3 flex items-center gap-2">
          <ShieldAlert className="h-4 w-4 text-sky-400" />
          <h3 className="text-sm font-bold text-slate-900 dark:text-white">
            Active Canonical Indicators (Highest Severity First)
          </h3>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-200 text-[11px] uppercase text-slate-500 dark:border-soc-border dark:text-slate-400">
              <tr>
                <th className="py-2 pr-3">Indicator</th>
                <th className="py-2 pr-3">Type</th>
                <th className="py-2 pr-3">Severity</th>
                <th className="py-2 pr-3">TLP</th>
                <th className="py-2 pr-3">Sources</th>
                <th className="py-2 pr-3">ATT&amp;CK</th>
                <th className="py-2">Sightings</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 dark:divide-soc-border">
              {indicators.map((ind) => (
                <tr
                  key={ind.id}
                  onClick={() => onSelectIndicator(ind.id)}
                  className="cursor-pointer hover:bg-slate-50 dark:hover:bg-soc-elevated/60"
                >
                  <td className="py-2 pr-3 font-mono font-semibold text-sky-400">
                    {ind.value}
                  </td>
                  <td className="py-2 pr-3 uppercase text-slate-400">{ind.type}</td>
                  <td className="py-2 pr-3">
                    <SeverityBadge score={ind.severity_score} label={ind.severity_label} />
                  </td>
                  <td className="py-2 pr-3">
                    <TlpBadge tlp={ind.tlp} />
                  </td>
                  <td className="py-2 pr-3 text-slate-500 dark:text-slate-300">
                    {ind.sources.map((s) => s.feed_slug).join(", ")}
                  </td>
                  <td className="py-2 pr-3 font-mono text-[11px] text-slate-400">
                    {ind.attack_techniques.join(", ") || "-"}
                  </td>
                  <td className="py-2 font-mono">{ind.sightings_count}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}

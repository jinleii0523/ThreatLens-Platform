"use client";

import { useState } from "react";
import { useMutation, useQuery } from "@tanstack/react-query";
import { Download, FileText, ShieldCheck } from "lucide-react";
import { API_BASE, apiFetch, getStoredToken, type OverviewData, type UserProfile } from "@/lib/api";
import { GlobalHeatmap } from "@/components/shared/GlobalHeatmap";
import { TrendCharts } from "@/components/shared/TrendCharts";
import { AVAILABLE_WIDGETS, WidgetBuilder } from "@/components/shared/WidgetBuilder";

export function ExecutiveDashboard({ user }: { user: UserProfile }) {
  const [widgets, setWidgets] = useState<string[]>(
    user.dashboard_layout?.widgets || AVAILABLE_WIDGETS.map((w) => w.id)
  );
  const [exportStatus, setExportStatus] = useState<string | null>(null);

  const { data: overview, isLoading } = useQuery({
    queryKey: ["overview"],
    queryFn: () => apiFetch<OverviewData>("/analytics/overview"),
    refetchInterval: 20_000,
  });

  const reportMut = useMutation({
    mutationFn: () =>
      apiFetch<{ id: string; title: string }>("/reports", {
        method: "POST",
        body: JSON.stringify({
          title: `Executive CTI Posture Brief (${new Date().toISOString().slice(0, 10)})`,
          report_type: "executive",
          format: "pdf",
        }),
      }),
    onSuccess: async (report) => {
      setExportStatus(`Generated PDF Report (${report.id.slice(0, 8)}). Downloading...`);
      const token = getStoredToken();
      const res = await fetch(`${API_BASE}/reports/${report.id}/download`, {
        headers: token ? { Authorization: `Bearer ${token}` } : {},
      });
      if (res.ok) {
        const blob = await res.blob();
        const url = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = url;
        a.download = `threatlens-executive-report-${report.id.slice(0, 8)}.pdf`;
        a.click();
        URL.revokeObjectURL(url);
      }
    },
  });

  if (isLoading || !overview) {
    return <div className="py-16 text-center text-sm text-slate-400">Loading executive posture...</div>;
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-lg font-bold text-slate-900 dark:text-white">
            Executive Risk Posture Overview
          </h2>
          <p className="text-xs text-slate-500 dark:text-slate-400">
            Board-ready threat exposure, SOC alert throughput, and global targeting intelligence.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <WidgetBuilder user={user} activeWidgets={widgets} onChange={setWidgets} />
          <button
            type="button"
            onClick={() => reportMut.mutate()}
            disabled={reportMut.isPending}
            className="inline-flex items-center gap-1.5 rounded-lg bg-sky-500 px-3.5 py-1.5 text-xs font-semibold text-slate-950 hover:bg-sky-400"
          >
            <FileText className="h-3.5 w-3.5" />
            {reportMut.isPending ? "Generating PDF..." : "One-Click Executive PDF"}
          </button>
        </div>
      </div>

      {exportStatus && (
        <div className="flex items-center gap-2 rounded-lg border border-emerald-500/30 bg-emerald-500/10 px-4 py-2 text-xs text-emerald-300">
          <Download className="h-4 w-4" />
          <span>{exportStatus}</span>
        </div>
      )}

      {widgets.includes("kpis") && (
        <div className="grid grid-cols-2 gap-4 md:grid-cols-5">
          <div className="rounded-xl border border-slate-200 bg-white p-4 dark:border-soc-border dark:bg-soc-surface">
            <p className="text-xs text-slate-500 dark:text-slate-400">Risk Posture Score</p>
            <p className="mt-1 text-3xl font-bold text-amber-400">
              {overview.kpis.risk_posture_score}
              <span className="text-sm font-normal text-slate-500">/100</span>
            </p>
          </div>
          <div className="rounded-xl border border-slate-200 bg-white p-4 dark:border-soc-border dark:bg-soc-surface">
            <p className="text-xs text-slate-500 dark:text-slate-400">Critical Active IOCs</p>
            <p className="mt-1 text-3xl font-bold text-red-400">
              {overview.kpis.critical_indicators}
            </p>
          </div>
          <div className="rounded-xl border border-slate-200 bg-white p-4 dark:border-soc-border dark:bg-soc-surface">
            <p className="text-xs text-slate-500 dark:text-slate-400">High Active IOCs</p>
            <p className="mt-1 text-3xl font-bold text-orange-400">
              {overview.kpis.high_indicators}
            </p>
          </div>
          <div className="rounded-xl border border-slate-200 bg-white p-4 dark:border-soc-border dark:bg-soc-surface">
            <p className="text-xs text-slate-500 dark:text-slate-400">Open vs Resolved Alerts</p>
            <p className="mt-1 text-2xl font-bold text-slate-900 dark:text-white">
              {overview.kpis.open_alerts}{" "}
              <span className="text-sm font-normal text-emerald-400">
                / {overview.kpis.resolved_alerts} closed
              </span>
            </p>
          </div>
          <div className="rounded-xl border border-slate-200 bg-white p-4 dark:border-soc-border dark:bg-soc-surface">
            <p className="text-xs text-slate-500 dark:text-slate-400">Active Feeds</p>
            <p className="mt-1 flex items-center gap-1.5 text-2xl font-bold text-emerald-400">
              <ShieldCheck className="h-5 w-5" />
              {overview.kpis.enabled_feeds}/{overview.kpis.total_feeds}
            </p>
          </div>
        </div>
      )}

      {widgets.includes("heatmap") && <GlobalHeatmap data={overview.geo_heatmap} />}
      {widgets.includes("trends") && <TrendCharts data={overview} />}

      {widgets.includes("sources") && (
        <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
          <div className="rounded-xl border border-slate-200 bg-white p-4 dark:border-soc-border dark:bg-soc-surface">
            <h3 className="mb-3 text-sm font-semibold text-slate-900 dark:text-slate-100">
              Top Corroborating Intelligence Feeds
            </h3>
            <div className="space-y-2">
              {overview.top_sources.map((src) => (
                <div key={src.source} className="flex items-center justify-between text-xs">
                  <span className="text-slate-700 dark:text-slate-200">{src.source}</span>
                  <span className="rounded bg-sky-500/15 px-2 py-0.5 font-mono text-sky-400">
                    {src.count} indicators
                  </span>
                </div>
              ))}
            </div>
          </div>

          <div className="rounded-xl border border-slate-200 bg-white p-4 dark:border-soc-border dark:bg-soc-surface">
            <h3 className="mb-3 text-sm font-semibold text-slate-900 dark:text-slate-100">
              Indicator Type Breakdown
            </h3>
            <div className="grid grid-cols-2 gap-2">
              {overview.type_breakdown.map((t) => (
                <div
                  key={t.type}
                  className="flex items-center justify-between rounded-lg border border-slate-200 px-3 py-2 text-xs dark:border-soc-border dark:bg-soc-elevated"
                >
                  <span className="font-mono uppercase text-slate-400">{t.type}</span>
                  <span className="font-bold text-slate-900 dark:text-white">{t.count}</span>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

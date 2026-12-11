"use client";

import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Bookmark, Download, Network, Play, Search, Target } from "lucide-react";
import { API_BASE, apiFetch, getStoredToken, type UserProfile } from "@/lib/api";
import { canExportStix } from "@/lib/rbac";
import { SeverityBadge, TlpBadge } from "@/components/shared/Badges";

interface SearchResultItem {
  id: string;
  value: string;
  type: string;
  severity_score: number;
  severity_label: string;
  tlp: string;
  category: string;
  sources: string[];
  attack_techniques: string[];
  tags: string[];
}

export function HuntingDashboard({
  user,
  initialQuery = "",
  onSelectIndicator,
}: {
  user: UserProfile;
  initialQuery?: string;
  onSelectIndicator: (id: string) => void;
}) {
  const qc = useQueryClient();
  const [q, setQ] = useState(initialQuery);
  const [iocType, setIocType] = useState("");
  const [minScore, setMinScore] = useState(0);
  const [technique, setTechnique] = useState("");
  const [huntName, setHuntName] = useState("");

  const { data: searchRes } = useQuery({
    queryKey: ["search-hunt", q, iocType, minScore, technique],
    queryFn: () => {
      const params = new URLSearchParams();
      if (q) params.set("q", q);
      if (iocType) params.set("type", iocType);
      if (minScore > 0) params.set("min_score", String(minScore));
      if (technique) params.set("technique", technique);
      return apiFetch<{
        total: number;
        took_ms: number;
        engine: string;
        facets: Record<string, { key: string; count: number }[]>;
        items: SearchResultItem[];
      }>(`/search?${params.toString()}`);
    },
  });

  const { data: graphData } = useQuery({
    queryKey: ["ioc-graph"],
    queryFn: () =>
      apiFetch<{
        nodes: { id: string; value: string; type: string; severity_score: number }[];
        edges: { id: string; source: string; target: string; relationship_type: string }[];
      }>("/analytics/graph"),
  });

  const { data: attackData } = useQuery({
    queryKey: ["attack-matrix"],
    queryFn: () =>
      apiFetch<{
        total_techniques: number;
        covered_techniques: number;
        coverage_percent: number;
        techniques: {
          technique_id: string;
          name: string;
          tactic: string;
          indicator_count: number;
          covered: boolean;
        }[];
      }>("/analytics/attack-matrix"),
  });

  const { data: hunts = [] } = useQuery({
    queryKey: ["saved-hunts"],
    queryFn: () =>
      apiFetch<
        {
          id: string;
          name: string;
          hit_count: number;
          query_dsl: Record<string, unknown>;
        }[]
      >("/hunts"),
  });

  const saveHuntMut = useMutation({
    mutationFn: () =>
      apiFetch("/hunts", {
        method: "POST",
        body: JSON.stringify({
          name: huntName,
          query_dsl: { q, type: iocType || undefined, min_score: minScore, technique: technique || undefined },
          is_shared: true,
        }),
      }),
    onSuccess: () => {
      setHuntName("");
      qc.invalidateQueries({ queryKey: ["saved-hunts"] });
    },
  });

  const downloadExport = async (kind: "stix" | "csv") => {
    const token = getStoredToken();
    const res = await fetch(`${API_BASE}/export/${kind}?min_score=${minScore}`, {
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    });
    if (res.ok) {
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = kind === "stix" ? "threatlens-stix21-bundle.json" : "threatlens-indicators.csv";
      a.click();
      URL.revokeObjectURL(url);
    }
  };

  // Layout nodes in a clean circular graph for SVG visualization
  const nodes = (graphData?.nodes || []).slice(0, 14);
  const nodePositions = new Map<string, { x: number; y: number }>();
  nodes.forEach((n, idx) => {
    const angle = (idx / Math.max(1, nodes.length)) * Math.PI * 2;
    nodePositions.set(n.id, {
      x: 260 + Math.cos(angle) * 165,
      y: 155 + Math.sin(angle) * 110,
    });
  });

  return (
    <div className="space-y-6">
      {/* Faceted Search + Save Hunt + Export */}
      <section className="rounded-xl border border-slate-200 bg-white p-4 dark:border-soc-border dark:bg-soc-surface">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-base font-bold text-slate-900 dark:text-white">
              Proactive Threat Hunting &amp; Faceted Search
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Engine: <span className="font-mono text-sky-400">{searchRes?.engine || "..."}</span> ·{" "}
              {searchRes?.took_ms ?? 0} ms · {searchRes?.total ?? 0} matching records
            </p>
          </div>
          {canExportStix(user.role) && (
            <div className="flex gap-2">
              <button
                type="button"
                onClick={() => downloadExport("stix")}
                className="inline-flex items-center gap-1 rounded-lg border border-sky-500/40 bg-sky-500/10 px-3 py-1.5 text-xs font-semibold text-sky-300 hover:bg-sky-500/20"
              >
                <Download className="h-3.5 w-3.5" />
                Export STIX 2.1
              </button>
              <button
                type="button"
                onClick={() => downloadExport("csv")}
                className="inline-flex items-center gap-1 rounded-lg border border-slate-300 px-3 py-1.5 text-xs font-semibold hover:bg-slate-100 dark:border-soc-border dark:hover:bg-soc-elevated"
              >
                <Download className="h-3.5 w-3.5" />
                Export CSV
              </button>
            </div>
          )}
        </div>

        <div className="mt-4 grid grid-cols-1 gap-2 md:grid-cols-5">
          <div className="relative md:col-span-2">
            <Search className="absolute left-2.5 top-2.5 h-3.5 w-3.5 text-slate-400" />
            <input
              type="text"
              value={q}
              onChange={(e) => setQ(e.target.value)}
              placeholder="Search IP, domain, hash, tag, ASN..."
              className="w-full rounded-lg border border-slate-300 bg-transparent py-1.5 pl-8 pr-3 text-xs dark:border-soc-border dark:bg-soc-elevated"
            />
          </div>
          <select
            value={iocType}
            onChange={(e) => setIocType(e.target.value)}
            className="rounded-lg border border-slate-300 bg-transparent px-2.5 py-1.5 text-xs dark:border-soc-border dark:bg-soc-elevated"
          >
            <option value="">All IOC Types</option>
            <option value="ip">IP</option>
            <option value="domain">Domain</option>
            <option value="url">URL</option>
            <option value="hash_sha256">SHA-256</option>
            <option value="cve">CVE</option>
          </select>
          <input
            type="text"
            value={technique}
            onChange={(e) => setTechnique(e.target.value)}
            placeholder="ATT&CK ID (e.g. T1071.001)"
            className="rounded-lg border border-slate-300 bg-transparent px-2.5 py-1.5 text-xs dark:border-soc-border dark:bg-soc-elevated"
          />
          <select
            value={minScore}
            onChange={(e) => setMinScore(Number(e.target.value))}
            className="rounded-lg border border-slate-300 bg-transparent px-2.5 py-1.5 text-xs dark:border-soc-border dark:bg-soc-elevated"
          >
            <option value={0}>Any Score (0+)</option>
            <option value={60}>High+ (60+)</option>
            <option value={80}>Critical (80+)</option>
          </select>
        </div>

        {/* Save as Reusable Hunt */}
        <div className="mt-3 flex flex-wrap items-center gap-2 border-t border-slate-200 pt-3 dark:border-soc-border">
          <input
            type="text"
            placeholder="Save current query as reusable hunt..."
            value={huntName}
            onChange={(e) => setHuntName(e.target.value)}
            className="w-64 rounded-lg border border-slate-300 bg-transparent px-2.5 py-1.5 text-xs dark:border-soc-border dark:bg-soc-elevated"
          />
          <button
            type="button"
            disabled={!huntName.trim() || saveHuntMut.isPending}
            onClick={() => saveHuntMut.mutate()}
            className="inline-flex items-center gap-1 rounded-lg bg-emerald-500 px-3 py-1.5 text-xs font-semibold text-slate-950 hover:bg-emerald-400 disabled:opacity-50"
          >
            <Bookmark className="h-3.5 w-3.5" />
            Save Hunt
          </button>

          <div className="flex flex-wrap gap-1.5">
            {hunts.map((h) => (
              <button
                key={h.id}
                type="button"
                onClick={() => {
                  setQ(String(h.query_dsl.q || ""));
                  setIocType(String(h.query_dsl.type || ""));
                  setMinScore(Number(h.query_dsl.min_score || 0));
                  setTechnique(String(h.query_dsl.technique || ""));
                }}
                className="inline-flex items-center gap-1 rounded-full border border-slate-300 px-2.5 py-1 text-[11px] hover:border-sky-400 dark:border-soc-border"
              >
                <Play className="h-2.5 w-2.5 text-sky-400" />
                {h.name} ({h.hit_count})
              </button>
            ))}
          </div>
        </div>

        {/* Search Results Table */}
        <div className="mt-4 overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-200 text-[11px] uppercase text-slate-500 dark:border-soc-border dark:text-slate-400">
              <tr>
                <th className="py-2 pr-3">Indicator</th>
                <th className="py-2 pr-3">Type</th>
                <th className="py-2 pr-3">Severity</th>
                <th className="py-2 pr-3">TLP</th>
                <th className="py-2 pr-3">Category</th>
                <th className="py-2">ATT&amp;CK</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 dark:divide-soc-border">
              {(searchRes?.items || []).slice(0, 15).map((item) => (
                <tr
                  key={item.id}
                  onClick={() => onSelectIndicator(item.id)}
                  className="cursor-pointer hover:bg-slate-50 dark:hover:bg-soc-elevated/60"
                >
                  <td className="py-2 pr-3 font-mono font-semibold text-sky-400">{item.value}</td>
                  <td className="py-2 pr-3 uppercase text-slate-400">{item.type}</td>
                  <td className="py-2 pr-3">
                    <SeverityBadge score={item.severity_score} label={item.severity_label} />
                  </td>
                  <td className="py-2 pr-3">
                    <TlpBadge tlp={item.tlp} />
                  </td>
                  <td className="py-2 pr-3 uppercase text-slate-400">{item.category}</td>
                  <td className="py-2 font-mono text-[11px]">
                    {item.attack_techniques.join(", ") || "-"}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      {/* Bottom Grid: IOC Relationship Graph + MITRE ATT&CK Coverage Matrix */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <section className="rounded-xl border border-slate-200 bg-white p-4 dark:border-soc-border dark:bg-soc-surface">
          <div className="mb-2 flex items-center justify-between">
            <h3 className="flex items-center gap-1.5 text-sm font-bold text-slate-900 dark:text-white">
              <Network className="h-4 w-4 text-sky-400" />
              IOC Infrastructure Relationship Graph
            </h3>
            <span className="text-[11px] text-slate-400">Click node to pivot</span>
          </div>
          <div className="overflow-hidden rounded-lg border border-slate-200 bg-slate-950 dark:border-soc-border">
            <svg viewBox="0 0 520 310" className="h-72 w-full">
              {(graphData?.edges || []).map((edge) => {
                const s = nodePositions.get(edge.source);
                const t = nodePositions.get(edge.target);
                if (!s || !t) return null;
                return (
                  <g key={edge.id}>
                    <line
                      x1={s.x}
                      y1={s.y}
                      x2={t.x}
                      y2={t.y}
                      stroke="#38bdf8"
                      strokeOpacity={0.45}
                      strokeWidth={1.5}
                    />
                    <text
                      x={(s.x + t.x) / 2}
                      y={(s.y + t.y) / 2 - 4}
                      fill="#94a3b8"
                      fontSize="8"
                      textAnchor="middle"
                    >
                      {edge.relationship_type}
                    </text>
                  </g>
                );
              })}
              {nodes.map((node) => {
                const pos = nodePositions.get(node.id);
                if (!pos) return null;
                const fill =
                  node.severity_score >= 80
                    ? "#ef4444"
                    : node.severity_score >= 60
                    ? "#f97316"
                    : "#38bdf8";
                return (
                  <g
                    key={node.id}
                    className="cursor-pointer"
                    onClick={() => onSelectIndicator(node.id)}
                  >
                    <circle cx={pos.x} cy={pos.y} r={14} fill={fill} fillOpacity={0.25} stroke={fill} strokeWidth={2} />
                    <text
                      x={pos.x}
                      y={pos.y + 3}
                      textAnchor="middle"
                      fill="#f8fafc"
                      fontSize="8"
                      fontWeight="bold"
                    >
                      {node.type.slice(0, 3).toUpperCase()}
                    </text>
                    <text
                      x={pos.x}
                      y={pos.y + 25}
                      textAnchor="middle"
                      fill="#cbd5e1"
                      fontSize="8"
                    >
                      {node.value.slice(0, 18)}
                    </text>
                  </g>
                );
              })}
            </svg>
          </div>
        </section>

        <section className="rounded-xl border border-slate-200 bg-white p-4 dark:border-soc-border dark:bg-soc-surface">
          <div className="mb-3 flex items-center justify-between">
            <h3 className="flex items-center gap-1.5 text-sm font-bold text-slate-900 dark:text-white">
              <Target className="h-4 w-4 text-red-400" />
              MITRE ATT&amp;CK Technique Coverage Overlay
            </h3>
            <span className="rounded bg-sky-500/15 px-2 py-0.5 text-xs font-semibold text-sky-400">
              {attackData?.covered_techniques ?? 0}/{attackData?.total_techniques ?? 0} Covered (
              {attackData?.coverage_percent ?? 0}%)
            </span>
          </div>
          <div className="grid max-h-72 grid-cols-2 gap-2 overflow-y-auto pr-1 sm:grid-cols-3">
            {(attackData?.techniques || []).map((t) => (
              <button
                key={t.technique_id}
                type="button"
                onClick={() => setTechnique(t.technique_id)}
                className={`rounded-lg border p-2 text-left text-[11px] transition ${
                  t.covered
                    ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-200"
                    : "border-slate-200 bg-slate-50 text-slate-500 dark:border-soc-border dark:bg-soc-elevated dark:text-slate-400"
                }`}
              >
                <div className="flex items-center justify-between font-mono font-bold">
                  <span>{t.technique_id}</span>
                  <span>{t.indicator_count}</span>
                </div>
                <p className="mt-0.5 truncate font-medium text-slate-900 dark:text-slate-100">
                  {t.name}
                </p>
                <p className="text-[10px] text-slate-400">{t.tactic}</p>
              </button>
            ))}
          </div>
        </section>
      </div>
    </div>
  );
}

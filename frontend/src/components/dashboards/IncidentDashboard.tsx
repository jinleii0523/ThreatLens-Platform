"use client";

import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { CheckSquare, Clock, FileText, Plus, Shield } from "lucide-react";
import {
  API_BASE,
  apiFetch,
  getStoredToken,
  type IncidentRecord,
  type TimelineEntry,
  type UserProfile,
} from "@/lib/api";
import { severityStyle } from "@/lib/severity";

const KILL_CHAIN_STAGES = [
  "Reconnaissance",
  "Weaponization",
  "Delivery",
  "Exploitation",
  "Installation",
  "Command and Control",
  "Actions on Objectives",
];

export function IncidentDashboard({ user }: { user: UserProfile }) {
  const qc = useQueryClient();
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [noteText, setNoteText] = useState("");
  const [newTitle, setNewTitle] = useState("");
  const [newDesc, setNewDesc] = useState("");

  const { data: incidents = [] } = useQuery({
    queryKey: ["incidents"],
    queryFn: () => apiFetch<IncidentRecord[]>("/incidents"),
  });

  const activeIncident =
    incidents.find((i) => i.id === selectedId) || incidents[0] || null;

  const { data: timeline = [] } = useQuery({
    queryKey: ["incident-timeline", activeIncident?.id],
    queryFn: () =>
      apiFetch<TimelineEntry[]>(`/incidents/${activeIncident!.id}/timeline`),
    enabled: Boolean(activeIncident?.id),
    refetchInterval: 8_000,
  });

  const createIncMut = useMutation({
    mutationFn: () =>
      apiFetch<IncidentRecord>("/incidents", {
        method: "POST",
        body: JSON.stringify({
          title: newTitle,
          description: newDesc,
          severity: "high",
          kill_chain_stage: "Command and Control",
        }),
      }),
    onSuccess: (inc) => {
      setNewTitle("");
      setNewDesc("");
      setSelectedId(inc.id);
      qc.invalidateQueries({ queryKey: ["incidents"] });
    },
  });

  const appendTimelineMut = useMutation({
    mutationFn: () =>
      apiFetch<TimelineEntry>(`/incidents/${activeIncident!.id}/timeline`, {
        method: "POST",
        body: JSON.stringify({ event_type: "analyst_note", summary: noteText }),
      }),
    onSuccess: () => {
      setNoteText("");
      qc.invalidateQueries({ queryKey: ["incident-timeline", activeIncident?.id] });
    },
  });

  const updateIncidentMut = useMutation({
    mutationFn: (payload: Record<string, unknown>) =>
      apiFetch<IncidentRecord>(`/incidents/${activeIncident!.id}`, {
        method: "PATCH",
        body: JSON.stringify(payload),
      }),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["incidents"] });
      qc.invalidateQueries({ queryKey: ["incident-timeline", activeIncident?.id] });
    },
  });

  const reportMut = useMutation({
    mutationFn: () =>
      apiFetch<{ id: string }>("/reports", {
        method: "POST",
        body: JSON.stringify({
          title: `Incident Audit Report — ${activeIncident!.title}`,
          report_type: "incident",
          incident_id: activeIncident!.id,
          format: "pdf",
        }),
      }),
    onSuccess: async (report) => {
      const token = getStoredToken();
      const res = await fetch(`${API_BASE}/reports/${report.id}/download`, {
        headers: token ? { Authorization: `Bearer ${token}` } : {},
      });
      if (res.ok) {
        const blob = await res.blob();
        const url = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = url;
        a.download = `incident-report-${report.id.slice(0, 8)}.pdf`;
        a.click();
        URL.revokeObjectURL(url);
      }
    },
  });

  const canEdit = ["admin", "incident_responder"].includes(user.role);

  return (
    <div className="grid grid-cols-1 gap-6 lg:grid-cols-3">
      {/* Left Sidebar: Incidents List + Create */}
      <div className="space-y-4">
        <div className="rounded-xl border border-slate-200 bg-white p-4 dark:border-soc-border dark:bg-soc-surface">
          <h2 className="text-sm font-bold text-slate-900 dark:text-white">
            Active Incidents ({incidents.length})
          </h2>
          <div className="mt-3 space-y-2">
            {incidents.map((inc) => (
              <button
                key={inc.id}
                type="button"
                onClick={() => setSelectedId(inc.id)}
                className={`w-full rounded-lg border p-3 text-left text-xs transition ${
                  activeIncident?.id === inc.id
                    ? "border-sky-500 bg-sky-500/10"
                    : "border-slate-200 hover:bg-slate-50 dark:border-soc-border dark:bg-soc-elevated"
                }`}
              >
                <div className="flex items-center justify-between gap-2">
                  <span
                    className={`rounded border px-1.5 py-0.5 text-[10px] font-bold uppercase ${severityStyle(
                      inc.severity
                    )}`}
                  >
                    {inc.severity}
                  </span>
                  <span className="font-mono text-[10px] uppercase text-slate-400">
                    {inc.status}
                  </span>
                </div>
                <p className="mt-1.5 font-semibold text-slate-900 dark:text-slate-100">
                  {inc.title}
                </p>
              </button>
            ))}
          </div>
        </div>

        <div className="rounded-xl border border-slate-200 bg-white p-4 dark:border-soc-border dark:bg-soc-surface">
          <h3 className="text-xs font-bold uppercase tracking-wider text-slate-500 dark:text-slate-400">
            Open New Incident
          </h3>
          <div className="mt-2 space-y-2">
            <input
              type="text"
              placeholder="Incident title..."
              value={newTitle}
              onChange={(e) => setNewTitle(e.target.value)}
              className="w-full rounded-md border border-slate-300 bg-transparent px-2.5 py-1.5 text-xs dark:border-soc-border dark:bg-soc-elevated"
            />
            <textarea
              rows={2}
              placeholder="Initial scope & impact..."
              value={newDesc}
              onChange={(e) => setNewDesc(e.target.value)}
              className="w-full rounded-md border border-slate-300 bg-transparent px-2.5 py-1.5 text-xs dark:border-soc-border dark:bg-soc-elevated"
            />
            <button
              type="button"
              disabled={!newTitle.trim() || !newDesc.trim() || createIncMut.isPending}
              onClick={() => createIncMut.mutate()}
              className="inline-flex w-full items-center justify-center gap-1.5 rounded-lg bg-sky-500 px-3 py-1.5 text-xs font-semibold text-slate-950 hover:bg-sky-400 disabled:opacity-50"
            >
              <Plus className="h-3.5 w-3.5" />
              Create Incident
            </button>
          </div>
        </div>
      </div>

      {/* Main Incident Workspace */}
      <div className="space-y-4 lg:col-span-2">
        {!activeIncident ? (
          <div className="rounded-xl border border-slate-200 bg-white p-8 text-center text-xs text-slate-400 dark:border-soc-border dark:bg-soc-surface">
            No active incidents selected.
          </div>
        ) : (
          <>
            <div className="rounded-xl border border-slate-200 bg-white p-5 dark:border-soc-border dark:bg-soc-surface">
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div>
                  <span
                    className={`rounded border px-2 py-0.5 text-[11px] font-bold uppercase ${severityStyle(
                      activeIncident.severity
                    )}`}
                  >
                    {activeIncident.severity} · {activeIncident.status}
                  </span>
                  <h2 className="mt-2 text-base font-bold text-slate-900 dark:text-white">
                    {activeIncident.title}
                  </h2>
                  <p className="mt-1 text-xs text-slate-600 dark:text-slate-300">
                    {activeIncident.description}
                  </p>
                </div>
                <button
                  type="button"
                  onClick={() => reportMut.mutate()}
                  disabled={reportMut.isPending}
                  className="inline-flex items-center gap-1.5 rounded-lg bg-sky-500 px-3 py-1.5 text-xs font-semibold text-slate-950 hover:bg-sky-400"
                >
                  <FileText className="h-3.5 w-3.5" />
                  {reportMut.isPending ? "Generating..." : "Audit Trail PDF Report"}
                </button>
              </div>

              {/* Cyber Kill Chain Progress */}
              <div className="mt-4">
                <p className="mb-1.5 text-[11px] font-semibold uppercase tracking-wider text-slate-500">
                  Cyber Kill Chain Stage: {activeIncident.kill_chain_stage}
                </p>
                <div className="grid grid-cols-7 gap-1">
                  {KILL_CHAIN_STAGES.map((stage) => {
                    const active = stage === activeIncident.kill_chain_stage;
                    return (
                      <button
                        key={stage}
                        type="button"
                        disabled={!canEdit}
                        onClick={() => updateIncidentMut.mutate({ kill_chain_stage: stage })}
                        className={`rounded px-1.5 py-1 text-center text-[10px] font-medium transition ${
                          active
                            ? "bg-red-500 text-white"
                            : "bg-slate-100 text-slate-600 dark:bg-soc-elevated dark:text-slate-400"
                        }`}
                      >
                        {stage}
                      </button>
                    );
                  })}
                </div>
              </div>

              {/* Diamond Model Context */}
              {activeIncident.diamond_model && (
                <div className="mt-4 grid grid-cols-2 gap-2 text-xs sm:grid-cols-4">
                  {Object.entries(activeIncident.diamond_model).map(([k, v]) => (
                    <div
                      key={k}
                      className="rounded-lg border border-slate-200 bg-slate-50 p-2.5 dark:border-soc-border dark:bg-soc-elevated"
                    >
                      <span className="text-[10px] font-bold uppercase text-sky-400">{k}</span>
                      <p className="mt-0.5 text-slate-700 dark:text-slate-200">{String(v)}</p>
                    </div>
                  ))}
                </div>
              )}
            </div>

            {/* Containment Checklist */}
            <div className="rounded-xl border border-slate-200 bg-white p-4 dark:border-soc-border dark:bg-soc-surface">
              <div className="mb-2 flex items-center justify-between">
                <h3 className="flex items-center gap-1.5 text-sm font-bold text-slate-900 dark:text-white">
                  <CheckSquare className="h-4 w-4 text-emerald-400" />
                  Containment Checklist
                </h3>
                {canEdit && (
                  <select
                    value={activeIncident.status}
                    onChange={(e) => updateIncidentMut.mutate({ status: e.target.value })}
                    className="rounded border border-slate-300 bg-transparent px-2 py-1 text-xs dark:border-soc-border dark:bg-soc-elevated"
                  >
                    <option value="open">Open</option>
                    <option value="investigating">Investigating</option>
                    <option value="contained">Contained</option>
                    <option value="eradicated">Eradicated</option>
                    <option value="closed">Closed</option>
                  </select>
                )}
              </div>
              <div className="space-y-1.5">
                {activeIncident.containment_checklist.map((item, idx) => (
                  <label
                    key={idx}
                    className="flex cursor-pointer items-center gap-2 rounded-md border border-slate-200 px-3 py-2 text-xs dark:border-soc-border dark:bg-soc-elevated"
                  >
                    <input
                      type="checkbox"
                      checked={item.done}
                      disabled={!canEdit}
                      onChange={() => {
                        const next = activeIncident.containment_checklist.map((c, i) =>
                          i === idx ? { ...c, done: !c.done } : c
                        );
                        updateIncidentMut.mutate({ containment_checklist: next });
                      }}
                    />
                    <span className={item.done ? "line-through text-slate-400" : ""}>
                      {item.step}
                    </span>
                  </label>
                ))}
              </div>
            </div>

            {/* Immutable Chronological Incident Timeline */}
            <div className="rounded-xl border border-slate-200 bg-white p-4 dark:border-soc-border dark:bg-soc-surface">
              <h3 className="mb-3 flex items-center gap-1.5 text-sm font-bold text-slate-900 dark:text-white">
                <Clock className="h-4 w-4 text-sky-400" />
                Chronological Append-Only Incident Timeline
              </h3>
              <div className="space-y-2.5 border-l-2 border-sky-500/40 pl-4">
                {timeline.map((entry) => (
                  <div
                    key={entry.id}
                    className="rounded-lg border border-slate-200 bg-slate-50 p-3 text-xs dark:border-soc-border dark:bg-soc-elevated"
                  >
                    <div className="flex items-center justify-between text-[11px] text-slate-500 dark:text-slate-400">
                      <span className="font-mono font-semibold uppercase text-sky-400">
                        {entry.event_type} · {entry.source}
                      </span>
                      <span>{new Date(entry.occurred_at).toLocaleString()}</span>
                    </div>
                    <p className="mt-1 text-slate-800 dark:text-slate-100">{entry.summary}</p>
                  </div>
                ))}
              </div>

              <div className="mt-4 flex gap-2">
                <input
                  type="text"
                  placeholder="Append chronological responder note..."
                  value={noteText}
                  onChange={(e) => setNoteText(e.target.value)}
                  className="flex-1 rounded-lg border border-slate-300 bg-transparent px-3 py-1.5 text-xs dark:border-soc-border dark:bg-soc-elevated"
                />
                <button
                  type="button"
                  disabled={!noteText.trim() || appendTimelineMut.isPending}
                  onClick={() => appendTimelineMut.mutate()}
                  className="inline-flex items-center gap-1 rounded-lg bg-emerald-500 px-3 py-1.5 text-xs font-semibold text-slate-950 hover:bg-emerald-400 disabled:opacity-50"
                >
                  <Shield className="h-3.5 w-3.5" />
                  Append
                </button>
              </div>
            </div>
          </>
        )}
      </div>
    </div>
  );
}

"use client";

import { useState } from "react";
import { LayoutGrid, Save } from "lucide-react";
import { apiFetch, type UserProfile } from "@/lib/api";

export const AVAILABLE_WIDGETS = [
  { id: "kpis", label: "Risk Posture KPIs" },
  { id: "heatmap", label: "Global Attack Heatmap" },
  { id: "trends", label: "Trend & Throughput Charts" },
  { id: "sources", label: "Top Threat Sources & Types" },
];

export function WidgetBuilder({
  user,
  activeWidgets,
  onChange,
}: {
  user: UserProfile;
  activeWidgets: string[];
  onChange: (widgets: string[]) => void;
}) {
  const [open, setOpen] = useState(false);
  const [saving, setSaving] = useState(false);
  const [savedNotice, setSavedNotice] = useState(false);

  const toggleWidget = (id: string) => {
    const next = activeWidgets.includes(id)
      ? activeWidgets.filter((w) => w !== id)
      : [...activeWidgets, id];
    onChange(next.length > 0 ? next : [id]);
  };

  const persistLayout = async () => {
    setSaving(true);
    try {
      const updated = await apiFetch<UserProfile>("/auth/layout", {
        method: "PUT",
        body: JSON.stringify({ dashboard_layout: { widgets: activeWidgets } }),
      });
      if (typeof window !== "undefined") {
        localStorage.setItem("threatlens_user", JSON.stringify(updated));
      }
      setSavedNotice(true);
      setTimeout(() => setSavedNotice(false), 2500);
    } finally {
      setSaving(false);
    }
  };

  return (
    <div className="relative">
      <button
        type="button"
        onClick={() => setOpen((v) => !v)}
        className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 px-3 py-1.5 text-xs font-medium hover:bg-slate-100 dark:border-soc-border dark:hover:bg-soc-elevated"
      >
        <LayoutGrid className="h-3.5 w-3.5 text-sky-400" />
        Customize Widgets
      </button>

      {open && (
        <div className="absolute right-0 z-30 mt-2 w-72 rounded-xl border border-slate-200 bg-white p-4 shadow-xl dark:border-soc-border dark:bg-soc-surface">
          <p className="text-xs font-semibold text-slate-900 dark:text-white">
            Custom Widget Library ({user.full_name})
          </p>
          <div className="mt-3 space-y-2">
            {AVAILABLE_WIDGETS.map((w) => (
              <label key={w.id} className="flex cursor-pointer items-center gap-2 text-xs">
                <input
                  type="checkbox"
                  checked={activeWidgets.includes(w.id)}
                  onChange={() => toggleWidget(w.id)}
                  className="rounded border-slate-400 text-sky-500"
                />
                <span>{w.label}</span>
              </label>
            ))}
          </div>
          <button
            type="button"
            onClick={persistLayout}
            disabled={saving}
            className="mt-4 inline-flex w-full items-center justify-center gap-1.5 rounded-lg bg-sky-500 px-3 py-1.5 text-xs font-semibold text-slate-950 hover:bg-sky-400"
          >
            <Save className="h-3.5 w-3.5" />
            {saving ? "Saving..." : savedNotice ? "Layout Saved!" : "Save Layout for User"}
          </button>
        </div>
      )}
    </div>
  );
}

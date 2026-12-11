"use client";

import { severityStyle, tlpStyle } from "@/lib/severity";

export function SeverityBadge({
  score,
  label,
}: {
  score: number;
  label?: string;
}) {
  const sev = label || (score >= 80 ? "critical" : score >= 60 ? "high" : score >= 35 ? "medium" : "low");
  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded border px-2 py-0.5 text-xs font-semibold uppercase tracking-wide ${severityStyle(
        sev
      )}`}
    >
      <span className="h-1.5 w-1.5 rounded-full bg-current" aria-hidden="true" />
      {sev} · {score}
    </span>
  );
}

export function TlpBadge({ tlp }: { tlp: string }) {
  return (
    <span
      className={`inline-flex items-center rounded border px-2 py-0.5 font-mono text-[11px] font-semibold uppercase ${tlpStyle(
        tlp
      )}`}
    >
      TLP:{tlp}
    </span>
  );
}

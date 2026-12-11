export type SeverityLevel = "critical" | "high" | "medium" | "low";
export type TlpMarking = "clear" | "green" | "amber" | "red";

export function severityFromScore(score: number): SeverityLevel {
  if (score >= 80) return "critical";
  if (score >= 60) return "high";
  if (score >= 35) return "medium";
  return "low";
}

export function severityStyle(level: string): string {
  switch (level.toLowerCase()) {
    case "critical":
      return "bg-red-500/15 text-red-400 border-red-500/40 dark:text-red-300";
    case "high":
      return "bg-orange-500/15 text-orange-500 border-orange-500/40 dark:text-orange-300";
    case "medium":
      return "bg-amber-500/15 text-amber-600 border-amber-500/40 dark:text-amber-300";
    default:
      return "bg-emerald-500/15 text-emerald-600 border-emerald-500/40 dark:text-emerald-300";
  }
}

export function tlpStyle(tlp: string): string {
  switch (tlp.toLowerCase()) {
    case "red":
      return "bg-red-600/20 text-red-400 border-red-500/50";
    case "amber":
      return "bg-amber-500/20 text-amber-400 border-amber-500/50";
    case "green":
      return "bg-emerald-500/20 text-emerald-400 border-emerald-500/50";
    default:
      return "bg-slate-500/20 text-slate-300 border-slate-500/40";
  }
}

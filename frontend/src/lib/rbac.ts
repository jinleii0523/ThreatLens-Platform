export type RoleName =
  | "admin"
  | "security_engineer"
  | "incident_responder"
  | "threat_hunter"
  | "soc_analyst"
  | "executive";

export type DashboardTab =
  | "executive"
  | "analyst"
  | "incident"
  | "hunting"
  | "feeds"
  | "governance";

export const ROLE_DEFAULT_TAB: Record<RoleName, DashboardTab> = {
  executive: "executive",
  soc_analyst: "analyst",
  incident_responder: "incident",
  threat_hunter: "hunting",
  security_engineer: "feeds",
  admin: "analyst",
};

export function roleLabel(role: string): string {
  const labels: Record<string, string> = {
    admin: "Administrator",
    security_engineer: "Security Engineer",
    incident_responder: "Incident Responder",
    threat_hunter: "Threat Hunter",
    soc_analyst: "SOC Analyst",
    executive: "Executive (CISO)",
  };
  return labels[role] || role;
}

export function canAccessTab(role: string, tab: DashboardTab): boolean {
  if (tab === "feeds") {
    return role === "admin" || role === "security_engineer";
  }
  if (tab === "governance") {
    return role === "admin" || role === "security_engineer" || role === "incident_responder";
  }
  return true;
}

export function canEnrichOrEdit(role: string): boolean {
  return role !== "executive";
}

export function canManageIncidents(role: string): boolean {
  return ["admin", "incident_responder", "soc_analyst", "threat_hunter"].includes(role);
}

export function canExportStix(role: string): boolean {
  return role !== "executive";
}

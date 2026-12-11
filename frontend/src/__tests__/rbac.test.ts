import { describe, expect, it } from "vitest";
import {
  canAccessTab,
  canEnrichOrEdit,
  canExportStix,
  canManageIncidents,
  ROLE_DEFAULT_TAB,
} from "@/lib/rbac";

describe("RBAC UI visibility helpers", () => {
  it("routes each persona to its designated default dashboard", () => {
    expect(ROLE_DEFAULT_TAB.executive).toBe("executive");
    expect(ROLE_DEFAULT_TAB.soc_analyst).toBe("analyst");
    expect(ROLE_DEFAULT_TAB.incident_responder).toBe("incident");
    expect(ROLE_DEFAULT_TAB.threat_hunter).toBe("hunting");
    expect(ROLE_DEFAULT_TAB.security_engineer).toBe("feeds");
  });

  it("restricts feeds and governance tabs appropriately", () => {
    expect(canAccessTab("executive", "feeds")).toBe(false);
    expect(canAccessTab("soc_analyst", "governance")).toBe(false);
    expect(canAccessTab("security_engineer", "feeds")).toBe(true);
    expect(canAccessTab("incident_responder", "governance")).toBe(true);
    expect(canAccessTab("admin", "governance")).toBe(true);
  });

  it("enforces read-only posture for executive persona", () => {
    expect(canEnrichOrEdit("executive")).toBe(false);
    expect(canExportStix("executive")).toBe(false);
    expect(canManageIncidents("executive")).toBe(false);
    expect(canEnrichOrEdit("soc_analyst")).toBe(true);
  });
});

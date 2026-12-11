"use client";

import { useEffect, useState } from "react";
import { useRouter } from "next/navigation";
import {
  clearAuthSession,
  getStoredToken,
  getStoredUser,
  type UserProfile,
} from "@/lib/api";
import { ROLE_DEFAULT_TAB, type DashboardTab, type RoleName } from "@/lib/rbac";
import { useThreatLensStream } from "@/lib/ws";
import { AppShell } from "@/components/shell/AppShell";
import { ExecutiveDashboard } from "@/components/dashboards/ExecutiveDashboard";
import { AnalystDashboard } from "@/components/dashboards/AnalystDashboard";
import { IncidentDashboard } from "@/components/dashboards/IncidentDashboard";
import { HuntingDashboard } from "@/components/dashboards/HuntingDashboard";
import { FeedsPanel } from "@/components/dashboards/FeedsPanel";
import { GovernancePanel } from "@/components/dashboards/GovernancePanel";
import { IndicatorDrawer } from "@/components/shared/IndicatorDrawer";

export default function ThreatLensHomePage() {
  const router = useRouter();
  const [user, setUser] = useState<UserProfile | null>(null);
  const [activeTab, setActiveTab] = useState<DashboardTab>("analyst");
  const [selectedIndicatorId, setSelectedIndicatorId] = useState<string | null>(null);
  const [searchSeed, setSearchSeed] = useState("");

  useEffect(() => {
    const token = getStoredToken();
    const storedUser = getStoredUser();
    if (!token || !storedUser) {
      router.replace("/login");
      return;
    }
    setUser(storedUser);
    setActiveTab(ROLE_DEFAULT_TAB[storedUser.role as RoleName] || "analyst");
  }, [router]);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") setSelectedIndicatorId(null);
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, []);

  const stream = useThreatLensStream(Boolean(user));

  if (!user) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-soc-bg text-sm text-slate-400">
        Initializing ThreatLens SOC Workspace...
      </div>
    );
  }

  return (
    <AppShell
      user={user}
      activeTab={activeTab}
      onSelectTab={setActiveTab}
      onGlobalSearch={(q) => {
        setSearchSeed(q);
        setActiveTab("hunting");
      }}
      wsConnected={stream.connected}
      notifications={stream.notifications}
      unreadCount={stream.unreadCount}
      onMarkAllRead={stream.markAllRead}
      onLogout={() => {
        clearAuthSession();
        router.replace("/login");
      }}
    >
      {activeTab === "executive" && <ExecutiveDashboard user={user} />}
      {activeTab === "analyst" && (
        <AnalystDashboard
          user={user}
          onSelectIndicator={setSelectedIndicatorId}
          onNavigateIncident={() => setActiveTab("incident")}
        />
      )}
      {activeTab === "incident" && <IncidentDashboard user={user} />}
      {activeTab === "hunting" && (
        <HuntingDashboard
          user={user}
          initialQuery={searchSeed}
          onSelectIndicator={setSelectedIndicatorId}
        />
      )}
      {activeTab === "feeds" && <FeedsPanel />}
      {activeTab === "governance" && <GovernancePanel user={user} />}

      <IndicatorDrawer
        indicatorId={selectedIndicatorId}
        userRole={user.role}
        onClose={() => setSelectedIndicatorId(null)}
      />
    </AppShell>
  );
}

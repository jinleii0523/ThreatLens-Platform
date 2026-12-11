"use client";

import { useEffect, useRef, useState } from "react";
import {
  Activity,
  Bell,
  Crosshair,
  LayoutDashboard,
  LogOut,
  Moon,
  Radio,
  ScrollText,
  Search,
  Shield,
  ShieldAlert,
  Sun,
} from "lucide-react";
import type { UserProfile } from "@/lib/api";
import { canAccessTab, roleLabel, type DashboardTab } from "@/lib/rbac";
import type { RealtimeNotification } from "@/lib/ws";

const TABS: { id: DashboardTab; label: string; icon: React.ComponentType<{ className?: string }> }[] = [
  { id: "executive", label: "Executive", icon: LayoutDashboard },
  { id: "analyst", label: "SOC Analyst", icon: ShieldAlert },
  { id: "incident", label: "Incident Response", icon: Activity },
  { id: "hunting", label: "Threat Hunting", icon: Crosshair },
  { id: "feeds", label: "Feeds & Telemetry", icon: Radio },
  { id: "governance", label: "Governance & Audit", icon: ScrollText },
];

export function AppShell({
  user,
  activeTab,
  onSelectTab,
  onGlobalSearch,
  wsConnected,
  notifications,
  unreadCount,
  onMarkAllRead,
  onLogout,
  children,
}: {
  user: UserProfile;
  activeTab: DashboardTab;
  onSelectTab: (tab: DashboardTab) => void;
  onGlobalSearch: (query: string) => void;
  wsConnected: boolean;
  notifications: RealtimeNotification[];
  unreadCount: number;
  onMarkAllRead: () => void;
  onLogout: () => void;
  children: React.ReactNode;
}) {
  const [darkMode, setDarkMode] = useState(true);
  const [searchValue, setSearchValue] = useState("");
  const [trayOpen, setTrayOpen] = useState(false);
  const searchInputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    const html = document.documentElement;
    if (darkMode) html.classList.add("dark");
    else html.classList.remove("dark");
  }, [darkMode]);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "/" && document.activeElement?.tagName !== "INPUT" && document.activeElement?.tagName !== "TEXTAREA") {
        e.preventDefault();
        searchInputRef.current?.focus();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, []);

  const visibleTabs = TABS.filter((t) => canAccessTab(user.role, t.id));
  const latestToast = notifications[0] && !notifications[0].read ? notifications[0] : null;

  return (
    <div className="min-h-screen bg-slate-100 text-slate-900 dark:bg-soc-bg dark:text-slate-100">
      {/* Top Navigation & Global Search Bar */}
      <header className="sticky top-0 z-40 border-b border-slate-200 bg-white/95 backdrop-blur dark:border-soc-border dark:bg-soc-surface/95">
        <div className="mx-auto flex max-w-[1600px] flex-wrap items-center justify-between gap-3 px-4 py-2.5">
          <div className="flex items-center gap-3">
            <div className="flex h-8 w-8 items-center justify-center rounded-lg bg-sky-500/20 text-sky-400">
              <Shield className="h-5 w-5" />
            </div>
            <div>
              <span className="text-sm font-bold tracking-tight text-slate-900 dark:text-white">
                ThreatLens
              </span>
              <span className="ml-2 hidden rounded bg-slate-200 px-1.5 py-0.5 font-mono text-[10px] uppercase text-slate-700 dark:bg-soc-elevated dark:text-sky-300 sm:inline">
                SOC CTI v1.0
              </span>
            </div>
          </div>

          {/* Global Search Bar present on every dashboard */}
          <form
            onSubmit={(e) => {
              e.preventDefault();
              onGlobalSearch(searchValue);
            }}
            className="relative w-full max-w-md flex-1"
          >
            <Search className="absolute left-3 top-2.5 h-3.5 w-3.5 text-slate-400" />
            <input
              ref={searchInputRef}
              type="search"
              value={searchValue}
              onChange={(e) => setSearchValue(e.target.value)}
              placeholder="Global IOC & ATT&CK search (press '/' to focus)..."
              aria-label="Global threat intelligence search"
              className="w-full rounded-lg border border-slate-300 bg-slate-50 py-1.5 pl-9 pr-3 text-xs focus:border-sky-400 focus:outline-none dark:border-soc-border dark:bg-soc-elevated"
            />
          </form>

          <div className="flex items-center gap-2">
            {/* WebSocket Status Indicator */}
            <span
              className={`hidden items-center gap-1.5 rounded-full border px-2.5 py-1 text-[11px] font-medium sm:inline-flex ${
                wsConnected
                  ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-400"
                  : "border-slate-300 text-slate-500 dark:border-soc-border dark:text-slate-400"
              }`}
              title="Real-time WebSocket stream status"
            >
              <span
                className={`h-1.5 w-1.5 rounded-full ${
                  wsConnected ? "bg-emerald-400 animate-pulse" : "bg-slate-400"
                }`}
              />
              {wsConnected ? "Live Stream" : "Stream Standby"}
            </span>

            {/* Notification Tray */}
            <div className="relative">
              <button
                type="button"
                onClick={() => {
                  setTrayOpen((v) => !v);
                  if (!trayOpen) onMarkAllRead();
                }}
                aria-label="Real-time notifications"
                className="relative rounded-lg border border-slate-300 p-2 hover:bg-slate-100 dark:border-soc-border dark:hover:bg-soc-elevated"
              >
                <Bell className="h-4 w-4" />
                {unreadCount > 0 && (
                  <span className="absolute -right-1 -top-1 flex h-4 w-4 items-center justify-center rounded-full bg-red-500 text-[10px] font-bold text-white">
                    {unreadCount}
                  </span>
                )}
              </button>

              {trayOpen && (
                <div className="absolute right-0 z-50 mt-2 w-80 rounded-xl border border-slate-200 bg-white p-3 shadow-2xl dark:border-soc-border dark:bg-soc-surface">
                  <div className="mb-2 flex items-center justify-between text-xs font-semibold">
                    <span>Real-time Alert Stream</span>
                    <span className="text-[11px] text-slate-400">{notifications.length} events</span>
                  </div>
                  <div className="max-h-64 space-y-2 overflow-y-auto">
                    {notifications.length === 0 ? (
                      <p className="py-4 text-center text-xs text-slate-400">
                        No live notifications yet.
                      </p>
                    ) : (
                      notifications.map((n) => (
                        <div
                          key={n.id}
                          className="rounded-lg border border-slate-200 bg-slate-50 p-2 text-xs dark:border-soc-border dark:bg-soc-elevated"
                        >
                          <div className="flex justify-between text-[10px] text-sky-400">
                            <span>{n.channel}</span>
                            <span>{new Date(n.timestamp).toLocaleTimeString()}</span>
                          </div>
                          <p className="mt-0.5 font-medium">{n.title}</p>
                        </div>
                      ))
                    )}
                  </div>
                </div>
              )}
            </div>

            {/* Dark / High-Contrast Light Toggle */}
            <button
              type="button"
              onClick={() => setDarkMode((d) => !d)}
              aria-label="Toggle dark or light theme"
              className="rounded-lg border border-slate-300 p-2 hover:bg-slate-100 dark:border-soc-border dark:hover:bg-soc-elevated"
            >
              {darkMode ? <Sun className="h-4 w-4 text-amber-300" /> : <Moon className="h-4 w-4" />}
            </button>

            {/* User Badge & Logout */}
            <div className="hidden border-l border-slate-200 pl-3 text-right text-xs dark:border-soc-border md:block">
              <p className="font-semibold text-slate-900 dark:text-white">{user.full_name}</p>
              <p className="text-[11px] text-sky-400">{roleLabel(user.role)}</p>
            </div>
            <button
              type="button"
              onClick={onLogout}
              aria-label="Sign out"
              className="inline-flex items-center gap-1 rounded-lg border border-slate-300 px-2.5 py-1.5 text-xs hover:bg-slate-100 dark:border-soc-border dark:hover:bg-soc-elevated"
            >
              <LogOut className="h-3.5 w-3.5" />
              <span className="hidden sm:inline">Sign Out</span>
            </button>
          </div>
        </div>

        {/* Role-Filtered Dashboard Tabs */}
        <nav
          aria-label="Dashboard views"
          className="mx-auto flex max-w-[1600px] gap-1 overflow-x-auto border-t border-slate-200 px-4 py-1.5 dark:border-soc-border"
        >
          {visibleTabs.map((tab) => {
            const Icon = tab.icon;
            const active = activeTab === tab.id;
            return (
              <button
                key={tab.id}
                type="button"
                onClick={() => onSelectTab(tab.id)}
                className={`inline-flex items-center gap-1.5 whitespace-nowrap rounded-lg px-3 py-1.5 text-xs font-medium transition ${
                  active
                    ? "bg-sky-500/15 text-sky-500 dark:text-sky-300"
                    : "text-slate-600 hover:bg-slate-100 dark:text-slate-400 dark:hover:bg-soc-elevated"
                }`}
              >
                <Icon className="h-3.5 w-3.5" />
                {tab.label}
              </button>
            );
          })}
        </nav>
      </header>

      {/* Real-time Toast */}
      {latestToast && (
        <div className="fixed bottom-4 right-4 z-50 max-w-sm rounded-xl border border-red-500/40 bg-soc-surface p-3 text-xs shadow-2xl">
          <div className="flex items-center justify-between gap-2 text-red-400">
            <span className="font-bold uppercase">{latestToast.channel}</span>
            <button type="button" onClick={onMarkAllRead} className="text-slate-400 hover:text-white">
              Dismiss
            </button>
          </div>
          <p className="mt-1 font-medium text-white">{latestToast.title}</p>
        </div>
      )}

      <main className="mx-auto max-w-[1600px] px-4 py-6">{children}</main>
    </div>
  );
}

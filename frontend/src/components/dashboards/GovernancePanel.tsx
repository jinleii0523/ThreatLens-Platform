"use client";

import { useQuery } from "@tanstack/react-query";
import { ScrollText, Users } from "lucide-react";
import { apiFetch, type UserProfile } from "@/lib/api";
import { roleLabel } from "@/lib/rbac";

interface AuditEntry {
  id: string;
  actor_email: string;
  actor_role: string;
  action: string;
  resource_type: string;
  status: string;
  correlation_id: string;
  created_at: string;
}

export function GovernancePanel({ user }: { user: UserProfile }) {
  const { data: logs = [] } = useQuery({
    queryKey: ["audit-logs"],
    queryFn: () => apiFetch<AuditEntry[]>("/audit-logs?limit=50"),
  });

  const { data: users = [] } = useQuery({
    queryKey: ["users"],
    queryFn: () => apiFetch<UserProfile[]>("/users"),
    enabled: user.role === "admin",
  });

  return (
    <div className="space-y-6">
      {user.role === "admin" && (
        <section className="rounded-xl border border-slate-200 bg-white p-4 dark:border-soc-border dark:bg-soc-surface">
          <div className="mb-3 flex items-center gap-2">
            <Users className="h-4 w-4 text-sky-400" />
            <h2 className="text-sm font-bold text-slate-900 dark:text-white">
              RBAC User &amp; Role Directory
            </h2>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-200 text-[11px] uppercase text-slate-500 dark:border-soc-border dark:text-slate-400">
                <tr>
                  <th className="py-2 pr-3">Name</th>
                  <th className="py-2 pr-3">Email</th>
                  <th className="py-2 pr-3">Role</th>
                  <th className="py-2 pr-3">MFA</th>
                  <th className="py-2">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-soc-border">
                {users.map((u) => (
                  <tr key={u.id}>
                    <td className="py-2 pr-3 font-semibold">{u.full_name}</td>
                    <td className="py-2 pr-3 font-mono">{u.email}</td>
                    <td className="py-2 pr-3">{roleLabel(u.role)}</td>
                    <td className="py-2 pr-3">{u.mfa_enabled ? "Enabled" : "Optional"}</td>
                    <td className="py-2 uppercase text-emerald-400">{u.status}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}

      <section className="rounded-xl border border-slate-200 bg-white p-4 dark:border-soc-border dark:bg-soc-surface">
        <div className="mb-3 flex items-center gap-2">
          <ScrollText className="h-4 w-4 text-amber-400" />
          <h2 className="text-sm font-bold text-slate-900 dark:text-white">
            Immutable Append-Only Audit Log (100% State-Changing Coverage)
          </h2>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-200 text-[11px] uppercase text-slate-500 dark:border-soc-border dark:text-slate-400">
              <tr>
                <th className="py-2 pr-3">Timestamp (UTC)</th>
                <th className="py-2 pr-3">Actor</th>
                <th className="py-2 pr-3">Action</th>
                <th className="py-2 pr-3">Resource</th>
                <th className="py-2 pr-3">Status</th>
                <th className="py-2">Correlation ID</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 dark:divide-soc-border">
              {logs.map((entry) => (
                <tr key={entry.id}>
                  <td className="py-2 pr-3 font-mono text-[11px] text-slate-400">
                    {new Date(entry.created_at).toLocaleString()}
                  </td>
                  <td className="py-2 pr-3">
                    {entry.actor_email}{" "}
                    <span className="text-[10px] text-slate-400">({entry.actor_role})</span>
                  </td>
                  <td className="py-2 pr-3 font-mono text-sky-400">{entry.action}</td>
                  <td className="py-2 pr-3">{entry.resource_type}</td>
                  <td className="py-2 pr-3 uppercase text-emerald-400">{entry.status}</td>
                  <td className="py-2 font-mono text-[10px] text-slate-500">
                    {entry.correlation_id.slice(0, 12)}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}

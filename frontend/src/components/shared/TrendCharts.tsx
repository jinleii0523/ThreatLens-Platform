"use client";

import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import type { OverviewData } from "@/lib/api";

export function TrendCharts({ data }: { data: OverviewData }) {
  return (
    <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
      {/* Volume & Risk Over Time */}
      <div className="rounded-xl border border-slate-200 bg-white p-4 dark:border-soc-border dark:bg-soc-surface">
        <h3 className="mb-3 text-sm font-semibold text-slate-900 dark:text-slate-100">
          Intelligence Volume &amp; Alert Throughput (14-Day Trend)
        </h3>
        <div className="h-60 w-full">
          <ResponsiveContainer width="100%" height="100%">
            <AreaChart data={data.trend_series}>
              <CartesianGrid strokeDasharray="3 3" stroke="#1f2b45" />
              <XAxis dataKey="date" stroke="#94a3b8" fontSize={11} />
              <YAxis stroke="#94a3b8" fontSize={11} />
              <Tooltip
                contentStyle={{
                  backgroundColor: "#0d1424",
                  borderColor: "#1f2b45",
                  color: "#f1f5f9",
                  fontSize: "12px",
                }}
              />
              <Area
                type="monotone"
                dataKey="ingested"
                name="Active IOCs"
                stroke="#38bdf8"
                fill="#38bdf8"
                fillOpacity={0.2}
              />
              <Area
                type="monotone"
                dataKey="alerts_opened"
                name="Alerts Opened"
                stroke="#f97316"
                fill="#f97316"
                fillOpacity={0.18}
              />
              <Area
                type="monotone"
                dataKey="alerts_resolved"
                name="Alerts Resolved"
                stroke="#22c55e"
                fill="#22c55e"
                fillOpacity={0.15}
              />
            </AreaChart>
          </ResponsiveContainer>
        </div>
      </div>

      {/* Severity Distribution + Top Sources */}
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
        <div className="rounded-xl border border-slate-200 bg-white p-4 dark:border-soc-border dark:bg-soc-surface">
          <h3 className="mb-2 text-sm font-semibold text-slate-900 dark:text-slate-100">
            Severity Distribution
          </h3>
          <div className="h-52 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <PieChart>
                <Pie
                  data={data.severity_distribution}
                  dataKey="value"
                  nameKey="name"
                  innerRadius={42}
                  outerRadius={70}
                  paddingAngle={3}
                >
                  {data.severity_distribution.map((entry) => (
                    <Cell key={entry.name} fill={entry.color} />
                  ))}
                </Pie>
                <Tooltip
                  contentStyle={{
                    backgroundColor: "#0d1424",
                    borderColor: "#1f2b45",
                    color: "#f1f5f9",
                    fontSize: "12px",
                  }}
                />
              </PieChart>
            </ResponsiveContainer>
          </div>
          <div className="mt-1 flex flex-wrap justify-center gap-3 text-xs">
            {data.severity_distribution.map((s) => (
              <span key={s.name} className="flex items-center gap-1 text-slate-600 dark:text-slate-300">
                <span className="h-2 w-2 rounded-full" style={{ backgroundColor: s.color }} />
                {s.name}: {s.value}
              </span>
            ))}
          </div>
        </div>

        <div className="rounded-xl border border-slate-200 bg-white p-4 dark:border-soc-border dark:bg-soc-surface">
          <h3 className="mb-2 text-sm font-semibold text-slate-900 dark:text-slate-100">
            Top Threat Categories
          </h3>
          <div className="h-56 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={data.category_breakdown} layout="vertical">
                <CartesianGrid strokeDasharray="3 3" stroke="#1f2b45" />
                <XAxis type="number" stroke="#94a3b8" fontSize={11} />
                <YAxis dataKey="category" type="category" width={78} stroke="#94a3b8" fontSize={11} />
                <Tooltip
                  contentStyle={{
                    backgroundColor: "#0d1424",
                    borderColor: "#1f2b45",
                    color: "#f1f5f9",
                    fontSize: "12px",
                  }}
                />
                <Bar dataKey="count" fill="#38bdf8" radius={[0, 4, 4, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>
    </div>
  );
}

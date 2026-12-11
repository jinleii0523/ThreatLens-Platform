"use client";

import { useState } from "react";
import { Globe } from "lucide-react";

export interface GeoPoint {
  country_code: string;
  country_name: string;
  lat: number;
  lon: number;
  count: number;
  avg_severity: number;
}

function projectLonLat(lon: number, lat: number): { x: number; y: number } {
  const x = ((lon + 180) / 360) * 800;
  const y = ((90 - lat) / 180) * 380;
  return { x, y };
}

export function GlobalHeatmap({ data }: { data: GeoPoint[] }) {
  const [selected, setSelected] = useState<GeoPoint | null>(data[0] || null);
  const maxCount = Math.max(1, ...data.map((d) => d.count));

  return (
    <div className="rounded-xl border border-slate-200 bg-white p-4 dark:border-soc-border dark:bg-soc-surface">
      <div className="mb-3 flex items-center justify-between">
        <div className="flex items-center gap-2">
          <Globe className="h-4 w-4 text-sky-400" />
          <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            Global Threat Origin &amp; Target Heatmap
          </h3>
        </div>
        <span className="text-xs text-slate-500 dark:text-slate-400">
          Click hotspot to drill down
        </span>
      </div>

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
        <div className="relative overflow-hidden rounded-lg border border-slate-200 bg-slate-950 p-2 lg:col-span-2">
          <svg
            viewBox="0 0 800 380"
            className="h-60 w-full select-none"
            role="img"
            aria-label="Global cyber threat geographic heatmap"
          >
            {/* Subtle SOC latitude/longitude grid */}
            {[95, 190, 285].map((y) => (
              <line key={y} x1={0} y1={y} x2={800} y2={y} stroke="#1e293b" strokeDasharray="3 4" />
            ))}
            {[160, 320, 480, 640].map((x) => (
              <line key={x} x1={x} y1={0} x2={x} y2={380} stroke="#1e293b" strokeDasharray="3 4" />
            ))}

            {/* Stylized continental landmasses for clear visual context */}
            <g fill="#162238" stroke="#263859" strokeWidth={1}>
              {/* North America */}
              <path d="M85,65 L235,60 L255,115 L205,165 L165,180 L125,145 L80,105 Z" />
              {/* South America */}
              <path d="M210,205 L270,225 L280,295 L238,348 L212,300 Z" />
              {/* Europe */}
              <path d="M365,65 L455,60 L465,118 L410,132 L370,115 Z" />
              {/* Africa */}
              <path d="M375,145 L465,145 L495,215 L445,305 L395,260 L370,195 Z" />
              {/* Asia */}
              <path d="M465,55 L690,65 L715,155 L635,195 L545,185 L475,135 Z" />
              {/* Australia */}
              <path d="M625,245 L715,245 L725,305 L645,310 Z" />
            </g>

            {/* Hotspot density circles */}
            {data.map((pt) => {
              const { x, y } = projectLonLat(pt.lon, pt.lat);
              const radius = 8 + (pt.count / maxCount) * 18;
              const isHigh = pt.avg_severity >= 75;
              const fill = isHigh ? "#ef4444" : pt.avg_severity >= 55 ? "#f97316" : "#38bdf8";
              const isSelected = selected?.country_code === pt.country_code;
              return (
                <g
                  key={pt.country_code}
                  className="cursor-pointer"
                  onClick={() => setSelected(pt)}
                >
                  <circle cx={x} cy={y} r={radius * 1.45} fill={fill} fillOpacity={0.18} />
                  <circle
                    cx={x}
                    cy={y}
                    r={radius}
                    fill={fill}
                    fillOpacity={0.55}
                    stroke={isSelected ? "#ffffff" : fill}
                    strokeWidth={isSelected ? 2.5 : 1}
                  />
                  <text
                    x={x}
                    y={y + 4}
                    textAnchor="middle"
                    fill="#f8fafc"
                    fontSize="10"
                    fontWeight="bold"
                  >
                    {pt.country_code}
                  </text>
                </g>
              );
            })}
          </svg>
        </div>

        <div className="flex flex-col justify-between rounded-lg border border-slate-200 bg-slate-50 p-3 dark:border-soc-border dark:bg-soc-elevated">
          <div>
            <p className="text-xs font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400">
              Region Drill-Down
            </p>
            {selected ? (
              <div className="mt-2 rounded-md border border-slate-200 bg-white p-2.5 dark:border-soc-border dark:bg-soc-surface">
                <div className="flex items-center justify-between">
                  <span className="text-sm font-bold text-slate-900 dark:text-white">
                    {selected.country_name} ({selected.country_code})
                  </span>
                  <span className="rounded bg-red-500/20 px-2 py-0.5 text-xs font-semibold text-red-400">
                    Avg Sev {selected.avg_severity}
                  </span>
                </div>
                <p className="mt-1 text-xs text-slate-600 dark:text-slate-300">
                  {selected.count} active malicious infrastructure indicator(s) attributed to this region.
                </p>
              </div>
            ) : (
              <p className="mt-2 text-xs text-slate-400">No geographic indicators available.</p>
            )}
          </div>

          <div className="mt-3 max-h-36 space-y-1.5 overflow-y-auto pr-1">
            {data.map((row) => (
              <button
                key={row.country_code}
                type="button"
                onClick={() => setSelected(row)}
                className={`flex w-full items-center justify-between rounded px-2.5 py-1.5 text-xs transition ${
                  selected?.country_code === row.country_code
                    ? "bg-sky-500/20 text-sky-300"
                    : "hover:bg-slate-200/70 dark:hover:bg-soc-surface"
                }`}
              >
                <span className="font-medium">
                  {row.country_name} ({row.country_code})
                </span>
                <span className="font-mono text-slate-500 dark:text-slate-300">
                  {row.count} IOCs · {row.avg_severity}
                </span>
              </button>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
}

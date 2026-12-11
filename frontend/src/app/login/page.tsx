"use client";

import { useState } from "react";
import { useRouter } from "next/navigation";
import { Lock, Shield } from "lucide-react";
import { API_BASE, saveAuthSession, type TokenBundle } from "@/lib/api";

const DEMO_PERSONAS = [
  { label: "Priya Nair (SOC Analyst)", email: "priya.nair@threatlens.sec", pass: "ThreatLensAnalyst!2026" },
  { label: "Daniel Okafor (IR Lead)", email: "daniel.okafor@threatlens.sec", pass: "ThreatLensIR!2026" },
  { label: "Mei Lin Tan (Threat Hunter)", email: "mei.tan@threatlens.sec", pass: "ThreatLensHunt!2026" },
  { label: "Rachel Adeyemi (CISO)", email: "rachel.adeyemi@threatlens.sec", pass: "ThreatLensCISO!2026" },
  { label: "Alex Rivera (Sec Engineer)", email: "alex.rivera@threatlens.sec", pass: "ThreatLensEng!2026" },
  { label: "Jordan Vance (Admin)", email: "admin@threatlens.sec", pass: "ThreatLensAdmin!2026" },
];

export default function LoginPage() {
  const router = useRouter();
  const [email, setEmail] = useState("priya.nair@threatlens.sec");
  const [password, setPassword] = useState("ThreatLensAnalyst!2026");
  const [totpCode, setTotpCode] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setLoading(true);
    try {
      const res = await fetch(`${API_BASE}/auth/login`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          email,
          password,
          totp_code: totpCode.trim() || undefined,
        }),
      });
      if (!res.ok) {
        const err = await res.json().catch(() => ({}));
        throw new Error(err.message || err.detail || "Authentication failed");
      }
      const bundle = (await res.json()) as TokenBundle;
      saveAuthSession(bundle);
      router.push("/");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unable to reach ThreatLens API");
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="flex min-h-screen items-center justify-center bg-soc-bg px-4 py-10 text-slate-100">
      <div className="w-full max-w-lg rounded-2xl border border-soc-border bg-soc-surface p-8 shadow-2xl">
        <div className="flex items-center gap-3">
          <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-sky-500/20 text-sky-400">
            <Shield className="h-6 w-6" />
          </div>
          <div>
            <h1 className="text-xl font-bold text-white">ThreatLens CTI Platform</h1>
            <p className="text-xs text-slate-400">
              Sentinova Security Systems · Enterprise SOC Intelligence
            </p>
          </div>
        </div>

        <form onSubmit={handleSubmit} className="mt-6 space-y-4">
          <div>
            <label className="mb-1 block text-xs font-medium text-slate-300">Work Email</label>
            <input
              type="email"
              required
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              className="w-full rounded-lg border border-soc-border bg-soc-elevated px-3 py-2 text-sm text-white focus:border-sky-400 focus:outline-none"
            />
          </div>
          <div>
            <label className="mb-1 block text-xs font-medium text-slate-300">Password</label>
            <input
              type="password"
              required
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              className="w-full rounded-lg border border-soc-border bg-soc-elevated px-3 py-2 text-sm text-white focus:border-sky-400 focus:outline-none"
            />
          </div>
          <div>
            <label className="mb-1 block text-xs font-medium text-slate-300">
              TOTP MFA Code (if enabled)
            </label>
            <input
              type="text"
              inputMode="numeric"
              placeholder="Optional 6-digit code"
              value={totpCode}
              onChange={(e) => setTotpCode(e.target.value)}
              className="w-full rounded-lg border border-soc-border bg-soc-elevated px-3 py-2 text-sm text-white focus:border-sky-400 focus:outline-none"
            />
          </div>

          {error && (
            <div className="rounded-lg border border-red-500/40 bg-red-500/10 px-3 py-2 text-xs text-red-300">
              {error}
            </div>
          )}

          <button
            type="submit"
            disabled={loading}
            className="inline-flex w-full items-center justify-center gap-2 rounded-lg bg-sky-500 px-4 py-2.5 text-sm font-semibold text-slate-950 hover:bg-sky-400 disabled:opacity-50"
          >
            <Lock className="h-4 w-4" />
            {loading ? "Authenticating..." : "Sign In to SOC Workspace"}
          </button>
        </form>

        <div className="mt-6 border-t border-soc-border pt-4">
          <p className="mb-2 text-[11px] font-semibold uppercase tracking-wider text-slate-400">
            PRD Persona Quick-Fill (Local Dev Seed)
          </p>
          <div className="grid grid-cols-1 gap-1.5 sm:grid-cols-2">
            {DEMO_PERSONAS.map((p) => (
              <button
                key={p.email}
                type="button"
                onClick={() => {
                  setEmail(p.email);
                  setPassword(p.pass);
                }}
                className="rounded-lg border border-soc-border bg-soc-elevated px-2.5 py-1.5 text-left text-[11px] text-slate-300 hover:border-sky-400 hover:text-white"
              >
                {p.label}
              </button>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
}

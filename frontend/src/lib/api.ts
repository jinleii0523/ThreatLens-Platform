export const API_BASE =
  process.env.NEXT_PUBLIC_API_URL || "http://localhost:8000/api/v1";

export interface UserProfile {
  id: string;
  email: string;
  full_name: string;
  role: string;
  status: string;
  mfa_enabled: boolean;
  dashboard_layout?: { widgets?: string[] } | null;
  last_login_at?: string | null;
}

export interface TokenBundle {
  access_token: string;
  refresh_token: string;
  token_type: string;
  expires_in_seconds: number;
  user: UserProfile;
}

export interface IndicatorRecord {
  id: string;
  value: string;
  type: string;
  severity_score: number;
  severity_label: string;
  confidence: number;
  tlp: string;
  status: string;
  category: string;
  country_code?: string | null;
  asn?: string | null;
  ttl_days: number;
  first_seen: string;
  last_seen: string;
  sightings_count: number;
  notes?: string | null;
  score_breakdown?: Record<string, number | string> | null;
  tags: string[];
  attack_techniques: string[];
  sources: {
    feed_slug: string;
    feed_name: string;
    source_confidence: number;
    raw_reference?: string | null;
    reported_at: string;
  }[];
  enrichments: {
    id: string;
    provider: string;
    category: string;
    verdict: string;
    confidence: number;
    data: Record<string, unknown>;
    fetched_at: string;
  }[];
  relationships: {
    id: string;
    source_indicator_id: string;
    target_indicator_id: string;
    target_value?: string | null;
    target_type?: string | null;
    relationship_type: string;
    confidence: number;
  }[];
}

export interface AlertRecord {
  id: string;
  title: string;
  description: string;
  indicator_id?: string | null;
  indicator_value?: string | null;
  indicator_type?: string | null;
  severity_score: number;
  severity_label: string;
  status: string;
  assignee_id?: string | null;
  assignee_name?: string | null;
  correlation_count: number;
  created_at: string;
  updated_at: string;
}

export interface IncidentRecord {
  id: string;
  title: string;
  description: string;
  severity: string;
  status: string;
  commander_id?: string | null;
  kill_chain_stage: string;
  diamond_model?: Record<string, string> | null;
  containment_checklist: { step: string; done: boolean }[];
  indicator_ids: string[];
  alert_ids: string[];
  created_at: string;
  updated_at: string;
}

export interface TimelineEntry {
  id: string;
  incident_id: string;
  event_type: string;
  summary: string;
  details?: Record<string, unknown> | null;
  source: string;
  occurred_at: string;
}

export interface FeedRecord {
  id: string;
  name: string;
  slug: string;
  transport: string;
  url: string;
  taxii_collection_id?: string | null;
  poll_interval_minutes: number;
  enabled: boolean;
  default_tlp: string;
  source_reliability: number;
  has_api_key: boolean;
  last_polled_at?: string | null;
  last_status: string;
  total_ingested: number;
}

export interface OverviewData {
  kpis: {
    risk_posture_score: number;
    total_indicators: number;
    active_indicators: number;
    critical_indicators: number;
    high_indicators: number;
    open_alerts: number;
    new_alerts: number;
    unassigned_alerts: number;
    my_queue_alerts: number;
    resolved_alerts: number;
    active_incidents: number;
    enabled_feeds: number;
    total_feeds: number;
  };
  severity_distribution: { name: string; value: number; color: string }[];
  category_breakdown: { category: string; count: number }[];
  type_breakdown: { type: string; count: number }[];
  top_sources: { source: string; count: number }[];
  geo_heatmap: {
    country_code: string;
    country_name: string;
    lat: number;
    lon: number;
    count: number;
    avg_severity: number;
  }[];
  trend_series: {
    date: string;
    ingested: number;
    critical: number;
    alerts_opened: number;
    alerts_resolved: number;
    risk_score: number;
  }[];
}

const STORAGE_ACCESS = "threatlens_access_token";
const STORAGE_REFRESH = "threatlens_refresh_token";
const STORAGE_USER = "threatlens_user";

export function getStoredToken(): string | null {
  if (typeof window === "undefined") return null;
  return localStorage.getItem(STORAGE_ACCESS);
}

export function getStoredUser(): UserProfile | null {
  if (typeof window === "undefined") return null;
  const raw = localStorage.getItem(STORAGE_USER);
  if (!raw) return null;
  try {
    return JSON.parse(raw) as UserProfile;
  } catch {
    return null;
  }
}

export function saveAuthSession(bundle: TokenBundle): void {
  if (typeof window === "undefined") return;
  localStorage.setItem(STORAGE_ACCESS, bundle.access_token);
  localStorage.setItem(STORAGE_REFRESH, bundle.refresh_token);
  localStorage.setItem(STORAGE_USER, JSON.stringify(bundle.user));
}

export function clearAuthSession(): void {
  if (typeof window === "undefined") return;
  localStorage.removeItem(STORAGE_ACCESS);
  localStorage.removeItem(STORAGE_REFRESH);
  localStorage.removeItem(STORAGE_USER);
}

async function tryRefreshToken(): Promise<string | null> {
  if (typeof window === "undefined") return null;
  const refresh = localStorage.getItem(STORAGE_REFRESH);
  if (!refresh) return null;
  const res = await fetch(`${API_BASE}/auth/refresh`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ refresh_token: refresh }),
  });
  if (!res.ok) {
    clearAuthSession();
    return null;
  }
  const bundle = (await res.json()) as TokenBundle;
  saveAuthSession(bundle);
  return bundle.access_token;
}

export async function apiFetch<T>(
  path: string,
  options: RequestInit = {}
): Promise<T> {
  const token = getStoredToken();
  const headers = new Headers(options.headers || {});
  if (!headers.has("Content-Type") && options.body) {
    headers.set("Content-Type", "application/json");
  }
  if (token) {
    headers.set("Authorization", `Bearer ${token}`);
  }

  let res = await fetch(`${API_BASE}${path}`, { ...options, headers });
  if (res.status === 401 && token) {
    const newAccess = await tryRefreshToken();
    if (newAccess) {
      headers.set("Authorization", `Bearer ${newAccess}`);
      res = await fetch(`${API_BASE}${path}`, { ...options, headers });
    }
  }

  if (!res.ok) {
    let message = `Request failed (${res.status})`;
    try {
      const errBody = await res.json();
      message = errBody.message || errBody.detail || message;
    } catch {
      // ignore non-json error body
    }
    throw new Error(message);
  }
  return (await res.json()) as T;
}

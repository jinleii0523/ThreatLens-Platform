# ThreatLens REST & WebSocket API Reference (`/api/v1`)

All REST endpoints return JSON (except CSV/PDF downloads) and use a uniform error envelope:
```json
{
  "error_code": "FORBIDDEN",
  "message": "Role 'executive' lacks permission 'search_intelligence'",
  "correlation_id": "9f6b4b72-..."
}
```

## Authentication & Profile
- `POST /api/v1/auth/login` — Authenticate with email, password, and optional `totp_code`; returns short-lived JWT access token + rotating refresh token.
- `POST /api/v1/auth/refresh` — Rotate refresh token and issue fresh token pair (revokes previous `jti`).
- `POST /api/v1/auth/logout` — Revoke refresh token and record audit entry.
- `GET /api/v1/auth/me` — Retrieve authenticated user profile.
- `POST /api/v1/auth/mfa/setup` & `POST /api/v1/auth/mfa/verify` — Enable TOTP MFA.
- `PUT /api/v1/auth/layout` — Persist per-user custom dashboard widget layout.

## Intelligence, Enrichment & Search
- `GET /api/v1/indicators` — Filter, sort, and paginate canonical IOCs.
- `POST /api/v1/indicators` — Create canonical IOC (returns `409` on duplicate value+type).
- `GET /api/v1/indicators/{id}` — Retrieve canonical IOC with provenance, enrichments, relationships, and score breakdown.
- `PATCH /api/v1/indicators/{id}` — Update TLP, TTL, status, tags, ATT&CK mappings, or notes (object-level RBAC enforced).
- `POST /api/v1/indicators/{id}/enrich` — Trigger/refresh enrichment and recalculate 0–100 score.
- `GET /api/v1/indicators/{id}/sightings` — Retrieve correlated internal telemetry sightings.
- `GET /api/v1/reputation/ip/{ip}` — Cached IP reputation (AbuseIPDB, GreyNoise, Shodan, GeoIP/ASN).
- `GET /api/v1/hash/{sha256}` — Malware hash detection engine ratio (VirusTotal, MalwareBazaar).
- `GET /api/v1/domains/{domain}/analysis` — Malicious/newly-registered/phishing domain assessment.
- `GET /api/v1/search` — Full-text & faceted search via Elasticsearch (with PostgreSQL fallback).

## Alerts, Incidents, Feeds & Governance
- `GET /api/v1/alerts`, `PATCH /api/v1/alerts/{id}`, `POST /api/v1/alerts/{id}/escalate`
- `GET /api/v1/alerts/rules`, `POST /api/v1/alerts/rules`
- `GET /api/v1/incidents`, `POST /api/v1/incidents`, `PATCH /api/v1/incidents/{id}`
- `GET /api/v1/incidents/{id}/timeline`, `POST /api/v1/incidents/{id}/timeline`
- `GET /api/v1/feeds`, `POST /api/v1/feeds`, `PATCH /api/v1/feeds/{id}`, `POST /api/v1/feeds/{id}/poll`
- `POST /api/v1/events/ingest` — Inbound SIEM/EDR telemetry correlation hook.
- `GET /api/v1/reports`, `POST /api/v1/reports`, `GET /api/v1/reports/{id}/download`
- `GET /api/v1/export/stix`, `GET /api/v1/export/csv` — TLP-enforced exports.
- `GET /api/v1/hunts`, `POST /api/v1/hunts`, `POST /api/v1/hunts/{id}/run`
- `GET /api/v1/users`, `POST /api/v1/users`, `PATCH /api/v1/users/{id}`, `GET /api/v1/audit-logs`
- `GET /api/v1/analytics/overview`, `GET /api/v1/analytics/graph`, `GET /api/v1/analytics/attack-matrix`

## WebSocket Channels
- `ws://<host>/api/v1/ws/alerts.stream`
- `ws://<host>/api/v1/ws/indicators.high_severity`
- `ws://<host>/api/v1/ws/incidents.{id}`
- `ws://<host>/api/v1/ws/system.health`

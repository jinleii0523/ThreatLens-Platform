# ThreatLens Architecture & Data Flow

## Logical Layers
1. **Presentation Layer (`frontend/`)**: Next.js 15 App Router SPA with Tailwind CSS dark-first SOC palette (plus high-contrast light mode), TanStack Query, Recharts trend charts, SVG geographic attack heatmap, and WebSocket real-time notification stream.
2. **API & Real-Time Gateway (`backend/app/api/`)**: FastAPI versioned REST (`/api/v1`) and WebSocket (`/api/v1/ws/{channel}`) endpoints enforcing JWT auth, rotating refresh tokens, server-side 6-role RBAC, sliding-window rate limiting, OWASP security headers, and 100% append-only audit logging.
3. **Processing Layer (`backend/app/services/`, `backend/app/workers/`)**: Celery workers and Beat scheduler polling feeds independently, normalising JSON/CSV/STIX/TAXII payloads, deduplicating to canonical indicators, enriching via Redis-cached providers, scoring (0–100), and correlating against internal `security_events`.
4. **Intelligence & Data Layer**:
   - **PostgreSQL**: Authoritative relational store with append-only database triggers on `audit_log` and `incident_timeline`.
   - **Elasticsearch**: Denormalised projection for sub-second full-text and faceted hunting queries (with automatic PostgreSQL fallback).
   - **Redis**: Enrichment cache (`enrich:<key>`) and Pub/Sub channel fanout across API gateway instances.

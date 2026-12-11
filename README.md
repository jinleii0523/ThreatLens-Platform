# ThreatLens — Enterprise Cyber Threat Intelligence (CTI) Dashboard

ThreatLens aggregates, normalises, deduplicates, enriches, scores, and operationalises cyber threat intelligence across a Security Operations Centre (SOC), aligned with **STIX 2.1**, **TAXII 2.1**, **MITRE ATT&CK**, **TLP**, **Cyber Kill Chain**, **Diamond Model**, and **OWASP ASVS**.

---

## Phase-Wise Implementation Summary

- **Phase 1 — Foundation & Ingestion**: Monorepo, `docker-compose.yml`, PostgreSQL schema (16+ core tables + Alembic migrations + append-only triggers), JWT access/refresh rotation, bcrypt hashing, optional TOTP MFA, account lockout, 6-role RBAC permission matrix, immutable `audit_log`, and an idempotent ingestion pipeline across **8 feeds** (`feodo-tracker`, `urlhaus`, `threatfox`, `malwarebazaar`, `alienvault-otx`, `abuseipdb`, `cisa-kev`, `mitre-taxii`) supporting JSON, CSV, STIX 2.1, and TAXII 2.1.
- **Phase 2 — Analysis & Intelligence**: Redis-cached enrichment connectors (IP reputation, malicious domain analysis, malware hash verdict ratio, GeoIP/ASN) with rate-limit back-pressure, deterministic **0–100 Severity Scoring Engine**, IOC lifecycle management (`TLP`, `TTL`, `tags`, `ATT&CK`, `relationships`), and Elasticsearch faceted search with PostgreSQL fallback.
- **Phase 3 — Real-time & Dashboards**: FastAPI WebSocket gateway backed by Redis Pub/Sub (`alerts.stream`, `indicators.high_severity`, `incidents.{id}`, `system.health`), alert rule engine & lifecycle, SIEM/EDR event correlation into append-only incident timelines, and Next.js TypeScript dashboards for **Executive (CISO)**, **SOC Analyst**, **Incident Response**, **Threat Hunting**, **Feeds & Telemetry**, and **Governance & Audit**.
- **Phase 4 — Reporting, Hardening & Deployment**: ReportLab PDF executive/incident reports, TLP-enforced STIX 2.1 & CSV exports, AES-256-GCM field encryption, security headers, SSRF egress guards, rate limiting, Prometheus `/metrics`, Pytest + Vitest + Playwright + k6 test suites, Kubernetes manifests, and GitHub Actions CI/CD.

---

## Quick Start (Docker Compose)

```bash
cp .env.example .env
docker compose up --build
```

- **Frontend SOC Dashboards**: `http://localhost:3000`
- **FastAPI OpenAPI / Swagger Docs**: `http://localhost:8000/api/v1/docs`
- **Health & Readiness**: `http://localhost:8000/health`, `http://localhost:8000/ready`
- **Prometheus Metrics**: `http://localhost:8000/metrics`

---

## Seeded Persona Accounts (Local Development)

| Persona | Role | Email | Password |
| :--- | :--- | :--- | :--- |
| Priya Nair | SOC Analyst | `priya.nair@threatlens.sec` | `ThreatLensAnalyst!2026` |
| Daniel Okafor | Incident Responder | `daniel.okafor@threatlens.sec` | `ThreatLensIR!2026` |
| Mei Lin Tan | Threat Hunter | `mei.tan@threatlens.sec` | `ThreatLensHunt!2026` |
| Rachel Adeyemi | Executive (CISO) | `rachel.adeyemi@threatlens.sec` | `ThreatLensCISO!2026` |
| Alex Rivera | Security Engineer | `alex.rivera@threatlens.sec` | `ThreatLensEng!2026` |
| Jordan Vance | Administrator | `admin@threatlens.sec` | `ThreatLensAdmin!2026` |

---

## Running Tests & Quality Checks

### Frontend (Next.js + TypeScript + Vitest)
```bash
cd frontend
pnpm install
pnpm typecheck
pnpm lint
pnpm test
pnpm build
```

### Backend (FastAPI + Pytest)
```bash
cd backend
pip install -e ".[dev]"
ruff check app tests
bandit -r app -ll
pytest --cov=app/services --cov=app/core --cov-report=term-missing --cov-fail-under=80
```

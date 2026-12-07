# SentinelX — Real-Time Security Incident Detection & SIEM Platform

SentinelX is a full-stack Security Operations Center (SOC) and Security Information and Event Management (SIEM) platform built with **React + TypeScript + Tailwind CSS + Recharts** on the frontend, **FastAPI + SQLAlchemy + WebSockets + Pandas + ReportLab** on the backend, and **PostgreSQL** for structured event/incident storage, with optional **Elasticsearch**, **Logstash**, **Wazuh**, and **Splunk HEC** integrations.

## Key Capabilities

- **Enterprise SOC Console**: Dark-navy interface with 10 functional views (`Overview`, `Security Events`, `Threat Detection`, `Alerts`, `Incident Management`, `Log Management`, `Security Analytics`, `Audit Reports`, `Detection Rules`, `System Settings`).
- **Role-Based Access Control (RBAC)**:
  - `ADMINISTRATOR`: Full access, RBAC user management, detection rule configuration, system settings, audit logs.
  - `SECURITY_ANALYST`: Event ingestion/CSV upload, alert triage, incident investigation & resolution, report generation.
  - `VIEWER`: Read-only access to dashboards, analytics, and reports.
- **Log Normalization & Ingestion**:
  - REST API single/batch ingestion (`POST /api/events/ingest`, `/api/events/ingest-batch`)
  - Validated CSV log upload (`POST /api/events/upload-csv`)
  - UTC timestamp normalization, IPv4/IPv6 extraction, username extraction, SHA-256 deduplication, and malformed record handling.
- **Configurable SIEM Threat Detection Engine & Explainable Risk Scoring**:
  1. `BRUTE_FORCE` (≥5 failed logins from same IP within 5 minutes)
  2. `SUSPICIOUS_LOGIN` (off-hours, unfamiliar external IPs, multi-account access)
  3. `UNAUTHORIZED_DB_ACCESS` (denied DB ops & sensitive table access)
  4. `DATA_EXFILTRATION` (bulk exports exceeding configurable byte/row thresholds)
  5. `PRIVILEGE_ESCALATION` (unexpected `SUPERUSER`, `GRANT ALL`, `sudo` elevation)
  6. `SQL_INJECTION` (SQLi signature matching)
  - Risk Levels: **Critical (90–100)**, **High (70–89)**, **Medium (40–69)**, **Low (0–39)** with human-readable reasons.
- **Real-Time WebSocket Alerts & Incident Investigation**: Instant push notifications over `/ws/alerts`, alert triage (`Acknowledge`, `Investigate`, `Resolve`, comments), and full incident lifecycle (`New` → `Acknowledged` → `Investigating` → `Resolved`).
- **Audit Reporting**: Timestamped **PDF** and **CSV** compliance exports scoped to custom date ranges.
- **Controlled Synthetic Telemetry Simulator**: Clearly tagged `[SIMULATED]` baseline and attack scenarios that flow through the live detection pipeline.
- **Honest Integration Telemetry**: Elasticsearch, Logstash, Wazuh, and Splunk report real live connectivity (`Connected` vs `Not Connected`) and never prevent core operation if disabled.

## Project Structure

```text
sentinelx/
├── backend/
│   ├── app/
│   │   ├── api/            # Auth, Events, Alerts, Incidents, Rules, Dashboard, Reports, Simulator, Settings
│   │   ├── core/           # Settings, SQLAlchemy engine, JWT + bcrypt RBAC + rate limiter
│   │   ├── models/         # ORM schema with indexes
│   │   ├── schemas/        # Pydantic v2 validation schemas
│   │   ├── services/       # Normalizer, Detection Engine, Alert Manager, WS Manager, Integrations, Simulator, Reporter
│   │   └── main.py         # FastAPI entry point + security headers + lifespan bootstrap
│   ├── tests/              # Pytest automated test suite
│   ├── Dockerfile
│   └── requirements.txt
├── frontend/
│   ├── src/
│   │   ├── components/     # Sidebar, Badges, StatCard, RiskScoreMeter
│   │   ├── lib/            # Typed API & WebSocket client
│   │   ├── pages/          # All 10 SOC views + Login page
│   │   └── types/          # TypeScript interfaces
│   ├── Dockerfile
│   ├── nginx.conf
│   └── vercel.json
├── infrastructure/
│   ├── elasticsearch/      # Index template & field mappings
│   ├── logstash/pipeline/  # Logstash ingestion & normalization pipeline
│   ├── splunk/             # Splunk HEC setup guide
│   └── wazuh/              # Wazuh webhook adapter documentation
├── docker-compose.yml
├── render.yaml
└── .env.example
```

## Quick Start (Docker Compose)

1. Copy environment configuration and set strong secrets:
   ```bash
   cp .env.example .env
   ```
2. Start PostgreSQL, Backend, and Frontend:
   ```bash
   docker compose up --build -d
   ```
   Optional SIEM stack (Elasticsearch + Logstash):
   ```bash
   docker compose --profile siem-stack up --build -d
   ```
3. Access:
   - **Frontend SOC Console**: `http://localhost:3000`
   - **Backend API & Docs**: `http://localhost:8000/docs`
   - **Health Check**: `http://localhost:8000/health`

## Local Development

### Backend
```bash
cd backend
pip install -r requirements.txt
uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
```

### Frontend
```bash
cd frontend
npm install
npm run dev
```

### Automated Tests
```bash
cd backend
pytest -v
```
```bash
cd frontend
npm run build
```

## Demonstration Accounts (Development / Demo Mode)
Initialized automatically when `ENABLE_DEMO_ACCOUNTS=true` and `users` table is empty (configure credentials in `.env` — never reuse demo credentials in production):
- **Administrator**: `DEMO_ADMIN_EMAIL` / `DEMO_ADMIN_PASSWORD` (default `admin@sentinelx.io`)
- **Security Analyst**: `DEMO_ANALYST_EMAIL` / `DEMO_ANALYST_PASSWORD` (default `analyst@sentinelx.io`)
- **Viewer**: `DEMO_VIEWER_EMAIL` / `DEMO_VIEWER_PASSWORD` (default `viewer@sentinelx.io`)

## Cloud Deployment Blueprint
- **Frontend (Vercel)**: Import `frontend/` in Vercel, set `VITE_API_URL` and `VITE_WS_URL` to your deployed backend HTTPS/WSS URLs.
- **Backend + Managed PostgreSQL (Render)**: Use root `render.yaml` Blueprint to provision `sentinelx-backend` (Docker) and `sentinelx-postgres`. Configure `CORS_ORIGINS` to include your Vercel domain and set strong `SECRET_KEY` and admin credentials.

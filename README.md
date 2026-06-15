# vuln-management-dashboard

Grafana-based vulnerability management dashboard. Ingests Tenable.io scan data, normalises it into PostgreSQL, and surfaces asset risk scores, patch velocity, SLA compliance, and trend analysis.

## Architecture

```
Tenable.io API
      │
      ▼
  ingest.py          ← daily scheduled job
      │
      ▼
 PostgreSQL           ← normalised vulnerability store
      │
      ▼
  Grafana              ← dashboards (provisioned from JSON)
```

## Panels

| Panel | Description |
|---|---|
| Risk Score by Asset | Composite CVSS × criticality weighting per host |
| SLA Compliance | % of critical (≤7d) and high (≤30d) vulns within SLA |
| Patch Velocity | Remediation rate vs. new vulnerability discovery rate |
| Top Plugins | Most frequent CVEs across the estate |
| Severity Trend | 90-day rolling count by severity tier |
| Executive Summary | Single-page board-level risk snapshot |

## Requirements

```
python >= 3.10
psycopg2-binary >= 2.9
requests >= 2.31
python-dotenv >= 1.0
```

PostgreSQL 15+ and Grafana 10+ required for the dashboard.

Install Python dependencies:

```bash
pip install -r requirements.txt
```

## Setup

### 1. Database

```bash
psql -U postgres -f sql/schema.sql
```

### 2. Configuration

```bash
cp .env.example .env
# edit .env with your Tenable API keys and Postgres credentials
```

### 3. Initial ingest

```bash
python src/ingest.py
```

### 4. Grafana

Import `grafana/dashboards/vuln-management.json` via the Grafana UI, or provision it automatically by placing it in your Grafana provisioning path.

Configure a PostgreSQL data source in Grafana pointing at the same database.

## Scheduling

Run `ingest.py` daily after Tenable scan windows close:

```bash
0 6 * * * /usr/bin/python3 /opt/vuln-dashboard/src/ingest.py >> /var/log/vuln-ingest.log 2>&1
```

## SLA definitions

| Severity | SLA |
|---|---|
| Critical (CVSS ≥ 9.0) | 7 days |
| High (CVSS 7.0–8.9) | 30 days |
| Medium (CVSS 4.0–6.9) | 90 days |
| Low (CVSS < 4.0) | 180 days |

## Licence

MIT

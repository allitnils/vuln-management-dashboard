"""
ingest.py — pull vulnerability data from Tenable.io and upsert into PostgreSQL.
"""
import os
import sys
from datetime import datetime, timedelta, timezone

import psycopg2
import psycopg2.extras
import requests
from dotenv import load_dotenv

load_dotenv()

TENABLE_BASE    = "https://cloud.tenable.com"
ACCESS_KEY      = os.environ["TENABLE_ACCESS_KEY"]
SECRET_KEY      = os.environ["TENABLE_SECRET_KEY"]

POSTGRES_HOST   = os.environ.get("POSTGRES_HOST", "localhost")
POSTGRES_PORT   = int(os.environ.get("POSTGRES_PORT", 5432))
POSTGRES_DB     = os.environ["POSTGRES_DB"]
POSTGRES_USER   = os.environ["POSTGRES_USER"]
POSTGRES_PASS   = os.environ["POSTGRES_PASSWORD"]

SLA = {
    "critical": int(os.environ.get("SLA_CRITICAL_DAYS", 7)),
    "high":     int(os.environ.get("SLA_HIGH_DAYS", 30)),
    "medium":   int(os.environ.get("SLA_MEDIUM_DAYS", 90)),
    "low":      int(os.environ.get("SLA_LOW_DAYS", 180)),
}

HEADERS = {"X-ApiKeys": f"accessKey={ACCESS_KEY};secretKey={SECRET_KEY}"}


def tenable_get(path: str, **kwargs) -> dict:
    resp = requests.get(f"{TENABLE_BASE}{path}", headers=HEADERS, timeout=30, **kwargs)
    resp.raise_for_status()
    return resp.json()


def tenable_post(path: str, body: dict) -> dict:
    resp = requests.post(f"{TENABLE_BASE}{path}", headers=HEADERS, json=body, timeout=60)
    resp.raise_for_status()
    return resp.json()


def export_vulnerabilities() -> list[dict]:
    """Request a bulk vulnerability export from Tenable.io."""
    print("Requesting vulnerability export...")
    payload = {
        "filters": {"state": ["open", "reopened"]},
        "num_assets": 500,
    }
    job = tenable_post("/vulns/export", payload)
    export_uuid = job["export_uuid"]

    import time
    while True:
        status = tenable_get(f"/vulns/export/{export_uuid}/status")
        if status["status"] == "FINISHED":
            break
        print(f"  Export status: {status['status']} — waiting...")
        time.sleep(10)

    chunks = status.get("chunks_available", [])
    findings = []
    for chunk in chunks:
        data = tenable_get(f"/vulns/export/{export_uuid}/chunks/{chunk}")
        findings.extend(data)

    print(f"  Fetched {len(findings)} findings")
    return findings


def upsert_asset(cur, finding: dict) -> int:
    asset = finding.get("asset", {})
    tenable_id = asset.get("uuid", "unknown")
    cur.execute("""
        INSERT INTO assets (tenable_id, hostname, ip_address, operating_system, last_seen)
        VALUES (%s, %s, %s, %s, NOW())
        ON CONFLICT (tenable_id) DO UPDATE
          SET hostname = EXCLUDED.hostname,
              ip_address = EXCLUDED.ip_address,
              operating_system = EXCLUDED.operating_system,
              last_seen = NOW()
        RETURNING id
    """, (
        tenable_id,
        asset.get("hostname", ""),
        asset.get("ipv4", [""])[0] if asset.get("ipv4") else "",
        asset.get("operating_system", [""])[0] if asset.get("operating_system") else "",
    ))
    return cur.fetchone()[0]


def upsert_vulnerability(cur, finding: dict) -> int:
    plugin = finding.get("plugin", {})
    plugin_id = plugin.get("id", 0)
    cvss = plugin.get("cvss_base_score") or plugin.get("cvss3_base_score") or 0.0
    cves = plugin.get("cve", []) or []
    severity = finding.get("severity", "info").lower()

    cur.execute("""
        INSERT INTO vulnerabilities (plugin_id, plugin_name, cve, cvss_score, severity, description, solution)
        VALUES (%s, %s, %s, %s, %s, %s, %s)
        ON CONFLICT (plugin_id) DO UPDATE
          SET plugin_name = EXCLUDED.plugin_name,
              cve = EXCLUDED.cve,
              cvss_score = EXCLUDED.cvss_score,
              severity = EXCLUDED.severity
        RETURNING id
    """, (
        plugin_id,
        plugin.get("name", ""),
        cves,
        float(cvss),
        severity,
        plugin.get("description", ""),
        plugin.get("solution", ""),
    ))
    return cur.fetchone()[0]


def compute_risk_score(cvss: float, criticality: int) -> float:
    return round((cvss / 10.0) * (criticality / 10.0) * 100, 2)


def upsert_finding(cur, asset_id: int, vuln_id: int, finding: dict, cvss: float) -> None:
    severity = finding.get("severity", "low").lower()
    sla_days = SLA.get(severity, 180)
    first_found_str = finding.get("first_found")
    first_found = datetime.fromisoformat(first_found_str.replace("Z", "+00:00")) if first_found_str else datetime.now(tz=timezone.utc)
    sla_due = first_found + timedelta(days=sla_days)
    sla_breached = datetime.now(tz=timezone.utc) > sla_due

    # Fetch asset criticality
    cur.execute("SELECT criticality FROM assets WHERE id = %s", (asset_id,))
    row = cur.fetchone()
    criticality = row[0] if row else 5
    risk_score = compute_risk_score(cvss, criticality)

    cur.execute("""
        INSERT INTO findings (asset_id, vuln_id, first_found, last_seen, state, sla_due, sla_breached, risk_score, scan_id)
        VALUES (%s, %s, %s, NOW(), 'open', %s, %s, %s, %s)
        ON CONFLICT (asset_id, vuln_id, state) DO UPDATE
          SET last_seen = NOW(),
              sla_breached = EXCLUDED.sla_breached,
              risk_score = EXCLUDED.risk_score
    """, (asset_id, vuln_id, first_found, sla_due, sla_breached, risk_score, finding.get("scan", {}).get("uuid", "")))


def main() -> None:
    conn = psycopg2.connect(
        host=POSTGRES_HOST, port=POSTGRES_PORT, dbname=POSTGRES_DB,
        user=POSTGRES_USER, password=POSTGRES_PASS,
    )
    conn.autocommit = False

    findings = export_vulnerabilities()

    inserted = 0
    with conn.cursor() as cur:
        # Add unique constraint on vulnerabilities if not exists
        cur.execute("""
            DO $$ BEGIN
              ALTER TABLE vulnerabilities ADD CONSTRAINT uq_plugin_id UNIQUE (plugin_id);
            EXCEPTION WHEN duplicate_table THEN NULL; END $$;
        """)
        for f in findings:
            try:
                asset_id = upsert_asset(cur, f)
                vuln_id  = upsert_vulnerability(cur, f)
                plugin   = f.get("plugin", {})
                cvss     = float(plugin.get("cvss_base_score") or plugin.get("cvss3_base_score") or 0.0)
                upsert_finding(cur, asset_id, vuln_id, f, cvss)
                inserted += 1
            except Exception as e:
                print(f"  WARN: skipping finding — {e}", file=sys.stderr)
                conn.rollback()
                continue

        conn.commit()

    print(f"\nIngest complete: {inserted}/{len(findings)} findings written")
    conn.close()


if __name__ == "__main__":
    main()

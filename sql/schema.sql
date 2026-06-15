-- Vulnerability management schema

CREATE TABLE IF NOT EXISTS assets (
    id            SERIAL PRIMARY KEY,
    tenable_id    TEXT UNIQUE NOT NULL,
    hostname      TEXT,
    ip_address    TEXT,
    operating_system TEXT,
    criticality   INTEGER DEFAULT 5,   -- 1 (low) to 10 (critical)
    last_seen     TIMESTAMPTZ,
    created_at    TIMESTAMPTZ DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS vulnerabilities (
    id            SERIAL PRIMARY KEY,
    plugin_id     INTEGER NOT NULL,
    plugin_name   TEXT NOT NULL,
    cve           TEXT[],
    cvss_score    NUMERIC(4,1),
    severity      TEXT,               -- critical, high, medium, low, info
    description   TEXT,
    solution      TEXT
);

CREATE TABLE IF NOT EXISTS findings (
    id               SERIAL PRIMARY KEY,
    asset_id         INTEGER REFERENCES assets(id),
    vuln_id          INTEGER REFERENCES vulnerabilities(id),
    first_found      TIMESTAMPTZ NOT NULL,
    last_seen        TIMESTAMPTZ NOT NULL,
    state            TEXT DEFAULT 'open',  -- open, fixed, reopened
    sla_due          TIMESTAMPTZ,
    sla_breached     BOOLEAN DEFAULT FALSE,
    risk_score       NUMERIC(6,2),
    scan_id          TEXT,
    UNIQUE (asset_id, vuln_id, state)
);

CREATE INDEX IF NOT EXISTS idx_findings_state        ON findings(state);
CREATE INDEX IF NOT EXISTS idx_findings_sla_due      ON findings(sla_due);
CREATE INDEX IF NOT EXISTS idx_findings_asset_id     ON findings(asset_id);
CREATE INDEX IF NOT EXISTS idx_vulnerabilities_cvss  ON vulnerabilities(cvss_score);

-- View: current open findings with full context
CREATE OR REPLACE VIEW v_open_findings AS
SELECT
    f.id,
    a.hostname,
    a.ip_address,
    a.criticality   AS asset_criticality,
    v.plugin_id,
    v.plugin_name,
    v.cvss_score,
    v.severity,
    v.cve,
    f.first_found,
    f.last_seen,
    f.sla_due,
    f.sla_breached,
    f.risk_score,
    EXTRACT(DAY FROM NOW() - f.first_found) AS age_days
FROM findings f
JOIN assets a ON a.id = f.asset_id
JOIN vulnerabilities v ON v.id = f.vuln_id
WHERE f.state = 'open';

-- AVPCM-ZT PostgreSQL Schema
-- Run once on a fresh database: psql -U avpcm -d avpcm_zt -f schema.sql

-- ── Core Tables ───────────────────────────────────────────────────────────────

CREATE TABLE IF NOT EXISTS device_groups (
    group_id        TEXT PRIMARY KEY,
    name            TEXT NOT NULL,
    description     TEXT,
    parent_group_id TEXT REFERENCES device_groups(group_id),
    created_by      TEXT,
    created_at      TIMESTAMP DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS users (
    user_id       TEXT PRIMARY KEY,
    username      TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    status        TEXT DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE','DISABLED')),
    role          TEXT DEFAULT 'SUPER_ADMIN' CHECK (role IN ('SUPER_ADMIN','NETWORK_ADMIN')),
    group_id      TEXT REFERENCES device_groups(group_id),
    created_at    TIMESTAMP DEFAULT NOW(),
    last_login    TIMESTAMP
);

CREATE TABLE IF NOT EXISTS roles (
    role_id TEXT PRIMARY KEY,
    name    TEXT UNIQUE NOT NULL
);

CREATE TABLE IF NOT EXISTS user_roles (
    user_id TEXT NOT NULL REFERENCES users(user_id),
    role_id TEXT NOT NULL REFERENCES roles(role_id),
    PRIMARY KEY (user_id, role_id)
);

CREATE TABLE IF NOT EXISTS devices (
    device_id            TEXT PRIMARY KEY,
    hostname             TEXT NOT NULL,
    ip_address           TEXT,
    os_version           TEXT,
    agent_version        TEXT,
    public_key           TEXT,
    status               TEXT DEFAULT 'ACTIVE',
    group_id             TEXT REFERENCES device_groups(group_id),
    created_at           TIMESTAMP DEFAULT NOW(),
    last_seen            TIMESTAMP,
    last_heartbeat_seq   INTEGER DEFAULT 0
);

CREATE TABLE IF NOT EXISTS enrollment_keys (
    key_id              TEXT PRIMARY KEY,
    enrollment_key      TEXT UNIQUE NOT NULL,
    status              TEXT DEFAULT 'UNUSED' CHECK (status IN ('UNUSED','USED','EXPIRED','REVOKED')),
    group_id            TEXT REFERENCES device_groups(group_id),
    created_at          TIMESTAMP DEFAULT NOW(),
    expires_at          TIMESTAMP,
    used_at             TIMESTAMP,
    used_by_device_id   TEXT REFERENCES devices(device_id),
    created_by_user_id  TEXT
);

CREATE TABLE IF NOT EXISTS device_tokens (
    token_id    TEXT PRIMARY KEY,
    device_id   TEXT NOT NULL REFERENCES devices(device_id),
    token_hash  TEXT NOT NULL,
    created_at  TIMESTAMP DEFAULT NOW(),
    expires_at  TIMESTAMP,
    revoked     INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS admin_sessions (
    session_id      TEXT PRIMARY KEY,
    user_id         TEXT NOT NULL REFERENCES users(user_id),
    token           TEXT UNIQUE NOT NULL,
    token_hash      TEXT,
    access_token    TEXT,
    refresh_token   TEXT,
    created_at      TIMESTAMP DEFAULT NOW(),
    expires_at      TIMESTAMP,
    last_activity   TIMESTAMP DEFAULT NOW(),
    device_id       TEXT,
    ip_address      TEXT,
    user_agent      TEXT,
    meta            TEXT DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS revoked_tokens (
    jti             TEXT PRIMARY KEY,
    user_id         TEXT NOT NULL REFERENCES users(user_id),
    revoked_at      TIMESTAMP DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS jobs (
    job_id          TEXT PRIMARY KEY,
    device_id       TEXT NOT NULL REFERENCES devices(device_id),
    type            TEXT NOT NULL,
    status          TEXT DEFAULT 'PENDING',
    payload         TEXT NOT NULL DEFAULT '{}',
    created_at      TIMESTAMP DEFAULT NOW(),
    claimed_at      TIMESTAMP,
    completed_at    TIMESTAMP,
    last_update_at  TIMESTAMP DEFAULT NOW(),
    last_message    TEXT,
    parent_job_id   TEXT REFERENCES jobs(job_id)
);

CREATE TABLE IF NOT EXISTS job_events (
    event_id   TEXT PRIMARY KEY,
    job_id     TEXT NOT NULL REFERENCES jobs(job_id),
    device_id  TEXT NOT NULL REFERENCES devices(device_id),
    status     TEXT NOT NULL CHECK (status IN ('PENDING','CLAIMED','RUNNING','SUCCESS','FAILED')),
    progress   INTEGER CHECK (progress >= 0 AND progress <= 100),
    message    TEXT,
    created_at TIMESTAMP DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS scans (
    scan_id    TEXT PRIMARY KEY,
    device_id  TEXT NOT NULL REFERENCES devices(device_id),
    scan_type  TEXT NOT NULL,
    started_at TIMESTAMP,
    ended_at   TIMESTAMP,
    status     TEXT DEFAULT 'COMPLETED',
    created_at TIMESTAMP DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS findings (
    finding_id          TEXT PRIMARY KEY,
    scan_id             TEXT REFERENCES scans(scan_id),
    device_id           TEXT NOT NULL REFERENCES devices(device_id),
    cve                 TEXT,
    severity            TEXT CHECK (severity IN ('CRITICAL','HIGH','MEDIUM','LOW','INFO')),
    cvss                REAL,
    title               TEXT,
    affected_component  TEXT,
    evidence            TEXT,
    fix_available       INTEGER DEFAULT 0,
    recommended_fix     TEXT,
    state               TEXT DEFAULT 'OPEN' CHECK (state IN ('OPEN','RESOLVED','IGNORED')),
    created_at          TIMESTAMP DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS audit_logs (
    log_id      TEXT PRIMARY KEY,
    user_id     TEXT NOT NULL,
    username    TEXT,
    action      TEXT NOT NULL,
    target_type TEXT,
    target_id   TEXT,
    target_name TEXT,
    detail      TEXT,
    ip_address  TEXT,
    created_at  TIMESTAMP DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS device_inventory (
    inventory_id TEXT PRIMARY KEY,
    scan_id      TEXT REFERENCES scans(scan_id),
    device_id    TEXT NOT NULL REFERENCES devices(device_id),
    hostname     TEXT,
    os_name      TEXT,
    os_version   TEXT,
    platform     TEXT,
    architecture TEXT,
    processor    TEXT,
    collected_at TIMESTAMP DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS software_catalog (
    software_catalog_id TEXT PRIMARY KEY,
    name                TEXT NOT NULL,
    version             TEXT,
    vendor              TEXT,
    first_seen_at       TIMESTAMP DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS device_software (
    device_id           TEXT NOT NULL REFERENCES devices(device_id),
    software_catalog_id TEXT NOT NULL REFERENCES software_catalog(software_catalog_id),
    scan_id             TEXT REFERENCES scans(scan_id),
    install_path        TEXT,
    detected_at         TIMESTAMP DEFAULT NOW(),
    PRIMARY KEY (device_id, software_catalog_id)
);

CREATE TABLE IF NOT EXISTS device_scan_state (
    device_id               TEXT PRIMARY KEY REFERENCES devices(device_id),
    last_software_fingerprint TEXT,
    last_software_scan_at   TIMESTAMP,
    last_os_version         TEXT,
    last_inventory_scan_at  TIMESTAMP,
    updated_at              TIMESTAMP DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS policies (
    policy_id    TEXT PRIMARY KEY,
    name         TEXT NOT NULL,
    description  TEXT,
    group_id     TEXT REFERENCES device_groups(group_id),
    policy_scope TEXT DEFAULT 'group' CHECK (policy_scope IN ('global','group','subgroup')),
    created_at   TIMESTAMP DEFAULT NOW(),
    updated_at   TIMESTAMP DEFAULT NOW(),
    status       TEXT DEFAULT 'ACTIVE'
);

CREATE TABLE IF NOT EXISTS policy_rules (
    rule_id    TEXT PRIMARY KEY,
    policy_id  TEXT NOT NULL REFERENCES policies(policy_id),
    check_type TEXT NOT NULL,
    mode       TEXT NOT NULL CHECK (mode IN ('assess','enforce')),
    action     TEXT,
    parameters TEXT DEFAULT '{}',
    created_at TIMESTAMP DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS policy_assignments (
    assignment_id TEXT PRIMARY KEY,
    policy_id     TEXT NOT NULL REFERENCES policies(policy_id),
    device_id     TEXT NOT NULL REFERENCES devices(device_id),
    assigned_at   TIMESTAMP DEFAULT NOW(),
    UNIQUE (policy_id, device_id)
);

CREATE TABLE IF NOT EXISTS compliance_reports (
    report_id      TEXT PRIMARY KEY,
    device_id      TEXT NOT NULL REFERENCES devices(device_id),
    policy_id      TEXT NOT NULL REFERENCES policies(policy_id),
    overall_status TEXT NOT NULL CHECK (overall_status IN ('COMPLIANT','PARTIALLY_COMPLIANT','NON_COMPLIANT')),
    reported_at    TIMESTAMP DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS compliance_results (
    result_id  TEXT PRIMARY KEY,
    report_id  TEXT NOT NULL REFERENCES compliance_reports(report_id),
    rule_id    TEXT NOT NULL REFERENCES policy_rules(rule_id),
    check_type TEXT NOT NULL,
    mode       TEXT NOT NULL,
    status     TEXT NOT NULL CHECK (status IN ('PASSED','FAILED','ENFORCED','ENFORCE_FAILED')),
    detail     TEXT,
    checked_at TIMESTAMP DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS device_compliance_state (
    device_id      TEXT PRIMARY KEY REFERENCES devices(device_id),
    policy_id      TEXT REFERENCES policies(policy_id),
    overall_status TEXT CHECK (overall_status IN ('COMPLIANT','PARTIALLY_COMPLIANT','NON_COMPLIANT')),
    last_checked_at TIMESTAMP,
    updated_at     TIMESTAMP DEFAULT NOW()
);

-- ── Indexes ───────────────────────────────────────────────────────────────────

CREATE INDEX IF NOT EXISTS idx_groups_parent         ON device_groups(parent_group_id);
CREATE INDEX IF NOT EXISTS idx_devices_group         ON devices(group_id);
CREATE INDEX IF NOT EXISTS idx_devices_status        ON devices(status);
CREATE INDEX IF NOT EXISTS idx_users_group           ON users(group_id);
CREATE INDEX IF NOT EXISTS idx_enroll_keys_status    ON enrollment_keys(status);
CREATE INDEX IF NOT EXISTS idx_enroll_keys_group     ON enrollment_keys(group_id);
CREATE INDEX IF NOT EXISTS idx_device_tokens_device  ON device_tokens(device_id);
CREATE INDEX IF NOT EXISTS idx_device_tokens_hash    ON device_tokens(token_hash);
CREATE INDEX IF NOT EXISTS idx_jobs_device           ON jobs(device_id);
CREATE INDEX IF NOT EXISTS idx_jobs_status           ON jobs(status);
CREATE INDEX IF NOT EXISTS idx_jobs_parent           ON jobs(parent_job_id);
CREATE INDEX IF NOT EXISTS idx_findings_device       ON findings(device_id);
CREATE INDEX IF NOT EXISTS idx_findings_state        ON findings(state);
CREATE INDEX IF NOT EXISTS idx_scans_device          ON scans(device_id);
CREATE INDEX IF NOT EXISTS idx_policies_group        ON policies(group_id);
CREATE INDEX IF NOT EXISTS idx_compliance_device     ON compliance_reports(device_id);
CREATE INDEX IF NOT EXISTS idx_audit_user            ON audit_logs(user_id);
CREATE INDEX IF NOT EXISTS idx_audit_time            ON audit_logs(created_at);
CREATE INDEX IF NOT EXISTS idx_sessions_token         ON admin_sessions(token);
CREATE INDEX IF NOT EXISTS idx_sessions_user          ON admin_sessions(user_id);
CREATE INDEX IF NOT EXISTS idx_sessions_expires       ON admin_sessions(expires_at);
CREATE INDEX IF NOT EXISTS idx_sessions_last_activity ON admin_sessions(last_activity);
CREATE INDEX IF NOT EXISTS idx_revoked_tokens_jti     ON revoked_tokens(jti);
CREATE INDEX IF NOT EXISTS idx_revoked_tokens_user    ON revoked_tokens(user_id);
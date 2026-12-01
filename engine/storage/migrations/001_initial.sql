-- Securitai Security schema v1.
-- Model files are deliberately NOT stored here: they live in the model store
-- (Phase 6) and only their registry metadata is recorded.

CREATE TABLE IF NOT EXISTS schema_migrations (
    version    INTEGER PRIMARY KEY,
    applied_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS events (
    event_id       TEXT PRIMARY KEY,
    timestamp      INTEGER NOT NULL,
    source         TEXT NOT NULL,
    event_type     TEXT NOT NULL,
    subject_json   TEXT NOT NULL,
    features_json  TEXT NOT NULL,
    context_id     TEXT,
    priority       TEXT NOT NULL,
    raw_json       TEXT NOT NULL,
    ingested_at    INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_events_timestamp ON events(timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_events_type ON events(event_type);

CREATE TABLE IF NOT EXISTS detections (
    detection_id        TEXT PRIMARY KEY,
    event_id            TEXT NOT NULL REFERENCES events(event_id) ON DELETE CASCADE,
    decided_at          INTEGER NOT NULL,
    decision            TEXT NOT NULL,
    risk_score          REAL NOT NULL,
    confidence          REAL NOT NULL,
    uncertainty         REAL NOT NULL,
    analysis_source     TEXT NOT NULL,
    analysis_status     TEXT NOT NULL,
    matched_rules_json  TEXT NOT NULL,
    evidence_json       TEXT NOT NULL,
    reason              TEXT NOT NULL,
    analysis_failure    INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_detections_decided_at ON detections(decided_at DESC);
CREATE INDEX IF NOT EXISTS idx_detections_decision ON detections(decision);

CREATE TABLE IF NOT EXISTS rules (
    rule_id       TEXT PRIMARY KEY,
    version       INTEGER NOT NULL,
    enabled       INTEGER NOT NULL,
    priority      INTEGER NOT NULL,
    document_json TEXT NOT NULL,
    integrity     TEXT NOT NULL,
    source        TEXT NOT NULL,
    license       TEXT NOT NULL,
    installed_at  INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS policies (
    policy_id   TEXT PRIMARY KEY,
    name        TEXT NOT NULL,
    scope       TEXT NOT NULL,
    version     INTEGER NOT NULL,
    config_json TEXT NOT NULL,
    updated_at  INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS incidents (
    incident_id  TEXT PRIMARY KEY,
    title        TEXT NOT NULL,
    severity     TEXT NOT NULL,
    status       TEXT NOT NULL,
    context_id   TEXT,
    first_seen   INTEGER NOT NULL,
    last_seen    INTEGER NOT NULL,
    event_count  INTEGER NOT NULL,
    created_at   INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_incidents_last_seen ON incidents(last_seen DESC);

CREATE TABLE IF NOT EXISTS quarantined_files (
    quarantine_id TEXT PRIMARY KEY,
    original_path TEXT NOT NULL,
    stored_path   TEXT NOT NULL,
    sha256        TEXT NOT NULL,
    size_bytes    INTEGER NOT NULL,
    reason        TEXT,
    quarantined_at INTEGER NOT NULL,
    restored_at   INTEGER
);

CREATE TABLE IF NOT EXISTS device_info (
    device_id     TEXT PRIMARY KEY,
    hostname      TEXT NOT NULL,
    platform      TEXT NOT NULL,
    arch          TEXT NOT NULL,
    app_version   TEXT NOT NULL,
    registered_at INTEGER NOT NULL,
    updated_at    INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS license_cache (
    license_id            TEXT PRIMARY KEY,
    user_id               TEXT,
    tier                  TEXT NOT NULL,
    status                TEXT NOT NULL,
    issued_at             INTEGER,
    expires_at            INTEGER,
    last_verified_at      INTEGER,
    offline_grace_ends_at INTEGER,
    payload_json          TEXT,
    signature             TEXT
);

CREATE TABLE IF NOT EXISTS model_registry (
    model_id      TEXT PRIMARY KEY,
    name          TEXT NOT NULL,
    version       TEXT NOT NULL,
    status        TEXT NOT NULL,
    integrity     TEXT,
    path          TEXT,
    metadata_json TEXT,
    installed_at  INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_logs (
    audit_id   TEXT PRIMARY KEY,
    timestamp  INTEGER NOT NULL,
    actor      TEXT NOT NULL,
    action     TEXT NOT NULL,
    target     TEXT,
    outcome    TEXT NOT NULL,
    detail     TEXT,
    prev_hash  TEXT,
    entry_hash TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_audit_timestamp ON audit_logs(timestamp DESC);

CREATE TABLE IF NOT EXISTS application_settings (
    key        TEXT PRIMARY KEY,
    value      TEXT NOT NULL,
    updated_at INTEGER NOT NULL
);

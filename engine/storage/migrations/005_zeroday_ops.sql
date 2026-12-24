-- Zero-day operations tables: analyst feedback, break-glass tokens, persistent
-- circuit-breaker state and approved response playbook runs.

CREATE TABLE IF NOT EXISTS analyst_feedback (
    detection_id TEXT PRIMARY KEY,
    label TEXT NOT NULL,
    note TEXT NOT NULL,
    analyst TEXT NOT NULL,
    created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS break_glass_tokens (
    token_id TEXT PRIMARY KEY,
    token_hash TEXT NOT NULL UNIQUE,
    patch_id TEXT NOT NULL,
    operator TEXT NOT NULL,
    reason TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    used_at INTEGER,
    used_operator TEXT,
    used_reason TEXT,
    review_status TEXT NOT NULL DEFAULT 'unused',
    reviewed_by TEXT,
    reviewed_at INTEGER,
    review_note TEXT
);

CREATE TABLE IF NOT EXISTS circuit_state (
    context_key TEXT PRIMARY KEY,
    stages_json TEXT NOT NULL,
    last_seen INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS playbook_runs (
    run_id TEXT PRIMARY KEY,
    action TEXT NOT NULL,
    target TEXT NOT NULL,
    status TEXT NOT NULL,
    detail_json TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    created_by TEXT NOT NULL,
    second_approver TEXT NOT NULL,
    rolled_back_at INTEGER,
    rolled_back_by TEXT,
    rollback_reason TEXT
);

-- Schema v2: bidirectional web transactions.
--
-- A request and the response it produced are one transaction, but each
-- direction keeps its own analysis, decision and body. Bodies are stored in a
-- separate table so retention can drop payloads without losing the transaction
-- record, and so column-level encryption can be added later without rewriting
-- the metadata tables.

CREATE TABLE IF NOT EXISTS transactions (
    transaction_id     TEXT PRIMARY KEY,
    started_at         INTEGER NOT NULL,
    completed_at       INTEGER,
    client_addr        TEXT NOT NULL,
    mode               TEXT NOT NULL,
    tls_mode           TEXT NOT NULL,
    host               TEXT NOT NULL,
    port               INTEGER NOT NULL,
    status             TEXT NOT NULL,
    request_decision   TEXT,
    response_decision  TEXT,
    request_risk       REAL,
    response_risk      REAL,
    latency_ms         INTEGER,
    error              TEXT,
    bytes_in           INTEGER NOT NULL DEFAULT 0,
    bytes_out          INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_transactions_started ON transactions(started_at DESC);
CREATE INDEX IF NOT EXISTS idx_transactions_host ON transactions(host);
CREATE INDEX IF NOT EXISTS idx_transactions_status ON transactions(status);

CREATE TABLE IF NOT EXISTS http_messages (
    message_id      INTEGER PRIMARY KEY AUTOINCREMENT,
    transaction_id  TEXT NOT NULL,
    direction       TEXT NOT NULL,
    head_line       TEXT NOT NULL,
    method          TEXT,
    status          INTEGER,
    target          TEXT,
    headers_json    TEXT NOT NULL,
    body_sha256     TEXT,
    body_size       INTEGER NOT NULL DEFAULT 0,
    body_truncated  INTEGER NOT NULL DEFAULT 0,
    content_type    TEXT,
    content_encoding TEXT,
    captured_at     INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_http_messages_txn ON http_messages(transaction_id);

CREATE TABLE IF NOT EXISTS body_blobs (
    blob_id         TEXT PRIMARY KEY,
    transaction_id  TEXT NOT NULL,
    direction       TEXT NOT NULL,
    sha256          TEXT NOT NULL,
    size_bytes      INTEGER NOT NULL,
    content         BLOB NOT NULL,
    cipher          TEXT NOT NULL DEFAULT 'none',
    content_nonce   BLOB,
    key_id          TEXT,
    captured_at     INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_body_blobs_txn ON body_blobs(transaction_id);

CREATE TABLE IF NOT EXISTS model_inferences (
    inference_id     TEXT PRIMARY KEY,
    transaction_id   TEXT NOT NULL,
    direction        TEXT NOT NULL,
    model_id         TEXT NOT NULL,
    model_version    TEXT,
    label            TEXT,
    risk_score       REAL,
    confidence       REAL,
    ood              INTEGER NOT NULL DEFAULT 0,
    applicable       INTEGER NOT NULL DEFAULT 1,
    processing_us    INTEGER,
    error            TEXT,
    detail_json      TEXT,
    recorded_at      INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_model_inferences_txn ON model_inferences(transaction_id);
CREATE INDEX IF NOT EXISTS idx_model_inferences_model ON model_inferences(model_id);

ALTER TABLE detections ADD COLUMN transaction_id TEXT;

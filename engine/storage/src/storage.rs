//! The storage implementation.

use crate::audit::{compute_entry_hash, AuditChainStatus, AuditEntry, AuditPin};
use crate::export::{ExportBundle, ExportSummary, EXPORT_FORMAT, EXPORT_NOTE};
use crate::records::{
    AnalystFeedbackRecord, BreakGlassTokenRecord, CircuitStateRecord, ContainmentRecord,
    ContainmentSummary, ContextTimelineRow, DecisionCursor, DecisionExplanation, DecisionFilter,
    DetectionRecord, DeviceInfo, FleetBlockedHash, IncidentRecord, LicenseCacheEntry,
    ModelRegistryEntry, PlaybookRunRecord, QuarantinedFileRecord, RecentDecision, RecoveryMetrics,
    StorageStats, StoredDetection, StoredEvent, VirtualPatchRecord,
};
use rusqlite::types::ValueRef;
use rusqlite::{params, Connection, OptionalExtension};
use securitai_core::{time, Evidence, SecurityEvent};
use securitai_policy::{Policy, PolicyDecision};
use securitai_risk::AnalysisStatus;
use securitai_rules::Rule;
use securitai_throttle::{Scope, StoredThrottle};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};
use thiserror::Error;

/// Schema version this build understands.
pub const SUPPORTED_SCHEMA_VERSION: i64 = 5;

const MIGRATION_1: &str = include_str!("../migrations/001_initial.sql");
const MIGRATION_2: &str = include_str!("../migrations/002_transactions.sql");
const MIGRATION_3: &str = include_str!("../migrations/003_query_indexes.sql");
const MIGRATION_4: &str = include_str!("../migrations/004_virtual_patch_expiry.sql");
const MIGRATION_5: &str = include_str!("../migrations/005_zeroday_ops.sql");

#[derive(Debug, Error)]
pub enum StorageError {
    #[error("database error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("serialisation error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
    #[error("stored value could not be decoded: {0}")]
    Decode(String),
    #[error("database schema version {found} is newer than this build supports ({supported})")]
    SchemaTooNew { found: i64, supported: i64 },
    #[error("event {0} is not stored; cannot attach a detection")]
    UnknownEvent(String),
}

fn insert_event_row(
    conn: &Connection,
    event: &SecurityEvent,
    raw_json: &str,
) -> Result<(), StorageError> {
    conn.execute(
        "INSERT OR REPLACE INTO events
         (event_id, timestamp, source, event_type, subject_json, features_json,
          context_id, priority, raw_json, ingested_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
        params![
            event.event_id.as_string(),
            event.timestamp,
            event.source.as_str(),
            event.event_type.as_str(),
            serde_json::to_string(&event.subject)?,
            serde_json::to_string(&event.features)?,
            event.context_id,
            event.priority.as_str(),
            raw_json,
            time::now_millis(),
        ],
    )?;
    Ok(())
}

fn insert_detection_row(
    conn: &Connection,
    detection: &DetectionRecord,
) -> Result<(), StorageError> {
    conn.execute(
        "INSERT OR REPLACE INTO detections
         (detection_id, event_id, decided_at, decision, risk_score, confidence,
          uncertainty, analysis_source, analysis_status, matched_rules_json,
          evidence_json, reason, analysis_failure)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
        params![
            detection.detection_id,
            detection.event_id.as_string(),
            detection.decided_at,
            detection.decision.as_str(),
            detection.assessment.risk_score as f64,
            detection.assessment.confidence as f64,
            detection.assessment.uncertainty as f64,
            detection.assessment.analysis_source,
            detection.assessment.status.as_str(),
            serde_json::to_string(&detection.matched_rule_ids)?,
            serde_json::to_string(&detection.assessment.evidence)?,
            detection.reason,
            if detection.analysis_failure { 1 } else { 0 },
        ],
    )?;
    Ok(())
}

fn insert_fingerprint_row(
    conn: &Connection,
    detection_id: &str,
    fingerprint_json: &str,
) -> Result<(), StorageError> {
    conn.execute(
        "INSERT INTO decision_fingerprints (detection_id, fingerprint_json, recorded_at)
         VALUES (?1, ?2, ?3)
         ON CONFLICT(detection_id) DO UPDATE SET
            fingerprint_json = excluded.fingerprint_json,
            recorded_at = excluded.recorded_at",
        params![detection_id, fingerprint_json, time::now_millis()],
    )?;
    Ok(())
}

pub struct Storage {
    conn: Mutex<Connection>,
    path: PathBuf,
    in_memory: bool,
    /// Seals captured bodies at rest; `None` only for in-memory databases or
    /// when the operator explicitly turned encryption off.
    cipher: Option<crate::crypto::BodyCipher>,
}

impl Storage {
    /// Opens (creating if needed) the database at `path` and runs migrations.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, StorageError> {
        let path = path.as_ref().to_path_buf();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let conn = Connection::open(&path)?;
        let cipher = if crate::crypto::enabled() {
            let key_dir = path
                .parent()
                .filter(|parent| !parent.as_os_str().is_empty())
                .map(Path::to_path_buf)
                .unwrap_or_else(|| PathBuf::from("."));
            Some(crate::crypto::BodyCipher::load_or_create(&key_dir)?)
        } else {
            None
        };
        let storage = Self {
            conn: Mutex::new(conn),
            path,
            in_memory: false,
            cipher,
        };
        storage.configure()?;
        storage.migrate()?;
        Ok(storage)
    }

    /// In-memory database, used by tests.
    pub fn open_in_memory() -> Result<Self, StorageError> {
        let conn = Connection::open_in_memory()?;
        let storage = Self {
            conn: Mutex::new(conn),
            path: PathBuf::from(":memory:"),
            in_memory: true,
            cipher: None,
        };
        storage.configure()?;
        storage.migrate()?;
        Ok(storage)
    }

    /// The body sealer, when bodies are encrypted at rest.
    pub fn body_cipher(&self) -> Option<&crate::crypto::BodyCipher> {
        self.cipher.as_ref()
    }

    fn configure(&self) -> Result<(), StorageError> {
        let conn = self.lock();
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        conn.execute_batch("PRAGMA foreign_keys = ON;")?;
        if !self.in_memory {
            // WAL keeps readers (dashboard, CLI) from blocking the engine.
            // The 8 MiB page cache and 64 MiB mapping cap keep a 7.5 GiB
            // low-spec host bounded; SQLite's defaults are tuned for much
            // larger databases. The WAL cap stops a long-running poll from
            // accumulating checkpoints without bound.
            conn.execute_batch(
                "PRAGMA journal_mode = WAL;
                 PRAGMA synchronous = NORMAL;
                 PRAGMA cache_size = -8192;
                 PRAGMA mmap_size = 67108864;
                 PRAGMA wal_autocheckpoint = 512;
                 PRAGMA journal_size_limit = 33554432;",
            )?;
        }
        // Decision fingerprints live in their own additive table. Creating
        // it on open keeps an older build (which ignores it) compatible:
        // no `user_version` bump and no column rewrite of `detections`.
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS decision_fingerprints (
                 detection_id TEXT PRIMARY KEY,
                 fingerprint_json TEXT NOT NULL,
                 recorded_at INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS client_throttle (
                 client_key TEXT PRIMARY KEY,
                 banned_until INTEGER NOT NULL,
                 strikes INTEGER NOT NULL,
                 last_seen INTEGER NOT NULL,
                 reason TEXT NOT NULL,
                 scope TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS containment_actions (
                 containment_id TEXT PRIMARY KEY,
                 detection_id TEXT,
                 event_id TEXT,
                 original_path TEXT NOT NULL,
                 stored_path TEXT,
                 sha256 TEXT NOT NULL,
                 size_bytes INTEGER NOT NULL,
                 original_mode INTEGER,
                 source TEXT NOT NULL,
                 decision TEXT NOT NULL,
                 reason TEXT,
                 dry_run INTEGER NOT NULL DEFAULT 0,
                 original_removed INTEGER NOT NULL DEFAULT 0,
                 created_at INTEGER NOT NULL,
                 expires_at INTEGER,
                 released_at INTEGER,
                 released_by TEXT,
                 second_approver TEXT,
                 release_reason TEXT
             );
             CREATE INDEX IF NOT EXISTS idx_containment_created
                 ON containment_actions(created_at DESC);
             CREATE INDEX IF NOT EXISTS idx_containment_event
                 ON containment_actions(event_id);
             CREATE INDEX IF NOT EXISTS idx_containment_sha
                 ON containment_actions(sha256);
             CREATE TABLE IF NOT EXISTS fleet_blocked_hashes (
                 sha256 TEXT PRIMARY KEY,
                 source TEXT NOT NULL,
                 first_seen INTEGER NOT NULL,
                 last_seen INTEGER NOT NULL,
                 hits INTEGER NOT NULL DEFAULT 1
             );",
        )?;
        // Additive column: a database created before dual approval keeps
        // working, and an older build ignores the extra column.
        let _ = conn.execute(
            "ALTER TABLE containment_actions ADD COLUMN second_approver TEXT",
            [],
        );
        Ok(())
    }

    /// Connection guard for the sibling `transactions` module.
    pub(crate) fn connection(&self) -> MutexGuard<'_, Connection> {
        self.lock()
    }

    fn lock(&self) -> MutexGuard<'_, Connection> {
        self.conn
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Applies pending migrations. Idempotent.
    pub fn migrate(&self) -> Result<i64, StorageError> {
        let mut conn = self.lock();
        let current: i64 = conn.query_row("PRAGMA user_version", [], |row| row.get(0))?;
        if current > SUPPORTED_SCHEMA_VERSION {
            return Err(StorageError::SchemaTooNew {
                found: current,
                supported: SUPPORTED_SCHEMA_VERSION,
            });
        }
        let current: i64 = conn.query_row("PRAGMA user_version", [], |row| row.get(0))?;
        if current < 1 {
            let tx = conn.transaction()?;
            tx.execute_batch(MIGRATION_1)?;
            tx.execute(
                "INSERT OR IGNORE INTO schema_migrations(version, applied_at) VALUES (1, ?1)",
                params![time::now_millis()],
            )?;
            tx.execute_batch("PRAGMA user_version = 1;")?;
            tx.commit()?;
        }
        let current: i64 = conn.query_row("PRAGMA user_version", [], |row| row.get(0))?;
        if current < 2 {
            let tx = conn.transaction()?;
            tx.execute_batch(MIGRATION_2)?;
            tx.execute(
                "INSERT OR IGNORE INTO schema_migrations(version, applied_at) VALUES (2, ?1)",
                params![time::now_millis()],
            )?;
            tx.execute_batch("PRAGMA user_version = 2;")?;
            tx.commit()?;
        }
        let current: i64 = conn.query_row("PRAGMA user_version", [], |row| row.get(0))?;
        if current < 3 {
            let tx = conn.transaction()?;
            tx.execute_batch(MIGRATION_3)?;
            tx.execute(
                "INSERT OR IGNORE INTO schema_migrations(version, applied_at) VALUES (3, ?1)",
                params![time::now_millis()],
            )?;
            tx.execute_batch("PRAGMA user_version = 3;")?;
            tx.commit()?;
        }
        let current: i64 = conn.query_row("PRAGMA user_version", [], |row| row.get(0))?;
        if current < 4 {
            let tx = conn.transaction()?;
            tx.execute_batch(MIGRATION_4)?;
            tx.execute(
                "INSERT OR IGNORE INTO schema_migrations(version, applied_at) VALUES (4, ?1)",
                params![time::now_millis()],
            )?;
            tx.execute_batch("PRAGMA user_version = 4;")?;
            tx.commit()?;
        }
        let current: i64 = conn.query_row("PRAGMA user_version", [], |row| row.get(0))?;
        if current < 5 {
            let tx = conn.transaction()?;
            tx.execute_batch(MIGRATION_5)?;
            tx.execute(
                "INSERT OR IGNORE INTO schema_migrations(version, applied_at) VALUES (5, ?1)",
                params![time::now_millis()],
            )?;
            tx.execute_batch("PRAGMA user_version = 5;")?;
            tx.commit()?;
        }
        let version: i64 = conn.query_row("PRAGMA user_version", [], |row| row.get(0))?;
        Ok(version)
    }

    pub fn schema_version(&self) -> Result<i64, StorageError> {
        let conn = self.lock();
        Ok(conn.query_row("PRAGMA user_version", [], |row| row.get(0))?)
    }

    // ----------------------------------------------------------------- events

    pub fn insert_event(&self, event: &SecurityEvent) -> Result<(), StorageError> {
        let conn = self.lock();
        conn.execute(
            "INSERT OR REPLACE INTO events
             (event_id, timestamp, source, event_type, subject_json, features_json,
              context_id, priority, raw_json, ingested_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                event.event_id.as_string(),
                event.timestamp,
                event.source.as_str(),
                event.event_type.as_str(),
                serde_json::to_string(&event.subject)?,
                serde_json::to_string(&event.features)?,
                event.context_id,
                event.priority.as_str(),
                serde_json::to_string(event)?,
                time::now_millis(),
            ],
        )?;
        Ok(())
    }

    /// Inserts the event and its detection in one transaction.
    pub fn record_evaluation(
        &self,
        event: &SecurityEvent,
        detection: &DetectionRecord,
    ) -> Result<(), StorageError> {
        let event_json = serde_json::to_string(event)?;
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        insert_event_row(&tx, event, &event_json)?;
        insert_detection_row(&tx, detection)?;
        tx.commit()?;
        Ok(())
    }

    /// Inserts the event, detection and replay fingerprint in one transaction.
    /// Reuses the already-serialised event JSON from the caller so the hot path
    /// serialises and commits once instead of twice.
    pub fn record_evaluation_with_fingerprint(
        &self,
        event: &SecurityEvent,
        event_json: &str,
        detection: &DetectionRecord,
        fingerprint_json: &str,
    ) -> Result<(), StorageError> {
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        insert_event_row(&tx, event, event_json)?;
        insert_detection_row(&tx, detection)?;
        insert_fingerprint_row(&tx, &detection.detection_id, fingerprint_json)?;
        tx.commit()?;
        Ok(())
    }

    /// One stored event by id, for read-only diagnostics such as the tail monitor.
    pub fn event_by_id(&self, event_id: &str) -> Result<Option<SecurityEvent>, StorageError> {
        let conn = self.lock();
        let raw = conn
            .query_row(
                "SELECT raw_json FROM events WHERE event_id = ?1",
                params![event_id],
                |row| row.get::<_, String>(0),
            )
            .optional()?;
        match raw {
            Some(raw) => Ok(Some(serde_json::from_str(&raw)?)),
            None => Ok(None),
        }
    }

    pub fn list_events(&self, limit: usize) -> Result<Vec<StoredEvent>, StorageError> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT raw_json, ingested_at FROM events ORDER BY timestamp DESC, rowid DESC LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit as i64], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
        })?;
        let mut events = Vec::new();
        for row in rows {
            let (raw, ingested_at) = row?;
            let event: SecurityEvent = serde_json::from_str(&raw)?;
            events.push(StoredEvent { event, ingested_at });
        }
        Ok(events)
    }

    pub fn list_detections(&self, limit: usize) -> Result<Vec<StoredDetection>, StorageError> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT detection_id, event_id, decided_at, decision, risk_score, confidence,
                    uncertainty, analysis_source, analysis_status, matched_rules_json,
                    evidence_json, reason, analysis_failure
             FROM detections ORDER BY decided_at DESC, rowid DESC LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit as i64], |row| {
            Ok(RawDetection {
                detection_id: row.get(0)?,
                event_id: row.get(1)?,
                decided_at: row.get(2)?,
                decision: row.get(3)?,
                risk_score: row.get(4)?,
                confidence: row.get(5)?,
                uncertainty: row.get(6)?,
                analysis_source: row.get(7)?,
                analysis_status: row.get(8)?,
                matched_rules_json: row.get(9)?,
                evidence_json: row.get(10)?,
                reason: row.get(11)?,
                analysis_failure: row.get::<_, i64>(12)? != 0,
            })
        })?;

        let mut detections = Vec::new();
        for row in rows {
            detections.push(row?.into_stored()?);
        }
        Ok(detections)
    }

    /// One stored decision, its event, and audit entries tied to that event.
    pub fn explain_decision(
        &self,
        detection_id: &str,
    ) -> Result<DecisionExplanation, StorageError> {
        let (detection, event, ingested_at) = {
            let conn = self.lock();
            let mut stmt = conn.prepare(
                "SELECT d.detection_id, d.event_id, d.decided_at, d.decision, d.risk_score,
                        d.confidence, d.uncertainty, d.analysis_source, d.analysis_status,
                        d.matched_rules_json, d.evidence_json, d.reason, d.analysis_failure,
                        e.raw_json, e.ingested_at
                 FROM detections d JOIN events e ON e.event_id = d.event_id
                 WHERE d.detection_id = ?1",
            )?;
            let (raw, raw_json, ingested_at) = stmt
                .query_row(params![detection_id], |row| {
                    Ok((
                        RawDetection {
                            detection_id: row.get(0)?,
                            event_id: row.get(1)?,
                            decided_at: row.get(2)?,
                            decision: row.get(3)?,
                            risk_score: row.get(4)?,
                            confidence: row.get(5)?,
                            uncertainty: row.get(6)?,
                            analysis_source: row.get(7)?,
                            analysis_status: row.get(8)?,
                            matched_rules_json: row.get(9)?,
                            evidence_json: row.get(10)?,
                            reason: row.get(11)?,
                            analysis_failure: row.get::<_, i64>(12)? != 0,
                        },
                        row.get::<_, String>(13)?,
                        row.get::<_, i64>(14)?,
                    ))
                })
                .optional()?
                .ok_or_else(|| {
                    StorageError::Decode(format!("unknown detection '{detection_id}'"))
                })?;
            let event: SecurityEvent = serde_json::from_str(&raw_json)?;
            (raw.into_stored()?, event, ingested_at)
        };
        let audit = self.audit_for_target(&event.event_id.as_string(), 20)?;
        Ok(DecisionExplanation {
            detection,
            event,
            ingested_at,
            audit,
        })
    }

    /// Stores what shaped one decision (`decision replay`).
    pub fn set_detection_fingerprint(
        &self,
        detection_id: &str,
        fingerprint_json: &str,
    ) -> Result<(), StorageError> {
        let conn = self.lock();
        insert_fingerprint_row(&conn, detection_id, fingerprint_json)
    }

    /// The fingerprint recorded with a detection, when one exists.
    pub fn detection_fingerprint(
        &self,
        detection_id: &str,
    ) -> Result<Option<String>, StorageError> {
        let conn = self.lock();
        Ok(conn
            .query_row(
                "SELECT fingerprint_json FROM decision_fingerprints WHERE detection_id = ?1",
                params![detection_id],
                |row| row.get(0),
            )
            .optional()?)
    }

    /// Persists a temporary client ban. The key is a SHA-256 digest; the
    /// address itself is never stored here.
    pub fn save_throttle(&self, record: &StoredThrottle) -> Result<(), StorageError> {
        let conn = self.lock();
        conn.execute(
            "INSERT INTO client_throttle
                (client_key, banned_until, strikes, last_seen, reason, scope)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(client_key) DO UPDATE SET
                banned_until = excluded.banned_until,
                strikes = excluded.strikes,
                last_seen = excluded.last_seen,
                reason = excluded.reason,
                scope = excluded.scope",
            params![
                record.client_key,
                record.banned_until,
                record.strikes as i64,
                record.last_seen,
                record.reason,
                record.scope.as_str(),
            ],
        )?;
        Ok(())
    }

    /// Bans saved by this or another gateway process. Expired rows are pruned
    /// on read so the table cannot grow without bound.
    pub fn throttle_records(
        &self,
        active_only: bool,
        now: i64,
    ) -> Result<Vec<StoredThrottle>, StorageError> {
        let conn = self.lock();
        conn.execute(
            "DELETE FROM client_throttle WHERE banned_until <= ?1",
            params![now],
        )?;
        let mut statement = conn.prepare(
            "SELECT client_key, banned_until, strikes, last_seen, reason, scope
             FROM client_throttle
             WHERE (?2 = 0 OR banned_until > ?1)
             ORDER BY banned_until DESC",
        )?;
        let rows = statement.query_map(
            params![now, if active_only { 1_i64 } else { 0_i64 }],
            |row| {
                let scope: String = row.get(5)?;
                Ok(StoredThrottle {
                    client_key: row.get(0)?,
                    banned_until: row.get(1)?,
                    strikes: row.get::<_, i64>(2)?.max(0) as u32,
                    last_seen: row.get(3)?,
                    reason: row.get(4)?,
                    scope: Scope::parse(&scope).unwrap_or(Scope::Both),
                })
            },
        )?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// Lifts a ban, for `securitai throttle unban`.
    pub fn delete_throttle(&self, client_key: &str) -> Result<bool, StorageError> {
        let conn = self.lock();
        Ok(conn.execute(
            "DELETE FROM client_throttle WHERE client_key = ?1",
            params![client_key],
        )? > 0)
    }

    /// One incident by id.
    pub fn incident(&self, incident_id: &str) -> Result<Option<IncidentRecord>, StorageError> {
        let conn = self.lock();
        Ok(conn
            .query_row(
                "SELECT incident_id, title, severity, status, context_id, first_seen, last_seen, event_count
                 FROM incidents WHERE incident_id = ?1",
                params![incident_id],
                |row| {
                    Ok(IncidentRecord {
                        incident_id: row.get(0)?,
                        title: row.get(1)?,
                        severity: row.get(2)?,
                        status: row.get(3)?,
                        context_id: row.get(4)?,
                        first_seen: row.get(5)?,
                        last_seen: row.get(6)?,
                        event_count: row.get(7)?,
                    })
                },
            )
            .optional()?)
    }

    /// Correlated events of one context with their decisions, oldest first.
    pub fn context_timeline(
        &self,
        context_id: &str,
        limit: usize,
    ) -> Result<Vec<ContextTimelineRow>, StorageError> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT e.event_id, e.timestamp, e.event_type, d.decision, d.risk_score, e.raw_json
             FROM events e LEFT JOIN detections d ON d.event_id = e.event_id
             WHERE e.context_id = ?1
             ORDER BY e.timestamp ASC, e.rowid ASC LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![context_id, limit as i64], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, Option<String>>(3)?,
                row.get::<_, Option<f32>>(4)?,
                row.get::<_, String>(5)?,
            ))
        })?;
        let mut timeline = Vec::new();
        for row in rows {
            let (event_id, timestamp, event_type, decision, risk_score, raw) = row?;
            let event: SecurityEvent = serde_json::from_str(&raw)?;
            let decision = decision.and_then(|value| {
                serde_json::from_value::<PolicyDecision>(serde_json::Value::String(value)).ok()
            });
            timeline.push(ContextTimelineRow {
                event_id,
                timestamp,
                event_type,
                decision,
                risk_score,
                summary: event.summary(),
            });
        }
        Ok(timeline)
    }

    /// Event decisions by protocol. `uninspected` means the event has no
    /// detection, or its analysis status is partial/failed.
    pub fn decision_overview_by_protocol(&self) -> Result<serde_json::Value, StorageError> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT
                CASE
                    WHEN e.event_type IN ('http_request', 'api_request', 'http_response') THEN 'HTTP'
                    WHEN e.event_type = 'dns_query' THEN 'DNS'
                    WHEN e.event_type = 'network_connection'
                         AND lower(coalesce(json_extract(e.features_json, '$.protocol'), '')) = 'smb'
                        THEN 'SMB'
                    WHEN e.event_type = 'network_connection' THEN 'TCP'
                    ELSE 'OTHER'
                END AS protocol,
                COALESCE(d.decision, 'none'),
                COALESCE(d.analysis_status, 'missing'),
                COALESCE(d.analysis_failure, 0),
                COUNT(*)
             FROM events e
             LEFT JOIN detections d ON d.event_id = e.event_id
             GROUP BY 1, 2, 3, 4",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, i64>(3)?,
                row.get::<_, i64>(4)?,
            ))
        })?;

        let mut counts: std::collections::BTreeMap<String, ProtocolCounts> =
            std::collections::BTreeMap::new();
        for name in ["HTTP", "TCP", "DNS", "SMB", "OTHER"] {
            counts.insert(name.to_string(), ProtocolCounts::default());
        }
        for row in rows {
            let (protocol, decision, analysis_status, failure, count) = row?;
            let count = count as u64;
            let entry = counts.entry(protocol).or_default();
            entry.observed += count;
            match decision.as_str() {
                "allow" | "allow_and_log" => entry.allowed += count,
                "hold" => entry.held += count,
                "block" => entry.blocked += count,
                _ => {}
            }
            if analysis_status != "complete" || failure != 0 {
                entry.uninspected += count;
            }
        }

        let mut out = serde_json::Map::new();
        for (protocol, counts) in counts {
            out.insert(
                protocol,
                serde_json::json!({
                    "observed": counts.observed,
                    "allowed": counts.allowed,
                    "held": counts.held,
                    "blocked": counts.blocked,
                    "not_blocked": counts.observed.saturating_sub(counts.blocked),
                    "uninspected": counts.uninspected,
                }),
            );
        }
        Ok(serde_json::Value::Object(out))
    }

    /// Most recent detections joined with their events, for the legacy tail.
    pub fn recent_decisions(&self, limit: usize) -> Result<Vec<RecentDecision>, StorageError> {
        self.latest_decisions(limit, &DecisionFilter::default())
    }

    /// Latest matching detections, newest first, for the initial tail backlog.
    pub fn latest_decisions(
        &self,
        limit: usize,
        filter: &DecisionFilter,
    ) -> Result<Vec<RecentDecision>, StorageError> {
        let conn = self.lock();
        let protocols = serde_json::to_string(&filter.protocols)?;
        let decisions = serde_json::to_string(&filter.decisions)?;
        let mut stmt = conn.prepare(
            "SELECT d.detection_id, d.event_id, d.decided_at, d.decision, d.risk_score,
                    d.analysis_status, d.analysis_source, d.reason, e.raw_json, d.rowid
             FROM detections d JOIN events e ON e.event_id = d.event_id
             WHERE (?1 = '[]' OR CASE
                    WHEN e.event_type IN ('http_request', 'api_request', 'http_response') THEN 'HTTP'
                    WHEN e.event_type = 'dns_query' THEN 'DNS'
                    WHEN e.event_type = 'network_connection'
                         AND lower(coalesce(json_extract(e.features_json, '$.protocol'), '')) = 'smb'
                        THEN 'SMB'
                    WHEN e.event_type = 'network_connection' THEN 'TCP'
                    ELSE 'OTHER'
                  END IN (SELECT value FROM json_each(?1)))
               AND (?2 = '[]' OR d.decision IN (SELECT value FROM json_each(?2)))
             ORDER BY d.decided_at DESC, d.rowid DESC LIMIT ?3",
        )?;
        let rows = stmt.query_map(
            params![protocols, decisions, limit as i64],
            decision_from_row,
        )?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// Matching detections strictly after a `(decided_at, rowid)` cursor, in
    /// ascending order. The cursor is what makes tail resumable without gaps.
    pub fn decisions_after(
        &self,
        cursor: DecisionCursor,
        limit: usize,
        filter: &DecisionFilter,
    ) -> Result<Vec<RecentDecision>, StorageError> {
        let conn = self.lock();
        let protocols = serde_json::to_string(&filter.protocols)?;
        let decisions = serde_json::to_string(&filter.decisions)?;
        let mut stmt = conn.prepare(
            "SELECT d.detection_id, d.event_id, d.decided_at, d.decision, d.risk_score,
                    d.analysis_status, d.analysis_source, d.reason, e.raw_json, d.rowid
             FROM detections d JOIN events e ON e.event_id = d.event_id
             WHERE (?1 = '[]' OR CASE
                    WHEN e.event_type IN ('http_request', 'api_request', 'http_response') THEN 'HTTP'
                    WHEN e.event_type = 'dns_query' THEN 'DNS'
                    WHEN e.event_type = 'network_connection'
                         AND lower(coalesce(json_extract(e.features_json, '$.protocol'), '')) = 'smb'
                        THEN 'SMB'
                    WHEN e.event_type = 'network_connection' THEN 'TCP'
                    ELSE 'OTHER'
                  END IN (SELECT value FROM json_each(?1)))
               AND (?2 = '[]' OR d.decision IN (SELECT value FROM json_each(?2)))
               AND (d.decided_at > ?3 OR (d.decided_at = ?3 AND d.rowid > ?4))
             ORDER BY d.decided_at ASC, d.rowid ASC LIMIT ?5",
        )?;
        let rows = stmt.query_map(
            params![
                protocols,
                decisions,
                cursor.decided_at,
                cursor.rowid,
                limit as i64
            ],
            decision_from_row,
        )?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    // ------------------------------------------------------------------ rules

    /// Inserts or replaces a rule. A rule without an integrity digest is
    /// signed here, so every row in the database is self-verifying.
    pub fn upsert_rule(&self, rule: &Rule) -> Result<(), StorageError> {
        let signed = if rule.integrity.is_some() {
            rule.clone()
        } else {
            rule.clone().with_integrity()
        };
        let rule = &signed;
        let conn = self.lock();
        conn.execute(
            "INSERT INTO rules
             (rule_id, version, enabled, priority, document_json, integrity, source, license, installed_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
             ON CONFLICT(rule_id) DO UPDATE SET
                version = excluded.version,
                enabled = excluded.enabled,
                priority = excluded.priority,
                document_json = excluded.document_json,
                integrity = excluded.integrity,
                source = excluded.source,
                license = excluded.license",
            params![
                rule.id,
                rule.version,
                if rule.enabled { 1 } else { 0 },
                rule.priority,
                serde_json::to_string(rule)?,
                rule.integrity.clone().unwrap_or_else(|| rule.compute_integrity()),
                rule.metadata.source,
                rule.metadata.license,
                time::now_millis(),
            ],
        )?;
        Ok(())
    }

    pub fn list_rules(&self) -> Result<Vec<Rule>, StorageError> {
        let conn = self.lock();
        let mut stmt = conn.prepare("SELECT document_json FROM rules ORDER BY rule_id")?;
        let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
        let mut rules = Vec::new();
        for row in rows {
            rules.push(serde_json::from_str(&row?)?);
        }
        Ok(rules)
    }

    pub fn set_rule_enabled(&self, rule_id: &str, enabled: bool) -> Result<bool, StorageError> {
        let conn = self.lock();
        let changed = conn.execute(
            "UPDATE rules SET enabled = ?2,
                document_json = json_set(document_json, '$.enabled', json(?3))
             WHERE rule_id = ?1",
            params![
                rule_id,
                if enabled { 1 } else { 0 },
                if enabled { "true" } else { "false" }
            ],
        )?;
        Ok(changed > 0)
    }

    pub fn delete_rule(&self, rule_id: &str) -> Result<bool, StorageError> {
        let conn = self.lock();
        Ok(conn.execute("DELETE FROM rules WHERE rule_id = ?1", params![rule_id])? > 0)
    }

    /// Sets or clears the expiry of one rule. `None` makes it permanent.
    pub fn set_rule_expiry(
        &self,
        rule_id: &str,
        expires_at: Option<i64>,
    ) -> Result<bool, StorageError> {
        let conn = self.lock();
        let changed = conn.execute(
            "UPDATE rules SET expires_at = ?2 WHERE rule_id = ?1",
            params![rule_id, expires_at],
        )?;
        Ok(changed > 0)
    }

    /// Rule ids whose virtual patch TTL has passed, oldest expiry first.
    pub fn expired_rule_ids(&self, now: i64) -> Result<Vec<String>, StorageError> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT rule_id FROM rules
              WHERE expires_at IS NOT NULL AND expires_at <= ?1
              ORDER BY expires_at, rule_id",
        )?;
        let rows = stmt.query_map(params![now], |row| row.get::<_, String>(0))?;
        let mut ids = Vec::new();
        for row in rows {
            ids.push(row?);
        }
        Ok(ids)
    }

    /// Rules installed with an expiry (virtual patches).
    pub fn list_virtual_patches(&self) -> Result<Vec<VirtualPatchRecord>, StorageError> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT rule_id, document_json, expires_at, installed_at, enabled
               FROM rules WHERE expires_at IS NOT NULL
              ORDER BY expires_at, rule_id",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, i64>(2)?,
                row.get::<_, i64>(3)?,
                row.get::<_, i64>(4)?,
            ))
        })?;
        let mut raw = Vec::new();
        for row in rows {
            raw.push(row?);
        }
        drop(stmt);
        drop(conn);
        let mut patches = Vec::new();
        for (rule_id, document, expires_at, installed_at, enabled) in raw {
            let rule: Rule = serde_json::from_str(&document)?;
            patches.push(VirtualPatchRecord {
                rule_id,
                name: rule.name,
                expires_at,
                installed_at,
                enabled: enabled != 0,
            });
        }
        Ok(patches)
    }

    // --------------------------------------------------------------- policies

    pub fn save_policy(&self, policy: &Policy) -> Result<(), StorageError> {
        let conn = self.lock();
        conn.execute(
            "INSERT INTO policies (policy_id, name, scope, version, config_json, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(policy_id) DO UPDATE SET
                name = excluded.name,
                version = excluded.version,
                config_json = excluded.config_json,
                updated_at = excluded.updated_at",
            params![
                policy.id,
                policy.name,
                if policy.advanced.is_some() {
                    "advanced"
                } else {
                    "basic"
                },
                policy.version,
                serde_json::to_string(policy)?,
                time::now_millis(),
            ],
        )?;
        Ok(())
    }

    pub fn load_policy(&self, policy_id: &str) -> Result<Option<Policy>, StorageError> {
        let conn = self.lock();
        let raw: Option<String> = conn
            .query_row(
                "SELECT config_json FROM policies WHERE policy_id = ?1",
                params![policy_id],
                |row| row.get(0),
            )
            .optional()?;
        match raw {
            Some(raw) => Ok(Some(serde_json::from_str(&raw)?)),
            None => Ok(None),
        }
    }

    // ------------------------------------------- read-only phase 2/5/6 tables

    pub fn list_incidents(&self, limit: usize) -> Result<Vec<IncidentRecord>, StorageError> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT incident_id, title, severity, status, context_id, first_seen, last_seen, event_count
             FROM incidents ORDER BY last_seen DESC LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit as i64], |row| {
            Ok(IncidentRecord {
                incident_id: row.get(0)?,
                title: row.get(1)?,
                severity: row.get(2)?,
                status: row.get(3)?,
                context_id: row.get(4)?,
                first_seen: row.get(5)?,
                last_seen: row.get(6)?,
                event_count: row.get(7)?,
            })
        })?;
        let mut items = Vec::new();
        for row in rows {
            items.push(row?);
        }
        Ok(items)
    }

    pub fn list_quarantined_files(
        &self,
        limit: usize,
    ) -> Result<Vec<QuarantinedFileRecord>, StorageError> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT quarantine_id, original_path, stored_path, sha256, size_bytes, reason,
                    quarantined_at, restored_at
             FROM quarantined_files ORDER BY quarantined_at DESC LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit as i64], |row| {
            Ok(QuarantinedFileRecord {
                quarantine_id: row.get(0)?,
                original_path: row.get(1)?,
                stored_path: row.get(2)?,
                sha256: row.get(3)?,
                size_bytes: row.get(4)?,
                reason: row.get(5)?,
                quarantined_at: row.get(6)?,
                restored_at: row.get(7)?,
            })
        })?;
        let mut items = Vec::new();
        for row in rows {
            items.push(row?);
        }
        Ok(items)
    }

    pub fn list_models(&self) -> Result<Vec<ModelRegistryEntry>, StorageError> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT model_id, name, version, status, integrity, path, installed_at
             FROM model_registry ORDER BY installed_at DESC",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(ModelRegistryEntry {
                model_id: row.get(0)?,
                name: row.get(1)?,
                version: row.get(2)?,
                status: row.get(3)?,
                integrity: row.get(4)?,
                path: row.get(5)?,
                installed_at: row.get(6)?,
            })
        })?;
        let mut items = Vec::new();
        for row in rows {
            items.push(row?);
        }
        Ok(items)
    }

    // ------------------------------------------------------------- quarantine

    pub fn insert_quarantine(&self, record: &QuarantinedFileRecord) -> Result<(), StorageError> {
        let conn = self.lock();
        conn.execute(
            "INSERT OR REPLACE INTO quarantined_files
             (quarantine_id, original_path, stored_path, sha256, size_bytes, reason,
              quarantined_at, restored_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                record.quarantine_id,
                record.original_path,
                record.stored_path,
                record.sha256,
                record.size_bytes,
                record.reason,
                record.quarantined_at,
                record.restored_at,
            ],
        )?;
        Ok(())
    }

    pub fn quarantined_file(
        &self,
        quarantine_id: &str,
    ) -> Result<Option<QuarantinedFileRecord>, StorageError> {
        let conn = self.lock();
        Ok(conn
            .query_row(
                "SELECT quarantine_id, original_path, stored_path, sha256, size_bytes, reason,
                        quarantined_at, restored_at
                 FROM quarantined_files WHERE quarantine_id = ?1",
                params![quarantine_id],
                |row| {
                    Ok(QuarantinedFileRecord {
                        quarantine_id: row.get(0)?,
                        original_path: row.get(1)?,
                        stored_path: row.get(2)?,
                        sha256: row.get(3)?,
                        size_bytes: row.get(4)?,
                        reason: row.get(5)?,
                        quarantined_at: row.get(6)?,
                        restored_at: row.get(7)?,
                    })
                },
            )
            .optional()?)
    }

    pub fn mark_quarantine_restored(
        &self,
        quarantine_id: &str,
        restored_at: i64,
    ) -> Result<bool, StorageError> {
        let conn = self.lock();
        Ok(conn.execute(
            "UPDATE quarantined_files SET restored_at = ?2 WHERE quarantine_id = ?1",
            params![quarantine_id, restored_at],
        )? > 0)
    }

    pub fn delete_quarantine_row(&self, quarantine_id: &str) -> Result<bool, StorageError> {
        let conn = self.lock();
        Ok(conn.execute(
            "DELETE FROM quarantined_files WHERE quarantine_id = ?1",
            params![quarantine_id],
        )? > 0)
    }

    // ----------------------------------------------------------- containment

    pub fn insert_containment(&self, record: &ContainmentRecord) -> Result<(), StorageError> {
        let conn = self.lock();
        conn.execute(
            "INSERT OR REPLACE INTO containment_actions
             (containment_id, detection_id, event_id, original_path, stored_path, sha256,
              size_bytes, original_mode, source, decision, reason, dry_run, original_removed,
              created_at, expires_at, released_at, released_by, second_approver, release_reason)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19)",
            params![
                record.containment_id,
                record.detection_id,
                record.event_id,
                record.original_path,
                record.stored_path,
                record.sha256,
                record.size_bytes,
                record.original_mode,
                record.source,
                record.decision.as_str(),
                record.reason,
                record.dry_run as i64,
                record.original_removed as i64,
                record.created_at,
                record.expires_at,
                record.released_at,
                record.released_by,
                record.second_approver,
                record.release_reason,
            ],
        )?;
        Ok(())
    }

    pub fn containment_action(
        &self,
        containment_id: &str,
    ) -> Result<Option<ContainmentRecord>, StorageError> {
        let conn = self.lock();
        Ok(conn
            .query_row(
                "SELECT containment_id, detection_id, event_id, original_path, stored_path,
                        sha256, size_bytes, original_mode, source, decision, reason, dry_run,
                        original_removed, created_at, expires_at, released_at, released_by, second_approver,
                        release_reason
                 FROM containment_actions WHERE containment_id = ?1",
                params![containment_id],
                containment_from_row,
            )
            .optional()?)
    }

    pub fn list_containment(&self, limit: usize) -> Result<Vec<ContainmentRecord>, StorageError> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT containment_id, detection_id, event_id, original_path, stored_path,
                    sha256, size_bytes, original_mode, source, decision, reason, dry_run,
                    original_removed, created_at, expires_at, released_at, released_by, second_approver,
                    release_reason
             FROM containment_actions ORDER BY created_at DESC, rowid DESC LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit as i64], containment_from_row)?;
        let mut items = Vec::new();
        for row in rows {
            items.push(row?);
        }
        Ok(items)
    }

    /// Containment actions attached to any of these event ids (timeline).
    pub fn containments_for_events(
        &self,
        event_ids: &[String],
    ) -> Result<Vec<ContainmentRecord>, StorageError> {
        if event_ids.is_empty() {
            return Ok(Vec::new());
        }
        let placeholders = (1..=event_ids.len())
            .map(|index| format!("?{index}"))
            .collect::<Vec<_>>()
            .join(", ");
        let sql = format!(
            "SELECT containment_id, detection_id, event_id, original_path, stored_path,
                    sha256, size_bytes, original_mode, source, decision, reason, dry_run,
                    original_removed, created_at, expires_at, released_at, released_by, second_approver,
                    release_reason
             FROM containment_actions WHERE event_id IN ({placeholders})
             ORDER BY created_at ASC LIMIT 200"
        );
        let conn = self.lock();
        let mut stmt = conn.prepare(&sql)?;
        let parameters: Vec<&dyn rusqlite::ToSql> = event_ids
            .iter()
            .map(|value| value as &dyn rusqlite::ToSql)
            .collect();
        let rows = stmt.query_map(parameters.as_slice(), containment_from_row)?;
        let mut items = Vec::new();
        for row in rows {
            items.push(row?);
        }
        Ok(items)
    }

    pub fn mark_containment_released(
        &self,
        containment_id: &str,
        released_at: i64,
        released_by: &str,
        second_approver: &str,
        reason: &str,
    ) -> Result<bool, StorageError> {
        let conn = self.lock();
        Ok(conn.execute(
            "UPDATE containment_actions
                SET released_at = ?2, released_by = ?3, second_approver = ?4, release_reason = ?5
              WHERE containment_id = ?1 AND released_at IS NULL",
            params![
                containment_id,
                released_at,
                released_by,
                second_approver,
                reason
            ],
        )? > 0)
    }

    /// Unreleased actions whose TTL has passed.
    pub fn expired_containments(
        &self,
        now: i64,
        limit: usize,
    ) -> Result<Vec<ContainmentRecord>, StorageError> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT containment_id, detection_id, event_id, original_path, stored_path,
                    sha256, size_bytes, original_mode, source, decision, reason, dry_run,
                    original_removed, created_at, expires_at, released_at, released_by, second_approver,
                    release_reason
             FROM containment_actions
             WHERE released_at IS NULL AND expires_at IS NOT NULL AND expires_at <= ?1
             ORDER BY expires_at ASC LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![now, limit as i64], containment_from_row)?;
        let mut items = Vec::new();
        for row in rows {
            items.push(row?);
        }
        Ok(items)
    }

    pub fn containment_summary(&self) -> Result<ContainmentSummary, StorageError> {
        let conn = self.lock();
        let (total, dry_run, released, original_removed) = conn.query_row(
            "SELECT COUNT(*),
                    COALESCE(SUM(dry_run), 0),
                    COALESCE(SUM(CASE WHEN released_at IS NOT NULL THEN 1 ELSE 0 END), 0),
                    COALESCE(SUM(original_removed), 0)
               FROM containment_actions",
            [],
            |row| {
                Ok((
                    row.get::<_, i64>(0)? as usize,
                    row.get::<_, i64>(1)? as usize,
                    row.get::<_, i64>(2)? as usize,
                    row.get::<_, i64>(3)? as usize,
                ))
            },
        )?;
        Ok(ContainmentSummary {
            total,
            dry_run,
            released,
            original_removed,
        })
    }

    /// Latency and exposure metrics used by the zero-day posture report.
    ///
    /// Averages are `None` until at least one matching row exists, so a fresh
    /// database never reports a fake zero latency.
    pub fn recovery_metrics(&self, now: i64) -> Result<RecoveryMetrics, StorageError> {
        let conn = self.lock();
        let mean_detection_latency_ms: Option<f64> = conn.query_row(
            "SELECT AVG(d.decided_at - e.timestamp)
               FROM detections d JOIN events e ON e.event_id = d.event_id
              WHERE d.decided_at >= e.timestamp",
            [],
            |row| row.get(0),
        )?;
        let mean_time_to_contain_ms: Option<f64> = conn.query_row(
            "SELECT AVG(c.created_at - d.decided_at)
               FROM containment_actions c
               JOIN detections d ON d.detection_id = c.detection_id
              WHERE c.dry_run = 0 AND c.detection_id IS NOT NULL
                AND c.created_at >= d.decided_at",
            [],
            |row| row.get(0),
        )?;
        let (open_containments, oldest_age_ms): (i64, Option<i64>) = conn.query_row(
            "SELECT COUNT(*), MAX(?1 - created_at)
               FROM containment_actions
              WHERE released_at IS NULL AND dry_run = 0",
            params![now],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        Ok(RecoveryMetrics {
            mean_detection_latency_ms,
            mean_time_to_contain_ms,
            oldest_open_containment_ms: oldest_age_ms,
            open_containments: open_containments.max(0) as usize,
        })
    }

    // ------------------------------------------------------- fleet hash list

    pub fn upsert_blocked_hash(
        &self,
        sha256: &str,
        source: &str,
        at: i64,
    ) -> Result<(), StorageError> {
        let conn = self.lock();
        conn.execute(
            "INSERT INTO fleet_blocked_hashes (sha256, source, first_seen, last_seen, hits)
             VALUES (?1, ?2, ?3, ?3, 1)
             ON CONFLICT(sha256) DO UPDATE SET
                 source = excluded.source,
                 last_seen = excluded.last_seen,
                 hits = hits + 1",
            params![sha256, source, at],
        )?;
        Ok(())
    }

    pub fn list_blocked_hashes(&self, limit: usize) -> Result<Vec<FleetBlockedHash>, StorageError> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT sha256, source, first_seen, last_seen, hits
               FROM fleet_blocked_hashes ORDER BY last_seen DESC LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit as i64], |row| {
            Ok(FleetBlockedHash {
                sha256: row.get(0)?,
                source: row.get(1)?,
                first_seen: row.get(2)?,
                last_seen: row.get(3)?,
                hits: row.get(4)?,
            })
        })?;
        let mut items = Vec::new();
        for row in rows {
            items.push(row?);
        }
        Ok(items)
    }

    pub fn is_blocked_hash(&self, sha256: &str) -> Result<bool, StorageError> {
        let conn = self.lock();
        let count: i64 = conn.query_row(
            "SELECT COUNT(*) FROM fleet_blocked_hashes WHERE sha256 = ?1",
            params![sha256],
            |row| row.get(0),
        )?;
        Ok(count > 0)
    }

    pub fn blocked_hash_count(&self) -> Result<usize, StorageError> {
        let conn = self.lock();
        let count: i64 =
            conn.query_row("SELECT COUNT(*) FROM fleet_blocked_hashes", [], |row| {
                row.get(0)
            })?;
        Ok(count as usize)
    }

    // ------------------------------------------------------------- incidents

    /// Creates an incident for `context_id`, or refreshes the open one.
    ///
    /// Returns `true` when a new incident row was created. The severity of an
    /// existing incident is only ever raised, never lowered.
    pub fn record_incident(
        &self,
        incident_id: &str,
        title: &str,
        severity: &str,
        context_id: &str,
        first_seen: i64,
        last_seen: i64,
        event_count: i64,
    ) -> Result<bool, StorageError> {
        let mut conn = self.lock();
        let transaction = conn.transaction()?;
        let existing: Option<(String, String, i64, i64)> = transaction
            .query_row(
                "SELECT incident_id, severity, event_count, first_seen FROM incidents
                 WHERE context_id = ?1 AND status = 'open'
                 ORDER BY last_seen DESC LIMIT 1",
                params![context_id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .optional()?;

        if let Some((existing_id, existing_severity, existing_count, existing_first)) = existing {
            let severity = stronger_severity(severity, &existing_severity);
            transaction.execute(
                "UPDATE incidents SET title = ?2, severity = ?3, first_seen = ?4,
                        last_seen = ?5, event_count = ?6
                 WHERE incident_id = ?1",
                params![
                    existing_id,
                    title,
                    severity,
                    existing_first.min(first_seen),
                    last_seen.max(existing_first),
                    existing_count + event_count
                ],
            )?;
            transaction.commit()?;
            return Ok(false);
        }

        transaction.execute(
            "INSERT INTO incidents
             (incident_id, title, severity, status, context_id, first_seen, last_seen, event_count, created_at)
             VALUES (?1, ?2, ?3, 'open', ?4, ?5, ?6, ?7, ?8)",
            params![
                incident_id,
                title,
                severity,
                context_id,
                first_seen,
                last_seen,
                event_count,
                securitai_core::time::now_millis()
            ],
        )?;
        transaction.commit()?;
        Ok(true)
    }

    // ---------------------------------------------------------- licence cache

    pub fn save_license_cache(&self, entry: &LicenseCacheEntry) -> Result<(), StorageError> {
        let conn = self.lock();
        conn.execute(
            "INSERT OR REPLACE INTO license_cache
             (license_id, user_id, tier, status, issued_at, expires_at, last_verified_at,
              offline_grace_ends_at, payload_json, signature)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                entry.license_id,
                entry.user_id,
                entry.tier,
                entry.status,
                entry.issued_at,
                entry.expires_at,
                securitai_core::time::now_millis(),
                entry.offline_grace_ends_at,
                entry.payload_json,
                entry.signature,
            ],
        )?;
        Ok(())
    }

    pub fn license_cache(&self) -> Result<Option<LicenseCacheEntry>, StorageError> {
        let conn = self.lock();
        Ok(conn
            .query_row(
                "SELECT license_id, user_id, tier, status, issued_at, expires_at,
                        offline_grace_ends_at, payload_json, signature
                 FROM license_cache ORDER BY last_verified_at DESC LIMIT 1",
                [],
                |row| {
                    Ok(LicenseCacheEntry {
                        license_id: row.get(0)?,
                        user_id: row.get(1)?,
                        tier: row.get(2)?,
                        status: row.get(3)?,
                        issued_at: row.get::<_, Option<i64>>(4)?.unwrap_or(0),
                        expires_at: row.get::<_, Option<i64>>(5)?.unwrap_or(i64::MAX),
                        offline_grace_ends_at: row.get(6)?,
                        payload_json: row.get(7)?,
                        signature: row.get(8)?,
                    })
                },
            )
            .optional()?)
    }

    pub fn clear_license_cache(&self) -> Result<(), StorageError> {
        let conn = self.lock();
        conn.execute("DELETE FROM license_cache", [])?;
        Ok(())
    }

    // ------------------------------------------------------------ device info

    /// Registers this machine once, then only updates the recorded version.
    pub fn ensure_device(
        &self,
        hostname: &str,
        platform: &str,
        arch: &str,
        app_version: &str,
    ) -> Result<String, StorageError> {
        let conn = self.lock();
        let existing: Option<String> = conn
            .query_row(
                "SELECT device_id FROM device_info ORDER BY registered_at LIMIT 1",
                [],
                |row| row.get(0),
            )
            .optional()?;
        let now = time::now_millis();
        match existing {
            Some(device_id) => {
                conn.execute(
                    "UPDATE device_info SET hostname = ?2, platform = ?3, arch = ?4,
                        app_version = ?5, updated_at = ?6 WHERE device_id = ?1",
                    params![device_id, hostname, platform, arch, app_version, now],
                )?;
                Ok(device_id)
            }
            None => {
                let device_id = uuid::Uuid::new_v4().to_string();
                conn.execute(
                    "INSERT INTO device_info
                     (device_id, hostname, platform, arch, app_version, registered_at, updated_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6)",
                    params![device_id, hostname, platform, arch, app_version, now],
                )?;
                Ok(device_id)
            }
        }
    }

    pub fn device_info(&self) -> Result<Option<DeviceInfo>, StorageError> {
        let conn = self.lock();
        Ok(conn
            .query_row(
                "SELECT device_id, hostname, platform, arch, app_version, registered_at, updated_at
                 FROM device_info ORDER BY registered_at LIMIT 1",
                [],
                |row| {
                    Ok(DeviceInfo {
                        device_id: row.get(0)?,
                        hostname: row.get(1)?,
                        platform: row.get(2)?,
                        arch: row.get(3)?,
                        app_version: row.get(4)?,
                        registered_at: row.get(5)?,
                        updated_at: row.get(6)?,
                    })
                },
            )
            .optional()?)
    }

    // -------------------------------------------------------------- settings

    pub fn set_setting(&self, key: &str, value: &str) -> Result<(), StorageError> {
        let conn = self.lock();
        conn.execute(
            "INSERT INTO application_settings (key, value, updated_at) VALUES (?1, ?2, ?3)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
            params![key, value, time::now_millis()],
        )?;
        Ok(())
    }

    pub fn get_setting(&self, key: &str) -> Result<Option<String>, StorageError> {
        let conn = self.lock();
        Ok(conn
            .query_row(
                "SELECT value FROM application_settings WHERE key = ?1",
                params![key],
                |row| row.get(0),
            )
            .optional()?)
    }

    // ------------------------------------------------------------ audit log

    pub fn append_audit(
        &self,
        actor: &str,
        action: &str,
        target: Option<&str>,
        outcome: &str,
        detail: Option<&str>,
    ) -> Result<AuditEntry, StorageError> {
        let conn = self.lock();
        let prev_hash: Option<String> = conn
            .query_row(
                "SELECT entry_hash FROM audit_logs ORDER BY rowid DESC LIMIT 1",
                [],
                |row| row.get(0),
            )
            .optional()?;
        let audit_id = uuid::Uuid::new_v4().to_string();
        let timestamp = time::now_millis();
        let entry_hash = compute_entry_hash(
            prev_hash.as_deref(),
            &audit_id,
            timestamp,
            actor,
            action,
            target,
            outcome,
            detail,
        );
        conn.execute(
            "INSERT INTO audit_logs
             (audit_id, timestamp, actor, action, target, outcome, detail, prev_hash, entry_hash)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                audit_id, timestamp, actor, action, target, outcome, detail, prev_hash, entry_hash
            ],
        )?;
        // Anchor the new head outside the database. This is what makes a
        // whole-database rewrite detectable: the sidecar would still hold the
        // old head.
        //
        // The pin is only advanced when it already agreed with the entry we
        // just appended after (or when the log is empty). Otherwise a deleted
        // sidecar would be silently re-created from a forged chain, erasing the
        // evidence; leaving it Missing keeps the gap visible.
        let existing_pin = self.read_audit_pin()?;
        let should_pin = match &existing_pin {
            Some(pinned) => prev_hash.as_deref() == Some(pinned.as_str()) || prev_hash.is_none(),
            None => prev_hash.is_none(),
        };
        if should_pin {
            self.write_audit_pin(&entry_hash)?;
        }
        Ok(AuditEntry {
            audit_id,
            timestamp,
            actor: actor.to_string(),
            action: action.to_string(),
            target: target.map(str::to_string),
            outcome: outcome.to_string(),
            detail: detail.map(str::to_string),
            prev_hash,
            entry_hash,
        })
    }

    /// Path of the sidecar holding the pinned audit head.
    pub fn audit_pin_path(&self) -> Option<PathBuf> {
        if self.in_memory {
            None
        } else {
            Some(PathBuf::from(format!(
                "{}.audit-head",
                self.path.to_string_lossy()
            )))
        }
    }

    fn write_audit_pin(&self, head: &str) -> Result<(), StorageError> {
        let Some(path) = self.audit_pin_path() else {
            return Ok(());
        };
        let temporary = path.with_extension("pin.tmp");
        std::fs::write(&temporary, format!("{head}\n"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&temporary, std::fs::Permissions::from_mode(0o600))?;
        }
        std::fs::rename(&temporary, &path)?;
        Ok(())
    }

    fn read_audit_pin(&self) -> Result<Option<String>, StorageError> {
        let Some(path) = self.audit_pin_path() else {
            return Ok(None);
        };
        match std::fs::read_to_string(&path) {
            Ok(text) => {
                let trimmed = text.trim().to_string();
                if trimmed.is_empty() {
                    Ok(None)
                } else {
                    Ok(Some(trimmed))
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(StorageError::Io(error)),
        }
    }

    pub fn list_audit(&self, limit: usize) -> Result<Vec<AuditEntry>, StorageError> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT audit_id, timestamp, actor, action, target, outcome, detail, prev_hash, entry_hash
             FROM audit_logs ORDER BY rowid DESC LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit as i64], |row| {
            Ok(AuditEntry {
                audit_id: row.get(0)?,
                timestamp: row.get(1)?,
                actor: row.get(2)?,
                action: row.get(3)?,
                target: row.get(4)?,
                outcome: row.get(5)?,
                detail: row.get(6)?,
                prev_hash: row.get(7)?,
                entry_hash: row.get(8)?,
            })
        })?;
        let mut entries = Vec::new();
        for row in rows {
            entries.push(row?);
        }
        Ok(entries)
    }

    pub fn audit_for_target(
        &self,
        target: &str,
        limit: usize,
    ) -> Result<Vec<AuditEntry>, StorageError> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT audit_id, timestamp, actor, action, target, outcome, detail, prev_hash, entry_hash
             FROM audit_logs WHERE target = ?1 ORDER BY rowid DESC LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![target, limit as i64], |row| {
            Ok(AuditEntry {
                audit_id: row.get(0)?,
                timestamp: row.get(1)?,
                actor: row.get(2)?,
                action: row.get(3)?,
                target: row.get(4)?,
                outcome: row.get(5)?,
                detail: row.get(6)?,
                prev_hash: row.get(7)?,
                entry_hash: row.get(8)?,
            })
        })?;
        let mut entries = Vec::new();
        for row in rows {
            entries.push(row?);
        }
        Ok(entries)
    }

    /// Recomputes the whole chain.
    pub fn verify_audit_chain(&self) -> Result<AuditChainStatus, StorageError> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT audit_id, timestamp, actor, action, target, outcome, detail, prev_hash, entry_hash
             FROM audit_logs ORDER BY rowid ASC",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(AuditEntry {
                audit_id: row.get(0)?,
                timestamp: row.get(1)?,
                actor: row.get(2)?,
                action: row.get(3)?,
                target: row.get(4)?,
                outcome: row.get(5)?,
                detail: row.get(6)?,
                prev_hash: row.get(7)?,
                entry_hash: row.get(8)?,
            })
        })?;

        let mut expected_prev: Option<String> = None;
        let mut count = 0usize;
        for row in rows {
            let entry = row?;
            count += 1;
            if entry.prev_hash != expected_prev {
                return Ok(AuditChainStatus::broken(count, entry.audit_id));
            }
            let recomputed = compute_entry_hash(
                entry.prev_hash.as_deref(),
                &entry.audit_id,
                entry.timestamp,
                &entry.actor,
                &entry.action,
                entry.target.as_deref(),
                &entry.outcome,
                entry.detail.as_deref(),
            );
            if recomputed != entry.entry_hash {
                return Ok(AuditChainStatus::broken(count, entry.audit_id));
            }
            expected_prev = Some(entry.entry_hash);
        }

        let head = expected_prev;
        if self.in_memory {
            return Ok(AuditChainStatus::with_pin(count, head, AuditPin::Disabled));
        }
        let pin = match self.read_audit_pin()? {
            None => AuditPin::Missing,
            Some(pinned) => match head.as_deref() {
                Some(computed) if computed == pinned => AuditPin::Match,
                Some(computed) => AuditPin::Mismatch {
                    pinned,
                    computed: computed.to_string(),
                },
                None => AuditPin::Mismatch {
                    pinned,
                    computed: String::new(),
                },
            },
        };
        Ok(AuditChainStatus::with_pin(count, head, pin))
    }

    // ------------------------------------------------------- retention / ops

    /// Deletes events (and their detections, by cascade) older than `days`.
    pub fn purge_older_than(&self, days: u32) -> Result<usize, StorageError> {
        let cutoff = time::now_millis() - (days as i64) * 86_400_000;
        self.purge_before(cutoff)
    }

    pub fn purge_before(&self, cutoff_millis: i64) -> Result<usize, StorageError> {
        let conn = self.lock();
        let removed = conn.execute(
            "DELETE FROM events WHERE timestamp < ?1",
            params![cutoff_millis],
        )?;
        // A detection removed by the cascade must not leave its fingerprint
        // behind, or replay would keep data for a decision that is gone.
        conn.execute(
            "DELETE FROM decision_fingerprints
             WHERE detection_id NOT IN (SELECT detection_id FROM detections)",
            [],
        )?;
        Ok(removed)
    }

    pub fn stats(&self) -> Result<StorageStats, StorageError> {
        let conn = self.lock();
        let count = |sql: &str| -> Result<usize, StorageError> {
            let value: i64 = conn.query_row(sql, [], |row| row.get(0))?;
            Ok(value.max(0) as usize)
        };
        Ok(StorageStats {
            events: count("SELECT COUNT(*) FROM events")?,
            detections: count("SELECT COUNT(*) FROM detections")?,
            blocked: count("SELECT COUNT(*) FROM detections WHERE decision = 'block'")?,
            held: count("SELECT COUNT(*) FROM detections WHERE decision = 'hold'")?,
            allowed: count(
                "SELECT COUNT(*) FROM detections WHERE decision IN ('allow', 'allow_and_log')",
            )?,
            analysis_failures: count("SELECT COUNT(*) FROM detections WHERE analysis_failure = 1")?,
            rules: count("SELECT COUNT(*) FROM rules")?,
            incidents: count("SELECT COUNT(*) FROM incidents")?,
            quarantined: count("SELECT COUNT(*) FROM quarantined_files")?,
            audit_entries: count("SELECT COUNT(*) FROM audit_logs")?,
            license_cache_entries: count("SELECT COUNT(*) FROM license_cache")?,
            model_registry_entries: count("SELECT COUNT(*) FROM model_registry")?,
            transactions: count("SELECT COUNT(*) FROM transactions")?,
            stored_bodies: count("SELECT COUNT(*) FROM body_blobs")?,
        })
    }

    /// `PRAGMA integrity_check` result: `"ok"` when healthy.
    pub fn integrity_check(&self) -> Result<String, StorageError> {
        let conn = self.lock();
        let result: String = conn.query_row("PRAGMA integrity_check", [], |row| row.get(0))?;
        Ok(result)
    }

    /// Writes a compacted copy of the database. `path` must not exist.
    pub fn backup(&self, target: impl AsRef<Path>) -> Result<PathBuf, StorageError> {
        let target = target.as_ref().to_path_buf();
        if let Some(parent) = target.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let conn = self.lock();
        conn.execute("VACUUM INTO ?1", params![target.to_string_lossy()])?;
        Ok(target)
    }

    /// Moves an unreadable database aside so a fresh one can be created.
    ///
    /// This never deletes data: the corrupt file and its WAL/SHM siblings are
    /// renamed with a `.corrupt-<timestamp>` suffix and the path is returned so
    /// an operator can inspect or send it for support.
    pub fn quarantine_corrupt_database(path: impl AsRef<Path>) -> Result<PathBuf, StorageError> {
        let path = path.as_ref().to_path_buf();
        let suffix = format!("corrupt-{}", time::now_millis());
        let target = path.with_extension(format!(
            "{}.{}",
            path.extension()
                .map(|ext| ext.to_string_lossy().to_string())
                .unwrap_or_else(|| "db".to_string()),
            suffix
        ));
        std::fs::rename(&path, &target)?;
        for extra in ["-wal", "-shm"] {
            let sidecar = PathBuf::from(format!("{}{}", path.display(), extra));
            if sidecar.exists() {
                let target_sidecar = PathBuf::from(format!("{}{}", target.display(), extra));
                let _ = std::fs::rename(sidecar, target_sidecar);
            }
        }
        Ok(target)
    }

    /// Exports the local data as JSON.
    pub fn export_json(&self, target: impl AsRef<Path>) -> Result<ExportSummary, StorageError> {
        let target = target.as_ref().to_path_buf();
        if let Some(parent) = target.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let (
            schema_version,
            events,
            detections,
            incidents,
            quarantined_files,
            rules,
            policies,
            audit_logs,
        );
        {
            let conn = self.lock();
            schema_version = conn.query_row("PRAGMA user_version", [], |row| row.get(0))?;
            events = query_json(&conn, "SELECT * FROM events ORDER BY timestamp")?;
            detections = query_json(&conn, "SELECT * FROM detections ORDER BY decided_at")?;
            incidents = query_json(&conn, "SELECT * FROM incidents ORDER BY last_seen")?;
            quarantined_files = query_json(
                &conn,
                "SELECT * FROM quarantined_files ORDER BY quarantined_at",
            )?;
            rules = query_json(&conn, "SELECT * FROM rules ORDER BY rule_id")?;
            policies = query_json(&conn, "SELECT * FROM policies ORDER BY policy_id")?;
            audit_logs = query_json(&conn, "SELECT * FROM audit_logs ORDER BY rowid")?;
        }

        let summary = ExportSummary {
            path: target.clone(),
            events: events.len(),
            detections: detections.len(),
            incidents: incidents.len(),
            quarantined_files: quarantined_files.len(),
            rules: rules.len(),
            policies: policies.len(),
            audit_logs: audit_logs.len(),
        };
        let bundle = ExportBundle {
            format: EXPORT_FORMAT,
            schema_version,
            exported_at: time::now_millis(),
            note: EXPORT_NOTE,
            events,
            detections,
            incidents,
            quarantined_files,
            rules,
            policies,
            audit_logs,
        };
        std::fs::write(&target, serde_json::to_string_pretty(&bundle)?)?;
        Ok(summary)
    }

    /// Raw statement execution, used by maintenance and tests only.
    #[doc(hidden)]
    pub fn execute_raw(&self, sql: &str) -> Result<usize, StorageError> {
        let conn = self.lock();
        Ok(conn
            .execute_batch(sql)
            .map(|_| 0)
            .or_else(|error| match error {
                rusqlite::Error::ExecuteReturnedResults => Ok(0),
                other => Err(other),
            })?)
    }
    // ---------------------------------------------------- zero-day operations

    pub fn detection_exists(&self, detection_id: &str) -> Result<bool, StorageError> {
        let conn = self.lock();
        let found: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM detections WHERE detection_id = ?1",
                params![detection_id],
                |row| row.get(0),
            )
            .optional()?;
        Ok(found.is_some())
    }

    pub fn upsert_analyst_feedback(
        &self,
        feedback: &AnalystFeedbackRecord,
    ) -> Result<(), StorageError> {
        let conn = self.lock();
        conn.execute(
            "INSERT INTO analyst_feedback (detection_id, label, note, analyst, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(detection_id) DO UPDATE SET
                label = excluded.label,
                note = excluded.note,
                analyst = excluded.analyst,
                created_at = excluded.created_at",
            params![
                feedback.detection_id,
                feedback.label,
                feedback.note,
                feedback.analyst,
                feedback.created_at
            ],
        )?;
        Ok(())
    }

    pub fn analyst_feedback(
        &self,
        detection_id: &str,
    ) -> Result<Option<AnalystFeedbackRecord>, StorageError> {
        let conn = self.lock();
        Ok(conn
            .query_row(
                "SELECT detection_id, label, note, analyst, created_at
                   FROM analyst_feedback WHERE detection_id = ?1",
                params![detection_id],
                |row| {
                    Ok(AnalystFeedbackRecord {
                        detection_id: row.get(0)?,
                        label: row.get(1)?,
                        note: row.get(2)?,
                        analyst: row.get(3)?,
                        created_at: row.get(4)?,
                    })
                },
            )
            .optional()?)
    }

    pub fn list_analyst_feedback(
        &self,
        limit: usize,
    ) -> Result<Vec<AnalystFeedbackRecord>, StorageError> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT detection_id, label, note, analyst, created_at
               FROM analyst_feedback ORDER BY created_at DESC LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit as i64], |row| {
            Ok(AnalystFeedbackRecord {
                detection_id: row.get(0)?,
                label: row.get(1)?,
                note: row.get(2)?,
                analyst: row.get(3)?,
                created_at: row.get(4)?,
            })
        })?;
        let mut items = Vec::new();
        for row in rows {
            items.push(row?);
        }
        Ok(items)
    }

    fn map_break_glass_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<BreakGlassTokenRecord> {
        Ok(BreakGlassTokenRecord {
            token_id: row.get(0)?,
            patch_id: row.get(1)?,
            operator: row.get(2)?,
            reason: row.get(3)?,
            created_at: row.get(4)?,
            expires_at: row.get(5)?,
            used_at: row.get(6)?,
            used_operator: row.get(7)?,
            used_reason: row.get(8)?,
            review_status: row.get(9)?,
            reviewed_by: row.get(10)?,
            reviewed_at: row.get(11)?,
            review_note: row.get(12)?,
        })
    }

    pub fn insert_break_glass_token(
        &self,
        token_id: &str,
        token_hash: &str,
        patch_id: &str,
        operator: &str,
        reason: &str,
        created_at: i64,
        expires_at: i64,
    ) -> Result<(), StorageError> {
        let conn = self.lock();
        conn.execute(
            "INSERT INTO break_glass_tokens
             (token_id, token_hash, patch_id, operator, reason, created_at, expires_at, review_status)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 'unused')",
            params![
                token_id, token_hash, patch_id, operator, reason, created_at, expires_at
            ],
        )?;
        Ok(())
    }

    /// Finds a token grant by the SHA-256 hash of its secret. The hash and the
    /// secret are never returned to callers.
    pub fn break_glass_token_by_hash(
        &self,
        token_hash: &str,
    ) -> Result<Option<BreakGlassTokenRecord>, StorageError> {
        let conn = self.lock();
        Ok(conn
            .query_row(
                "SELECT token_id, patch_id, operator, reason, created_at, expires_at,
                        used_at, used_operator, used_reason, review_status,
                        reviewed_by, reviewed_at, review_note
                   FROM break_glass_tokens WHERE token_hash = ?1",
                params![token_hash],
                Self::map_break_glass_row,
            )
            .optional()?)
    }

    pub fn break_glass_token(
        &self,
        token_id: &str,
    ) -> Result<Option<BreakGlassTokenRecord>, StorageError> {
        let conn = self.lock();
        Ok(conn
            .query_row(
                "SELECT token_id, patch_id, operator, reason, created_at, expires_at,
                        used_at, used_operator, used_reason, review_status,
                        reviewed_by, reviewed_at, review_note
                   FROM break_glass_tokens WHERE token_id = ?1",
                params![token_id],
                Self::map_break_glass_row,
            )
            .optional()?)
    }

    pub fn list_break_glass_tokens(
        &self,
        limit: usize,
    ) -> Result<Vec<BreakGlassTokenRecord>, StorageError> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT token_id, patch_id, operator, reason, created_at, expires_at,
                    used_at, used_operator, used_reason, review_status,
                    reviewed_by, reviewed_at, review_note
               FROM break_glass_tokens ORDER BY created_at DESC LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit as i64], Self::map_break_glass_row)?;
        let mut items = Vec::new();
        for row in rows {
            items.push(row?);
        }
        Ok(items)
    }

    pub fn mark_break_glass_token_used(
        &self,
        token_id: &str,
        used_at: i64,
        operator: &str,
        reason: &str,
    ) -> Result<bool, StorageError> {
        let conn = self.lock();
        let changed = conn.execute(
            "UPDATE break_glass_tokens
                SET used_at = ?2, used_operator = ?3, used_reason = ?4,
                    review_status = 'pending'
              WHERE token_id = ?1 AND used_at IS NULL",
            params![token_id, used_at, operator, reason],
        )?;
        Ok(changed == 1)
    }

    pub fn review_break_glass_token(
        &self,
        token_id: &str,
        reviewer: &str,
        note: &str,
        reviewed_at: i64,
    ) -> Result<bool, StorageError> {
        let conn = self.lock();
        let changed = conn.execute(
            "UPDATE break_glass_tokens
                SET review_status = 'reviewed', reviewed_by = ?2,
                    reviewed_at = ?3, review_note = ?4
              WHERE token_id = ?1 AND used_at IS NOT NULL AND review_status = 'pending'",
            params![token_id, reviewer, reviewed_at, note],
        )?;
        Ok(changed == 1)
    }

    pub fn save_circuit_state(&self, state: &CircuitStateRecord) -> Result<(), StorageError> {
        let conn = self.lock();
        conn.execute(
            "INSERT INTO circuit_state (context_key, stages_json, last_seen, updated_at)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(context_key) DO UPDATE SET
                stages_json = excluded.stages_json,
                last_seen = excluded.last_seen,
                updated_at = excluded.updated_at",
            params![
                state.context_key,
                serde_json::to_string(&state.stages)?,
                state.last_seen,
                state.updated_at
            ],
        )?;
        Ok(())
    }

    pub fn circuit_state(
        &self,
        context_key: &str,
    ) -> Result<Option<CircuitStateRecord>, StorageError> {
        let conn = self.lock();
        let raw: Option<(String, String, i64, i64)> = conn
            .query_row(
                "SELECT context_key, stages_json, last_seen, updated_at
                   FROM circuit_state WHERE context_key = ?1",
                params![context_key],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .optional()?;
        let Some((context_key, stages_json, last_seen, updated_at)) = raw else {
            return Ok(None);
        };
        Ok(Some(CircuitStateRecord {
            context_key,
            stages: serde_json::from_str(&stages_json)?,
            last_seen,
            updated_at,
        }))
    }

    pub fn list_circuit_states(
        &self,
        limit: usize,
    ) -> Result<Vec<CircuitStateRecord>, StorageError> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT context_key, stages_json, last_seen, updated_at
               FROM circuit_state ORDER BY last_seen DESC LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit as i64], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, i64>(2)?,
                row.get::<_, i64>(3)?,
            ))
        })?;
        let mut raw = Vec::new();
        for row in rows {
            raw.push(row?);
        }
        drop(stmt);
        drop(conn);
        let mut items = Vec::with_capacity(raw.len());
        for (context_key, stages_json, last_seen, updated_at) in raw {
            items.push(CircuitStateRecord {
                context_key,
                stages: serde_json::from_str(&stages_json)?,
                last_seen,
                updated_at,
            });
        }
        Ok(items)
    }

    pub fn insert_playbook_run(&self, run: &PlaybookRunRecord) -> Result<(), StorageError> {
        let conn = self.lock();
        conn.execute(
            "INSERT INTO playbook_runs
             (run_id, action, target, status, detail_json, created_at, created_by,
              second_approver, rolled_back_at, rolled_back_by, rollback_reason)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            params![
                run.run_id,
                run.action,
                run.target,
                run.status,
                run.detail_json,
                run.created_at,
                run.created_by,
                run.second_approver,
                run.rolled_back_at,
                run.rolled_back_by,
                run.rollback_reason
            ],
        )?;
        Ok(())
    }

    fn map_playbook_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<PlaybookRunRecord> {
        Ok(PlaybookRunRecord {
            run_id: row.get(0)?,
            action: row.get(1)?,
            target: row.get(2)?,
            status: row.get(3)?,
            detail_json: row.get(4)?,
            created_at: row.get(5)?,
            created_by: row.get(6)?,
            second_approver: row.get(7)?,
            rolled_back_at: row.get(8)?,
            rolled_back_by: row.get(9)?,
            rollback_reason: row.get(10)?,
        })
    }

    pub fn playbook_run(&self, run_id: &str) -> Result<Option<PlaybookRunRecord>, StorageError> {
        let conn = self.lock();
        Ok(conn
            .query_row(
                "SELECT run_id, action, target, status, detail_json, created_at,
                        created_by, second_approver, rolled_back_at, rolled_back_by,
                        rollback_reason
                   FROM playbook_runs WHERE run_id = ?1",
                params![run_id],
                Self::map_playbook_row,
            )
            .optional()?)
    }

    pub fn list_playbook_runs(&self, limit: usize) -> Result<Vec<PlaybookRunRecord>, StorageError> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT run_id, action, target, status, detail_json, created_at,
                    created_by, second_approver, rolled_back_at, rolled_back_by,
                    rollback_reason
               FROM playbook_runs ORDER BY created_at DESC LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit as i64], Self::map_playbook_row)?;
        let mut items = Vec::new();
        for row in rows {
            items.push(row?);
        }
        Ok(items)
    }

    pub fn mark_playbook_rolled_back(
        &self,
        run_id: &str,
        rolled_back_at: i64,
        operator: &str,
        reason: &str,
    ) -> Result<bool, StorageError> {
        let conn = self.lock();
        let changed = conn.execute(
            "UPDATE playbook_runs
                SET status = 'rolled_back', rolled_back_at = ?2,
                    rolled_back_by = ?3, rollback_reason = ?4
              WHERE run_id = ?1 AND status = 'active'",
            params![run_id, rolled_back_at, operator, reason],
        )?;
        Ok(changed == 1)
    }

    pub fn mark_playbook_status(
        &self,
        run_id: &str,
        status: &str,
        detail_json: &str,
    ) -> Result<bool, StorageError> {
        let conn = self.lock();
        let changed = conn.execute(
            "UPDATE playbook_runs SET status = ?2, detail_json = ?3
              WHERE run_id = ?1 AND status = 'active'",
            params![run_id, status, detail_json],
        )?;
        Ok(changed == 1)
    }
}

#[derive(Default)]
struct ProtocolCounts {
    observed: u64,
    allowed: u64,
    held: u64,
    blocked: u64,
    uninspected: u64,
}

fn protocol_label(event: &SecurityEvent) -> &'static str {
    match event.event_type {
        securitai_core::EventType::HttpRequest
        | securitai_core::EventType::ApiRequest
        | securitai_core::EventType::HttpResponse => "HTTP",
        securitai_core::EventType::DnsQuery => "DNS",
        securitai_core::EventType::NetworkConnection => {
            if event
                .feature_str("protocol")
                .is_some_and(|protocol| protocol.eq_ignore_ascii_case("smb"))
            {
                "SMB"
            } else {
                "TCP"
            }
        }
        _ => "OTHER",
    }
}

fn decision_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<RecentDecision> {
    let detection_id: String = row.get(0)?;
    let event_id: String = row.get(1)?;
    let decided_at: i64 = row.get(2)?;
    let decision: String = row.get(3)?;
    let risk_score: f64 = row.get(4)?;
    let analysis_status: String = row.get(5)?;
    let analysis_source: String = row.get(6)?;
    let reason: String = row.get(7)?;
    let raw_json: String = row.get(8)?;
    let rowid: i64 = row.get(9)?;
    let decision = parse_decision(&decision).map_err(|error| {
        rusqlite::Error::FromSqlConversionFailure(3, rusqlite::types::Type::Text, Box::new(error))
    })?;
    let analysis_status = parse_status(&analysis_status).map_err(|error| {
        rusqlite::Error::FromSqlConversionFailure(5, rusqlite::types::Type::Text, Box::new(error))
    })?;
    let event: SecurityEvent = serde_json::from_str(&raw_json).map_err(|error| {
        rusqlite::Error::FromSqlConversionFailure(8, rusqlite::types::Type::Text, Box::new(error))
    })?;
    Ok(RecentDecision {
        detection_id,
        event_id,
        decided_at,
        decision,
        risk_score: risk_score as f32,
        analysis_status,
        analysis_source,
        reason,
        event_type: event.event_type.as_str().to_string(),
        protocol: protocol_label(&event).to_string(),
        summary: event.summary(),
        cursor: format!("{decided_at}:{rowid}"),
    })
}

struct RawDetection {
    detection_id: String,
    event_id: String,
    decided_at: i64,
    decision: String,
    risk_score: f64,
    confidence: f64,
    uncertainty: f64,
    analysis_source: String,
    analysis_status: String,
    matched_rules_json: String,
    evidence_json: String,
    reason: String,
    analysis_failure: bool,
}

impl RawDetection {
    fn into_stored(self) -> Result<StoredDetection, StorageError> {
        Ok(StoredDetection {
            detection_id: self.detection_id,
            event_id: self.event_id,
            decided_at: self.decided_at,
            decision: parse_decision(&self.decision)?,
            risk_score: self.risk_score as f32,
            confidence: self.confidence as f32,
            uncertainty: self.uncertainty as f32,
            analysis_source: self.analysis_source,
            analysis_status: parse_status(&self.analysis_status)?,
            matched_rule_ids: serde_json::from_str(&self.matched_rules_json)?,
            evidence: serde_json::from_str::<Vec<Evidence>>(&self.evidence_json)?,
            reason: self.reason,
            analysis_failure: self.analysis_failure,
        })
    }
}

fn parse_decision(value: &str) -> Result<PolicyDecision, StorageError> {
    match value {
        "allow" => Ok(PolicyDecision::Allow),
        "allow_and_log" => Ok(PolicyDecision::AllowAndLog),
        "hold" => Ok(PolicyDecision::Hold),
        "block" => Ok(PolicyDecision::Block),
        other => Err(StorageError::Decode(format!("unknown decision '{other}'"))),
    }
}

fn parse_status(value: &str) -> Result<AnalysisStatus, StorageError> {
    match value {
        "complete" => Ok(AnalysisStatus::Complete),
        "partial" => Ok(AnalysisStatus::Partial),
        "failed" => Ok(AnalysisStatus::Failed),
        other => Err(StorageError::Decode(format!(
            "unknown analysis status '{other}'"
        ))),
    }
}

fn query_json(conn: &Connection, sql: &str) -> Result<Vec<serde_json::Value>, StorageError> {
    let mut stmt = conn.prepare(sql)?;
    let names: Vec<String> = stmt
        .column_names()
        .iter()
        .map(|name| name.to_string())
        .collect();
    let mut rows = stmt.query([])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        let mut map = serde_json::Map::with_capacity(names.len());
        for (index, name) in names.iter().enumerate() {
            let value = match row.get_ref(index)? {
                ValueRef::Null => serde_json::Value::Null,
                ValueRef::Integer(value) => serde_json::Value::from(value),
                ValueRef::Real(value) => serde_json::Number::from_f64(value)
                    .map(serde_json::Value::Number)
                    .unwrap_or(serde_json::Value::Null),
                ValueRef::Text(bytes) => {
                    serde_json::Value::String(String::from_utf8_lossy(bytes).into_owned())
                }
                ValueRef::Blob(bytes) => {
                    serde_json::Value::String(format!("<blob {} bytes>", bytes.len()))
                }
            };
            map.insert(name.clone(), value);
        }
        out.push(serde_json::Value::Object(map));
    }
    Ok(out)
}

fn containment_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<ContainmentRecord> {
    let decision: String = row.get(9)?;
    let decision = match decision.as_str() {
        "allow" => PolicyDecision::Allow,
        "hold" => PolicyDecision::Hold,
        "block" => PolicyDecision::Block,
        _ => PolicyDecision::AllowAndLog,
    };
    Ok(ContainmentRecord {
        containment_id: row.get(0)?,
        detection_id: row.get(1)?,
        event_id: row.get(2)?,
        original_path: row.get(3)?,
        stored_path: row.get(4)?,
        sha256: row.get(5)?,
        size_bytes: row.get(6)?,
        original_mode: row.get(7)?,
        source: row.get(8)?,
        decision,
        reason: row.get(10)?,
        dry_run: row.get::<_, i64>(11)? != 0,
        original_removed: row.get::<_, i64>(12)? != 0,
        created_at: row.get(13)?,
        expires_at: row.get(14)?,
        released_at: row.get(15)?,
        released_by: row.get(16)?,
        second_approver: row.get(17)?,
        release_reason: row.get(18)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use securitai_core::{EventId, EventSource, EventType, Recommendation, Severity};
    use securitai_risk::{AnalyzerContribution, RiskAssessment};
    use securitai_rules::{default_rules, RuleAction};

    fn event() -> SecurityEvent {
        SecurityEvent::new(EventSource::Endpoint, EventType::FileCreated)
            .with_feature("path", "/tmp/report.txt")
    }

    fn assessment() -> RiskAssessment {
        RiskAssessment {
            risk_score: 42.0,
            confidence: 0.8,
            uncertainty: 0.2,
            evidence: vec![Evidence::new("rule:test", "test evidence", 0.42)],
            recommended_action: Recommendation::Review,
            analysis_source: "rules".to_string(),
            status: AnalysisStatus::Complete,
            contributions: vec![AnalyzerContribution {
                analyzer: "rules".to_string(),
                risk_score: 42.0,
                confidence: 0.8,
                weight: 1.0,
                status: AnalysisStatus::Complete,
                error: None,
                detail: None,
            }],
        }
    }

    fn detection(event_id: EventId) -> DetectionRecord {
        DetectionRecord {
            detection_id: uuid::Uuid::new_v4().to_string(),
            event_id,
            decided_at: time::now_millis(),
            decision: PolicyDecision::AllowAndLog,
            assessment: assessment(),
            matched_rule_ids: vec!["test.rule".to_string()],
            reason: "risk 42.0 in the low-risk band".to_string(),
            analysis_failure: false,
        }
    }

    #[test]
    fn migrations_are_idempotent() {
        let storage = Storage::open_in_memory().unwrap();
        assert_eq!(storage.schema_version().unwrap(), SUPPORTED_SCHEMA_VERSION);
        assert_eq!(storage.migrate().unwrap(), SUPPORTED_SCHEMA_VERSION);
    }

    #[test]
    fn event_and_detection_roundtrip() {
        let storage = Storage::open_in_memory().unwrap();
        let event = event();
        let record = detection(event.event_id);
        storage.record_evaluation(&event, &record).unwrap();

        let events = storage.list_events(10).unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].event.event_id, event.event_id);

        let detections = storage.list_detections(10).unwrap();
        assert_eq!(detections.len(), 1);
        assert_eq!(detections[0].decision, PolicyDecision::AllowAndLog);
        assert_eq!(
            detections[0].matched_rule_ids,
            vec!["test.rule".to_string()]
        );
        assert_eq!(detections[0].analysis_status, AnalysisStatus::Complete);
        assert_eq!(detections[0].evidence.len(), 1);
        assert!((detections[0].risk_score - 42.0).abs() < 0.001);
    }

    fn http_event() -> SecurityEvent {
        SecurityEvent::new(EventSource::Web, EventType::HttpRequest)
            .with_feature("method", "GET")
            .with_feature("url", "https://example.test/")
    }

    fn network_event(protocol: &str) -> SecurityEvent {
        SecurityEvent::new(EventSource::Network, EventType::NetworkConnection)
            .with_feature("remote_address", "203.0.113.10")
            .with_feature("remote_port", 445)
            .with_feature("protocol", protocol)
    }

    fn dns_event() -> SecurityEvent {
        SecurityEvent::new(EventSource::Network, EventType::DnsQuery)
            .with_feature("query", "example.test")
    }

    #[test]
    fn protocol_overview_separates_http_tcp_dns_and_smb() {
        let storage = Storage::open_in_memory().unwrap();
        let http = http_event();
        let mut http_detection = detection(http.event_id);
        http_detection.decision = PolicyDecision::Block;

        let tcp = network_event("tcp");
        let tcp_detection = detection(tcp.event_id);

        let dns = dns_event();
        let mut dns_detection = detection(dns.event_id);
        dns_detection.decision = PolicyDecision::Hold;
        dns_detection.assessment.status = AnalysisStatus::Partial;

        let smb = network_event("smb");
        let smb_detection = detection(smb.event_id);

        for (event, detection) in [
            (&http, &http_detection),
            (&tcp, &tcp_detection),
            (&dns, &dns_detection),
            (&smb, &smb_detection),
        ] {
            storage.record_evaluation(event, detection).unwrap();
        }

        let overview = storage.decision_overview_by_protocol().unwrap();
        assert_eq!(overview["HTTP"]["observed"], 1);
        assert_eq!(overview["HTTP"]["blocked"], 1);
        assert_eq!(overview["HTTP"]["not_blocked"], 0);
        assert_eq!(overview["TCP"]["observed"], 1);
        assert_eq!(overview["TCP"]["allowed"], 1);
        assert_eq!(overview["DNS"]["held"], 1);
        assert_eq!(overview["DNS"]["uninspected"], 1);
        assert_eq!(overview["SMB"]["observed"], 1);
        assert_eq!(overview["OTHER"]["observed"], 0);

        let recent = storage.recent_decisions(10).unwrap();
        assert_eq!(recent.len(), 4);
        assert!(recent
            .iter()
            .any(|row| row.protocol == "SMB" && row.event_type == "network_connection"));
        assert!(recent.iter().any(|row| row.protocol == "HTTP"));
    }

    #[test]
    fn tail_cursor_continues_through_a_burst_without_skipping() {
        let storage = Storage::open_in_memory().unwrap();
        for time in [1000, 2000, 3000] {
            let event = http_event();
            let mut detection = detection(event.event_id);
            detection.decided_at = time;
            storage.record_evaluation(&event, &detection).unwrap();
        }
        let latest = storage
            .latest_decisions(2, &DecisionFilter::default())
            .unwrap();
        assert_eq!(latest.len(), 2);
        let cursor: DecisionCursor = latest[0].cursor.parse().unwrap();
        assert_eq!(cursor.decided_at, 3000);

        for time in [4000, 5000, 6000, 7000, 8000] {
            let event = network_event("tcp");
            let mut detection = detection(event.event_id);
            detection.decided_at = time;
            storage.record_evaluation(&event, &detection).unwrap();
        }

        let mut cursor = cursor;
        let mut seen = Vec::new();
        loop {
            let rows = storage
                .decisions_after(cursor, 2, &DecisionFilter::default())
                .unwrap();
            if rows.is_empty() {
                break;
            }
            for row in &rows {
                seen.push(row.decided_at);
            }
            cursor = rows.last().unwrap().cursor.parse().unwrap();
        }
        assert_eq!(seen, vec![4000, 5000, 6000, 7000, 8000]);
    }

    #[test]
    fn tail_filters_by_protocol_and_decision() {
        let storage = Storage::open_in_memory().unwrap();
        let cases = [
            (http_event(), PolicyDecision::Block),
            (network_event("tcp"), PolicyDecision::Hold),
            (network_event("smb"), PolicyDecision::Block),
            (dns_event(), PolicyDecision::Allow),
            (http_event(), PolicyDecision::AllowAndLog),
            (http_event(), PolicyDecision::Allow),
        ];
        for (event, decision) in cases {
            let mut detection = detection(event.event_id);
            detection.decision = decision;
            storage.record_evaluation(&event, &detection).unwrap();
        }

        let smb_blocks = storage
            .latest_decisions(
                10,
                &DecisionFilter {
                    protocols: vec!["SMB".to_string()],
                    decisions: vec!["block".to_string()],
                },
            )
            .unwrap();
        assert_eq!(smb_blocks.len(), 1);
        assert_eq!(smb_blocks[0].protocol, "SMB");

        let http_allows = storage
            .latest_decisions(
                10,
                &DecisionFilter {
                    protocols: vec!["HTTP".to_string()],
                    decisions: vec!["allow".to_string(), "allow_and_log".to_string()],
                },
            )
            .unwrap();
        assert_eq!(http_allows.len(), 2);
        assert!(http_allows.iter().all(|row| row.protocol == "HTTP"));
    }

    #[test]
    fn tail_cursor_is_strictly_after_the_decided_at_and_rowid_pair() {
        let storage = Storage::open_in_memory().unwrap();
        for _ in 0..2 {
            let event = dns_event();
            let mut detection = detection(event.event_id);
            detection.decided_at = 1000;
            storage.record_evaluation(&event, &detection).unwrap();
        }
        let latest = storage
            .latest_decisions(1, &DecisionFilter::default())
            .unwrap();
        let cursor: DecisionCursor = latest[0].cursor.parse().unwrap();
        assert!(storage
            .decisions_after(cursor, 10, &DecisionFilter::default())
            .unwrap()
            .is_empty());

        let event = dns_event();
        let mut detection = detection(event.event_id);
        detection.decided_at = 1000;
        storage.record_evaluation(&event, &detection).unwrap();
        let after = storage
            .decisions_after(cursor, 10, &DecisionFilter::default())
            .unwrap();
        assert_eq!(after.len(), 1);
        assert_eq!(after[0].event_type, "dns_query");
    }

    #[test]
    fn explain_decision_joins_the_event_and_audit_entries() {
        let storage = Storage::open_in_memory().unwrap();
        let event = network_event("smb");
        let mut detection = detection(event.event_id);
        detection.decision = PolicyDecision::Block;
        detection.reason = "executable written to ADMIN$ share".to_string();
        storage.record_evaluation(&event, &detection).unwrap();
        let audit = storage
            .append_audit(
                "engine",
                "detection.restrictive",
                Some(&event.event_id.as_string()),
                "block",
                Some("event_type=network_connection; risk=42.0"),
            )
            .unwrap();

        let explanation = storage.explain_decision(&detection.detection_id).unwrap();
        assert_eq!(explanation.detection.detection_id, detection.detection_id);
        assert_eq!(explanation.event.event_id, event.event_id);
        assert_eq!(explanation.detection.decision, PolicyDecision::Block);
        assert_eq!(explanation.audit.len(), 1);
        assert_eq!(explanation.audit[0].audit_id, audit.audit_id);
        assert!(storage.explain_decision("missing").is_err());
    }

    #[test]
    fn builtin_rules_roundtrip_with_integrity() {
        let storage = Storage::open_in_memory().unwrap();
        let rules = default_rules().unwrap();
        for rule in &rules {
            storage.upsert_rule(rule).unwrap();
        }
        let stored = storage.list_rules().unwrap();
        assert_eq!(stored.len(), rules.len());
        for rule in &stored {
            rule.validate().unwrap();
        }
        let first = &stored[0];
        assert!(storage.set_rule_enabled(&first.id, false).unwrap());
        let after = storage.list_rules().unwrap();
        assert!(
            !after
                .iter()
                .find(|rule| rule.id == first.id)
                .unwrap()
                .enabled
        );
        assert!(storage.delete_rule(&first.id).unwrap());
        assert_eq!(storage.list_rules().unwrap().len(), rules.len() - 1);
    }

    #[test]
    fn policy_roundtrip() {
        let storage = Storage::open_in_memory().unwrap();
        assert!(storage.load_policy("free-default").unwrap().is_none());
        let policy = Policy::free_default();
        storage.save_policy(&policy).unwrap();
        let loaded = storage.load_policy("free-default").unwrap().unwrap();
        assert_eq!(loaded, policy);
    }

    #[test]
    fn audit_head_is_pinned_outside_the_database() {
        let dir = std::env::temp_dir().join(format!("securitai-pin-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let storage = Storage::open(dir.join("pin.db")).unwrap();
        storage
            .append_audit("engine", "engine.start", None, "success", None)
            .unwrap();
        storage
            .append_audit("cli", "rule.install", Some("rule.x"), "success", None)
            .unwrap();

        let status = storage.verify_audit_chain().unwrap();
        assert!(status.valid);
        assert_eq!(status.pin, AuditPin::Match);
        let pin_path = storage.audit_pin_path().unwrap();
        let pinned = std::fs::read_to_string(&pin_path).unwrap();
        assert_eq!(pinned.trim(), status.head.clone().unwrap());

        // A whole-database rewrite with recomputed hashes verifies against
        // itself; only the pinned head can catch it.
        let first = crate::audit::compute_entry_hash(
            None, "forged-1", 1, "engine", "forged", None, "success", None,
        );
        let second = crate::audit::compute_entry_hash(
            Some(&first),
            "forged-2",
            2,
            "engine",
            "forged",
            None,
            "success",
            None,
        );
        storage.execute_raw("DELETE FROM audit_logs").unwrap();
        storage
            .execute_raw(&format!(
                "INSERT INTO audit_logs
                 (audit_id, timestamp, actor, action, target, outcome, detail, prev_hash, entry_hash)
                 VALUES ('forged-1', 1, 'engine', 'forged', NULL, 'success', NULL, NULL, '{first}'),
                        ('forged-2', 2, 'engine', 'forged', NULL, 'success', NULL, '{first}', '{second}')"
            ))
            .unwrap();

        let tampered = storage.verify_audit_chain().unwrap();
        assert!(!tampered.valid, "a pin mismatch must invalidate the chain");
        assert!(matches!(tampered.pin, AuditPin::Mismatch { .. }));
        assert_eq!(tampered.broken_at.as_deref(), Some("audit-head"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_deleted_pin_is_not_silently_recreated() {
        let dir = std::env::temp_dir().join(format!("securitai-pin2-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let storage = Storage::open(dir.join("pin.db")).unwrap();
        storage
            .append_audit("engine", "engine.start", None, "success", None)
            .unwrap();
        std::fs::remove_file(storage.audit_pin_path().unwrap()).unwrap();

        let missing = storage.verify_audit_chain().unwrap();
        assert!(missing.valid, "a missing sidecar alone is not tampering");
        assert_eq!(missing.pin, AuditPin::Missing);

        // Appending must not launder the deletion by re-pinning the new head.
        storage
            .append_audit("engine", "engine.continue", None, "success", None)
            .unwrap();
        let still_missing = storage.verify_audit_chain().unwrap();
        assert!(still_missing.valid);
        assert_eq!(still_missing.pin, AuditPin::Missing);
        assert!(
            !storage.audit_pin_path().unwrap().exists(),
            "the sidecar is only written when it previously agreed with the chain"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn audit_chain_verifies_and_detects_tampering() {
        let storage = Storage::open_in_memory().unwrap();
        storage
            .append_audit("engine", "engine.start", None, "success", Some("v0.1.0"))
            .unwrap();
        storage
            .append_audit("cli", "rule.install", Some("rule.x"), "success", None)
            .unwrap();
        storage
            .append_audit(
                "cli",
                "policy.update",
                Some("free-default"),
                "success",
                None,
            )
            .unwrap();

        let status = storage.verify_audit_chain().unwrap();
        assert_eq!(status.entries, 3);
        assert!(status.valid);

        storage
            .execute_raw("UPDATE audit_logs SET outcome = 'failure' WHERE rowid = 2")
            .unwrap();
        let broken = storage.verify_audit_chain().unwrap();
        assert!(!broken.valid);
        assert!(broken.broken_at.is_some());
    }

    #[test]
    fn retention_removes_old_events_and_cascades_detections() {
        let storage = Storage::open_in_memory().unwrap();
        let mut old = event();
        old.timestamp = time::now_millis() - 10 * 86_400_000;
        let old_record = detection(old.event_id);
        storage.record_evaluation(&old, &old_record).unwrap();

        let fresh = event();
        let fresh_record = detection(fresh.event_id);
        storage.record_evaluation(&fresh, &fresh_record).unwrap();

        assert_eq!(storage.stats().unwrap().events, 2);
        let removed = storage.purge_older_than(30).unwrap();
        assert_eq!(removed, 0, "nothing is older than 30 days yet");

        let removed = storage.purge_older_than(5).unwrap();
        assert_eq!(removed, 1);
        let stats = storage.stats().unwrap();
        assert_eq!(stats.events, 1);
        assert_eq!(stats.detections, 1);
    }

    #[test]
    fn stats_count_decisions() {
        let storage = Storage::open_in_memory().unwrap();
        let first_event = event();
        let mut record = detection(first_event.event_id);
        record.decision = PolicyDecision::Block;
        storage.record_evaluation(&first_event, &record).unwrap();

        let second = event();
        let mut held = detection(second.event_id);
        held.decision = PolicyDecision::Hold;
        held.analysis_failure = true;
        storage.record_evaluation(&second, &held).unwrap();

        let stats = storage.stats().unwrap();
        assert_eq!(stats.events, 2);
        assert_eq!(stats.blocked, 1);
        assert_eq!(stats.held, 1);
        assert_eq!(stats.analysis_failures, 1);
    }

    #[test]
    fn device_is_registered_once() {
        let storage = Storage::open_in_memory().unwrap();
        let first = storage
            .ensure_device("host", "macos", "aarch64", "0.1.0")
            .unwrap();
        let second = storage
            .ensure_device("host", "macos", "aarch64", "0.2.0")
            .unwrap();
        assert_eq!(first, second);
        let info = storage.device_info().unwrap().unwrap();
        assert_eq!(info.app_version, "0.2.0");
    }

    #[test]
    fn settings_roundtrip() {
        let storage = Storage::open_in_memory().unwrap();
        assert!(storage.get_setting("retention_days").unwrap().is_none());
        storage.set_setting("retention_days", "30").unwrap();
        storage.set_setting("retention_days", "14").unwrap();
        assert_eq!(
            storage.get_setting("retention_days").unwrap().as_deref(),
            Some("14")
        );
    }

    #[test]
    fn integrity_check_is_ok_and_backup_is_readable() {
        let storage = Storage::open_in_memory().unwrap();
        assert_eq!(storage.integrity_check().unwrap(), "ok");

        let dir = std::env::temp_dir().join(format!("securitai-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let backup = storage.backup(dir.join("backup.db")).unwrap();
        let reopened = Storage::open(&backup).unwrap();
        assert_eq!(reopened.schema_version().unwrap(), SUPPORTED_SCHEMA_VERSION);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn export_contains_all_sections() {
        let storage = Storage::open_in_memory().unwrap();
        let event = event();
        let record = detection(event.event_id);
        storage.record_evaluation(&event, &record).unwrap();
        storage.upsert_rule(&default_rules().unwrap()[0]).unwrap();
        storage.save_policy(&Policy::free_default()).unwrap();
        storage
            .append_audit("engine", "engine.start", None, "success", None)
            .unwrap();

        let dir = std::env::temp_dir().join(format!("securitai-export-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("export.json");
        let summary = storage.export_json(&path).unwrap();
        assert_eq!(summary.events, 1);
        assert_eq!(summary.detections, 1);
        assert_eq!(summary.rules, 1);

        let exported: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(exported["format"], EXPORT_FORMAT);
        assert_eq!(exported["events"].as_array().unwrap().len(), 1);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn rule_metadata_is_preserved() {
        let storage = Storage::open_in_memory().unwrap();
        let rule = default_rules()
            .unwrap()
            .into_iter()
            .find(|rule| rule.action == RuleAction::Block)
            .unwrap();
        let expected_severity = rule.severity;
        storage.upsert_rule(&rule).unwrap();
        let stored = storage.list_rules().unwrap();
        assert_eq!(stored[0].severity, expected_severity);
        assert_eq!(expected_severity, Severity::Critical);
        assert_eq!(stored[0].metadata.source, "builtin:securitai");
        assert!(stored[0].integrity.is_some());
    }

    #[test]
    fn corrupt_database_is_moved_aside_not_deleted() {
        let dir = std::env::temp_dir().join(format!("securitai-corrupt-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("broken.db");
        std::fs::write(&path, b"not a database").unwrap();
        assert!(Storage::open(&path).is_err());

        let moved = Storage::quarantine_corrupt_database(&path).unwrap();
        assert!(moved.exists());
        assert!(!path.exists());
        let fresh = Storage::open(&path).unwrap();
        assert_eq!(fresh.schema_version().unwrap(), SUPPORTED_SCHEMA_VERSION);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

fn severity_rank(value: &str) -> u8 {
    match value {
        "critical" => 4,
        "high" => 3,
        "medium" => 2,
        "low" => 1,
        _ => 0,
    }
}

fn stronger_severity(left: &str, right: &str) -> String {
    if severity_rank(left) >= severity_rank(right) {
        left.to_string()
    } else {
        right.to_string()
    }
}

#[cfg(test)]
mod containment_tests {
    use super::*;

    fn record(id: &str, dry_run: bool, event_id: Option<&str>) -> ContainmentRecord {
        ContainmentRecord {
            containment_id: id.to_string(),
            detection_id: Some("det-1".to_string()),
            event_id: event_id.map(str::to_string),
            original_path: "/tmp/download.bin".to_string(),
            stored_path: if dry_run {
                None
            } else {
                Some("/tmp/vault/download.bin".to_string())
            },
            sha256: "a".repeat(64),
            size_bytes: 42,
            original_mode: Some(0o644),
            source: "agent".to_string(),
            decision: PolicyDecision::Block,
            reason: Some("test".to_string()),
            dry_run,
            original_removed: !dry_run,
            created_at: 100,
            expires_at: None,
            released_at: None,
            released_by: None,
            second_approver: None,
            release_reason: None,
        }
    }

    #[test]
    fn containment_roundtrip_and_release() {
        let storage = Storage::open_in_memory().unwrap();
        storage
            .insert_containment(&record("c-1", false, Some("e-1")))
            .unwrap();
        storage
            .insert_containment(&record("c-2", true, None))
            .unwrap();

        let items = storage.list_containment(10).unwrap();
        assert_eq!(items.len(), 2);
        assert_eq!(items[0].containment_id, "c-2");
        assert!(items[0].dry_run);

        let attached = storage
            .containments_for_events(&["e-1".to_string()])
            .unwrap();
        assert_eq!(attached.len(), 1);
        assert_eq!(attached[0].containment_id, "c-1");

        let summary = storage.containment_summary().unwrap();
        assert_eq!(summary.total, 2);
        assert_eq!(summary.dry_run, 1);
        assert_eq!(summary.released, 0);
        assert_eq!(summary.original_removed, 1);

        assert!(storage
            .mark_containment_released("c-1", 200, "operator", "reviewer", "false positive")
            .unwrap());
        assert!(!storage
            .mark_containment_released("c-1", 300, "operator", "reviewer", "again")
            .unwrap());
        let released = storage.containment_action("c-1").unwrap().unwrap();
        assert_eq!(released.released_at, Some(200));
        assert_eq!(released.released_by.as_deref(), Some("operator"));
        assert_eq!(released.second_approver.as_deref(), Some("reviewer"));
        assert_eq!(storage.containment_summary().unwrap().released, 1);
    }

    #[test]
    fn fleet_hashes_upsert_and_match() {
        let storage = Storage::open_in_memory().unwrap();
        let hash = "b".repeat(64);
        assert!(!storage.is_blocked_hash(&hash).unwrap());
        storage.upsert_blocked_hash(&hash, "fleet", 10).unwrap();
        storage.upsert_blocked_hash(&hash, "fleet", 20).unwrap();
        assert!(storage.is_blocked_hash(&hash).unwrap());
        assert_eq!(storage.blocked_hash_count().unwrap(), 1);
        let items = storage.list_blocked_hashes(10).unwrap();
        assert_eq!(items[0].sha256, hash);
        assert_eq!(items[0].hits, 2);
        assert_eq!(items[0].last_seen, 20);
    }
}

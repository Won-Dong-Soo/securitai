//! Transaction storage: a request and the response it produced.
//!
//! Bodies are stored in their own table. `capture_bodies` decides whether the
//! payload is written at all; when it is written it is stored whole (the
//! operator's configured choice) together with a SHA-256 so the analysis can
//! still be audited after the blob is pruned. Column-level encryption is
//! applied by [`Storage::encrypt_bodies`]; `cipher = 'none'` marks a row that
//! has not been encrypted yet.

use crate::records::{
    HttpMessageRecord, ModelInferenceRecord, TransactionFilter, TransactionRecord,
    TransactionSummary,
};
use crate::storage::{Storage, StorageError};
use rusqlite::{params, OptionalExtension};
use securitai_core::time;
use securitai_policy::PolicyDecision;

impl Storage {
    pub fn insert_transaction(&self, record: &TransactionRecord) -> Result<(), StorageError> {
        let conn = self.connection();
        conn.execute(
            "INSERT OR REPLACE INTO transactions
                (transaction_id, started_at, completed_at, client_addr, mode, tls_mode, host, port,
                 status, request_decision, response_decision, request_risk, response_risk,
                 latency_ms, error, bytes_in, bytes_out)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17)",
            params![
                record.transaction_id,
                record.started_at,
                record.completed_at,
                record.client_addr,
                record.mode,
                record.tls_mode,
                record.host,
                record.port,
                record.status,
                record.request_decision.map(|d| d.as_str()),
                record.response_decision.map(|d| d.as_str()),
                record.request_risk,
                record.response_risk,
                record.latency_ms,
                record.error,
                record.bytes_in,
                record.bytes_out,
            ],
        )?;
        Ok(())
    }

    /// Records one direction's decision on an open transaction.
    pub fn set_transaction_decision(
        &self,
        transaction_id: &str,
        direction: &str,
        decision: PolicyDecision,
        risk: f32,
    ) -> Result<(), StorageError> {
        let conn = self.connection();
        let (column_decision, column_risk) = match direction {
            "request" => ("request_decision", "request_risk"),
            "response" => ("response_decision", "response_risk"),
            other => {
                return Err(StorageError::Decode(format!(
                    "unknown transaction direction '{other}'"
                )))
            }
        };
        let sql = format!(
            "UPDATE transactions SET {column_decision} = ?2, {column_risk} = ?3 WHERE transaction_id = ?1"
        );
        conn.execute(&sql, params![transaction_id, decision.as_str(), risk])?;
        Ok(())
    }

    pub fn complete_transaction(
        &self,
        transaction_id: &str,
        status: &str,
        latency_ms: i64,
        error: Option<&str>,
        bytes_in: i64,
        bytes_out: i64,
    ) -> Result<(), StorageError> {
        let conn = self.connection();
        conn.execute(
            "UPDATE transactions
                SET completed_at = ?2, status = ?3, latency_ms = ?4, error = ?5,
                    bytes_in = ?6, bytes_out = ?7
              WHERE transaction_id = ?1",
            params![
                transaction_id,
                time::now_millis(),
                status,
                latency_ms,
                error,
                bytes_in,
                bytes_out
            ],
        )?;
        Ok(())
    }

    pub fn insert_http_message(&self, message: &HttpMessageRecord) -> Result<i64, StorageError> {
        let conn = self.connection();
        let headers = serde_json::to_string(&message.headers)?;
        conn.execute(
            "INSERT INTO http_messages
                (transaction_id, direction, head_line, method, status, target, headers_json,
                 body_sha256, body_size, body_truncated, content_type, content_encoding, captured_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
            params![
                message.transaction_id,
                message.direction,
                message.head_line,
                message.method,
                message.status,
                message.target,
                headers,
                message.body_sha256,
                message.body_size,
                message.body_truncated as i64,
                message.content_type,
                message.content_encoding,
                message.captured_at,
            ],
        )?;
        Ok(conn.last_insert_rowid())
    }

    /// Stores a body verbatim and returns `(blob_id, sha256)`.
    pub fn store_body(
        &self,
        transaction_id: &str,
        direction: &str,
        body: &[u8],
    ) -> Result<(String, String), StorageError> {
        let sha256 = securitai_core::hash::sha256_hex(body);
        let blob_id = uuid::Uuid::new_v4().to_string();
        let aad = crate::crypto::aad(transaction_id, direction);
        let (content, cipher, nonce, key_id) = match self.body_cipher() {
            Some(sealer) => {
                let (sealed, nonce) = sealer.seal(&aad, body)?;
                (
                    sealed,
                    "aes-256-gcm".to_string(),
                    Some(nonce),
                    Some(sealer.key_id().to_string()),
                )
            }
            None => (body.to_vec(), "none".to_string(), None, None),
        };
        let conn = self.connection();
        conn.execute(
            "INSERT INTO body_blobs
                (blob_id, transaction_id, direction, sha256, size_bytes, content, cipher,
                 content_nonce, key_id, captured_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                blob_id,
                transaction_id,
                direction,
                sha256,
                body.len() as i64,
                content,
                cipher,
                nonce,
                key_id,
                time::now_millis()
            ],
        )?;
        Ok((blob_id, sha256))
    }

    pub fn load_body(&self, blob_id: &str) -> Result<Option<Vec<u8>>, StorageError> {
        let conn = self.connection();
        let row: Option<(String, String, Vec<u8>, String, Option<Vec<u8>>)> = conn
            .query_row(
                "SELECT transaction_id, direction, content, cipher, content_nonce
                   FROM body_blobs WHERE blob_id = ?1",
                params![blob_id],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                    ))
                },
            )
            .optional()?;
        match row {
            None => Ok(None),
            Some((transaction_id, direction, content, cipher, nonce)) => self
                .open_stored_body(&transaction_id, &direction, content, &cipher, nonce)
                .map(Some),
        }
    }

    /// Opens one stored body, authenticated against its transaction/direction.
    fn open_stored_body(
        &self,
        transaction_id: &str,
        direction: &str,
        content: Vec<u8>,
        cipher: &str,
        nonce: Option<Vec<u8>>,
    ) -> Result<Vec<u8>, StorageError> {
        if cipher == "none" {
            return Ok(content);
        }
        let sealer = self.body_cipher().ok_or_else(|| {
            StorageError::Decode(
                "body is encrypted but no key is loaded; set SECURITAI_BODY_KEY".to_string(),
            )
        })?;
        let nonce =
            nonce.ok_or_else(|| StorageError::Decode("encrypted body has no nonce".to_string()))?;
        let aad = crate::crypto::aad(transaction_id, direction);
        sealer.open(&aad, &nonce, &content)
    }

    /// Loads the stored body for one direction of a transaction.
    pub fn load_transaction_body(
        &self,
        transaction_id: &str,
        direction: &str,
    ) -> Result<Option<Vec<u8>>, StorageError> {
        let conn = self.connection();
        let row: Option<(Vec<u8>, String, Option<Vec<u8>>)> = conn
            .query_row(
                "SELECT content, cipher, content_nonce FROM body_blobs
                   WHERE transaction_id = ?1 AND direction = ?2
                   ORDER BY captured_at DESC LIMIT 1",
                params![transaction_id, direction],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()?;
        match row {
            None => Ok(None),
            Some((content, cipher, nonce)) => self
                .open_stored_body(transaction_id, direction, content, &cipher, nonce)
                .map(Some),
        }
    }

    pub fn insert_model_inference(
        &self,
        inference: &ModelInferenceRecord,
    ) -> Result<(), StorageError> {
        let conn = self.connection();
        let detail = inference
            .detail
            .as_ref()
            .map(serde_json::to_string)
            .transpose()?;
        conn.execute(
            "INSERT INTO model_inferences
                (inference_id, transaction_id, direction, model_id, model_version, label,
                 risk_score, confidence, ood, applicable, processing_us, error, detail_json,
                 recorded_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
            params![
                inference.inference_id,
                inference.transaction_id,
                inference.direction,
                inference.model_id,
                inference.model_version,
                inference.label,
                inference.risk_score,
                inference.confidence,
                inference.ood as i64,
                inference.applicable as i64,
                inference.processing_us.map(|value| value as i64),
                inference.error,
                detail,
                time::now_millis(),
            ],
        )?;
        Ok(())
    }

    pub fn list_transactions(
        &self,
        limit: usize,
        filter: &TransactionFilter,
    ) -> Result<Vec<TransactionSummary>, StorageError> {
        let conn = self.connection();
        let mut sql = String::from(
            "SELECT transaction_id, started_at, completed_at, client_addr, mode, tls_mode, host,
                    port, status, request_decision, response_decision, request_risk,
                    response_risk, latency_ms, error, bytes_in, bytes_out
               FROM transactions WHERE 1 = 1",
        );
        let mut args: Vec<Box<dyn rusqlite::ToSql>> = Vec::new();
        if let Some(host) = &filter.host {
            args.push(Box::new(format!("%{host}%")));
            sql.push_str(&format!(" AND host LIKE ?{}", args.len()));
        }
        if let Some(status) = &filter.status {
            args.push(Box::new(status.clone()));
            sql.push_str(&format!(" AND status = ?{}", args.len()));
        }
        if let Some(decision) = &filter.decision {
            args.push(Box::new(decision.clone()));
            sql.push_str(&format!(
                " AND (request_decision = ?{n} OR response_decision = ?{n})",
                n = args.len()
            ));
        }
        sql.push_str(&format!(
            " ORDER BY started_at DESC LIMIT {}",
            limit.clamp(1, 1000)
        ));
        let mut statement = conn.prepare(&sql)?;
        let params: Vec<&dyn rusqlite::ToSql> = args.iter().map(|value| value.as_ref()).collect();
        let rows = statement.query_map(params.as_slice(), row_to_transaction)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn transaction(
        &self,
        transaction_id: &str,
    ) -> Result<Option<TransactionSummary>, StorageError> {
        let conn = self.connection();
        Ok(conn
            .query_row(
                "SELECT transaction_id, started_at, completed_at, client_addr, mode, tls_mode, host,
                        port, status, request_decision, response_decision, request_risk,
                        response_risk, latency_ms, error, bytes_in, bytes_out
                   FROM transactions WHERE transaction_id = ?1",
                params![transaction_id],
                row_to_transaction,
            )
            .optional()?)
    }

    pub fn transaction_messages(
        &self,
        transaction_id: &str,
    ) -> Result<Vec<HttpMessageRecord>, StorageError> {
        let conn = self.connection();
        let mut statement = conn.prepare(
            "SELECT message_id, transaction_id, direction, head_line, method, status, target,
                    headers_json, body_sha256, body_size, body_truncated, content_type,
                    content_encoding, captured_at
               FROM http_messages WHERE transaction_id = ?1 ORDER BY message_id",
        )?;
        let rows = statement.query_map(params![transaction_id], |row| {
            let headers_json: String = row.get(7)?;
            Ok(HttpMessageRecord {
                message_id: Some(row.get(0)?),
                transaction_id: row.get(1)?,
                direction: row.get(2)?,
                head_line: row.get(3)?,
                method: row.get(4)?,
                status: row.get(5)?,
                target: row.get(6)?,
                headers: serde_json::from_str(&headers_json).unwrap_or_default(),
                body_sha256: row.get(8)?,
                body_size: row.get(9)?,
                body_truncated: row.get::<_, i64>(10)? != 0,
                content_type: row.get(11)?,
                content_encoding: row.get(12)?,
                captured_at: row.get(13)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn transaction_inferences(
        &self,
        transaction_id: &str,
    ) -> Result<Vec<ModelInferenceRecord>, StorageError> {
        let conn = self.connection();
        let mut statement = conn.prepare(
            "SELECT inference_id, transaction_id, direction, model_id, model_version, label,
                    risk_score, confidence, ood, applicable, processing_us, error, detail_json
               FROM model_inferences WHERE transaction_id = ?1 ORDER BY inference_id",
        )?;
        let rows = statement.query_map(params![transaction_id], |row| {
            let detail_json: Option<String> = row.get(12)?;
            Ok(ModelInferenceRecord {
                inference_id: row.get(0)?,
                transaction_id: row.get(1)?,
                direction: row.get(2)?,
                model_id: row.get(3)?,
                model_version: row.get(4)?,
                label: row.get(5)?,
                risk_score: row.get(6)?,
                confidence: row.get(7)?,
                ood: row.get::<_, i64>(8)? != 0,
                applicable: row.get::<_, i64>(9)? != 0,
                processing_us: row.get::<_, Option<i64>>(10)?.map(|value| value as u64),
                error: row.get(11)?,
                detail: detail_json
                    .as_deref()
                    .and_then(|text| serde_json::from_str(text).ok()),
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// Counts of transactions by status/decision, for the dashboard overview.
    pub fn transaction_overview(&self) -> Result<serde_json::Value, StorageError> {
        let conn = self.connection();
        let total: i64 =
            conn.query_row("SELECT COUNT(*) FROM transactions", [], |row| row.get(0))?;
        let blocked: i64 = conn.query_row(
            "SELECT COUNT(*) FROM transactions
              WHERE request_decision = 'block' OR response_decision = 'block'",
            [],
            |row| row.get(0),
        )?;
        let held: i64 = conn.query_row(
            "SELECT COUNT(*) FROM transactions
              WHERE request_decision = 'hold' OR response_decision = 'hold'",
            [],
            |row| row.get(0),
        )?;
        let tunneled: i64 = conn.query_row(
            "SELECT COUNT(*) FROM transactions WHERE tls_mode = 'tunnel'",
            [],
            |row| row.get(0),
        )?;
        let bodied: i64 =
            conn.query_row("SELECT COUNT(*) FROM body_blobs", [], |row| row.get(0))?;
        Ok(serde_json::json!({
            "transactions": total,
            "blocked": blocked,
            "held": held,
            "tunneled": tunneled,
            "stored_bodies": bodied,
        }))
    }

    /// Drops transaction payloads older than `cutoff` while keeping the
    /// transaction row itself, so history survives body retention.
    pub fn prune_bodies_before(&self, cutoff_millis: i64) -> Result<usize, StorageError> {
        let conn = self.connection();
        let removed = conn.execute(
            "DELETE FROM body_blobs WHERE captured_at < ?1",
            params![cutoff_millis],
        )?;
        Ok(removed)
    }

    pub fn purge_transactions_before(&self, cutoff_millis: i64) -> Result<usize, StorageError> {
        let conn = self.connection();
        let blobs = conn.execute(
            "DELETE FROM body_blobs WHERE transaction_id IN
                (SELECT transaction_id FROM transactions WHERE started_at < ?1)",
            params![cutoff_millis],
        )?;
        let inferences = conn.execute(
            "DELETE FROM model_inferences WHERE transaction_id IN
                (SELECT transaction_id FROM transactions WHERE started_at < ?1)",
            params![cutoff_millis],
        )?;
        let messages = conn.execute(
            "DELETE FROM http_messages WHERE transaction_id IN
                (SELECT transaction_id FROM transactions WHERE started_at < ?1)",
            params![cutoff_millis],
        )?;
        let transactions = conn.execute(
            "DELETE FROM transactions WHERE started_at < ?1",
            params![cutoff_millis],
        )?;
        Ok(blobs + inferences + messages + transactions)
    }

    pub fn set_detection_transaction(
        &self,
        detection_id: &str,
        transaction_id: &str,
    ) -> Result<(), StorageError> {
        let conn = self.connection();
        conn.execute(
            "UPDATE detections SET transaction_id = ?2 WHERE detection_id = ?1",
            params![detection_id, transaction_id],
        )?;
        Ok(())
    }

    /// Links a detection to its transaction and records that direction's
    /// decision in one commit. The proxy calls this for every request and
    /// response, so two separate commits would double WAL overhead.
    pub fn attach_detection_and_decision(
        &self,
        detection_id: &str,
        transaction_id: &str,
        direction: &str,
        decision: PolicyDecision,
        risk: f32,
    ) -> Result<(), StorageError> {
        let (column_decision, column_risk) = match direction {
            "request" => ("request_decision", "request_risk"),
            "response" => ("response_decision", "response_risk"),
            other => {
                return Err(StorageError::Decode(format!(
                    "unknown transaction direction '{other}'"
                )))
            }
        };
        let mut conn = self.connection();
        let tx = conn.transaction()?;
        tx.execute(
            "UPDATE detections SET transaction_id = ?2 WHERE detection_id = ?1",
            params![detection_id, transaction_id],
        )?;
        let sql = format!(
            "UPDATE transactions SET {column_decision} = ?2, {column_risk} = ?3 WHERE transaction_id = ?1"
        );
        tx.execute(&sql, params![transaction_id, decision.as_str(), risk])?;
        tx.commit()?;
        Ok(())
    }
}

fn row_to_transaction(row: &rusqlite::Row<'_>) -> rusqlite::Result<TransactionSummary> {
    let parse = |value: Option<String>| -> Option<PolicyDecision> {
        value.and_then(|text| serde_json::from_value(serde_json::Value::String(text)).ok())
    };
    Ok(TransactionSummary {
        transaction_id: row.get(0)?,
        started_at: row.get(1)?,
        completed_at: row.get(2)?,
        client_addr: row.get(3)?,
        mode: row.get(4)?,
        tls_mode: row.get(5)?,
        host: row.get(6)?,
        port: row.get(7)?,
        status: row.get(8)?,
        request_decision: parse(row.get(9)?),
        response_decision: parse(row.get(10)?),
        request_risk: row.get(11)?,
        response_risk: row.get(12)?,
        latency_ms: row.get(13)?,
        error: row.get(14)?,
        bytes_in: row.get(15)?,
        bytes_out: row.get(16)?,
    })
}

//! Tamper-evident audit log.
//!
//! Each entry commits to its own content *and* the previous entry's digest, so
//! editing or deleting a historical row breaks verification from that point on.
//! This is integrity, not confidentiality: an attacker with the database file
//! can still read it.
//!
//! ## Head pinning
//!
//! Recomputing the chain only proves internal consistency: someone who rewrites
//! the *whole* database (recomputing every hash) produces a chain that verifies
//! against itself. To detect that, the digest of the last entry — the chain
//! head — is written to a sidecar file (`<db>.audit-head`, mode 0600) outside
//! the database on every append. Verification then compares the recomputed head
//! with the pinned one:
//!
//! * `match` — database and sidecar agree,
//! * `mismatch` — the database was replaced or extended without going through
//!   the engine: verification fails,
//! * `missing` — no sidecar yet (a database created before pinning, or someone
//!   deleted it): reported as a warning. Later appends deliberately do **not**
//!   re-pin an existing chain, because that would launder a deletion; only a
//!   brand-new (empty) log and a sidecar that already agreed with the chain are
//!   advanced,
//! * `disabled` — in-memory database (tests), which has no file to pin.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AuditEntry {
    pub audit_id: String,
    pub timestamp: i64,
    pub actor: String,
    pub action: String,
    pub target: Option<String>,
    pub outcome: String,
    pub detail: Option<String>,
    pub prev_hash: Option<String>,
    pub entry_hash: String,
}

/// How the recomputed chain head compares with the pinned copy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "pin", rename_all = "snake_case")]
pub enum AuditPin {
    /// In-memory database: nothing to pin.
    Disabled,
    /// Sidecar exists and matches the recomputed head.
    Match,
    /// Sidecar is absent. Not a failure, but reported so the gap is visible.
    Missing,
    /// Sidecar disagrees with the database.
    Mismatch { pinned: String, computed: String },
    /// The chain itself is broken, so the head could not be trusted.
    NotChecked,
}

impl AuditPin {
    pub fn is_failure(&self) -> bool {
        matches!(self, AuditPin::Mismatch { .. })
    }

    pub fn summary(&self) -> String {
        match self {
            AuditPin::Disabled => "not pinned (in-memory database)".to_string(),
            AuditPin::Match => "pinned head matches".to_string(),
            AuditPin::Missing => {
                "no pinned head yet (database predates pinning or the file was removed)".to_string()
            }
            AuditPin::Mismatch { pinned, computed } => format!(
                "pinned head {pinned} does not match the database head {computed}: the audit log was replaced outside the engine"
            ),
            AuditPin::NotChecked => "not checked (chain is broken)".to_string(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct AuditChainStatus {
    pub entries: usize,
    pub valid: bool,
    /// First audit id whose hash no longer verifies, or `audit-head` when only
    /// the pin disagrees.
    pub broken_at: Option<String>,
    /// Digest of the last entry.
    pub head: Option<String>,
    /// Comparison with the pinned head.
    pub pin: AuditPin,
}

impl AuditChainStatus {
    pub fn ok(entries: usize) -> Self {
        Self {
            entries,
            valid: true,
            broken_at: None,
            head: None,
            pin: AuditPin::Disabled,
        }
    }

    pub fn with_pin(entries: usize, head: Option<String>, pin: AuditPin) -> Self {
        let valid = !pin.is_failure();
        Self {
            entries,
            valid,
            broken_at: if valid {
                None
            } else {
                Some("audit-head".to_string())
            },
            head,
            pin,
        }
    }

    pub fn broken(entries: usize, audit_id: impl Into<String>) -> Self {
        Self {
            entries,
            valid: false,
            broken_at: Some(audit_id.into()),
            head: None,
            pin: AuditPin::NotChecked,
        }
    }
}

/// Digest over one audit entry plus the previous digest.
#[allow(clippy::too_many_arguments)]
pub fn compute_entry_hash(
    prev_hash: Option<&str>,
    audit_id: &str,
    timestamp: i64,
    actor: &str,
    action: &str,
    target: Option<&str>,
    outcome: &str,
    detail: Option<&str>,
) -> String {
    // Length-prefixed fields prevent ambiguity between adjacent columns.
    let mut payload = String::new();
    let mut push = |field: &str| {
        payload.push_str(&field.len().to_string());
        payload.push(':');
        payload.push_str(field);
        payload.push('|');
    };
    push(prev_hash.unwrap_or(""));
    push(audit_id);
    push(&timestamp.to_string());
    push(actor);
    push(action);
    push(target.unwrap_or(""));
    push(outcome);
    push(detail.unwrap_or(""));
    securitai_core::hash::sha256_hex(payload.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_depends_on_every_field() {
        let base = compute_entry_hash(None, "id", 1, "engine", "boot", None, "success", None);
        assert_ne!(
            base,
            compute_entry_hash(
                Some("prev"),
                "id",
                1,
                "engine",
                "boot",
                None,
                "success",
                None
            )
        );
        assert_ne!(
            base,
            compute_entry_hash(None, "id2", 1, "engine", "boot", None, "success", None)
        );
        assert_ne!(
            base,
            compute_entry_hash(None, "id", 2, "engine", "boot", None, "success", None)
        );
        assert_ne!(
            base,
            compute_entry_hash(None, "id", 1, "user", "boot", None, "success", None)
        );
        assert_ne!(
            base,
            compute_entry_hash(None, "id", 1, "engine", "boot", Some("x"), "success", None)
        );
        assert_ne!(
            base,
            compute_entry_hash(None, "id", 1, "engine", "boot", None, "failure", None)
        );
        assert_ne!(
            base,
            compute_entry_hash(None, "id", 1, "engine", "boot", None, "success", Some("d"))
        );
    }

    #[test]
    fn fields_cannot_be_shifted_between_columns() {
        // "a" + "bc" must not hash the same as "ab" + "c".
        let left = compute_entry_hash(None, "id", 1, "a", "bc", None, "ok", None);
        let right = compute_entry_hash(None, "id", 1, "ab", "c", None, "ok", None);
        assert_ne!(left, right);
    }

    #[test]
    fn pin_mismatch_invalidates_the_chain() {
        let status = AuditChainStatus::with_pin(
            3,
            Some("computed".to_string()),
            AuditPin::Mismatch {
                pinned: "pinned".to_string(),
                computed: "computed".to_string(),
            },
        );
        assert!(!status.valid);
        assert_eq!(status.broken_at.as_deref(), Some("audit-head"));
        assert!(status.pin.summary().contains("replaced"));
    }

    #[test]
    fn only_mismatch_is_a_failure() {
        assert!(!AuditPin::Match.is_failure());
        assert!(!AuditPin::Missing.is_failure());
        assert!(!AuditPin::Disabled.is_failure());
        assert!(!AuditPin::NotChecked.is_failure());
        assert!(AuditPin::Mismatch {
            pinned: "a".into(),
            computed: "b".into()
        }
        .is_failure());
    }
}

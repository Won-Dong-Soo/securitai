//! Approval passphrase factor and time-limited break-glass tokens.
//!
//! Two distinct local account names remain the first approval check. When an
//! administrator configures an approval passphrase, it becomes a required
//! second factor stored only as an Argon2id hash in application settings.
//!
//! Break-glass virtual-patch removal now needs an elevated operator plus a
//! single-use token that was issued by an elevated operator for that patch.
//! Tokens expire, are stored only as SHA-256 hashes, and leave a post-review
//! item in the audit trail.

use crate::{EngineError, SecurityEngine};
use securitai_core::hash::sha256_hex;
use securitai_storage::BreakGlassTokenRecord;
use serde::Serialize;

pub const APPROVAL_PASSPHRASE_SETTING: &str = "security.approval.passphrase.v1";
pub const APPROVAL_PASSPHRASE_ENV: &str = "SECURITAI_APPROVAL_PASSPHRASE";
pub const BREAK_GLASS_TOKEN_ENV: &str = "SECURITAI_BREAK_GLASS_TOKEN";

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ApprovalStatus {
    pub passphrase_configured: bool,
    pub passphrase_env: String,
    pub break_glass_token_env: String,
    pub pending_break_glass_reviews: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BreakGlassGrant {
    pub token_id: String,
    /// Returned once at issue time. Only its SHA-256 hash is stored.
    pub token: String,
    pub patch_id: String,
    pub operator: String,
    pub reason: String,
    pub created_at: i64,
    pub expires_at: i64,
}

/// Validates two distinct local account names and returns their uids.
pub(crate) fn verify_two_accounts(first: &str, second: &str) -> Result<(u32, u32), String> {
    let first = first.trim();
    let second = second.trim();
    if first.is_empty() || second.is_empty() {
        return Err("approval needs non-empty --by and --second".to_string());
    }
    if first.eq_ignore_ascii_case(second) {
        return Err("--by and --second must name two different people".to_string());
    }
    if first.len() > 200 || second.len() > 200 {
        return Err("approver names must be at most 200 bytes".to_string());
    }
    securitai_enforcement::identity::verify_approvers(first, second)
}

fn ensure_local_operator(operator: &str) -> Result<(), String> {
    let operator = operator.trim();
    if operator.is_empty() {
        return Err("operator name must not be empty".to_string());
    }
    if operator.len() > 200 {
        return Err("operator name must be at most 200 bytes".to_string());
    }
    #[cfg(unix)]
    {
        if securitai_enforcement::identity::uid_of(operator).is_none() {
            return Err(format!(
                "'{operator}' is not a local account on this host; use the account name"
            ));
        }
    }
    Ok(())
}

/// Pure token claim check, separated so denial paths are testable without root.
fn token_claim_error(
    record: &BreakGlassTokenRecord,
    patch_id: &str,
    operator: &str,
    now: i64,
) -> Option<&'static str> {
    if record.patch_id != patch_id {
        return Some("break-glass token was issued for a different patch");
    }
    if !record.operator.eq_ignore_ascii_case(operator.trim()) {
        return Some("break-glass token was issued to a different operator");
    }
    if record.used_at.is_some() {
        return Some("break-glass token was already used");
    }
    if record.expires_at <= now {
        return Some("break-glass token has expired");
    }
    None
}

impl SecurityEngine {
    /// Configures the shared approval passphrase. Only an Argon2id hash is
    /// stored; the passphrase is never logged.
    pub fn set_approval_passphrase(&self, passphrase: &str) -> Result<(), EngineError> {
        let hash = securitai_enforcement::identity::hash_approval_passphrase(passphrase)
            .map_err(EngineError::ApprovalFactor)?;
        self.storage()
            .set_setting(APPROVAL_PASSPHRASE_SETTING, &hash)?;
        self.storage().append_audit(
            "engine",
            "approval.passphrase.set",
            None,
            "success",
            Some("Argon2id approval passphrase hash stored; a second factor is now required for dual-control updates"),
        )?;
        Ok(())
    }

    pub fn clear_approval_passphrase(&self) -> Result<bool, EngineError> {
        let existed = self
            .storage()
            .get_setting(APPROVAL_PASSPHRASE_SETTING)?
            .is_some();
        if existed {
            self.storage()
                .set_setting(APPROVAL_PASSPHRASE_SETTING, "")?;
            self.storage().append_audit(
                "engine",
                "approval.passphrase.clear",
                None,
                "success",
                Some("approval passphrase cleared; dual control falls back to two local accounts"),
            )?;
        }
        Ok(existed)
    }

    pub fn approval_passphrase_required(&self) -> Result<bool, EngineError> {
        Ok(self
            .storage()
            .get_setting(APPROVAL_PASSPHRASE_SETTING)?
            .is_some_and(|value| !value.is_empty()))
    }

    pub fn approval_status(&self) -> Result<ApprovalStatus, EngineError> {
        let tokens = self.storage().list_break_glass_tokens(200)?;
        Ok(ApprovalStatus {
            passphrase_configured: self.approval_passphrase_required()?,
            passphrase_env: APPROVAL_PASSPHRASE_ENV.to_string(),
            break_glass_token_env: BREAK_GLASS_TOKEN_ENV.to_string(),
            pending_break_glass_reviews: tokens
                .iter()
                .filter(|token| token.review_status == "pending")
                .count(),
        })
    }

    /// Checks the configured passphrase factor. Returns whether the factor was
    /// required and verified. When none is configured, supplying one is
    /// rejected so an operator cannot believe a factor applied when it did not.
    pub(crate) fn check_approval_factor(&self, passphrase: Option<&str>) -> Result<bool, String> {
        let stored = self
            .storage()
            .get_setting(APPROVAL_PASSPHRASE_SETTING)
            .map_err(|error| error.to_string())?
            .filter(|value| !value.is_empty());
        match (stored, passphrase) {
            (Some(hash), Some(passphrase)) => {
                if securitai_enforcement::identity::verify_approval_passphrase(&hash, passphrase) {
                    Ok(true)
                } else {
                    Err("approval passphrase is incorrect".to_string())
                }
            }
            (Some(_), None) => Err(format!(
                "this installation requires the approval passphrase; set {APPROVAL_PASSPHRASE_ENV} for this command"
            )),
            (None, Some(_)) => Err(
                "an approval passphrase was supplied but none is configured (run `zeroday approval set-passphrase`)"
                    .to_string(),
            ),
            (None, None) => Ok(false),
        }
    }

    /// Two-account check plus the configured passphrase factor.
    pub(crate) fn verify_approval_pair(
        &self,
        first: &str,
        second: &str,
        passphrase: Option<&str>,
    ) -> Result<(u32, u32, bool), String> {
        let (first_uid, second_uid) = verify_two_accounts(first, second)?;
        let factor = self.check_approval_factor(passphrase)?;
        Ok((first_uid, second_uid, factor))
    }

    /// Issues a single-use, time-limited break-glass removal token. Requires
    /// administrator rights. The plaintext token is returned once and never
    /// stored or logged.
    pub fn issue_break_glass_token(
        &self,
        patch_id: &str,
        operator: &str,
        reason: &str,
        ttl_minutes: u32,
    ) -> Result<BreakGlassGrant, EngineError> {
        let patch_id = patch_id.trim();
        let operator = operator.trim();
        let reason = reason.trim();
        if operator.is_empty() || reason.is_empty() {
            return Err(EngineError::BreakGlass(
                "break-glass token needs a non-empty operator and reason".to_string(),
            ));
        }
        if operator.len() > 200 || reason.len() > 2000 {
            return Err(EngineError::BreakGlass(
                "break-glass fields are too long (operator <= 200, reason <= 2000 bytes)"
                    .to_string(),
            ));
        }
        if !(1..=60).contains(&ttl_minutes) {
            return Err(EngineError::BreakGlass(
                "break-glass token ttl_minutes must be within 1..=60".to_string(),
            ));
        }
        if !securitai_enforcement::is_elevated() {
            return Err(EngineError::BreakGlass(
                "break-glass token issue requires administrator rights; run this command as root"
                    .to_string(),
            ));
        }
        if !self
            .storage()
            .list_virtual_patches()?
            .iter()
            .any(|patch| patch.rule_id == patch_id)
        {
            return Err(EngineError::BreakGlass(format!(
                "'{patch_id}' is not a virtual patch"
            )));
        }
        let now = securitai_core::time::now_millis();
        let expires_at = now + i64::from(ttl_minutes) * 60_000;
        let token_id = uuid::Uuid::new_v4().to_string();
        let token = format!(
            "{}{}",
            uuid::Uuid::new_v4().simple(),
            uuid::Uuid::new_v4().simple()
        );
        let token_hash = sha256_hex(token.as_bytes());
        self.storage().insert_break_glass_token(
            &token_id,
            &token_hash,
            patch_id,
            operator,
            reason,
            now,
            expires_at,
        )?;
        self.storage().append_audit(
            "break-glass",
            "break-glass.token_issued",
            Some(patch_id),
            "success",
            Some(&format!(
                "token_id={token_id}; operator={operator}; reason={reason}; ttl_minutes={ttl_minutes}; expires_at={expires_at}"
            )),
        )?;
        Ok(BreakGlassGrant {
            token_id,
            token,
            patch_id: patch_id.to_string(),
            operator: operator.to_string(),
            reason: reason.to_string(),
            created_at: now,
            expires_at,
        })
    }

    /// Removes a virtual patch with an elevated operator and a valid
    /// single-use break-glass token. The removal creates a pending post-review
    /// item.
    pub fn break_glass_remove_virtual_patch_with_token(
        &self,
        rule_id: &str,
        operator: &str,
        reason: &str,
        token: &str,
    ) -> Result<BreakGlassTokenRecord, EngineError> {
        let rule_id = rule_id.trim();
        let operator = operator.trim();
        let reason = reason.trim();
        let token = token.trim();
        if operator.is_empty() || reason.is_empty() {
            return Err(EngineError::BreakGlass(
                "break-glass removal needs a non-empty operator and reason".to_string(),
            ));
        }
        if operator.len() > 200 || reason.len() > 2000 {
            return Err(EngineError::BreakGlass(
                "break-glass fields are too long (operator <= 200, reason <= 2000 bytes)"
                    .to_string(),
            ));
        }
        if !securitai_enforcement::is_elevated() {
            return Err(EngineError::BreakGlass(
                "break-glass removal requires administrator rights; run this command as root"
                    .to_string(),
            ));
        }
        if token.is_empty() {
            return Err(EngineError::BreakGlass(format!(
                "break-glass removal needs a time-limited token; issue one with `patch break-glass-issue` and pass --token or {BREAK_GLASS_TOKEN_ENV}"
            )));
        }
        let token_hash = sha256_hex(token.as_bytes());
        let record = self
            .storage()
            .break_glass_token_by_hash(&token_hash)?
            .ok_or_else(|| EngineError::BreakGlass("break-glass token is unknown".to_string()))?;
        let now = securitai_core::time::now_millis();
        if let Some(error) = token_claim_error(&record, rule_id, operator, now) {
            return Err(EngineError::BreakGlass(error.to_string()));
        }
        if !self
            .storage()
            .list_virtual_patches()?
            .iter()
            .any(|patch| patch.rule_id == rule_id)
        {
            return Err(EngineError::BreakGlass(format!(
                "'{rule_id}' is not a virtual patch"
            )));
        }
        self.remove_virtual_patch(rule_id)?;
        if !self
            .storage()
            .mark_break_glass_token_used(&record.token_id, now, operator, reason)?
        {
            return Err(EngineError::BreakGlass(
                "break-glass token was already used".to_string(),
            ));
        }
        self.storage().append_audit(
            "break-glass",
            "rule.virtual_patch.break_glass",
            Some(rule_id),
            "success",
            Some(&format!(
                "operator={operator}; reason={reason}; token_id={}; post_review_required=true",
                record.token_id
            )),
        )?;
        self.storage()
            .break_glass_token(&record.token_id)?
            .ok_or_else(|| EngineError::BreakGlass("break-glass token disappeared".to_string()))
    }

    pub fn list_break_glass_tokens(
        &self,
        limit: usize,
    ) -> Result<Vec<BreakGlassTokenRecord>, EngineError> {
        Ok(self
            .storage()
            .list_break_glass_tokens(limit.clamp(1, 200))?)
    }

    /// Records the required post-review of a used break-glass token. The
    /// reviewer must be a local account and must differ from the removing
    /// operator.
    pub fn review_break_glass_token(
        &self,
        token_id: &str,
        reviewer: &str,
        note: &str,
    ) -> Result<BreakGlassTokenRecord, EngineError> {
        let token_id = token_id.trim();
        let reviewer = reviewer.trim();
        let note = note.trim();
        ensure_local_operator(reviewer).map_err(EngineError::BreakGlass)?;
        if note.is_empty() {
            return Err(EngineError::BreakGlass(
                "break-glass review needs a non-empty note".to_string(),
            ));
        }
        if note.len() > 2000 {
            return Err(EngineError::BreakGlass(
                "break-glass review note must be at most 2000 bytes".to_string(),
            ));
        }
        let record = self
            .storage()
            .break_glass_token(token_id)?
            .ok_or_else(|| EngineError::BreakGlass(format!("no break-glass token '{token_id}'")))?;
        if record.used_at.is_none() {
            return Err(EngineError::BreakGlass(
                "break-glass token has not been used; nothing to review".to_string(),
            ));
        }
        if record.review_status != "pending" {
            return Err(EngineError::BreakGlass(format!(
                "break-glass token review status is '{}', not 'pending'",
                record.review_status
            )));
        }
        if record.operator.eq_ignore_ascii_case(reviewer) {
            return Err(EngineError::BreakGlass(
                "the break-glass post-review needs a different local account than the operator"
                    .to_string(),
            ));
        }
        let now = securitai_core::time::now_millis();
        if !self
            .storage()
            .review_break_glass_token(token_id, reviewer, note, now)?
        {
            return Err(EngineError::BreakGlass(
                "break-glass review could not be recorded".to_string(),
            ));
        }
        self.storage().append_audit(
            "break-glass",
            "break-glass.review",
            Some(&record.patch_id),
            "success",
            Some(&format!(
                "token_id={token_id}; reviewer={reviewer}; operator={}; note={note}",
                record.operator
            )),
        )?;
        self.storage()
            .break_glass_token(token_id)?
            .ok_or_else(|| EngineError::BreakGlass("break-glass token disappeared".to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::EngineConfig;

    fn record(patch: &str, operator: &str, used: bool, expires_at: i64) -> BreakGlassTokenRecord {
        BreakGlassTokenRecord {
            token_id: "token-1".to_string(),
            patch_id: patch.to_string(),
            operator: operator.to_string(),
            reason: "emergency".to_string(),
            created_at: 1,
            expires_at,
            used_at: used.then_some(2),
            used_operator: used.then(|| operator.to_string()),
            used_reason: used.then(|| "emergency".to_string()),
            review_status: if used { "pending" } else { "unused" }.to_string(),
            reviewed_by: None,
            reviewed_at: None,
            review_note: None,
        }
    }

    #[test]
    fn token_claims_reject_wrong_patch_wrong_operator_reuse_and_expiry() {
        let token = record("patch.a", "alice", false, 100);
        assert!(token_claim_error(&token, "patch.a", "alice", 50).is_none());
        assert!(token_claim_error(&token, "patch.b", "alice", 50)
            .unwrap()
            .contains("different patch"));
        assert!(token_claim_error(&token, "patch.a", "bob", 50)
            .unwrap()
            .contains("different operator"));
        assert!(token_claim_error(&token, "patch.a", "alice", 100)
            .unwrap()
            .contains("expired"));
        let used = record("patch.a", "alice", true, 100);
        assert!(token_claim_error(&used, "patch.a", "alice", 50)
            .unwrap()
            .contains("already used"));
    }

    #[test]
    fn passphrase_hash_is_salted_and_verified() {
        let first =
            securitai_enforcement::identity::hash_approval_passphrase("correct horse battery")
                .unwrap();
        let second =
            securitai_enforcement::identity::hash_approval_passphrase("correct horse battery")
                .unwrap();
        assert_ne!(first, second);
        assert!(securitai_enforcement::identity::verify_approval_passphrase(
            &first,
            "correct horse battery"
        ));
        assert!(
            !securitai_enforcement::identity::verify_approval_passphrase(
                &first,
                "wrong passphrase"
            )
        );
        assert!(securitai_enforcement::identity::hash_approval_passphrase("short").is_err());
    }

    #[test]
    fn configured_passphrase_becomes_a_required_factor() {
        let dir = std::env::temp_dir().join(format!("securitai-approval-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let engine = SecurityEngine::bootstrap(EngineConfig::with_data_dir(&dir)).unwrap();
        assert!(!engine.approval_passphrase_required().unwrap());
        assert!(!engine.check_approval_factor(None).unwrap());
        assert!(engine.check_approval_factor(Some("unexpected")).is_err());
        engine
            .set_approval_passphrase("correct horse battery")
            .unwrap();
        assert!(engine.approval_passphrase_required().unwrap());
        assert!(engine.check_approval_factor(None).is_err());
        assert!(engine.check_approval_factor(Some("wrong")).is_err());
        assert!(engine
            .check_approval_factor(Some("correct horse battery"))
            .unwrap());
        let audit = engine.storage().list_audit(20).unwrap();
        assert!(audit
            .iter()
            .any(|entry| entry.action == "approval.passphrase.set"));
        assert!(!format!("{:?}", audit).contains("correct horse battery"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn non_elevated_issue_is_refused_before_any_token_is_stored() {
        if securitai_enforcement::is_elevated() {
            return;
        }
        let dir =
            std::env::temp_dir().join(format!("securitai-breakglass-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let engine = SecurityEngine::bootstrap(EngineConfig::with_data_dir(&dir)).unwrap();
        let error = engine
            .issue_break_glass_token("patch.a", "alice", "emergency", 10)
            .unwrap_err()
            .to_string();
        assert!(error.contains("administrator rights"), "{error}");
        assert!(engine.list_break_glass_tokens(10).unwrap().is_empty());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

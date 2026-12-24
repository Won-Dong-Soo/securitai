//! Approval-gated local response playbooks.
//!
//! Every playbook needs two distinct local accounts (and the configured
//! approval passphrase when present). Only bounded, reversible local actions
//! are implemented:
//!
//! * install a time-limited virtual patch, rolled back by removing that rule;
//! * add a marked domain block to a hosts file, rolled back by removing the
//!   marked securitai block from the same file.
//!
//! Dry-run records the approved preview without changing a rule or hosts file.
//! Nothing here claims kernel-level blocking.

use crate::{EngineError, SecurityEngine};
use securitai_rules::Rule;
pub use securitai_storage::PlaybookRunRecord;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

fn validation_error(message: impl Into<String>) -> EngineError {
    EngineError::Playbook(message.into())
}

fn ensure_operator(operator: &str) -> Result<(), String> {
    let operator = operator.trim();
    if operator.is_empty() {
        return Err("playbook rollback needs a non-empty operator".to_string());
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

impl SecurityEngine {
    /// Installs a candidate virtual patch through the approved playbook path.
    /// With `dry_run = true` the approval is checked and recorded, but no rule
    /// is installed.
    pub fn run_virtual_patch_playbook(
        &self,
        rule: Rule,
        ttl_hours: u64,
        first: &str,
        second: &str,
        passphrase: Option<&str>,
        dry_run: bool,
    ) -> Result<PlaybookRunRecord, EngineError> {
        let (first, second) = (first.trim(), second.trim());
        let (first_uid, second_uid, factor) = self
            .verify_approval_pair(first, second, passphrase)
            .map_err(validation_error)?;
        if !(1..=8760).contains(&ttl_hours) {
            return Err(validation_error(
                "ttl_hours must be within 1..=8760 (one year)",
            ));
        }
        rule.validate()?;
        let rule_id = rule.id.clone();
        let rule_name = rule.name.clone();
        let now = securitai_core::time::now_millis();
        let run = if dry_run {
            let detail = json!({
                "rule_id": rule_id,
                "rule_name": rule_name,
                "ttl_hours": ttl_hours,
                "would_install": true,
                "approval": {
                    "first_uid": first_uid,
                    "second_uid": second_uid,
                    "passphrase_factor": factor
                }
            });
            let record = PlaybookRunRecord {
                run_id: uuid::Uuid::new_v4().to_string(),
                action: "virtual_patch".to_string(),
                target: rule_id,
                status: "dry_run".to_string(),
                detail_json: detail.to_string(),
                created_at: now,
                created_by: first.to_string(),
                second_approver: second.to_string(),
                rolled_back_at: None,
                rolled_back_by: None,
                rollback_reason: None,
            };
            self.storage().insert_playbook_run(&record)?;
            self.storage().append_audit(
                "playbook",
                "playbook.dry_run",
                Some(&record.run_id),
                "success",
                Some(&format!(
                    "action=virtual_patch; target={}; ttl_hours={ttl_hours}; nothing installed",
                    record.target
                )),
            )?;
            record
        } else {
            let patch = self.install_virtual_patch_with_approval_and_passphrase(
                rule, ttl_hours, first, second, passphrase,
            )?;
            let detail = json!({
                "rule_id": patch.rule_id,
                "rule_name": patch.name,
                "ttl_hours": ttl_hours,
                "expires_at": patch.expires_at,
                "rollback": "remove virtual patch rule"
            });
            let record = PlaybookRunRecord {
                run_id: uuid::Uuid::new_v4().to_string(),
                action: "virtual_patch".to_string(),
                target: patch.rule_id.clone(),
                status: "active".to_string(),
                detail_json: detail.to_string(),
                created_at: now,
                created_by: first.to_string(),
                second_approver: second.to_string(),
                rolled_back_at: None,
                rolled_back_by: None,
                rollback_reason: None,
            };
            self.storage().insert_playbook_run(&record)?;
            self.storage().append_audit(
                "playbook",
                "playbook.run",
                Some(&record.run_id),
                "success",
                Some(&format!(
                    "action=virtual_patch; target={}; expires_at={}; passphrase_factor={factor}",
                    record.target, patch.expires_at
                )),
            )?;
            record
        };
        Ok(run)
    }

    /// Adds a marked domain block through the existing hosts-file control. The
    /// real run needs administrator rights; dry-run only renders the preview.
    pub fn run_hosts_block_playbook(
        &self,
        domains: Vec<String>,
        hosts_file: Option<PathBuf>,
        first: &str,
        second: &str,
        passphrase: Option<&str>,
        dry_run: bool,
    ) -> Result<PlaybookRunRecord, EngineError> {
        let (first, second) = (first.trim(), second.trim());
        let (first_uid, second_uid, factor) = self
            .verify_approval_pair(first, second, passphrase)
            .map_err(validation_error)?;
        let mut normalized: Vec<String> = Vec::new();
        for domain in domains {
            let domain = domain.trim().to_ascii_lowercase();
            if domain.is_empty() {
                continue;
            }
            securitai_enforcement::privileged::validate_host_domain(&domain)
                .map_err(validation_error)?;
            if !normalized.contains(&domain) {
                normalized.push(domain);
            }
        }
        if normalized.is_empty() {
            return Err(validation_error("playbook needs at least one valid domain"));
        }
        if normalized.len() > 100 {
            return Err(validation_error(
                "playbook accepts at most 100 domains per run",
            ));
        }
        let hosts_path = hosts_file.unwrap_or_else(|| PathBuf::from("/etc/hosts"));
        let existing = match std::fs::read_to_string(&hosts_path) {
            Ok(existing) => existing,
            Err(error) if dry_run && error.kind() == std::io::ErrorKind::NotFound => String::new(),
            Err(error) => {
                return Err(validation_error(format!(
                    "cannot read hosts file {}: {error}",
                    hosts_path.display()
                )))
            }
        };
        let rendered = securitai_enforcement::render_hosts_with_blocks(&existing, &normalized)
            .map_err(validation_error)?;
        let now = securitai_core::time::now_millis();
        let target = normalized.join(",");
        let detail = json!({
            "hosts_file": hosts_path.display().to_string(),
            "domains": normalized,
            "rollback": "remove the marked securitai block from this hosts file (removes all domains in that block)",
            "approval": {
                "first_uid": first_uid,
                "second_uid": second_uid,
                "passphrase_factor": factor
            }
        });
        if dry_run {
            let record = PlaybookRunRecord {
                run_id: uuid::Uuid::new_v4().to_string(),
                action: "hosts_block".to_string(),
                target,
                status: "dry_run".to_string(),
                detail_json: json!({
                    "hosts_file": hosts_path.display().to_string(),
                    "domains": detail["domains"],
                    "rendered_bytes": rendered.len(),
                    "would_change": true,
                    "approval": detail["approval"]
                })
                .to_string(),
                created_at: now,
                created_by: first.to_string(),
                second_approver: second.to_string(),
                rolled_back_at: None,
                rolled_back_by: None,
                rollback_reason: None,
            };
            self.storage().insert_playbook_run(&record)?;
            self.storage().append_audit(
                "playbook",
                "playbook.dry_run",
                Some(&record.run_id),
                "success",
                Some(&format!(
                    "action=hosts_block; target={}; hosts_file={}; nothing written",
                    record.target,
                    hosts_path.display()
                )),
            )?;
            return Ok(record);
        }
        if !securitai_enforcement::is_elevated() {
            return Err(validation_error(
                "hosts-block playbook requires administrator rights; run this command as root or use --dry-run",
            ));
        }
        securitai_enforcement::apply_hosts_block(&hosts_path, &normalized)
            .map_err(validation_error)?;
        let record = PlaybookRunRecord {
            run_id: uuid::Uuid::new_v4().to_string(),
            action: "hosts_block".to_string(),
            target,
            status: "active".to_string(),
            detail_json: detail.to_string(),
            created_at: now,
            created_by: first.to_string(),
            second_approver: second.to_string(),
            rolled_back_at: None,
            rolled_back_by: None,
            rollback_reason: None,
        };
        self.storage().insert_playbook_run(&record)?;
        self.storage().append_audit(
            "playbook",
            "playbook.run",
            Some(&record.run_id),
            "success",
            Some(&format!(
                "action=hosts_block; target={}; hosts_file={}; passphrase_factor={factor}",
                record.target,
                hosts_path.display()
            )),
        )?;
        Ok(record)
    }

    pub fn list_playbook_runs(&self, limit: usize) -> Result<Vec<PlaybookRunRecord>, EngineError> {
        Ok(self.storage().list_playbook_runs(limit.clamp(1, 200))?)
    }

    pub fn playbook_run(&self, run_id: &str) -> Result<Option<PlaybookRunRecord>, EngineError> {
        Ok(self.storage().playbook_run(run_id.trim())?)
    }

    /// Rolls back an active playbook run. Virtual patches are removed; hosts
    /// blocks need administrator rights and remove the marked securitai block
    /// from the recorded hosts file.
    pub fn rollback_playbook_run(
        &self,
        run_id: &str,
        operator: &str,
        reason: &str,
    ) -> Result<PlaybookRunRecord, EngineError> {
        let run_id = run_id.trim();
        let operator = operator.trim();
        let reason = reason.trim();
        ensure_operator(operator).map_err(validation_error)?;
        if reason.is_empty() {
            return Err(validation_error(
                "playbook rollback needs a non-empty reason",
            ));
        }
        if reason.len() > 2000 {
            return Err(validation_error(
                "playbook rollback reason must be at most 2000 bytes",
            ));
        }
        let record = self
            .storage()
            .playbook_run(run_id)?
            .ok_or_else(|| validation_error(format!("no playbook run '{run_id}'")))?;
        if record.status != "active" {
            return Err(validation_error(format!(
                "playbook run '{run_id}' is '{}', not active",
                record.status
            )));
        }
        let detail: Value = serde_json::from_str(&record.detail_json)
            .map_err(|error| validation_error(format!("playbook detail is invalid: {error}")))?;
        match record.action.as_str() {
            "virtual_patch" => {
                let exists = self
                    .storage()
                    .list_virtual_patches()?
                    .iter()
                    .any(|patch| patch.rule_id == record.target);
                if exists {
                    self.remove_virtual_patch(&record.target)?;
                }
            }
            "hosts_block" => {
                if !securitai_enforcement::is_elevated() {
                    return Err(validation_error(
                        "rolling back a hosts-block playbook requires administrator rights; run this command as root",
                    ));
                }
                let hosts_file = detail
                    .get("hosts_file")
                    .and_then(Value::as_str)
                    .ok_or_else(|| {
                        validation_error("playbook detail has no hosts_file for rollback")
                    })?;
                securitai_enforcement::remove_hosts_block(Path::new(hosts_file))
                    .map_err(validation_error)?;
            }
            other => {
                return Err(validation_error(format!(
                    "playbook action '{other}' has no rollback handler"
                )))
            }
        }
        let now = securitai_core::time::now_millis();
        if !self
            .storage()
            .mark_playbook_rolled_back(run_id, now, operator, reason)?
        {
            return Err(validation_error(format!(
                "playbook run '{run_id}' could not be rolled back"
            )));
        }
        self.storage().append_audit(
            "playbook",
            "playbook.rollback",
            Some(run_id),
            "success",
            Some(&format!(
                "action={}; target={}; operator={operator}; reason={reason}",
                record.action, record.target
            )),
        )?;
        self.storage()
            .playbook_run(run_id)?
            .ok_or_else(|| validation_error("playbook run disappeared after rollback"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::EngineConfig;

    fn patch_rule() -> Rule {
        securitai_rules::load_rules(
            r#"[{
                "id": "it.playbook.patch",
                "name": "Playbook test patch",
                "event_types": ["file_created"],
                "conditions": [{"field": "features.path", "op": "equals", "value": "/tmp/playbook-test"}],
                "risk_score": 70,
                "action": "review"
            }]"#,
        )
        .unwrap()
        .into_iter()
        .next()
        .unwrap()
    }

    #[test]
    fn dry_run_records_approval_without_installing_or_writing_hosts() {
        let dir = std::env::temp_dir().join(format!("securitai-playbook-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let engine = SecurityEngine::bootstrap(EngineConfig::with_data_dir(&dir)).unwrap();
        let (first, second) = if cfg!(unix) {
            let first = std::env::var("USER")
                .ok()
                .filter(|name| securitai_enforcement::identity::uid_of(name).is_some())
                .unwrap_or_else(|| "root".to_string());
            let second = ["nobody", "daemon", "root"]
                .into_iter()
                .find(|name| {
                    securitai_enforcement::identity::uid_of(name).is_some()
                        && !name.eq_ignore_ascii_case(&first)
                })
                .map(str::to_string)
                .unwrap_or_else(|| "nobody".to_string());
            (first, second)
        } else {
            ("alice".to_string(), "bob".to_string())
        };
        let run = engine
            .run_virtual_patch_playbook(patch_rule(), 2, &first, &second, None, true)
            .unwrap();
        assert_eq!(run.status, "dry_run");
        assert!(engine.list_virtual_patches().unwrap().is_empty());

        let hosts = dir.join("hosts");
        std::fs::write(&hosts, "127.0.0.1 localhost\n").unwrap();
        let hosts_run = engine
            .run_hosts_block_playbook(
                vec!["malware.example".to_string()],
                Some(hosts.clone()),
                &first,
                &second,
                None,
                true,
            )
            .unwrap();
        assert_eq!(hosts_run.status, "dry_run");
        assert_eq!(
            std::fs::read_to_string(&hosts).unwrap(),
            "127.0.0.1 localhost\n"
        );
        assert_eq!(engine.list_playbook_runs(10).unwrap().len(), 2);

        let active = engine
            .run_virtual_patch_playbook(patch_rule(), 2, &first, &second, None, false)
            .unwrap();
        assert_eq!(active.status, "active");
        assert_eq!(engine.list_virtual_patches().unwrap().len(), 1);
        let rolled = engine
            .rollback_playbook_run(&active.run_id, &first, "test rollback")
            .unwrap();
        assert_eq!(rolled.status, "rolled_back");
        assert!(engine.list_virtual_patches().unwrap().is_empty());
        assert!(engine
            .rollback_playbook_run(&active.run_id, &first, "twice")
            .is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

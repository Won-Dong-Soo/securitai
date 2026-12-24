//! Defense time budget and offline survival report.
//!
//! Answers two operational questions: how long the defensive chain currently
//! takes, and whether this installation is in its normal, rules-only or
//! restricted mode. The report is derived only from stored metrics and loaded
//! components. Missing measurements stay `None`; no number is invented.

use crate::{EngineError, SecurityEngine};
use serde::Serialize;

/// Target mean time from event timestamp to stored decision.
const TARGET_DETECT_MS: i64 = 5_000;
/// Target mean time from a block decision to its containment action.
const TARGET_CONTAIN_MS: i64 = 60_000;
/// Target maximum age of an open containment before review.
const TARGET_OPEN_CONTAINMENT_MS: i64 = 86_400_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SurvivalMode {
    /// Audit chain valid, rules enabled and at least one AI analyser loaded.
    Normal,
    /// Audit chain valid and rules enabled, but no AI analyser is active.
    RulesOnly,
    /// Audit chain invalid or no rule is enabled. Treat the installation as
    /// untrusted until the cause is fixed; this does not loosen decisions.
    Restricted,
}

impl SurvivalMode {
    pub fn as_str(self) -> &'static str {
        match self {
            SurvivalMode::Normal => "normal",
            SurvivalMode::RulesOnly => "rules_only",
            SurvivalMode::Restricted => "restricted",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DefenseBudgetTargets {
    pub detect_ms: i64,
    pub contain_ms: i64,
    pub open_containment_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct DefenseBudgetReport {
    pub generated_at: i64,
    pub mode: SurvivalMode,
    pub reasons: Vec<String>,
    pub targets: DefenseBudgetTargets,
    pub mean_detection_latency_ms: Option<f64>,
    pub mean_time_to_contain_ms: Option<f64>,
    pub oldest_open_containment_ms: Option<i64>,
    pub detection_within_budget: Option<bool>,
    pub containment_within_budget: Option<bool>,
    pub open_containment_within_budget: Option<bool>,
    pub rules_enabled: usize,
    pub ai_active: bool,
    pub zero_day_active: bool,
    pub source_context_active: bool,
    pub audit_valid: bool,
    pub total_detections: usize,
    pub held_detections: usize,
    pub blocked_detections: usize,
    pub signals_active: bool,
    pub signal_items: usize,
    pub playbook: Vec<String>,
    pub notes: Vec<String>,
}

impl SecurityEngine {
    /// Traffic gate used by the proxy. The survival mode is cached for five
    /// seconds so a broken audit chain or missing rules moves the gateway into
    /// an explicit restricted response (503) instead of silently passing
    /// traffic. A storage error is treated as restricted.
    pub fn traffic_survival_mode(&self) -> SurvivalMode {
        let now = securitai_core::time::now_millis();
        {
            let cache = self
                .survival_cache
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some((at, mode)) = cache.as_ref() {
                if now.saturating_sub(*at) < 5_000 {
                    return *mode;
                }
            }
        }
        let mode = self
            .defense_budget()
            .map(|report| report.mode)
            .unwrap_or(SurvivalMode::Restricted);
        let mut cache = self
            .survival_cache
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *cache = Some((now, mode));
        mode
    }

    /// Builds the defense time-budget and survival-mode report. Read-only.
    pub fn defense_budget(&self) -> Result<DefenseBudgetReport, EngineError> {
        let now = securitai_core::time::now_millis();
        let stats = self.storage().stats()?;
        let audit = self.storage().verify_audit_chain()?;
        let recovery = self.storage().recovery_metrics(now)?;
        let rules = self.storage().list_rules()?;
        let rules_enabled = rules.iter().filter(|rule| rule.enabled).count();
        let ai_active = self.ai_active();
        let zero_day_active = self.zero_day_active();
        let source_context_active = self.source_context_active();
        let signal_status = self.signal_status();

        let mut reasons = Vec::new();
        let mode = if !audit.valid || rules_enabled == 0 {
            if !audit.valid {
                reasons.push(
                    "audit chain verification failed: tamper evidence is broken; treat stored state as untrusted"
                        .to_string(),
                );
            }
            if rules_enabled == 0 {
                reasons
                    .push("no rule is enabled: the deterministic guardrail is absent".to_string());
            }
            SurvivalMode::Restricted
        } else if !ai_active {
            reasons.push(format!(
                "no AI analyser is active ({}); deterministic rules remain active",
                self.ai_summary()
            ));
            SurvivalMode::RulesOnly
        } else {
            reasons.push(format!(
                "audit chain valid; {rules_enabled} rule(s) enabled; local AI active"
            ));
            if !source_context_active {
                reasons.push(
                    "local source context is not attached; source-grounded signals and canaries are inactive (optional)"
                        .to_string(),
                );
            }
            SurvivalMode::Normal
        };

        let detection_within_budget = recovery
            .mean_detection_latency_ms
            .map(|ms| ms <= TARGET_DETECT_MS as f64);
        let containment_within_budget = recovery
            .mean_time_to_contain_ms
            .map(|ms| ms <= TARGET_CONTAIN_MS as f64);
        let open_containment_within_budget = recovery
            .oldest_open_containment_ms
            .map(|ms| ms <= TARGET_OPEN_CONTAINMENT_MS);

        let mut playbook = Vec::new();
        match mode {
            SurvivalMode::Normal => {
                playbook.push(
                    "if a model or storage component fails, keep rules and source context active; do not disable the engine"
                        .to_string(),
                );
                playbook.push(
                    "for a held event, open the judgment card, replay the decision and review the source grounding"
                        .to_string(),
                );
                playbook.push(
                    "export evidence and the audit chain before any containment release"
                        .to_string(),
                );
            }
            SurvivalMode::RulesOnly => {
                playbook.push(
                    "rules-only operation is expected when AI is intentionally disabled; confirm that choice in status"
                        .to_string(),
                );
                playbook.push(
                    "review rules and policy versions, then run zeroday self-check and redteam"
                        .to_string(),
                );
            }
            SurvivalMode::Restricted => {
                playbook.push(
                    "do not restart with a looser policy; inspect diagnostics and preserve the database first"
                        .to_string(),
                );
                playbook.push(
                    "restore an audited backup or repair the rule set before relying on this installation"
                        .to_string(),
                );
                playbook.push(
                    "record who changed the database or rules and why; break-glass actions need administrator rights and an audit entry"
                        .to_string(),
                );
            }
        }

        let mut notes = vec![
            "missing measurements remain unset; no latency is fabricated".to_string(),
            "time budgets are local operational targets, not guarantees of prevention".to_string(),
            "this report never weakens a decision; restricted mode is a warning and a recovery guide"
                .to_string(),
        ];
        if let Some(false) = detection_within_budget {
            notes.push(format!(
                "mean detection latency is above the {TARGET_DETECT_MS} ms target"
            ));
        }
        if let Some(false) = containment_within_budget {
            notes.push(format!(
                "mean time to contain is above the {TARGET_CONTAIN_MS} ms target"
            ));
        }
        if let Some(false) = open_containment_within_budget {
            notes.push(
                "an open containment is older than the 24 hour review target; check it and expire or release it"
                    .to_string(),
            );
        }

        Ok(DefenseBudgetReport {
            generated_at: now,
            mode,
            reasons,
            targets: DefenseBudgetTargets {
                detect_ms: TARGET_DETECT_MS,
                contain_ms: TARGET_CONTAIN_MS,
                open_containment_ms: TARGET_OPEN_CONTAINMENT_MS,
            },
            mean_detection_latency_ms: recovery.mean_detection_latency_ms,
            mean_time_to_contain_ms: recovery.mean_time_to_contain_ms,
            oldest_open_containment_ms: recovery.oldest_open_containment_ms,
            detection_within_budget,
            containment_within_budget,
            open_containment_within_budget,
            rules_enabled,
            ai_active,
            zero_day_active,
            source_context_active,
            audit_valid: audit.valid,
            total_detections: stats.detections,
            held_detections: stats.held,
            blocked_detections: stats.blocked,
            signals_active: signal_status.active,
            signal_items: signal_status.items,
            playbook,
            notes,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::EngineConfig;
    use securitai_core::{EventSource, EventType, SecurityEvent};

    fn workspace(label: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "securitai-survival-{label}-{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn fresh_engine_is_normal_and_no_ai_is_rules_only() {
        let dir = workspace("modes");
        let engine = SecurityEngine::bootstrap(EngineConfig::with_data_dir(&dir)).unwrap();
        let report = engine.defense_budget().unwrap();
        assert_eq!(report.mode, SurvivalMode::Normal);
        assert!(report.audit_valid);
        assert!(report.rules_enabled > 0);
        assert!(report.ai_active);
        assert_eq!(report.signal_items, 0);
        assert!(report.mean_detection_latency_ms.is_none());
        assert!(report.detection_within_budget.is_none());
        drop(engine);

        let mut config = EngineConfig::with_data_dir(&dir);
        config.no_ai = true;
        let rules_only = SecurityEngine::bootstrap(config).unwrap();
        let report = rules_only.defense_budget().unwrap();
        assert_eq!(report.mode, SurvivalMode::RulesOnly);
        assert!(!report.ai_active);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn broken_audit_chain_switches_to_restricted() {
        let dir = workspace("restricted");
        let engine = SecurityEngine::bootstrap(EngineConfig::with_data_dir(&dir)).unwrap();
        let event = SecurityEvent::new(EventSource::Web, EventType::HttpRequest)
            .with_feature("method", "GET")
            .with_feature("url", "https://example.test/search")
            .with_feature("path", "/search")
            .with_feature("query", "id=1' union select password from users");
        engine.evaluate(&event).unwrap();
        engine
            .storage()
            .execute_raw("UPDATE audit_logs SET outcome = 'tampered' WHERE rowid = 1")
            .unwrap();
        let report = engine.defense_budget().unwrap();
        assert_eq!(report.mode, SurvivalMode::Restricted);
        assert!(!report.audit_valid);
        assert!(report
            .reasons
            .iter()
            .any(|reason| reason.contains("audit chain")));
        assert!(report
            .playbook
            .iter()
            .any(|step| step.contains("do not restart with a looser policy")));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

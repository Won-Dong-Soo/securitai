//! Live-traffic shadow evaluation for a candidate virtual patch.
//!
//! A candidate rule is evaluated next to the normal decision, but never
//! changes the recorded decision, traffic or stored detection. Only summary
//! counters and bounded recent hits stay in process memory. The proxy can scope
//! shadow evaluation to one client and/or path prefix.

use crate::{EngineError, SecurityEngine};
use securitai_core::SecurityEvent;
use securitai_policy::PolicyDecision;
use securitai_rules::{Rule, RuleSet};
use serde::Serialize;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

const MAX_RECENT_HITS: usize = 20;

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ShadowPatchHit {
    pub observed_at: i64,
    pub event_type: String,
    pub summary: String,
    pub matched_rule_ids: Vec<String>,
    pub candidate_decision: PolicyDecision,
    pub risk_score: f32,
    /// True when the normal decision was already restrictive.
    pub baseline_restrictive: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ShadowPatchReport {
    pub rule_ids: Vec<String>,
    pub enabled_at: i64,
    pub evaluated: u64,
    pub matched: u64,
    pub newly_restrictive: u64,
    pub baseline_restrictive: u64,
    pub errors: u64,
    pub recent_hits: Vec<ShadowPatchHit>,
    pub notes: Vec<String>,
}

#[derive(Debug, Default)]
struct ShadowStats {
    evaluated: AtomicU64,
    matched: AtomicU64,
    newly_restrictive: AtomicU64,
    baseline_restrictive: AtomicU64,
    errors: AtomicU64,
    recent: Mutex<Vec<ShadowPatchHit>>,
}

#[derive(Debug)]
pub(crate) struct ShadowPatchState {
    pub(crate) rule_ids: Vec<String>,
    pub(crate) enabled_at: i64,
    pub(crate) candidate: Arc<RuleSet>,
    stats: ShadowStats,
}

impl ShadowPatchState {
    fn report(&self) -> ShadowPatchReport {
        ShadowPatchReport {
            rule_ids: self.rule_ids.clone(),
            enabled_at: self.enabled_at,
            evaluated: self.stats.evaluated.load(Ordering::Relaxed),
            matched: self.stats.matched.load(Ordering::Relaxed),
            newly_restrictive: self.stats.newly_restrictive.load(Ordering::Relaxed),
            baseline_restrictive: self.stats.baseline_restrictive.load(Ordering::Relaxed),
            errors: self.stats.errors.load(Ordering::Relaxed),
            recent_hits: self
                .stats
                .recent
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .clone(),
            notes: vec![
                "shadow evaluation never changes a decision, rule, transaction or detection"
                    .to_string(),
                "counters and recent hits live only in the running process".to_string(),
                "candidate matches are reported for operator review before installation"
                    .to_string(),
            ],
        }
    }
}

impl SecurityEngine {
    /// Enables in-process shadow evaluation of one candidate rule. The rule is
    /// validated and signed the same way as a normal install, but it is not
    /// stored in the database and does not affect live decisions.
    pub fn set_shadow_patch(&self, rule: &Rule) -> Result<ShadowPatchReport, EngineError> {
        rule.validate()?;
        rule.verify_integrity()?;
        let signed = if rule.integrity.is_some() {
            rule.clone()
        } else {
            rule.clone().with_integrity()
        };
        let current = self.rules_snapshot();
        let mut rules: Vec<Rule> = current
            .rules()
            .iter()
            .filter(|existing| existing.id != signed.id)
            .cloned()
            .collect();
        rules.push(signed.clone());
        let candidate = RuleSet::new(rules)?;
        let state = ShadowPatchState {
            rule_ids: vec![signed.id.clone(), signed.name.clone()],
            enabled_at: securitai_core::time::now_millis(),
            candidate: Arc::new(candidate),
            stats: ShadowStats::default(),
        };
        let report = state.report();
        *self
            .shadow_patch
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(state);
        self.storage().append_audit(
            "engine",
            "rule.shadow.enable",
            Some(&signed.id),
            "success",
            Some("candidate rule enabled for live shadow evaluation only; no decision or stored rule changed"),
        )?;
        Ok(report)
    }

    pub fn clear_shadow_patch(&self) -> Result<bool, EngineError> {
        let existed = self
            .shadow_patch
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take()
            .is_some();
        if existed {
            self.storage().append_audit(
                "engine",
                "rule.shadow.clear",
                None,
                "success",
                Some("shadow patch cleared"),
            )?;
        }
        Ok(existed)
    }

    pub fn shadow_patch_report(&self) -> Option<ShadowPatchReport> {
        self.shadow_patch
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .as_ref()
            .map(ShadowPatchState::report)
    }

    /// Evaluates a candidate rule against one live event. Read-only; called by
    /// the proxy after the normal request decision.
    pub fn observe_shadow_patch(
        &self,
        event: &SecurityEvent,
        baseline_restrictive: bool,
    ) -> Option<ShadowPatchHit> {
        let candidate = {
            let guard = self
                .shadow_patch
                .read()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.as_ref().map(|state| state.candidate.clone())?
        };
        let policy = self.policy_snapshot();
        let result = self.evaluate_with(event, &candidate, &policy);
        let guard = self
            .shadow_patch
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let state = guard.as_ref()?;
        if !Arc::ptr_eq(&state.candidate, &candidate) {
            return None;
        }
        state.stats.evaluated.fetch_add(1, Ordering::Relaxed);
        if baseline_restrictive {
            state
                .stats
                .baseline_restrictive
                .fetch_add(1, Ordering::Relaxed);
        }
        let (outcome, assessment) = match result {
            Ok(value) => value,
            Err(_) => {
                state.stats.errors.fetch_add(1, Ordering::Relaxed);
                return None;
            }
        };
        if !outcome.decision.is_restrictive() {
            return None;
        }
        state.stats.matched.fetch_add(1, Ordering::Relaxed);
        if !baseline_restrictive {
            state
                .stats
                .newly_restrictive
                .fetch_add(1, Ordering::Relaxed);
        }
        let hit = ShadowPatchHit {
            observed_at: securitai_core::time::now_millis(),
            event_type: event.event_type.as_str().to_string(),
            summary: event.summary(),
            matched_rule_ids: outcome.matched_rule_ids,
            candidate_decision: outcome.decision,
            risk_score: assessment.risk_score,
            baseline_restrictive,
        };
        let mut recent = state
            .stats
            .recent
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        recent.push(hit.clone());
        while recent.len() > MAX_RECENT_HITS {
            recent.remove(0);
        }
        Some(hit)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::EngineConfig;
    use securitai_core::{EventSource, EventType, SecurityEvent};

    #[test]
    fn shadow_patch_reports_new_restrictions_without_changing_live_decisions() {
        let dir = std::env::temp_dir().join(format!("securitai-shadow-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let engine = SecurityEngine::bootstrap(EngineConfig::with_data_dir(&dir)).unwrap();
        let event = SecurityEvent::new(EventSource::Web, EventType::HttpRequest)
            .with_feature("method", "GET")
            .with_feature("url", "https://example.test/search")
            .with_feature("path", "/search")
            .with_feature("query", "q=hello+world");
        let evaluated = engine.evaluate(&event).unwrap();
        assert!(!evaluated.decision().is_restrictive());

        let rule = securitai_rules::load_rules(
            r#"[{
                "id": "it.shadow.patch",
                "name": "Shadow patch",
                "event_types": ["http_request"],
                "conditions": [{"field": "features.query", "op": "contains", "value": "hello"}],
                "risk_score": 70,
                "action": "review"
            }]"#,
        )
        .unwrap()
        .into_iter()
        .next()
        .unwrap();
        engine.set_shadow_patch(&rule).unwrap();
        let hit = engine
            .observe_shadow_patch(&event, false)
            .expect("candidate should match in shadow mode");
        assert!(hit.candidate_decision.is_restrictive());
        assert!(hit
            .matched_rule_ids
            .contains(&"it.shadow.patch".to_string()));
        let report = engine.shadow_patch_report().unwrap();
        assert_eq!(report.evaluated, 1);
        assert_eq!(report.matched, 1);
        assert_eq!(report.newly_restrictive, 1);
        assert_eq!(report.recent_hits.len(), 1);
        // Live decision and stored rules are unchanged.
        assert_eq!(
            engine.evaluate(&event).unwrap().decision(),
            evaluated.decision()
        );
        assert!(!engine
            .storage()
            .list_rules()
            .unwrap()
            .iter()
            .any(|rule| rule.id == "it.shadow.patch"));
        assert!(engine.clear_shadow_patch().unwrap());
        assert!(engine.shadow_patch_report().is_none());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

//! Behaviour circuit breaker.
//!
//! A single event rarely proves a zero-day compromise, but a short chain does:
//! a download lands, the payload runs, persistence is written and data leaves
//! the host. The breaker follows those stages per context and contributes one
//! bounded hold signal when a new stage follows an earlier one inside a short
//! window. It never blocks by itself: its risk contribution is capped below the
//! default block threshold by [`crate::triage::merge_hold_signal`]. A complete
//! four-stage chain is a deterministic anchor for the explicit block gate when
//! another independent evidence class is present; a shorter chain stays hold.

use crate::triage::merge_hold_signal;
use securitai_core::{EventType, SecurityEvent};
use securitai_risk::RiskAssessment;
use securitai_storage::CircuitStateRecord;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};

const MAX_CONTEXTS: usize = 1024;
const CHAIN_WINDOW_MS: i64 = 15 * 60 * 1000;
const MAX_BREACHES: usize = 32;
const BREAKER_RISK: f32 = 62.0;
const BREAKER_CONFIDENCE: f32 = 0.72;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChainStage {
    Download,
    Execute,
    Persist,
    Exfil,
}

impl ChainStage {
    pub fn as_str(self) -> &'static str {
        match self {
            ChainStage::Download => "download",
            ChainStage::Execute => "execute",
            ChainStage::Persist => "persist",
            ChainStage::Exfil => "exfil",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CircuitBreach {
    pub context_key: String,
    pub stages: Vec<String>,
    pub trigger_stage: String,
    pub observed_at: i64,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CircuitReport {
    pub tracked_contexts: usize,
    pub breaches_total: usize,
    pub recent_breaches: Vec<CircuitBreach>,
    pub notes: Vec<String>,
}

#[derive(Debug, Default)]
struct Chain {
    stages: Vec<ChainStage>,
    last_seen: i64,
}

/// Bounded per-context chain tracker. State lives in memory only.
#[derive(Debug, Default)]
pub struct CircuitBreaker {
    chains: HashMap<String, Chain>,
    breaches: VecDeque<CircuitBreach>,
    breaches_total: usize,
}

impl CircuitBreaker {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn observe(&mut self, event: &SecurityEvent) -> Option<CircuitBreach> {
        self.observe_tracked(event).0
    }

    /// Observes one event and reports whether the persisted chain changed.
    pub(crate) fn observe_tracked(
        &mut self,
        event: &SecurityEvent,
    ) -> (Option<CircuitBreach>, bool) {
        let stage = classify(event);
        self.observe_classified(event, stage)
    }

    /// Observes an event whose stage was already classified by the caller.
    pub(crate) fn observe_classified(
        &mut self,
        event: &SecurityEvent,
        stage: Option<ChainStage>,
    ) -> (Option<CircuitBreach>, bool) {
        let Some(stage) = stage else {
            return (None, false);
        };
        let Some(key) = context_key(event) else {
            return (None, false);
        };
        let now = event.timestamp;
        let mut changed = false;

        if self.chains.len() >= MAX_CONTEXTS && !self.chains.contains_key(&key) {
            self.evict_oldest();
            changed = true;
        }
        let chain = self.chains.entry(key.clone()).or_default();
        if chain.last_seen != 0
            && (now < chain.last_seen || now - chain.last_seen > CHAIN_WINDOW_MS)
        {
            chain.stages.clear();
            changed = true;
        }
        let had_earlier = chain.stages.iter().any(|prior| *prior < stage);
        if !chain.stages.contains(&stage) {
            chain.stages.push(stage);
            chain.stages.sort();
            changed = true;
        }
        if chain.last_seen != now {
            chain.last_seen = now;
        }
        if !had_earlier || chain.stages.len() < 2 {
            return (None, changed);
        }
        let stages: Vec<String> = chain
            .stages
            .iter()
            .map(|item| item.as_str().to_string())
            .collect();
        let breach = CircuitBreach {
            context_key: key,
            reason: format!(
                "behaviour chain reached stage '{}' after [{}] within {} minutes; hold for review",
                stage.as_str(),
                stages.join(" -> "),
                CHAIN_WINDOW_MS / 60_000
            ),
            stages,
            trigger_stage: stage.as_str().to_string(),
            observed_at: now,
        };
        self.breaches_total = self.breaches_total.saturating_add(1);
        self.breaches.push_back(breach.clone());
        while self.breaches.len() > MAX_BREACHES {
            self.breaches.pop_front();
        }
        (Some(breach), changed)
    }

    fn evict_oldest(&mut self) {
        if let Some(oldest) = self
            .chains
            .iter()
            .min_by_key(|(_, chain)| chain.last_seen)
            .map(|(key, _)| key.clone())
        {
            self.chains.remove(&oldest);
        }
    }

    pub fn report(&self) -> CircuitReport {
        CircuitReport {
            tracked_contexts: self.chains.len(),
            breaches_total: self.breaches_total,
            recent_breaches: self.breaches.iter().cloned().collect(),
            notes: vec![
                "the engine persists chain stages to SQLite; a restarted process can continue a stored context"
                    .to_string(),
                "a breach adds a bounded hold signal; only a complete 4-stage chain can be a deterministic anchor when the explicit block gate is enabled with another evidence class"
                    .to_string(),
                format!("tracking is bounded to {MAX_CONTEXTS} contexts and {MAX_BREACHES} recent breaches"),
            ],
        }
    }

    pub fn has_context(&self, context_key: &str) -> bool {
        self.chains.contains_key(context_key)
    }

    /// Restores one persisted chain. Stages are strings from storage; unknown
    /// values are ignored. The in-memory context cap is still enforced.
    pub fn restore(&mut self, context_key: &str, stages: &[String], last_seen: i64) {
        if context_key.trim().is_empty() {
            return;
        }
        if self.chains.len() >= MAX_CONTEXTS && !self.chains.contains_key(context_key) {
            self.evict_oldest();
        }
        let mut parsed: Vec<ChainStage> = stages
            .iter()
            .filter_map(|stage| match stage.as_str() {
                "download" => Some(ChainStage::Download),
                "execute" => Some(ChainStage::Execute),
                "persist" => Some(ChainStage::Persist),
                "exfil" => Some(ChainStage::Exfil),
                _ => None,
            })
            .collect();
        parsed.sort();
        parsed.dedup();
        self.chains.insert(
            context_key.to_string(),
            Chain {
                stages: parsed,
                last_seen,
            },
        );
    }

    /// Current stages and last-seen time for one context, for persistence.
    pub(crate) fn snapshot_state(
        &self,
        context_key: &str,
        updated_at: i64,
    ) -> Option<CircuitStateRecord> {
        let chain = self.chains.get(context_key)?;
        Some(CircuitStateRecord {
            context_key: context_key.to_string(),
            stages: chain
                .stages
                .iter()
                .map(|stage| stage.as_str().to_string())
                .collect(),
            last_seen: chain.last_seen,
            updated_at,
        })
    }
}

/// Context key used by the breaker (also exposed for storage lookups).
pub fn context_key_for(event: &SecurityEvent) -> Option<String> {
    context_key(event)
}

/// Returns the chain stage only when the event can advance the breaker.
pub(crate) fn classify_stage(event: &SecurityEvent) -> Option<ChainStage> {
    classify(event)
}

/// Per-transaction proxy contexts end with the connection; persisting them
/// would add one database row per request without helping a restarted process.
pub(crate) fn is_transient_context_key(context_key: &str) -> bool {
    context_key.starts_with("ctx:txn:")
}

/// Applies a breaker hit as a bounded hold-only signal.
pub(crate) fn apply_breach(assessment: &mut RiskAssessment, breach: &CircuitBreach) {
    let detail = serde_json::to_value(breach).unwrap_or_default();
    merge_hold_signal(
        assessment,
        "circuit-breaker",
        BREAKER_RISK,
        BREAKER_CONFIDENCE,
        "circuit-breaker:chain".to_string(),
        breach.reason.clone(),
        detail,
    );
}

fn context_key(event: &SecurityEvent) -> Option<String> {
    if let Some(context) = event.context_id.as_deref() {
        let context = context.trim();
        if !context.is_empty() {
            return Some(format!("ctx:{context}"));
        }
    }
    event
        .subject
        .process_id
        .map(|process_id| format!("pid:{process_id}"))
}

fn classify(event: &SecurityEvent) -> Option<ChainStage> {
    let path = event
        .feature_str("path")
        .or_else(|| event.feature_str("executable"))
        .unwrap_or("")
        .replace('\\', "/")
        .to_ascii_lowercase();
    let arguments = event
        .feature_str("arguments")
        .or_else(|| event.feature_str("cmdline"))
        .unwrap_or("")
        .to_ascii_lowercase();
    let behavior = event
        .feature_str("behavior")
        .unwrap_or("")
        .to_ascii_lowercase();

    match event.event_type {
        EventType::FileCreated | EventType::FileModified => {
            if path.contains("/launchagents/")
                || path.contains("/launchdaemons/")
                || path.contains("authorized_keys")
                || path.contains("/etc/cron")
                || path.contains("crontab")
                || path.contains("/systemd/")
                || path.contains("/startup/")
            {
                return Some(ChainStage::Persist);
            }
            if path.contains("/downloads/")
                || path.starts_with("/tmp/")
                || path.contains("/var/tmp/")
                || path.ends_with(".download")
                || path.ends_with(".crdownload")
                || path.ends_with(".part")
                || path.ends_with(".sh")
                || path.ends_with(".command")
            {
                return Some(ChainStage::Download);
            }
            None
        }
        EventType::HttpResponse => {
            let disposition = event
                .feature_str("content_disposition")
                .unwrap_or("")
                .to_ascii_lowercase();
            if disposition.contains("attachment") || path.contains("/downloads/") {
                Some(ChainStage::Download)
            } else {
                None
            }
        }
        EventType::ProcessExecution | EventType::ProcessCreated => {
            if arguments.contains("curl ")
                || arguments.contains("wget ")
                || path.ends_with("/curl")
                || path.ends_with("/wget")
            {
                Some(ChainStage::Download)
            } else {
                Some(ChainStage::Execute)
            }
        }
        EventType::NetworkConnection => {
            let port = event.feature_i64("remote_port").unwrap_or(0);
            let bytes_out = event.feature_i64("bytes_out").unwrap_or(0);
            let common_port = matches!(port, 22 | 53 | 80 | 443);
            if bytes_out >= 65_536 || (port > 0 && !common_port) {
                Some(ChainStage::Exfil)
            } else {
                None
            }
        }
        EventType::DnsQuery => {
            let query = event.feature_str("query").unwrap_or("");
            if query.len() >= 60 || query.matches('.').count() >= 5 {
                Some(ChainStage::Exfil)
            } else {
                None
            }
        }
        EventType::SystemBehavior => {
            if behavior.contains("persist")
                || behavior.contains("launch_agent")
                || behavior.contains("cron")
            {
                Some(ChainStage::Persist)
            } else if behavior.contains("exfil") || behavior.contains("data_upload") {
                Some(ChainStage::Exfil)
            } else if behavior.contains("download") {
                Some(ChainStage::Download)
            } else {
                None
            }
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use securitai_core::{EventSource, EventType, SecurityEvent};

    fn event(event_type: EventType, context: &str, timestamp: i64) -> SecurityEvent {
        let mut event = SecurityEvent::new(EventSource::Endpoint, event_type)
            .with_context_id(context)
            .with_feature("path", "/Users/example/Downloads/update.sh");
        event.timestamp = timestamp;
        event
    }

    #[test]
    fn a_download_alone_is_not_a_breach() {
        let mut breaker = CircuitBreaker::new();
        assert!(breaker
            .observe(&event(EventType::FileCreated, "ctx-a", 1_000))
            .is_none());
        assert_eq!(breaker.report().tracked_contexts, 1);
        assert_eq!(breaker.report().breaches_total, 0);
    }

    #[test]
    fn download_then_execute_persist_and_exfil_raise_breaches() {
        let mut breaker = CircuitBreaker::new();
        let base = 10_000i64;
        assert!(breaker
            .observe(&event(EventType::FileCreated, "ctx-chain", base))
            .is_none());
        let execute = event(EventType::ProcessExecution, "ctx-chain", base + 100)
            .with_feature("path", "/bin/sh");
        let breach = breaker.observe(&execute).expect("download -> execute");
        assert_eq!(breach.trigger_stage, "execute");
        assert_eq!(breach.stages, vec!["download", "execute"]);

        let persist = event(EventType::FileCreated, "ctx-chain", base + 200).with_feature(
            "path",
            "/Users/example/Library/LaunchAgents/com.example.plist",
        );
        let breach = breaker.observe(&persist).expect("execute -> persist");
        assert_eq!(breach.trigger_stage, "persist");
        assert!(breach.stages.contains(&"persist".to_string()));

        let exfil = event(EventType::NetworkConnection, "ctx-chain", base + 300)
            .with_feature("remote_address", "203.0.113.9")
            .with_feature("remote_port", 4444)
            .with_feature("bytes_out", 120_000);
        let breach = breaker.observe(&exfil).expect("persist -> exfil");
        assert_eq!(breach.trigger_stage, "exfil");
        assert_eq!(breaker.report().breaches_total, 3);
    }

    #[test]
    fn stale_and_separate_contexts_do_not_mix() {
        let mut breaker = CircuitBreaker::new();
        let base = 100_000i64;
        assert!(breaker
            .observe(&event(EventType::FileCreated, "ctx-old", base))
            .is_none());
        let later = event(
            EventType::ProcessExecution,
            "ctx-old",
            base + CHAIN_WINDOW_MS + 1,
        );
        assert!(breaker.observe(&later).is_none());
        assert!(breaker
            .observe(&event(EventType::ProcessExecution, "ctx-other", base + 1))
            .is_none());
        assert_eq!(breaker.report().breaches_total, 0);
    }

    #[test]
    fn breaker_state_is_bounded() {
        let mut breaker = CircuitBreaker::new();
        for index in 0..(MAX_CONTEXTS + 50) {
            let key = format!("ctx-{index}");
            let mut download = event(EventType::FileCreated, &key, index as i64 + 1);
            download.timestamp = index as i64 + 1;
            let _ = breaker.observe(&download);
        }
        assert!(breaker.report().tracked_contexts <= MAX_CONTEXTS);
    }

    #[test]
    fn applying_a_breach_stays_in_the_hold_band() {
        let breach = CircuitBreach {
            context_key: "ctx:demo".to_string(),
            stages: vec!["download".to_string(), "execute".to_string()],
            trigger_stage: "execute".to_string(),
            observed_at: 1,
            reason: "chain".to_string(),
        };
        let mut assessment = RiskAssessment::unavailable("test");
        assessment.risk_score = 0.0;
        assessment.confidence = 0.0;
        assessment.analysis_source = "rules".to_string();
        apply_breach(&mut assessment, &breach);
        assert!(assessment.risk_score > 45.0);
        assert!(assessment.risk_score <= 79.0);
        assert!(assessment.analysis_source.contains("circuit-breaker"));
    }
}

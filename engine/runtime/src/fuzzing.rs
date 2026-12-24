//! Deterministic local mutation fuzzing for the zero-day rules and models.
//!
//! This is a bounded, read-only local harness. It mutates a small set of
//! known attack families and benign controls with URL encoding, case changes
//! and SQL comment insertion, then evaluates each event through
//! `evaluate_with`. It does not prove robustness against an adaptive attacker;
//! it finds regressions in the fixed rule and model pipeline.

use crate::{EngineError, SecurityEngine};
use securitai_core::{EventSource, EventType, SecurityEvent};
use serde::Serialize;
use std::time::Instant;

const DEFAULT_ITERATIONS: usize = 64;
const MAX_ITERATIONS: usize = 2_000;
const MAX_MISSED_SAMPLES: usize = 12;

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct FuzzSample {
    pub family: String,
    pub label: String,
    pub payload: String,
    pub decision: String,
    pub risk_score: f32,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct FuzzReport {
    pub generated_at: i64,
    pub read_only: bool,
    pub seed: u64,
    pub iterations: usize,
    pub attack_cases: usize,
    pub attack_detected: usize,
    pub attack_recall: Option<f64>,
    pub benign_cases: usize,
    pub benign_false_positives: usize,
    pub benign_fpr: Option<f64>,
    pub missed_samples: Vec<FuzzSample>,
    pub benign_samples: Vec<FuzzSample>,
    pub mean_duration_us: f64,
    pub notes: Vec<String>,
}

struct XorShift(u64);

impl XorShift {
    fn new(seed: u64) -> Self {
        Self(if seed == 0 {
            0x9e37_79b9_7f4a_7c15
        } else {
            seed
        })
    }

    fn next(&mut self) -> u64 {
        let mut value = self.0;
        value ^= value << 13;
        value ^= value >> 7;
        value ^= value << 17;
        self.0 = value;
        value
    }

    fn below(&mut self, bound: usize) -> usize {
        if bound == 0 {
            0
        } else {
            (self.next() % bound as u64) as usize
        }
    }
}

fn attack_bases() -> Vec<(&'static str, &'static str)> {
    vec![
        ("injection", "1' OR '1'='1"),
        ("injection", "1 UNION SELECT password FROM users"),
        ("injection", "1; DROP TABLE users--"),
        ("script", "<script>alert(1)</script>"),
        ("script", "<img src=x onerror=alert(1)>"),
        ("command", "; cat /etc/passwd"),
        ("command", "| bash -c id"),
        ("command", "$(whoami)"),
        ("traversal", "../../etc/passwd"),
        ("traversal", "..%2f..%2fetc/passwd"),
    ]
}

fn benign_bases() -> Vec<&'static str> {
    vec![
        "q=hello+world",
        "page=2&sort=name",
        "search=cafe+menu",
        "id=42",
        "category=books&limit=10",
    ]
}

fn percent_encode_first(value: &str) -> String {
    for (index, ch) in value.char_indices() {
        if matches!(
            ch,
            ' ' | '\'' | '<' | '>' | '"' | '(' | ')' | ';' | '|' | '$' | '/'
        ) {
            let mut out = String::with_capacity(value.len() + 2);
            out.push_str(&value[..index]);
            out.push_str(&format!("%{:02X}", ch as u32));
            out.push_str(&value[index + ch.len_utf8()..]);
            return out;
        }
    }
    value.to_string()
}

fn double_encode(value: &str) -> String {
    let once = percent_encode_first(value);
    once.replace('%', "%25")
}

fn toggle_case(value: &str) -> String {
    value
        .chars()
        .enumerate()
        .map(|(index, ch)| {
            if index % 2 == 0 {
                ch.to_ascii_uppercase()
            } else {
                ch
            }
        })
        .collect()
}

fn sql_comment(value: &str) -> String {
    value
        .replacen(' ', " /**/ ", 1)
        .replacen("SELECT", "SEL/**/ECT", 1)
        .replacen("select", "sel/**/ect", 1)
}

fn mutate_attack(rng: &mut XorShift, payload: &str) -> (String, &'static str) {
    match rng.below(4) {
        0 => (percent_encode_first(payload), "percent"),
        1 => (double_encode(payload), "double_percent"),
        2 => (toggle_case(payload), "case"),
        _ => (sql_comment(payload), "comment"),
    }
}

fn mutate_benign(rng: &mut XorShift, payload: &str) -> String {
    match rng.below(3) {
        0 => percent_encode_first(payload),
        1 => toggle_case(payload),
        _ => payload.replace('+', "%20"),
    }
}

impl SecurityEngine {
    /// Runs deterministic mutation fuzzing without writing any event,
    /// detection, incident or audit row.
    pub fn fuzz_report(&self, iterations: usize, seed: u64) -> Result<FuzzReport, EngineError> {
        let iterations = if iterations == 0 {
            DEFAULT_ITERATIONS
        } else {
            iterations.min(MAX_ITERATIONS)
        };
        let rules = self.rules_snapshot();
        let policy = self.policy_snapshot();
        let attacks = attack_bases();
        let benign = benign_bases();
        let mut rng = XorShift::new(seed);
        let mut attack_detected = 0usize;
        let mut benign_false_positives = 0usize;
        let mut missed_samples = Vec::new();
        let mut benign_samples = Vec::new();
        let mut total_us = 0.0f64;

        for _ in 0..iterations {
            let (family, base) = attacks[rng.below(attacks.len())];
            let (payload, strategy) = mutate_attack(&mut rng, base);
            let query = format!("q={payload}");
            let event = SecurityEvent::new(EventSource::Web, EventType::HttpRequest)
                .with_feature("method", "GET")
                .with_feature("url", "https://example.test/search")
                .with_feature("path", "/search")
                .with_feature("query", query);
            let started = Instant::now();
            let (outcome, assessment) = self.evaluate_with(&event, &rules, &policy)?;
            total_us += started.elapsed().as_secs_f64() * 1_000_000.0;
            if outcome.decision.is_restrictive() {
                attack_detected += 1;
            } else if missed_samples.len() < MAX_MISSED_SAMPLES {
                missed_samples.push(FuzzSample {
                    family: format!("{family}/{strategy}"),
                    label: "attack".to_string(),
                    payload: base.to_string(),
                    decision: outcome.decision.as_str().to_string(),
                    risk_score: assessment.risk_score,
                });
            }
        }
        for _ in 0..iterations {
            let base = benign[rng.below(benign.len())];
            let payload = mutate_benign(&mut rng, base);
            let query = if payload.contains('=') {
                payload.clone()
            } else {
                format!("q={payload}")
            };
            let event = SecurityEvent::new(EventSource::Web, EventType::HttpRequest)
                .with_feature("method", "GET")
                .with_feature("url", "https://example.test/search")
                .with_feature("path", "/search")
                .with_feature("query", query);
            let started = Instant::now();
            let (outcome, assessment) = self.evaluate_with(&event, &rules, &policy)?;
            total_us += started.elapsed().as_secs_f64() * 1_000_000.0;
            if outcome.decision.is_restrictive() {
                benign_false_positives += 1;
                if benign_samples.len() < MAX_MISSED_SAMPLES {
                    benign_samples.push(FuzzSample {
                        family: "benign".to_string(),
                        label: "benign".to_string(),
                        payload: base.to_string(),
                        decision: outcome.decision.as_str().to_string(),
                        risk_score: assessment.risk_score,
                    });
                }
            }
        }
        let attack_recall = (iterations > 0).then(|| attack_detected as f64 / iterations as f64);
        let benign_fpr =
            (iterations > 0).then(|| benign_false_positives as f64 / iterations as f64);
        let total_cases = iterations * 2;
        Ok(FuzzReport {
            generated_at: securitai_core::time::now_millis(),
            read_only: true,
            seed,
            iterations,
            attack_cases: iterations,
            attack_detected,
            attack_recall,
            benign_cases: iterations,
            benign_false_positives,
            benign_fpr,
            missed_samples,
            benign_samples,
            mean_duration_us: if total_cases == 0 {
                0.0
            } else {
                total_us / total_cases as f64
            },
            notes: vec![
                "deterministic local mutations (percent/double-percent encoding, case, SQL comment); read-only"
                    .to_string(),
                "this harness is not an independent security assessment and does not cover every evasion family"
                    .to_string(),
                "use --min-recall and --fail-on-benign-block as a CI gate; no model or threshold is changed automatically"
                    .to_string(),
            ],
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::EngineConfig;

    #[test]
    fn fuzzing_is_deterministic_and_read_only() {
        let dir = std::env::temp_dir().join(format!("securitai-fuzz-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let engine = SecurityEngine::bootstrap(EngineConfig::with_data_dir(&dir)).unwrap();
        let before = engine.storage().stats().unwrap();
        let first = engine.fuzz_report(12, 7).unwrap();
        let second = engine.fuzz_report(12, 7).unwrap();
        assert!(first.read_only);
        assert_eq!(first.attack_cases, 12);
        assert_eq!(first.attack_detected, second.attack_detected);
        assert_eq!(first.benign_false_positives, second.benign_false_positives);
        let after = engine.storage().stats().unwrap();
        assert_eq!(before.events, after.events);
        assert_eq!(before.detections, after.detections);
        assert_eq!(before.audit_entries, after.audit_entries);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

//! Analyst feedback labels for stored detections.
//!
//! Labels are local operator dispositions, not ground truth. They never change
//! a stored decision, policy threshold or model automatically. They give the
//! review queue a place to record confirmed threats, false positives and cases
//! that need more information, with the analyst name and an audit entry.

use crate::{EngineError, SecurityEngine};
use securitai_storage::AnalystFeedbackRecord;
use serde::Serialize;
use std::collections::BTreeMap;

pub const FEEDBACK_LABELS: &[&str] = &["confirmed_threat", "false_positive", "needs_more_info"];

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FeedbackCounts {
    pub total: usize,
    pub by_label: BTreeMap<String, usize>,
}

pub fn validate_feedback_label(label: &str) -> Result<&'static str, String> {
    let normalized = label.trim().to_ascii_lowercase();
    FEEDBACK_LABELS
        .iter()
        .copied()
        .find(|allowed| *allowed == normalized)
        .ok_or_else(|| {
            format!(
                "unknown feedback label '{label}' (expected one of: {})",
                FEEDBACK_LABELS.join(", ")
            )
        })
}

impl SecurityEngine {
    /// Stores one analyst disposition for a stored detection and appends an
    /// audit entry. No decision, policy or model is modified.
    pub fn record_feedback(
        &self,
        detection_id: &str,
        label: &str,
        analyst: &str,
        note: &str,
    ) -> Result<AnalystFeedbackRecord, EngineError> {
        let detection_id = detection_id.trim();
        if detection_id.is_empty() {
            return Err(EngineError::Feedback(
                "feedback needs a non-empty detection_id".to_string(),
            ));
        }
        let label = validate_feedback_label(label).map_err(EngineError::Feedback)?;
        let analyst = analyst.trim();
        if analyst.is_empty() {
            return Err(EngineError::Feedback(
                "feedback needs a non-empty analyst name".to_string(),
            ));
        }
        if analyst.len() > 200 {
            return Err(EngineError::Feedback(
                "analyst name must be at most 200 bytes".to_string(),
            ));
        }
        let note = note.trim();
        if note.len() > 2000 {
            return Err(EngineError::Feedback(
                "feedback note must be at most 2000 bytes".to_string(),
            ));
        }
        if !self.storage().detection_exists(detection_id)? {
            return Err(EngineError::Feedback(format!(
                "detection '{detection_id}' does not exist"
            )));
        }
        let feedback = AnalystFeedbackRecord {
            detection_id: detection_id.to_string(),
            label: label.to_string(),
            note: note.to_string(),
            analyst: analyst.to_string(),
            created_at: securitai_core::time::now_millis(),
        };
        self.storage().upsert_analyst_feedback(&feedback)?;
        self.storage().append_audit(
            "analyst",
            "analyst.feedback",
            Some(detection_id),
            "success",
            Some(&format!("label={label}; analyst={analyst}")),
        )?;
        Ok(feedback)
    }

    pub fn feedback_for(
        &self,
        detection_id: &str,
    ) -> Result<Option<AnalystFeedbackRecord>, EngineError> {
        Ok(self.storage().analyst_feedback(detection_id.trim())?)
    }

    pub fn list_feedback(&self, limit: usize) -> Result<Vec<AnalystFeedbackRecord>, EngineError> {
        Ok(self.storage().list_analyst_feedback(limit.clamp(1, 500))?)
    }

    pub fn feedback_counts(&self) -> Result<FeedbackCounts, EngineError> {
        let all = self.storage().list_analyst_feedback(500)?;
        let mut by_label = BTreeMap::new();
        for item in &all {
            *by_label.entry(item.label.clone()).or_insert(0) += 1;
        }
        Ok(FeedbackCounts {
            total: all.len(),
            by_label,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::EngineConfig;
    use securitai_core::{EventSource, EventType, SecurityEvent};

    #[test]
    fn feedback_is_validated_persisted_and_audited_without_changing_decisions() {
        let dir = std::env::temp_dir().join(format!("securitai-feedback-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let engine = SecurityEngine::bootstrap(EngineConfig::with_data_dir(&dir)).unwrap();
        let event = SecurityEvent::new(EventSource::Web, EventType::HttpRequest)
            .with_feature("method", "GET")
            .with_feature("url", "https://example.test/search")
            .with_feature("path", "/search")
            .with_feature("query", "id=42");
        let evaluated = engine.evaluate(&event).unwrap();
        let before = engine.storage().list_detections(10).unwrap();

        assert!(engine
            .record_feedback(&evaluated.detection_id, "maybe", "alice", "")
            .is_err());
        assert!(engine
            .record_feedback("no-such-detection", "false_positive", "alice", "")
            .is_err());
        let feedback = engine
            .record_feedback(
                &evaluated.detection_id,
                "FALSE_POSITIVE",
                "alice",
                "ordinary order id",
            )
            .unwrap();
        assert_eq!(feedback.label, "false_positive");
        assert_eq!(
            engine
                .feedback_for(&evaluated.detection_id)
                .unwrap()
                .unwrap()
                .analyst,
            "alice"
        );
        assert_eq!(engine.feedback_counts().unwrap().total, 1);
        assert!(engine
            .storage()
            .list_audit(20)
            .unwrap()
            .iter()
            .any(|entry| entry.action == "analyst.feedback"));
        assert_eq!(engine.storage().list_detections(10).unwrap(), before);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

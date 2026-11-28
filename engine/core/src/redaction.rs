//! Minimal-collection policy for feature values.
//!
//! Redaction is applied when an event is persisted or exported, not before
//! analysis, because the rule engine needs the raw request text to detect
//! injection patterns. Values whose *key* looks sensitive are replaced.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

/// Placeholder written instead of a sensitive value.
pub const REDACTED: &str = "[redacted]";

fn default_sensitive_keys() -> Vec<String> {
    [
        "password",
        "passwd",
        "passphrase",
        "token",
        "access_token",
        "refresh_token",
        "authorization",
        "cookie",
        "set-cookie",
        "secret",
        "api_key",
        "apikey",
        "private_key",
        "session_id",
        "card_number",
        "cvv",
        "ssn",
    ]
    .iter()
    .map(|key| key.to_string())
    .collect()
}

/// Which feature keys must never be written to disk.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RedactionPolicy {
    #[serde(default = "default_sensitive_keys")]
    pub sensitive_keys: Vec<String>,
}

impl Default for RedactionPolicy {
    fn default() -> Self {
        Self {
            sensitive_keys: default_sensitive_keys(),
        }
    }
}

impl RedactionPolicy {
    pub fn is_sensitive_key(&self, key: &str) -> bool {
        let key = key.to_ascii_lowercase();
        self.sensitive_keys
            .iter()
            .any(|candidate| key == *candidate || key.ends_with(&format!("_{candidate}")))
    }

    /// Replaces sensitive values in place and returns the redacted key names.
    pub fn redact_features(&self, features: &mut Map<String, Value>) -> Vec<String> {
        let mut redacted = Vec::new();
        for (key, value) in features.iter_mut() {
            if self.is_sensitive_key(key) {
                *value = Value::String(REDACTED.to_string());
                redacted.push(key.clone());
                continue;
            }
            if let Value::Object(nested) = value {
                for (nested_key, nested_value) in nested.iter_mut() {
                    if self.is_sensitive_key(nested_key) {
                        *nested_value = Value::String(REDACTED.to_string());
                        redacted.push(format!("{key}.{nested_key}"));
                    }
                }
            }
        }
        redacted.sort();
        redacted
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn sensitive_keys_are_replaced() {
        let policy = RedactionPolicy::default();
        let mut features = Map::new();
        features.insert("url".into(), json!("https://example.test"));
        features.insert("authorization".into(), json!("Bearer abc123"));
        features.insert("User_Token".into(), json!("xyz"));

        let redacted = policy.redact_features(&mut features);
        assert_eq!(redacted, vec!["User_Token", "authorization"]);
        assert_eq!(features["authorization"], json!(REDACTED));
        assert_eq!(features["url"], json!("https://example.test"));
    }

    #[test]
    fn nested_headers_are_redacted() {
        let policy = RedactionPolicy::default();
        let mut features = Map::new();
        features.insert(
            "headers".into(),
            json!({"Authorization": "Bearer x", "Accept": "*/*"}),
        );
        let redacted = policy.redact_features(&mut features);
        assert_eq!(redacted, vec!["headers.Authorization"]);
        assert_eq!(features["headers"]["Authorization"], json!(REDACTED));
        assert_eq!(features["headers"]["Accept"], json!("*/*"));
    }

    #[test]
    fn unrelated_keys_are_untouched() {
        let policy = RedactionPolicy::default();
        let mut features = Map::new();
        features.insert("tokenizer".into(), json!("not-a-secret"));
        assert!(policy.redact_features(&mut features).is_empty());
    }
}

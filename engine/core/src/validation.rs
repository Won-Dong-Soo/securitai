//! Per-event-type schema validation.
//!
//! Validation is defensive: it runs before an event reaches any rule, is
//! bounded in work (key count, value length, nesting depth, total size) and
//! collects *all* problems instead of stopping at the first one, so that a
//! misbehaving adapter produces one useful error report.

use crate::event::{EventSource, EventType, Priority, SecurityEvent, CURRENT_SCHEMA_VERSION};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fmt;

pub const MAX_FEATURES: usize = 64;
pub const MAX_FEATURE_KEY_LEN: usize = 128;
pub const MAX_FEATURE_STRING_LEN: usize = 8_192;
pub const MAX_PATH_LEN: usize = 4_096;
pub const MAX_URL_LEN: usize = 8_192;
pub const MAX_PAYLOAD_BYTES: usize = 32 * 1024;
pub const MAX_NESTING_DEPTH: usize = 4;
/// Events may not be stamped more than this far in the future.
pub const MAX_CLOCK_SKEW_MS: i64 = 300_000;

const KNOWN_HTTP_METHODS: [&str; 9] = [
    "GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "TRACE", "CONNECT",
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidationIssue {
    pub field: String,
    pub message: String,
}

impl ValidationIssue {
    fn new(field: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            field: field.into(),
            message: message.into(),
        }
    }
}

/// Aggregated validation failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventValidationError {
    pub issues: Vec<ValidationIssue>,
}

impl EventValidationError {
    pub fn new(issues: Vec<ValidationIssue>) -> Self {
        Self { issues }
    }

    pub fn messages(&self) -> Vec<String> {
        self.issues
            .iter()
            .map(|issue| format!("{}: {}", issue.field, issue.message))
            .collect()
    }
}

impl fmt::Display for EventValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "event validation failed: {}", self.messages().join("; "))
    }
}

impl std::error::Error for EventValidationError {}

/// Validates an event against the constraints of its `event_type`.
pub fn validate_event(event: &SecurityEvent) -> Result<(), EventValidationError> {
    let mut issues = Vec::new();

    if event.schema_version != CURRENT_SCHEMA_VERSION {
        issues.push(ValidationIssue::new(
            "schema_version",
            format!(
                "unsupported schema version {} (engine supports {})",
                event.schema_version, CURRENT_SCHEMA_VERSION
            ),
        ));
    }

    if event.timestamp <= 0 {
        issues.push(ValidationIssue::new("timestamp", "must be positive"));
    } else {
        let now = crate::time::now_millis();
        if event.timestamp > now + MAX_CLOCK_SKEW_MS {
            issues.push(ValidationIssue::new(
                "timestamp",
                "is further in the future than the allowed clock skew",
            ));
        }
    }

    if let Some(context_id) = &event.context_id {
        if let Err(error) = crate::ContextId::new(context_id.clone()) {
            issues.push(ValidationIssue::new("context_id", error));
        }
    }

    if let Some(executable) = &event.subject.executable {
        validate_text(&mut issues, "subject.executable", executable, MAX_PATH_LEN);
    }
    if let Some(user) = &event.subject.user {
        validate_text(&mut issues, "subject.user", user, 128);
    }
    if let (Some(pid), Some(ppid)) = (event.subject.process_id, event.subject.parent_process_id) {
        if pid == ppid && pid != 0 {
            issues.push(ValidationIssue::new(
                "subject.parent_process_id",
                "must differ from process_id",
            ));
        }
    }

    validate_features(&mut issues, event);

    match event.event_type {
        EventType::FileCreated | EventType::FileModified | EventType::FileDeleted => {
            require_feature_text(&mut issues, event, "path", MAX_PATH_LEN);
            require_absolute_path(&mut issues, event);
        }
        EventType::ProcessExecution | EventType::ProcessCreated => {
            let has_path = event
                .feature_str("path")
                .map(|value| !value.trim().is_empty())
                .unwrap_or(false);
            let has_executable = event
                .subject
                .executable
                .as_ref()
                .map(|value| !value.trim().is_empty())
                .unwrap_or(false);
            if !has_path && !has_executable {
                issues.push(ValidationIssue::new(
                    "features.path",
                    "process events require features.path or subject.executable",
                ));
            }
            if let Some(path) = event.feature_str("path") {
                validate_text(&mut issues, "features.path", path, MAX_PATH_LEN);
            }
        }
        EventType::ProcessExited => {
            if event.subject.process_id.is_none() {
                issues.push(ValidationIssue::new(
                    "subject.process_id",
                    "process_exited requires subject.process_id",
                ));
            }
        }
        EventType::HttpRequest | EventType::ApiRequest => {
            match event.feature_str("method") {
                Some(method) => {
                    let normalised = method.to_ascii_uppercase();
                    if !KNOWN_HTTP_METHODS.contains(&normalised.as_str()) {
                        issues.push(ValidationIssue::new(
                            "features.method",
                            format!("unsupported HTTP method '{method}'"),
                        ));
                    }
                }
                None => issues.push(ValidationIssue::new(
                    "features.method",
                    "HTTP events require features.method",
                )),
            }
            match event.feature_str("url") {
                Some(url) => {
                    validate_text(&mut issues, "features.url", url, MAX_URL_LEN);
                    if !(url.starts_with("http://") || url.starts_with("https://")) {
                        issues.push(ValidationIssue::new(
                            "features.url",
                            "must be an absolute http(s) URL",
                        ));
                    }
                }
                None => issues.push(ValidationIssue::new(
                    "features.url",
                    "HTTP events require features.url",
                )),
            }
        }
        EventType::HttpResponse => {
            match event.feature_i64("status") {
                Some(status) if (100..=599).contains(&status) => {}
                Some(status) => issues.push(ValidationIssue::new(
                    "features.status",
                    format!("HTTP status {status} is outside 100..=599"),
                )),
                None => issues.push(ValidationIssue::new(
                    "features.status",
                    "HTTP response events require features.status",
                )),
            }
            match event.feature_str("url") {
                Some(url) => {
                    validate_text(&mut issues, "features.url", url, MAX_URL_LEN);
                    if !(url.starts_with("http://") || url.starts_with("https://")) {
                        issues.push(ValidationIssue::new(
                            "features.url",
                            "must be an absolute http(s) URL",
                        ));
                    }
                }
                None => issues.push(ValidationIssue::new(
                    "features.url",
                    "HTTP response events require features.url",
                )),
            }
            if let Some(length) = event.feature_i64("content_length") {
                if length < 0 {
                    issues.push(ValidationIssue::new(
                        "features.content_length",
                        "must not be negative",
                    ));
                }
            }
        }
        EventType::NetworkConnection => {
            let has_remote = event
                .feature_str("remote_address")
                .or_else(|| event.feature_str("remote_host"))
                .map(|value| !value.trim().is_empty())
                .unwrap_or(false);
            if !has_remote {
                issues.push(ValidationIssue::new(
                    "features.remote_address",
                    "network events require features.remote_address or features.remote_host",
                ));
            }
        }
        EventType::DnsQuery => {
            require_feature_text(&mut issues, event, "query", 253);
        }
        EventType::SystemBehavior => {
            require_feature_text(&mut issues, event, "behavior", 128);
        }
    }

    if event.priority == Priority::Critical && !event.event_type.is_process() {
        // Not an error: adapters may raise priority. Kept explicit so the
        // behaviour is documented rather than accidental.
    }

    if matches!(event.source, EventSource::System) && event.event_type.is_http() {
        issues.push(ValidationIssue::new(
            "source",
            "HTTP events must come from the web source",
        ));
    }

    if issues.is_empty() {
        Ok(())
    } else {
        Err(EventValidationError::new(issues))
    }
}

fn validate_features(issues: &mut Vec<ValidationIssue>, event: &SecurityEvent) {
    if event.features.len() > MAX_FEATURES {
        issues.push(ValidationIssue::new(
            "features",
            format!("at most {MAX_FEATURES} feature keys are allowed"),
        ));
    }

    let mut total = 0usize;
    for (key, value) in &event.features {
        let field = format!("features.{key}");
        if key.is_empty() || key.len() > MAX_FEATURE_KEY_LEN {
            issues.push(ValidationIssue::new(
                field.clone(),
                format!("feature key must be 1..={MAX_FEATURE_KEY_LEN} bytes"),
            ));
            continue;
        }
        if !key
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
        {
            issues.push(ValidationIssue::new(
                field.clone(),
                "feature key may only contain ASCII alphanumerics, '_', '-' and '.'",
            ));
        }
        total += key.len();
        total += measure_value(issues, &field, value, 1);
    }

    if total > MAX_PAYLOAD_BYTES {
        issues.push(ValidationIssue::new(
            "features",
            format!("serialised features exceed {MAX_PAYLOAD_BYTES} bytes"),
        ));
    }
}

fn measure_value(
    issues: &mut Vec<ValidationIssue>,
    field: &str,
    value: &Value,
    depth: usize,
) -> usize {
    if depth > MAX_NESTING_DEPTH {
        issues.push(ValidationIssue::new(
            field,
            format!("nesting deeper than {MAX_NESTING_DEPTH} is not allowed"),
        ));
        return 0;
    }
    match value {
        Value::Null => 4,
        Value::Bool(_) => 5,
        Value::Number(_) => 8,
        Value::String(text) => {
            if text.len() > MAX_FEATURE_STRING_LEN {
                issues.push(ValidationIssue::new(
                    field,
                    format!("string values are limited to {MAX_FEATURE_STRING_LEN} bytes"),
                ));
            }
            if text.chars().any(|c| c == '\0') {
                issues.push(ValidationIssue::new(field, "NUL bytes are not allowed"));
            }
            text.len() + 2
        }
        Value::Array(items) => {
            if items.len() > 256 {
                issues.push(ValidationIssue::new(
                    field,
                    "arrays are limited to 256 items",
                ));
            }
            items
                .iter()
                .map(|item| measure_value(issues, field, item, depth + 1))
                .sum::<usize>()
                + 2
        }
        Value::Object(map) => {
            if map.len() > 256 {
                issues.push(ValidationIssue::new(
                    field,
                    "objects are limited to 256 keys",
                ));
            }
            map.iter()
                .map(|(key, item)| {
                    let nested_field = format!("{field}.{key}");
                    key.len() + measure_value(issues, &nested_field, item, depth + 1)
                })
                .sum::<usize>()
                + 2
        }
    }
}

fn validate_text(issues: &mut Vec<ValidationIssue>, field: &str, value: &str, max_len: usize) {
    if value.is_empty() {
        issues.push(ValidationIssue::new(field, "must not be empty"));
        return;
    }
    if value.len() > max_len {
        issues.push(ValidationIssue::new(
            field,
            format!("must be at most {max_len} bytes"),
        ));
    }
    if value.chars().any(|c| c == '\0') {
        issues.push(ValidationIssue::new(field, "NUL bytes are not allowed"));
    }
}

fn require_feature_text(
    issues: &mut Vec<ValidationIssue>,
    event: &SecurityEvent,
    key: &str,
    max_len: usize,
) {
    let field = format!("features.{key}");
    match event.feature_str(key) {
        Some(value) => validate_text(issues, &field, value, max_len),
        None => issues.push(ValidationIssue::new(
            field,
            "is required for this event type",
        )),
    }
}

fn require_absolute_path(issues: &mut Vec<ValidationIssue>, event: &SecurityEvent) {
    if let Some(path) = event.feature_str("path") {
        if !path.starts_with('/') {
            issues.push(ValidationIssue::new(
                "features.path",
                "file events require an absolute path",
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::Subject;

    fn file_event() -> SecurityEvent {
        SecurityEvent::new(EventSource::Endpoint, EventType::FileCreated)
            .with_feature("path", "/Users/example/Documents/report.pdf")
    }

    fn http_event() -> SecurityEvent {
        SecurityEvent::new(EventSource::Web, EventType::HttpRequest)
            .with_feature("method", "GET")
            .with_feature("url", "https://example.test/search")
            .with_feature("query", "q=hello")
    }

    #[test]
    fn accepts_well_formed_events() {
        assert!(validate_event(&file_event()).is_ok());
        assert!(validate_event(&http_event()).is_ok());
        assert!(validate_event(
            &SecurityEvent::new(EventSource::Endpoint, EventType::ProcessExecution)
                .with_subject(Subject {
                    process_id: Some(42),
                    parent_process_id: Some(1),
                    user: Some("example".into()),
                    executable: Some("/usr/bin/true".into()),
                })
                .with_feature("path", "/usr/bin/true")
        )
        .is_ok());
        assert!(validate_event(
            &SecurityEvent::new(EventSource::Network, EventType::DnsQuery)
                .with_feature("query", "example.test")
        )
        .is_ok());
        assert!(validate_event(
            &SecurityEvent::new(EventSource::Network, EventType::NetworkConnection)
                .with_feature("remote_address", "203.0.113.10")
                .with_feature("remote_port", 443)
        )
        .is_ok());
        assert!(validate_event(
            &SecurityEvent::new(EventSource::Behavior, EventType::SystemBehavior)
                .with_feature("behavior", "process_spawn_burst")
        )
        .is_ok());
    }

    #[test]
    fn rejects_relative_file_paths() {
        let event = SecurityEvent::new(EventSource::Endpoint, EventType::FileModified)
            .with_feature("path", "relative/path.txt");
        let error = validate_event(&event).unwrap_err();
        assert!(error.to_string().contains("absolute path"), "{error}");
    }

    #[test]
    fn rejects_http_without_method() {
        let event = SecurityEvent::new(EventSource::Web, EventType::HttpRequest)
            .with_feature("url", "https://example.test/");
        let error = validate_event(&event).unwrap_err();
        assert!(error.to_string().contains("features.method"));
    }

    #[test]
    fn rejects_unknown_http_method() {
        let mut event = http_event();
        event
            .features
            .insert("method".into(), Value::String("BREW".into()));
        assert!(validate_event(&event).is_err());
    }

    #[test]
    fn rejects_http_url_without_scheme() {
        let mut event = http_event();
        event
            .features
            .insert("url".into(), Value::String("example.test/search".into()));
        assert!(validate_event(&event).is_err());
    }

    #[test]
    fn rejects_unsupported_schema_version() {
        let mut event = file_event();
        event.schema_version = 99;
        let error = validate_event(&event).unwrap_err();
        assert!(error.to_string().contains("schema_version"));
    }

    #[test]
    fn rejects_far_future_timestamps() {
        let mut event = file_event();
        event.timestamp = crate::time::now_millis() + MAX_CLOCK_SKEW_MS + 60_000;
        assert!(validate_event(&event).is_err());
    }

    #[test]
    fn rejects_excessive_feature_count() {
        let mut event = file_event();
        for index in 0..MAX_FEATURES {
            event
                .features
                .insert(format!("extra_{index}"), Value::String("x".into()));
        }
        assert!(validate_event(&event).is_err());
    }

    #[test]
    fn rejects_deeply_nested_feature_values() {
        let mut event = file_event();
        event.features.insert(
            "nested".into(),
            serde_json::json!({"a": {"b": {"c": {"d": {"e": 1}}}}}),
        );
        let error = validate_event(&event).unwrap_err();
        assert!(error.to_string().contains("nesting"));
    }

    #[test]
    fn rejects_nul_bytes() {
        let mut event = file_event();
        event
            .features
            .insert("path".into(), Value::String("/tmp/a\0b".into()));
        assert!(validate_event(&event).is_err());
    }

    #[test]
    fn collects_multiple_issues() {
        let event = SecurityEvent::new(EventSource::Web, EventType::HttpRequest);
        let error = validate_event(&event).unwrap_err();
        assert!(error.issues.len() >= 2, "{:?}", error.issues);
    }

    #[test]
    fn process_exit_requires_pid() {
        let event = SecurityEvent::new(EventSource::Endpoint, EventType::ProcessExited);
        let error = validate_event(&event).unwrap_err();
        assert!(error.to_string().contains("subject.process_id"));
    }
}

//! The common security event envelope.
//!
//! All four protection areas (endpoint, web, network, behaviour) normalise into
//! this single schema before analysis, which keeps the rule, risk and policy
//! engines independent of any platform API.

use crate::EventId;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::fmt;

/// Envelope schema version understood by this build.
pub const CURRENT_SCHEMA_VERSION: u32 = 1;

/// Kind of security event. Serialised in `snake_case`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventType {
    FileCreated,
    FileModified,
    FileDeleted,
    ProcessExecution,
    ProcessCreated,
    ProcessExited,
    HttpRequest,
    ApiRequest,
    /// A response travelling back from the destination server.
    ///
    /// Responses are analysed independently of the request that caused them:
    /// a permitted request does not make its response trustworthy.
    HttpResponse,
    NetworkConnection,
    DnsQuery,
    SystemBehavior,
}

impl EventType {
    pub const ALL: [EventType; 12] = [
        EventType::FileCreated,
        EventType::FileModified,
        EventType::FileDeleted,
        EventType::ProcessExecution,
        EventType::ProcessCreated,
        EventType::ProcessExited,
        EventType::HttpRequest,
        EventType::ApiRequest,
        EventType::HttpResponse,
        EventType::NetworkConnection,
        EventType::DnsQuery,
        EventType::SystemBehavior,
    ];

    pub fn as_str(&self) -> &'static str {
        match self {
            EventType::FileCreated => "file_created",
            EventType::FileModified => "file_modified",
            EventType::FileDeleted => "file_deleted",
            EventType::ProcessExecution => "process_execution",
            EventType::ProcessCreated => "process_created",
            EventType::ProcessExited => "process_exited",
            EventType::HttpRequest => "http_request",
            EventType::ApiRequest => "api_request",
            EventType::HttpResponse => "http_response",
            EventType::NetworkConnection => "network_connection",
            EventType::DnsQuery => "dns_query",
            EventType::SystemBehavior => "system_behavior",
        }
    }

    pub fn is_file(&self) -> bool {
        matches!(
            self,
            EventType::FileCreated | EventType::FileModified | EventType::FileDeleted
        )
    }

    pub fn is_process(&self) -> bool {
        matches!(
            self,
            EventType::ProcessExecution | EventType::ProcessCreated | EventType::ProcessExited
        )
    }

    pub fn is_http(&self) -> bool {
        matches!(
            self,
            EventType::HttpRequest | EventType::ApiRequest | EventType::HttpResponse
        )
    }

    /// True only for the response direction of a web transaction.
    pub fn is_http_response(&self) -> bool {
        matches!(self, EventType::HttpResponse)
    }

    pub fn is_network(&self) -> bool {
        matches!(self, EventType::NetworkConnection | EventType::DnsQuery)
    }
}

impl fmt::Display for EventType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::str::FromStr for EventType {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        EventType::ALL
            .iter()
            .copied()
            .find(|candidate| candidate.as_str() == value)
            .ok_or_else(|| format!("unknown event_type '{value}'"))
    }
}

/// Component that produced the event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventSource {
    Endpoint,
    Web,
    Network,
    Behavior,
    System,
}

impl EventSource {
    pub fn as_str(&self) -> &'static str {
        match self {
            EventSource::Endpoint => "endpoint",
            EventSource::Web => "web",
            EventSource::Network => "network",
            EventSource::Behavior => "behavior",
            EventSource::System => "system",
        }
    }
}

/// Processing priority of an event inside the engine queue.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Priority {
    Low,
    Normal,
    High,
    Critical,
}

impl Default for Priority {
    fn default() -> Self {
        Priority::Normal
    }
}

impl Priority {
    pub fn as_str(&self) -> &'static str {
        match self {
            Priority::Low => "low",
            Priority::Normal => "normal",
            Priority::High => "high",
            Priority::Critical => "critical",
        }
    }
}

/// Actor the event refers to. Missing fields are omitted on the wire so that
/// adapters only report what they actually observed.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Subject {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_id: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_process_id: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub executable: Option<String>,
}

/// The normalised security event.
///
/// `features` is intentionally an open map: each event type documents its
/// canonical keys in `docs/EVENT_SCHEMA.md`, and new adapters can add keys
/// without a schema migration. Validation bounds the size and depth.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SecurityEvent {
    pub event_id: EventId,
    pub timestamp: i64,
    pub source: EventSource,
    pub event_type: EventType,
    #[serde(default)]
    pub subject: Subject,
    #[serde(default)]
    pub features: Map<String, Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context_id: Option<String>,
    #[serde(default)]
    pub priority: Priority,
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
}

fn default_schema_version() -> u32 {
    CURRENT_SCHEMA_VERSION
}

impl SecurityEvent {
    /// Creates an event stamped with the current time.
    pub fn new(source: EventSource, event_type: EventType) -> Self {
        Self {
            event_id: EventId::new(),
            timestamp: crate::time::now_millis(),
            source,
            event_type,
            subject: Subject::default(),
            features: Map::new(),
            context_id: None,
            priority: Priority::Normal,
            schema_version: CURRENT_SCHEMA_VERSION,
        }
    }

    pub fn with_subject(mut self, subject: Subject) -> Self {
        self.subject = subject;
        self
    }

    pub fn with_priority(mut self, priority: Priority) -> Self {
        self.priority = priority;
        self
    }

    pub fn with_context_id(mut self, context_id: impl Into<String>) -> Self {
        self.context_id = Some(context_id.into());
        self
    }

    pub fn with_feature(mut self, key: impl Into<String>, value: impl Into<Value>) -> Self {
        self.features.insert(key.into(), value.into());
        self
    }

    pub fn feature(&self, key: &str) -> Option<&Value> {
        self.features.get(key)
    }

    pub fn feature_str(&self, key: &str) -> Option<&str> {
        self.features.get(key).and_then(Value::as_str)
    }

    pub fn feature_i64(&self, key: &str) -> Option<i64> {
        self.features.get(key).and_then(|value| {
            value
                .as_i64()
                .or_else(|| value.as_str().and_then(|s| s.parse().ok()))
        })
    }

    /// Short single-line description used in logs and CLI output.
    pub fn summary(&self) -> String {
        let detail = [
            "path",
            "url",
            "query",
            "remote_address",
            "executable",
            "behavior",
        ]
        .iter()
        .find_map(|key| self.feature_str(key).map(|value| format!("{key}={value}")))
        .or_else(|| {
            self.subject
                .executable
                .as_ref()
                .map(|exe| format!("executable={exe}"))
        })
        .unwrap_or_else(|| "no-detail".to_string());
        format!("{} {detail}", self.event_type)
    }

    /// Stable JSON used for duplicate detection: the event identity fields that
    /// do not change between retries of the same observation.
    pub fn dedup_key_material(&self) -> String {
        let features = serde_json::to_string(&self.features).unwrap_or_default();
        format!(
            "{}|{}|{:?}|{:?}|{}",
            self.event_type,
            self.source.as_str(),
            self.subject,
            self.context_id,
            features
        )
    }

    /// Serialises the event for storage/logging with sensitive feature values
    /// replaced according to `policy`.
    pub fn redacted_clone(&self, policy: &crate::RedactionPolicy) -> SecurityEvent {
        let mut clone = self.clone();
        policy.redact_features(&mut clone.features);
        clone
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn matches_the_documented_wire_shape() {
        let event = SecurityEvent::new(EventSource::Endpoint, EventType::ProcessExecution)
            .with_feature("path", "/usr/bin/true");
        let value = serde_json::to_value(&event).unwrap();
        assert!(value.get("event_id").is_some());
        assert!(value.get("timestamp").is_some());
        assert_eq!(value["source"], json!("endpoint"));
        assert_eq!(value["event_type"], json!("process_execution"));
        assert_eq!(value["priority"], json!("normal"));
        assert_eq!(value["schema_version"], json!(1));
        assert!(value["features"].is_object());
    }

    #[test]
    fn event_types_roundtrip_through_strings() {
        for event_type in EventType::ALL {
            let text = serde_json::to_string(&event_type).unwrap();
            let parsed: EventType = serde_json::from_str(&text).unwrap();
            assert_eq!(parsed, event_type);
            assert_eq!(
                text,
                serde_json::to_string(event_type.as_str()).unwrap(),
                "serde name must match as_str for {event_type}"
            );
            assert_eq!(
                event_type.as_str().parse::<EventType>().unwrap(),
                event_type
            );
        }
    }

    #[test]
    fn missing_optional_fields_deserialise() {
        let raw = r#"{
            "event_id": "3f0d1c1e-1b6f-4d1a-9b8c-0b9f1c2d3e4f",
            "timestamp": 1,
            "source": "web",
            "event_type": "http_request",
            "subject": {},
            "features": {}
        }"#;
        let event: SecurityEvent = serde_json::from_str(raw).unwrap();
        assert_eq!(event.priority, Priority::Normal);
        assert_eq!(event.schema_version, 1);
        assert!(event.context_id.is_none());
    }

    #[test]
    fn priority_orders_low_to_critical() {
        assert!(Priority::Critical > Priority::High);
        assert!(Priority::High > Priority::Normal);
        assert!(Priority::Normal > Priority::Low);
    }

    #[test]
    fn summary_prefers_primary_detail() {
        let event = SecurityEvent::new(EventSource::Web, EventType::HttpRequest)
            .with_feature("url", "https://example.test/admin");
        assert_eq!(
            event.summary(),
            "http_request url=https://example.test/admin"
        );
    }
}

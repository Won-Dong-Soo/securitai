//! Identifiers used across the engine.

use serde::{Deserialize, Serialize};
use std::fmt;
use uuid::Uuid;

/// Unique identifier of a security event.
///
/// Serialised as a plain UUID string so that adapters written in Swift, C or
/// TypeScript can produce events without a custom encoder.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct EventId(pub Uuid);

impl EventId {
    pub fn new() -> Self {
        Self(Uuid::new_v4())
    }

    pub fn as_string(&self) -> String {
        self.0.to_string()
    }

    pub fn parse(value: &str) -> Result<Self, uuid::Error> {
        Ok(Self(Uuid::parse_str(value)?))
    }
}

impl Default for EventId {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Display for EventId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Correlation identifier used by the behaviour module to group related
/// events into one context (for example one process tree).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ContextId(pub String);

/// Maximum accepted length of a context identifier.
pub const MAX_CONTEXT_ID_LEN: usize = 128;

impl ContextId {
    /// Validates and wraps a context identifier.
    pub fn new(value: impl Into<String>) -> Result<Self, String> {
        let value = value.into();
        if value.is_empty() {
            return Err("context_id must not be empty".to_string());
        }
        if value.len() > MAX_CONTEXT_ID_LEN {
            return Err(format!(
                "context_id must be at most {MAX_CONTEXT_ID_LEN} bytes"
            ));
        }
        if !value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ':'))
        {
            return Err(
                "context_id may only contain ASCII alphanumerics, '-', '_', '.' and ':'"
                    .to_string(),
            );
        }
        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ContextId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn event_ids_are_unique_and_roundtrip() {
        let a = EventId::new();
        let b = EventId::new();
        assert_ne!(a, b);
        assert_eq!(EventId::parse(&a.as_string()).unwrap(), a);
    }

    #[test]
    fn context_ids_are_restricted() {
        assert!(ContextId::new("proc-tree:4711").is_ok());
        assert!(ContextId::new("").is_err());
        assert!(ContextId::new("with space").is_err());
        assert!(ContextId::new("x".repeat(MAX_CONTEXT_ID_LEN + 1)).is_err());
    }
}

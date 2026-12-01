//! Securitai Security — shared domain types.
//!
//! This crate intentionally has no dependency on any other engine crate.
//! Every component (event engine, rule engine, risk engine, policy engine,
//! storage, platform agents, CLI) shares the same event schema and vocabulary
//! through this crate, which is what makes the four security areas
//! (endpoint / web / network / behavior) comparable in one pipeline.

pub mod assessment;
pub mod config;
pub mod event;
pub mod hash;
pub mod ids;
pub mod redaction;
pub mod time;
pub mod validation;

pub use assessment::{Evidence, Recommendation, Severity};
pub use config::{EnforcementMode, EngineConfig, AI_ONLY_ENV, NO_AI_ENV};
pub use event::{EventSource, EventType, Priority, SecurityEvent, Subject};
pub use ids::{ContextId, EventId};
pub use redaction::RedactionPolicy;
pub use validation::{validate_event, EventValidationError, ValidationIssue};

/// Crate-level schema version for the event envelope in this build.
pub const SCHEMA_VERSION: u32 = crate::event::CURRENT_SCHEMA_VERSION;

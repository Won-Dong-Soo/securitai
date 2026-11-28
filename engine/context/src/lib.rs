//! Seruritai Security — behaviour context (Phase 5).
//!
//! Keeps a **bounded** amount of recent activity per correlation context
//! (process tree, request session, watched directory) and uses it for two
//! things:
//!
//! 1. [`BehaviorAnalyzer`] detects repeated abnormal activity — a burst of
//!    process creations inside one context — and emits a `system_behavior` event
//!    that flows through the normal rule/risk/policy pipeline.
//! 2. [`ContextStore`] groups restrictive findings into a single incident, so an
//!    operator sees "one incident with N events" instead of N separate rows.
//!
//! Storage is deliberately capped (`max_contexts`, `max_events_per_context`,
//! `ttl_ms`): context is not an archive. Only ids, scores and decisions are
//! retained, never payloads, and everything is pruned on every observation.

pub mod behavior;
pub mod store;

pub use behavior::{BehaviorAnalyzer, BehaviorConfig};
pub use store::{ContextConfig, ContextSnapshot, ContextStore, IncidentCandidate};

/// Derive the correlation context for an event.
///
/// An explicit `context_id` always wins. Otherwise process events share the
/// context of their process tree root, and file/HTTP events fall back to a
/// coarse per-source bucket so bursts are still detectable.
pub fn context_of(event: &securitai_core::SecurityEvent) -> String {
    if let Some(context_id) = &event.context_id {
        return context_id.clone();
    }
    if let Some(pid) = event.subject.process_id {
        return format!("proc:{}", event.subject.parent_process_id.unwrap_or(pid));
    }
    match event.event_type {
        securitai_core::EventType::HttpRequest
        | securitai_core::EventType::ApiRequest
        | securitai_core::EventType::HttpResponse => {
            "source:web".to_string()
        }
        securitai_core::EventType::DnsQuery
        | securitai_core::EventType::NetworkConnection => "source:network".to_string(),
        securitai_core::EventType::FileCreated
        | securitai_core::EventType::FileModified
        | securitai_core::EventType::FileDeleted => "source:endpoint".to_string(),
        _ => "source:system".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use securitai_core::{EventSource, EventType, SecurityEvent, Subject};

    #[test]
    fn explicit_context_wins() {
        let event = SecurityEvent::new(EventSource::Endpoint, EventType::FileCreated)
            .with_context_id("session:42");
        assert_eq!(context_of(&event), "session:42");
    }

    #[test]
    fn process_tree_context_uses_parent() {
        let event = SecurityEvent::new(EventSource::Endpoint, EventType::ProcessCreated)
            .with_subject(Subject {
                process_id: Some(500),
                parent_process_id: Some(1),
                user: None,
                executable: Some("/bin/sh".into()),
            });
        assert_eq!(context_of(&event), "proc:1");
    }

    #[test]
    fn sources_have_distinct_fallbacks() {
        let web = SecurityEvent::new(EventSource::Web, EventType::HttpRequest);
        let net = SecurityEvent::new(EventSource::Network, EventType::DnsQuery);
        assert_ne!(context_of(&web), context_of(&net));
    }
}

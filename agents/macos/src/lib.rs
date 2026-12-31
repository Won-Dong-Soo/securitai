//! Securitai Security — macOS agent (observe mode).
//!
//! ## Why this is observe-only
//!
//! Stopping an execution before it happens requires the
//! `com.apple.developer.endpoint-security.client` entitlement, which must be
//! requested from Apple, plus a notarised system extension running as root.
//! This build has neither, so it observes with FSEvents (via the `notify`
//! crate) and the process table (`ps`) and records decisions.
//!
//! When the entitlement is granted, an `es_new_client` based collector can feed
//! the same [`securitai_core::SecurityEvent`] stream and the rest of the engine
//! — rules, risk, policy, storage — does not change.

pub mod service;

use securitai_adapter_file::WatchFilter;
use securitai_agent_platform::{
    run_agent, AgentOptions, AgentSummary, PlatformAgent, PlatformCapabilities, PlatformError,
    ProcessInfo,
};
use securitai_runtime::{EvaluatedEvent, SecurityEngine};
use std::path::PathBuf;
use std::sync::Arc;

/// macOS platform agent.
#[derive(Debug, Default, Clone, Copy)]
pub struct MacosAgent;

impl MacosAgent {
    pub fn new() -> Self {
        Self
    }
}

impl PlatformAgent for MacosAgent {
    fn name(&self) -> &'static str {
        "macos"
    }

    fn capabilities(&self) -> PlatformCapabilities {
        PlatformCapabilities {
            os: "macos",
            file_observation: true,
            process_observation: true,
            execution_blocking: false,
            system_network_filtering: false,
            manual_quarantine: true,
            notes: vec![
                "file events via FSEvents, process events via periodic `ps` polling; startup scan reports processes already running, including the securitai process started by the CLI or the LaunchAgent".to_string(),
                "execution blocking needs com.apple.developer.endpoint-security.client (Apple approval) + notarised system extension; not present".to_string(),
                "system-wide network filtering needs a Network Extension content filter; only traffic through the local DNS proxy / WAF can be controlled".to_string(),
                "process polling can miss very short-lived processes; a real-time source requires the entitlement above".to_string(),
            ],
        }
    }

    fn watch_roots(&self) -> Vec<PathBuf> {
        WatchFilter::default_watch_roots()
    }

    fn collect_processes(&self) -> Result<Vec<ProcessInfo>, PlatformError> {
        securitai_agent_platform::unix_processes()
    }
}

/// Runs the macOS agent until the configured limit is reached.
pub async fn run<F>(
    engine: Arc<SecurityEngine>,
    options: AgentOptions,
    on_result: F,
) -> AgentSummary
where
    F: FnMut(&EvaluatedEvent),
{
    run_agent(engine, MacosAgent::new(), options, on_result).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capabilities_are_honest_about_enforcement() {
        let capabilities = MacosAgent.capabilities();
        assert_eq!(capabilities.os, "macos");
        assert!(capabilities.file_observation);
        assert!(!capabilities.execution_blocking);
        assert!(!capabilities.system_network_filtering);
        assert!(capabilities
            .notes
            .iter()
            .any(|note| note.contains("endpoint-security.client")));
    }

    #[test]
    fn watch_roots_are_absolute_when_present() {
        for root in MacosAgent.watch_roots() {
            assert!(root.is_absolute());
            assert!(root.is_dir());
        }
    }
}

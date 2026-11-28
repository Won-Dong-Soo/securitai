//! Seruritai Security — Linux agent (Phase 9 skeleton, observe mode).
//!
//! File observation uses inotify through the shared adapter and process
//! observation uses `ps`, so this crate is functional on Linux today. What is
//! missing for parity with macOS is the enforcement path (fanotify / eBPF
//! LSM), which is intentionally not implemented.

use securitai_agent_platform::{
    run_agent, AgentOptions, AgentSummary, PlatformAgent, PlatformCapabilities, PlatformError,
    ProcessInfo,
};
use securitai_adapter_file::WatchFilter;
use securitai_runtime::{EvaluatedEvent, SecurityEngine};
use std::path::PathBuf;
use std::sync::Arc;

#[derive(Debug, Default, Clone, Copy)]
pub struct LinuxAgent;

impl LinuxAgent {
    pub fn new() -> Self {
        Self
    }
}

impl PlatformAgent for LinuxAgent {
    fn name(&self) -> &'static str {
        "linux"
    }

    fn capabilities(&self) -> PlatformCapabilities {
        PlatformCapabilities {
            os: "linux",
            file_observation: true,
            process_observation: true,
            execution_blocking: false,
            system_network_filtering: false,
            manual_quarantine: true,
            notes: vec![
                "file events via inotify, process events via periodic `ps` polling".to_string(),
                "execution blocking would need fanotify permission events or an LSM/eBPF hook; not implemented".to_string(),
                "system-wide connection filtering would need nftables integration; not implemented".to_string(),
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

pub async fn run<F>(
    engine: Arc<SecurityEngine>,
    options: AgentOptions,
    on_result: F,
) -> AgentSummary
where
    F: FnMut(&EvaluatedEvent),
{
    run_agent(engine, LinuxAgent::new(), options, on_result).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn linux_does_not_claim_blocking() {
        let capabilities = LinuxAgent.capabilities();
        assert!(capabilities.file_observation);
        assert!(!capabilities.execution_blocking);
        assert!(!capabilities.system_network_filtering);
    }
}

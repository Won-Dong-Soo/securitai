//! What a platform agent can observe and enforce.

use serde::Serialize;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PlatformCapabilities {
    pub os: &'static str,
    /// File-system observation (FSEvents / inotify / ReadDirectoryChanges).
    pub file_observation: bool,
    /// Process table observation.
    pub process_observation: bool,
    /// Can a process be stopped before it executes?
    pub execution_blocking: bool,
    /// Can connections be filtered system-wide?
    pub system_network_filtering: bool,
    /// Manual, user-initiated file quarantine.
    pub manual_quarantine: bool,
    pub notes: Vec<String>,
}

impl PlatformCapabilities {
    pub fn observe_only(os: &'static str) -> Self {
        Self {
            os,
            file_observation: true,
            process_observation: true,
            execution_blocking: false,
            system_network_filtering: false,
            manual_quarantine: true,
            notes: vec![
                "observe mode: events are normalised and evaluated, nothing is blocked".to_string(),
            ],
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn observe_only_never_claims_blocking() {
        let capabilities = PlatformCapabilities::observe_only("test");
        assert!(capabilities.file_observation);
        assert!(!capabilities.execution_blocking);
        assert!(!capabilities.system_network_filtering);
    }
}

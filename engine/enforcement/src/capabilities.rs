//! Platform capability reporting for the enforcement layer.

use serde::Serialize;

/// What the current build can actually enforce.
///
/// Every field is reported honestly at runtime and surfaced by
/// `securitai status` / `securitai diagnostics`, so an operator can never
/// mistake a recorded decision for an applied block.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EnforcementCapabilities {
    /// Can the agent stop a process before it executes?
    pub execution_blocking: bool,
    /// Can the agent move a file into quarantine automatically?
    pub automatic_quarantine: bool,
    /// Can the agent filter network connections for the whole system?
    pub system_network_filtering: bool,
    /// Can a user explicitly quarantine a file through the CLI?
    pub manual_quarantine: bool,
    /// One line per capability explaining the gap.
    pub notes: Vec<String>,
}

impl EnforcementCapabilities {
    /// True when at least one decision can actually be applied to the OS.
    pub fn has_active_enforcement(&self) -> bool {
        self.execution_blocking || self.automatic_quarantine || self.system_network_filtering
    }
}

/// Capabilities of this build on the current platform.
pub fn platform_capabilities() -> EnforcementCapabilities {
    let notes = vec![
        "execution blocking needs com.apple.developer.endpoint-security.client (Apple approval) and a notarised system extension; not present"
            .to_string(),
        "automatic quarantine on decision requires the same enforcement hook; only manual quarantine is implemented"
            .to_string(),
        "system-wide network filtering needs a Network Extension content filter; only traffic sent through the local DNS proxy / WAF can be controlled"
            .to_string(),
        "every detection decision is recorded and visible; no process is terminated and no file is removed automatically"
            .to_string(),
    ];
    EnforcementCapabilities {
        execution_blocking: false,
        automatic_quarantine: false,
        system_network_filtering: false,
        manual_quarantine: true,
        notes,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn this_build_does_not_claim_active_enforcement() {
        let capabilities = platform_capabilities();
        assert!(!capabilities.execution_blocking);
        assert!(!capabilities.automatic_quarantine);
        assert!(!capabilities.system_network_filtering);
        assert!(!capabilities.has_active_enforcement());
        assert!(capabilities.manual_quarantine);
        assert!(!capabilities.notes.is_empty());
    }
}

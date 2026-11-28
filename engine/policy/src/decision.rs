//! Policy decision vocabulary.

use serde::{Deserialize, Serialize};

/// Final decision for one event.
///
/// `Hold` means "do not allow silently: keep for review / additional
/// inspection". In Phase 1 no platform enforcement exists, so every decision is
/// recorded and surfaced rather than applied to the OS; the enforcement layer
/// in Phase 2 consumes the same enum.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyDecision {
    Allow,
    AllowAndLog,
    Hold,
    Block,
}

impl PolicyDecision {
    pub fn as_str(&self) -> &'static str {
        match self {
            PolicyDecision::Allow => "allow",
            PolicyDecision::AllowAndLog => "allow_and_log",
            PolicyDecision::Hold => "hold",
            PolicyDecision::Block => "block",
        }
    }

    pub fn rank(self) -> u8 {
        match self {
            PolicyDecision::Allow => 0,
            PolicyDecision::AllowAndLog => 1,
            PolicyDecision::Hold => 2,
            PolicyDecision::Block => 3,
        }
    }

    /// True for decisions that stop an action or require a human.
    pub fn is_restrictive(&self) -> bool {
        matches!(self, PolicyDecision::Hold | PolicyDecision::Block)
    }

    /// Applies a ceiling such as an event-type `max_decision`.
    pub fn capped_at(self, cap: PolicyDecision) -> Self {
        if self.rank() > cap.rank() {
            cap
        } else {
            self
        }
    }

    /// Applies a floor, used for conservative upgrades.
    pub fn at_least(self, floor: PolicyDecision) -> Self {
        if self.rank() < floor.rank() {
            floor
        } else {
            self
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ordering_is_allow_to_block() {
        assert!(PolicyDecision::Block > PolicyDecision::Hold);
        assert!(PolicyDecision::Hold > PolicyDecision::AllowAndLog);
        assert!(PolicyDecision::AllowAndLog > PolicyDecision::Allow);
    }

    #[test]
    fn caps_and_floors() {
        assert_eq!(
            PolicyDecision::Block.capped_at(PolicyDecision::Hold),
            PolicyDecision::Hold
        );
        assert_eq!(
            PolicyDecision::Allow.capped_at(PolicyDecision::Hold),
            PolicyDecision::Allow
        );
        assert_eq!(
            PolicyDecision::Allow.at_least(PolicyDecision::AllowAndLog),
            PolicyDecision::AllowAndLog
        );
    }

    #[test]
    fn serialises_as_snake_case() {
        assert_eq!(
            serde_json::to_string(&PolicyDecision::AllowAndLog).unwrap(),
            "\"allow_and_log\""
        );
    }
}

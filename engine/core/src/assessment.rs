//! Vocabulary shared by the risk and policy layers.

use serde::{Deserialize, Serialize};

/// Severity of a detection, independent of the numeric risk score.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn as_str(&self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
            Severity::Critical => "critical",
        }
    }
}

/// What an analyser thinks should happen. This is a recommendation only; the
/// policy engine makes the final decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Recommendation {
    Allow,
    Review,
    Block,
}

impl Recommendation {
    pub fn as_str(&self) -> &'static str {
        match self {
            Recommendation::Allow => "allow",
            Recommendation::Review => "review",
            Recommendation::Block => "block",
        }
    }
}

/// One concrete piece of evidence that contributed to a risk score.
///
/// Evidence never contains raw file contents or credentials: only identifiers,
/// matched patterns and short descriptions.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Evidence {
    /// Who produced the evidence, e.g. `rule:sec.http.sqli`.
    pub origin: String,
    /// Short human readable description.
    pub detail: String,
    /// Relative strength of this evidence in the range 0.0..=1.0.
    #[serde(default = "default_weight")]
    pub weight: f32,
}

impl Evidence {
    pub fn new(origin: impl Into<String>, detail: impl Into<String>, weight: f32) -> Self {
        Self {
            origin: origin.into(),
            detail: detail.into(),
            weight: weight.clamp(0.0, 1.0),
        }
    }
}

fn default_weight() -> f32 {
    0.5
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn severity_is_ordered() {
        assert!(Severity::Critical > Severity::High);
        assert!(Severity::Info < Severity::Low);
    }

    #[test]
    fn evidence_weight_is_clamped() {
        assert_eq!(Evidence::new("rule:x", "d", 1.7).weight, 1.0);
        assert_eq!(Evidence::new("rule:x", "d", -1.0).weight, 0.0);
    }
}

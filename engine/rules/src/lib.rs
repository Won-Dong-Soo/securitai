//! Securitai Security — declarative rule engine (the Free-tier detection core).
//!
//! Rules are data, never code. A rule is a JSON document that is validated on
//! load, carries its own provenance/licence metadata, and can carry an
//! integrity digest. No rule can execute external code, open files or reach the
//! network; the evaluator only compares event fields against literal values.

pub mod condition;
pub mod conflict;
pub mod evaluation;
pub mod export;
pub mod loader;
pub mod model;
pub mod sequence;

pub use condition::{evaluate_condition, resolve_field, ConditionTrace};
pub use conflict::{detect_conflicts, RuleConflict};
pub use evaluation::{RuleEvaluation, RuleMatch, RuleSet};
pub use export::{compile_waf, WafTarget};
pub use loader::{default_rules, load_rules, load_rules_from_slice, RuleLoadError};
pub use model::{
    Condition, ConditionOp, MatchMode, Rule, RuleAction, RuleError, RuleMetadata, SequenceSpec,
};
pub use sequence::{SequenceTracker, MAX_IN_FLIGHT};

/// The built-in rule document shipped with this build.
pub const DEFAULT_RULES_JSON: &str = include_str!("../assets/default-rules.json");

//! Seruritai Security — declarative rule engine (the Free-tier detection core).
//!
//! Rules are data, never code. A rule is a JSON document that is validated on
//! load, carries its own provenance/licence metadata, and can carry an
//! integrity digest. No rule can execute external code, open files or reach the
//! network; the evaluator only compares event fields against literal values.

pub mod condition;
pub mod conflict;
pub mod evaluation;
pub mod loader;
pub mod model;

pub use condition::{evaluate_condition, resolve_field, ConditionTrace};
pub use conflict::{detect_conflicts, RuleConflict};
pub use evaluation::{RuleEvaluation, RuleMatch, RuleSet};
pub use loader::{
    default_rules, load_rules, load_rules_from_slice, recover_oversized_any_rule_partitions,
    split_oversized_any_rules, RuleLoadError,
};
pub use model::{
    Condition, ConditionOp, MatchMode, Rule, RuleAction, RuleError, RuleMetadata,
};

/// The built-in rule document shipped with this build.
pub const DEFAULT_RULES_JSON: &str = include_str!("../assets/default-rules.json");

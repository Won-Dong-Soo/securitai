//! Securitai Security — policy engine.
//!
//! Translates a [`securitai_risk::RiskAssessment`] into a decision:
//! allow, allow-and-log, hold (review) or block. Free users always have a
//! working default policy; Premium-only advanced overrides are ignored unless
//! the entitlement gate allows them.

pub mod decision;
pub mod engine;
pub mod entitlement;
pub mod model;

pub use decision::PolicyDecision;
pub use engine::{
    is_smb_afp_metadata_open, is_smb_apple_metadata_open, is_smb_low_confidence_ai_positive,
    is_smb_lsarpc_request, is_smb_normal_delete_request, PolicyEngine, PolicyOutcome,
};
pub use entitlement::{Entitlement, FreeEntitlement, StaticEntitlement};
pub use model::{
    default_failure_decision, AdvancedPolicy, BlockGatePolicy, DirectionPolicy, EventTypePolicy,
    HttpPolicy, Policy, PolicyError, PolicyThresholds,
};

//! Securitai Security — engine composition root.
//!
//! This crate is the only place that wires the event, rule, risk, policy and
//! storage modules together. Everything below it stays independently testable,
//! and every platform agent (macOS now, Windows/Linux later) drives this same
//! [`SecurityEngine`] instead of reimplementing the pipeline.
//!
//! Phase 1 scope note: decisions are **recorded, not enforced**. There is no
//! OS hook here, so `EnforcementMode::Enforce` is refused at bootstrap rather
//! than pretending to block anything.

mod adaptive;
pub mod advisory;
pub mod block_gate;
pub mod breakglass;
pub mod circuit;
pub mod drift;
pub mod engine;
pub mod exposure;
pub mod feedback;
pub mod fuzzing;
pub mod patch_lab;
pub mod playbooks;
pub mod redteam;
pub mod replay;
pub mod sbom;
pub mod shadow_patch;
pub mod signals;
pub mod source_context;
pub mod status;
pub mod surface;
pub mod survival;
pub mod transaction;
pub mod triage;
pub mod zeroday;

pub use advisory::{
    build_advisory_feed, AdvisoryEntry, AdvisoryFeed, AdvisoryReport, SbomAdvisoryMatch,
};
pub use block_gate::{
    BlockEvidence, BlockEvidenceClass, BlockGateBlockSummary, BlockGateReport, BlockGateStatus,
    BlockReadiness, BLOCK_GATE_MARKER,
};
pub use breakglass::{ApprovalStatus, BreakGlassGrant};
pub use circuit::{ChainStage, CircuitBreach, CircuitBreaker, CircuitReport};
pub use drift::{DriftMonitor, DriftReport};
pub use engine::{
    ContainmentExpiry, CounterfactualFlip, CounterfactualReport, EvaluatedEvent, IngestSummary,
    SecurityEngine, DEFAULT_POLICY_ID, VERSION,
};
pub use exposure::{
    ExposureMapReport, ExposurePriority, PatchExpiry, SbomExposure, SourceContextExposure,
};
pub use feedback::{FeedbackCounts, FEEDBACK_LABELS};
pub use fuzzing::{FuzzReport, FuzzSample};
pub use patch_lab::{PatchPreview, PatchPreviewSample};
pub use playbooks::PlaybookRunRecord as PlaybookRun;
pub use redteam::{RedTeamCaseResult, RedTeamFamilyStats, RedTeamReport};
pub use replay::{rules_digest, DecisionFingerprint, ReplayReport};
pub use securitai_core::EngineConfig;
pub use shadow_patch::{ShadowPatchHit, ShadowPatchReport};
pub use signals::{
    SignalBundle, SignalFetchEntry, SignalFetchReport, SignalImportReport, SignalItem, SignalMatch,
    SignalRegistry, SignalRevocation, SignalRevocationList, SignalStatus,
};
pub use source_context::{
    discover_listener, ListenerProcess, SourceApiRoute, SourceCanary, SourceContext,
    SourceContextAnalyzer, SourceContextError, SourceContextReport, SourceDataFlow,
    SourceGrounding, SourceOrigin, SOURCE_CANARY_PREFIX, SOURCE_CONTEXT_ANALYZER_ID,
};
pub use status::{Diagnostics, PlatformInfo, StatusSnapshot};
pub use surface::{scan as scan_surface, SurfaceFinding, SurfaceReport};
pub use survival::{DefenseBudgetReport, DefenseBudgetTargets, SurvivalMode};
pub use transaction::{Direction, DirectionOutcome, ProxyMode, TlsMode, TransactionMeta};
pub use triage::{
    JudgmentCard, ReviewQueueReport, Triage, TriageCounts, TriageQueueItem, UncertaintyTier,
};
pub use zeroday::{
    InvariantLayer, InvariantStatus, ProbeResult, SelfCheckReport, ZeroDayMetrics, ZeroDayPosture,
};

pub use securitai_policy::{
    BlockGatePolicy, Entitlement, FreeEntitlement, PolicyDecision, PolicyOutcome, StaticEntitlement,
};

use thiserror::Error;

#[derive(Debug, Error)]
pub enum EngineError {
    #[error(transparent)]
    Storage(#[from] securitai_storage::StorageError),
    #[error(transparent)]
    Rules(#[from] securitai_rules::RuleError),
    #[error(transparent)]
    RuleLoad(#[from] securitai_rules::RuleLoadError),
    #[error(transparent)]
    Policy(#[from] securitai_policy::PolicyError),
    #[error("invalid event: {0}")]
    InvalidEvent(#[from] securitai_core::EventValidationError),
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
    #[error(
        "enforcement mode '{0}' is not implemented in this phase; the engine only runs in observe mode"
    )]
    EnforcementUnavailable(String),
    #[error("path '{0}' is not a regular file")]
    NotAFile(String),
    #[error("entitlement denied: {0}")]
    EntitlementDenied(String),
    #[error("AI-only mode requires at least one verified, executable AI model")]
    AiOnlyUnavailable,
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("containment failed: {0}")]
    Containment(String),
    #[error("virtual patch error: {0}")]
    VirtualPatch(String),
    #[error("source context error: {0}")]
    SourceContext(String),
    #[error(
        "detection '{0}' has no decision fingerprint; it predates decision replay and cannot be replayed"
    )]
    NoFingerprint(String),
    #[error("signal exchange error: {0}")]
    SignalExchange(String),
    #[error("policy approval error: {0}")]
    PolicyApproval(String),
    #[error("analyst feedback error: {0}")]
    Feedback(String),
    #[error("break-glass error: {0}")]
    BreakGlass(String),
    #[error("approval factor error: {0}")]
    ApprovalFactor(String),
    #[error("playbook error: {0}")]
    Playbook(String),
    #[error("advisory feed error: {0}")]
    Advisory(String),
}

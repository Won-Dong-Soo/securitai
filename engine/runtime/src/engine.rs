//! The wired engine.

use crate::adaptive::AdaptiveHoldTracker;
use crate::block_gate::{evaluate_block_gate, promoted_reason, BlockGateReport};
use crate::circuit::{apply_breach, context_key_for, CircuitBreaker, CircuitReport};
use crate::drift::{DriftMonitor, DriftReport};
use crate::replay::{DecisionFingerprint, ReplayReport};
use crate::shadow_patch::ShadowPatchState;
use crate::signals::{SignalRegistry, SignalStatus};
use crate::source_context::{SourceContext, SourceContextAnalyzer};
use crate::status::{Diagnostics, PlatformInfo, StatusSnapshot};
use crate::triage::merge_hold_signal;
use crate::zeroday::{SelfCheckReport, ZeroDayPosture};
use crate::EngineError;
use securitai_ai::{
    SemanticHttpAnalyzer, SmbStructuralAnalyzer, StaticModelAnalyzer, TcpSemanticAnalyzer,
    ZeroDayAnalyzer,
};
use securitai_context::{BehaviorAnalyzer, BehaviorConfig, ContextConfig, ContextStore};
use securitai_core::{
    validate_event, EnforcementMode, EngineConfig, EventSource, EventType, SecurityEvent, Severity,
};
use securitai_enforcement::{
    tombstone::{self, Tombstone},
    ContainmentPolicy, ContainmentTrigger, QuarantineItem, QuarantineStore,
};
use securitai_event::{EventEngine, EventMetricsSnapshot, IngestOutcome, ProcessSummary};
use securitai_licensing::LicenseState;
use securitai_nexus::{analyzers_for, Runner};
use securitai_policy::{Entitlement, Policy, PolicyDecision, PolicyEngine, PolicyOutcome};
use securitai_risk::{RiskAnalyzer, RiskAssessment, RiskEngine, RuleAnalyzer};
use securitai_rules::{Rule, RuleEvaluation, RuleMatch, RuleSet, SequenceTracker};
use securitai_storage::{
    ContainmentRecord, DetectionRecord, QuarantinedFileRecord, Storage, VirtualPatchRecord,
};
use serde::Serialize;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Instant;

/// Version reported by the CLI and recorded in the audit log.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Policy id of the always-present Free default policy.
pub const DEFAULT_POLICY_ID: &str = "free-default";

/// In AI-only mode a model assessment is actionable above this score. The
/// context-capped F model tops out below the normal 80-point hold boundary,
/// so keeping the default threshold would turn every AI-only block into a
/// hold. The score is still the model's calibrated risk; only the decision
/// boundary moves.
const AI_ONLY_HOLD_MAX: f32 = 45.0;

/// Result of evaluating one event end to end.
#[derive(Debug, Clone, Serialize)]
pub struct EvaluatedEvent {
    /// Event as persisted (sensitive feature values redacted).
    pub event: SecurityEvent,
    pub evaluation: RuleEvaluation,
    pub assessment: RiskAssessment,
    pub outcome: PolicyOutcome,
    pub detection_id: String,
    pub tier: String,
    /// Explicit corroborated block-gate evaluation for this decision.
    pub block_gate: BlockGateReport,
}

impl EvaluatedEvent {
    pub fn decision(&self) -> PolicyDecision {
        self.outcome.decision
    }
}

/// One rule whose removal alone flips a restrictive decision.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct CounterfactualFlip {
    pub removed_rule_ids: Vec<String>,
    pub decision: PolicyDecision,
    pub residual_rule_ids: Vec<String>,
}

/// Result of `securitai decision counterfactual <id>`.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct CounterfactualReport {
    pub detection_id: String,
    pub decision: PolicyDecision,
    pub risk_score: f32,
    pub matched_rule_ids: Vec<String>,
    pub flips: Vec<CounterfactualFlip>,
    /// Decision when every matched rule is removed; `None` when no rule
    /// matched or the decision was already non-restrictive.
    pub all_rules_removed: Option<PolicyDecision>,
    pub explanation: String,
}

#[derive(Debug, Clone, Copy, Default)]
struct Counters {
    evaluated: u64,
    blocked: u64,
    held: u64,
    allowed: u64,
    failed_analysis: u64,
}

/// Counts of what an ingest call did.
#[derive(Debug, Clone, Default, Serialize)]
pub struct IngestSummary {
    pub submitted: usize,
    pub accepted: usize,
    pub duplicates: usize,
    pub rejected: usize,
    pub queue_full: usize,
    pub processed: u64,
    pub failed: u64,
    /// First few validation errors, so a caller does not have to guess why an
    /// event was refused.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub rejections: Vec<String>,
}

/// Result of releasing containment actions whose TTL has passed.
#[derive(Debug, Clone, Default, Serialize)]
pub struct ContainmentExpiry {
    pub released: Vec<String>,
    pub failures: Vec<String>,
}

/// What the engine found when it looked for a local model bundle.
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum AiState {
    /// A verified bundle is loaded and contributing to risk.
    Active {
        analyzer: String,
        model_version: String,
        model_path: String,
        reliability: f32,
    },
    /// A bundle exists, but the licence does not allow AI analysis.
    Locked { model_path: String, reason: String },
    /// No bundle was configured.
    Disabled { reason: String },
    /// A bundle was configured but could not be loaded.
    Failed { model_path: String, reason: String },
}

impl AiState {
    pub fn summary(&self) -> String {
        match self {
            AiState::Active {
                analyzer,
                model_version,
                model_path,
                reliability,
            } => format!(
                "active: {analyzer} loading {model_version} from {model_path} (reliability {reliability:.2}, offline)"
            ),
            AiState::Locked { reason, .. } => format!("locked: {reason}"),
            AiState::Disabled { reason } => format!("disabled: {reason}"),
            AiState::Failed { model_path, reason } => {
                format!("failed: cannot use the bundle at {model_path}: {reason}")
            }
        }
    }
}

struct PolicyState {
    policy: Policy,
    digest: String,
}

fn policy_json_digest(policy: &Policy) -> String {
    securitai_core::hash::sha256_hex(serde_json::to_string(policy).unwrap_or_default().as_bytes())
}

/// The local security engine.
pub struct SecurityEngine {
    config: EngineConfig,
    storage: Arc<Storage>,
    events: Arc<EventEngine>,
    rules: RwLock<Arc<RuleSet>>,
    risk: RwLock<RiskEngine>,
    policy: RwLock<PolicyState>,
    entitlement: Arc<dyn Entitlement>,
    license_state: LicenseState,
    ai: AiState,
    /// The embedded semantic HTTP model is the primary AI signal when loaded.
    semantic_active: bool,
    /// The embedded TCP payload model is an additional signal for plaintext
    /// TCP flows.  It abstains for every non-TCP event.
    tcp_semantic_active: bool,
    /// The embedded structured SMB model scores parsed SMB event features and
    /// abstains for every non-SMB event.
    smb_structural_active: bool,
    /// The embedded zero-day stage model scores events across file, process,
    /// HTTP, network, DNS and behaviour types. Its reliability is capped, so
    /// it can hold but never block on its own.
    zero_day_active: bool,
    /// Local application source context attached by a gateway at start-up.
    source_context: RwLock<Option<Arc<SourceContext>>>,
    /// The A–F bundle, when one is configured and executable.
    nexus: Option<NexusState>,
    /// Bounded behaviour context used for incident grouping (Phase 5).
    context: Mutex<ContextStore>,
    /// Repeated-abnormality detector (Phase 5).
    behavior: Mutex<BehaviorAnalyzer>,
    /// Optional beta: time-decayed per-client hold escalation.
    adaptive: Mutex<AdaptiveHoldTracker>,
    /// Stateful progress of every sequence rule.
    sequence: Mutex<SequenceTracker>,
    /// Bounded behaviour chain breaker (holds only, never blocks alone).
    circuit: Mutex<CircuitBreaker>,
    /// Optional candidate rule evaluated on live traffic without changing decisions.
    pub(crate) shadow_patch: RwLock<Option<ShadowPatchState>>,
    /// Cached survival-mode gate for the proxy (5 second TTL).
    pub(crate) survival_cache: Mutex<Option<(i64, crate::survival::SurvivalMode)>>,
    /// Hybrid sparse/dense disagreement and drift monitor.
    drift: Mutex<DriftMonitor>,
    /// Validated hashed signals imported from a local bundle.
    pub(crate) signals: RwLock<SignalRegistry>,
    started_at: i64,
    counters: Mutex<Counters>,
}

/// What the NEXUS bundle contributed at start-up.
#[derive(Debug, Clone, Serialize)]
pub struct NexusState {
    pub bundle: String,
    pub executable: usize,
    pub unavailable: usize,
    pub models: Vec<String>,
}

impl NexusState {
    pub fn summary(&self) -> String {
        format!(
            "{} of {} models executable from {} ({} unavailable)",
            self.executable,
            self.models.len(),
            self.bundle,
            self.unavailable
        )
    }
}

impl std::fmt::Debug for SecurityEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecurityEngine")
            .field("database", &self.config.database_path)
            .field("enforcement", &self.config.enforcement)
            .field("tier", &self.entitlement.tier())
            .finish()
    }
}

impl SecurityEngine {
    /// Opens the database, installs built-in rules on first run, loads the
    /// policy and registers the device.
    pub fn bootstrap(config: EngineConfig) -> Result<Self, EngineError> {
        Self::bootstrap_inner(config, None)
    }

    /// Bootstrap with an explicit entitlement gate (tests). A licence cached in
    /// the database is ignored; the caller decides the tier.
    pub fn bootstrap_with_entitlement(
        config: EngineConfig,
        entitlement: Arc<dyn Entitlement>,
    ) -> Result<Self, EngineError> {
        Self::bootstrap_inner(config, Some(entitlement))
    }

    /// Bootstrap in which a cached, signature-verified licence decides the
    /// tier. With no licence the engine stays on the fully functional Free tier.
    fn bootstrap_inner(
        config: EngineConfig,
        entitlement: Option<Arc<dyn Entitlement>>,
    ) -> Result<Self, EngineError> {
        let mut config = config;
        if config.enforcement != EnforcementMode::Observe {
            return Err(EngineError::EnforcementUnavailable(
                config.enforcement.as_str().to_string(),
            ));
        }

        let storage = Arc::new(Storage::open(&config.database_path)?);

        // A virtual patch must never outlive its TTL because nobody ran a
        // command. Bootstrap removes expired rows before any rule is loaded.
        let expired = storage.expired_rule_ids(securitai_core::time::now_millis())?;
        if !expired.is_empty() {
            for rule_id in &expired {
                storage.delete_rule(rule_id)?;
            }
            storage.append_audit(
                "engine",
                "rules.expired",
                None,
                "success",
                Some(&format!(
                    "{} expired virtual patch rule(s) removed at start-up",
                    expired.len()
                )),
            )?;
        }

        let stored_rules = storage.list_rules()?;
        if stored_rules.is_empty() {
            let defaults = securitai_rules::default_rules()?;
            for rule in &defaults {
                storage.upsert_rule(rule)?;
            }
            storage.append_audit(
                "engine",
                "rules.seed",
                None,
                "success",
                Some(&format!("{} built-in rules installed", defaults.len())),
            )?;
        } else {
            // Rule packs evolve independently of the database. A newer built-in
            // rule must reach existing installations without overwriting an
            // operator's enable/disable choice. A built-in rule that did not
            // exist yet is added, because the operator never chose to disable
            // it and an old database must still receive new exploit-stage rules.
            let mut added = 0usize;
            let mut upgraded = 0usize;
            for rule in securitai_rules::default_rules()? {
                let Some(existing) = stored_rules.iter().find(|stored| stored.id == rule.id) else {
                    storage.upsert_rule(&rule)?;
                    added += 1;
                    continue;
                };
                // Early builds wrote `builtin:seruritai` (the old product
                // spelling). Treat that provenance as the same built-in pack so
                // existing databases receive rule updates instead of silently
                // keeping an outdated SQLi signature.
                let old_source = existing.metadata.source.as_str();
                let builtin =
                    old_source == rule.metadata.source || old_source == "builtin:seruritai";
                if !builtin || existing.version >= rule.version {
                    continue;
                }
                let mut updated = rule;
                updated.enabled = existing.enabled;
                storage.upsert_rule(&updated)?;
                upgraded += 1;
            }
            if added > 0 {
                storage.append_audit(
                    "engine",
                    "rules.add",
                    None,
                    "success",
                    Some(&format!("{added} new built-in rules installed")),
                )?;
            }
            if upgraded > 0 {
                storage.append_audit(
                    "engine",
                    "rules.upgrade",
                    None,
                    "success",
                    Some(&format!("{upgraded} built-in rules upgraded")),
                )?;
            }
        }

        let rules = RuleSet::new(storage.list_rules()?)?;
        let rules_total = rules.len();
        let rules_enabled = rules.enabled_count();

        let policy = match storage.load_policy(DEFAULT_POLICY_ID)? {
            Some(policy) => policy,
            None => {
                let policy = Policy::free_default();
                storage.save_policy(&policy)?;
                policy
            }
        };
        policy.validate()?;

        let device_id = storage.ensure_device(
            &local_hostname(),
            std::env::consts::OS,
            std::env::consts::ARCH,
            VERSION,
        )?;

        let (entitlement, license_state) = match entitlement {
            Some(entitlement) => (
                entitlement,
                LicenseState::Free {
                    reason: "explicit entitlement supplied by the caller".to_string(),
                },
            ),
            None => {
                let cached = storage.license_cache()?;
                let licensed = securitai_licensing::entitlement_with_grace(
                    cached
                        .as_ref()
                        .and_then(|entry| entry.payload_json.as_deref()),
                    cached.as_ref().and_then(|entry| entry.signature.as_deref()),
                    &device_id,
                    securitai_core::time::now_millis(),
                    securitai_licensing::DEFAULT_OFFLINE_GRACE_MS,
                );
                let state = licensed.state().clone();
                (Arc::new(licensed) as Arc<dyn Entitlement>, state)
            }
        };
        // The embedded semantic model is on by default on every tier. The
        // external static and NEXUS bundles remain Premium and are resolved
        // only when the licence grants Premium; explicit paths still win.
        // `--no-ai` remains the single opt-out for both paths.
        if !config.no_ai
            && entitlement.has_premium()
            && config.models_dir.is_none()
            && config.nexus_bundle.is_none()
        {
            if let Some(dir) = securitai_nexus::default_bundle_dir() {
                config.nexus_bundle = Some(dir);
            }
            let default_ai = securitai_ai::default_bundle_dir();
            if default_ai.is_dir() {
                config.models_dir = Some(default_ai);
            }
        }
        // AI-only intentionally has no rule analyser. AI-centred hybrid mode
        // keeps the deterministic rule analyser as a secondary guardrail.
        let mut analyzers: Vec<Box<dyn RiskAnalyzer>> = if config.ai_only {
            Vec::new()
        } else {
            vec![Box::new(RuleAnalyzer::new())]
        };
        let ai = if config.no_ai {
            AiState::Disabled {
                reason: "disabled by the operator (--no-ai / SECURITAI_NO_AI)".to_string(),
            }
        } else {
            match config.models_dir.clone() {
                None => AiState::Disabled {
                    reason: format!(
                        "no static model bundle found; AI normally loads one automatically from {} or the default location",
                        securitai_ai::MODELS_ENV
                    ),
                },
                Some(dir) if !entitlement.has_premium() => AiState::Locked {
                    model_path: dir.display().to_string(),
                    reason: "the external static bundle requires Premium".to_string(),
                },
                Some(dir) => match StaticModelAnalyzer::load(&dir) {
                    Ok(analyzer) => {
                        let summary = analyzer.summary();
                        if !config.ai_only {
                            analyzers.push(Box::new(analyzer.clone()));
                        }
                        AiState::Active {
                            analyzer: securitai_ai::ANALYZER_ID.to_string(),
                            model_version: summary.model_version,
                            model_path: summary.path,
                            reliability: summary.reliability,
                        }
                    }
                    Err(error) => AiState::Failed {
                        model_path: dir.display().to_string(),
                        reason: error.to_string(),
                    },
                },
            }
        };
        // The NEXUS A–F models (eight graphs) are a separate Premium bundle.
        // They are loaded in addition to the HTTP classifier, never instead of
        // it, and the same operator opt-out disables both.
        let mut nexus = None;
        if !config.no_ai {
            if let Some(dir) = config.nexus_bundle.clone() {
                if !entitlement.has_premium() {
                    storage.append_audit(
                        "engine",
                        "engine.nexus",
                        None,
                        "skipped",
                        Some("NEXUS bundle configured but the licence is not Premium"),
                    )?;
                } else {
                    match Runner::load(&dir) {
                        Ok(runner) => {
                            let runner = Arc::new(runner);
                            let models = runner.model_ids();
                            if !config.ai_only {
                                // F is the old 16-request CAPEC sequence model.
                                // It is retained in the bundle/status, but is not
                                // a decision input anymore: on the demo corpus
                                // it scored benign repeated searches as malicious
                                // and missed short boolean payloads. The semantic
                                // model above is the HTTP decision path; keep the
                                // other NEXUS evidence for diagnostics.
                                for analyzer in analyzers_for(runner.clone()) {
                                    if !analyzer.id().ends_with("F_http_sequence") {
                                        analyzers.push(analyzer);
                                    }
                                }
                            }
                            let state = NexusState {
                                bundle: dir.display().to_string(),
                                executable: models.len() - runner.unavailable().len(),
                                unavailable: runner.unavailable().len(),
                                models,
                            };
                            storage.append_audit(
                                "engine",
                                "engine.nexus",
                                None,
                                "success",
                                Some(&state.summary()),
                            )?;
                            nexus = Some(state);
                        }
                        Err(error) => {
                            storage.append_audit(
                                "engine",
                                "engine.nexus",
                                None,
                                "failure",
                                Some(&format!("cannot load {}: {error}", dir.display())),
                            )?;
                        }
                    }
                }
            }
        }

        if !matches!(ai, AiState::Disabled { .. }) {
            storage.append_audit(
                "engine",
                "engine.model",
                None,
                if matches!(ai, AiState::Active { .. }) {
                    "success"
                } else {
                    "skipped"
                },
                Some(&ai.summary()),
            )?;
        }

        if config.ai_only && config.no_ai {
            storage.append_audit(
                "engine",
                "engine.ai_only",
                None,
                "failure",
                Some("AI-only and no-AI were requested together"),
            )?;
            return Err(EngineError::AiOnlyUnavailable);
        }

        // The semantic model is the AI-centred HTTP signal. It is embedded so
        // it is available in the installed application as well as in a source
        // checkout; no external bundle is needed for this path.
        let mut semantic_active = false;
        if !config.no_ai && entitlement.allows_ai_analysis() {
            match SemanticHttpAnalyzer::from_embedded() {
                Ok(analyzer) => {
                    storage.append_audit(
                        "engine",
                        "engine.semantic",
                        None,
                        "success",
                        Some(&format!(
                            "{} {} loaded from embedded weights",
                            analyzer.id(),
                            analyzer.model_version()
                        )),
                    )?;
                    analyzers.push(Box::new(analyzer));
                    semantic_active = true;
                }
                Err(error) => {
                    storage.append_audit(
                        "engine",
                        "engine.semantic",
                        None,
                        "failure",
                        Some(&error.to_string()),
                    )?;
                    if config.ai_only {
                        return Err(EngineError::AiOnlyUnavailable);
                    }
                }
            }
        }

        // TCP is a separate payload model: HTTP features (path, method and
        // cookies) do not exist on a raw TCP stream, and the TCP corpus was
        // trained on protocol messages instead.  It is loaded independently and
        // only applies to `NetworkConnection` events with protocol=tcp.
        let mut tcp_semantic_active = false;
        if !config.no_ai && entitlement.allows_ai_analysis() {
            match TcpSemanticAnalyzer::from_embedded() {
                Ok(analyzer) => {
                    storage.append_audit(
                        "engine",
                        "engine.tcp_semantic",
                        None,
                        "success",
                        Some(&format!(
                            "{} {} loaded from embedded weights",
                            analyzer.id(),
                            analyzer.model_version()
                        )),
                    )?;
                    analyzers.push(Box::new(analyzer));
                    tcp_semantic_active = true;
                }
                Err(error) => {
                    storage.append_audit(
                        "engine",
                        "engine.tcp_semantic",
                        None,
                        "failure",
                        Some(&error.to_string()),
                    )?;
                }
            }
        }

        // SMB is a separate structural model: it scores the parser's named
        // features and connection sequence, never raw SMB bytes.  Encrypted
        // SMB3 messages abstain because their command is opaque.
        let mut smb_structural_active = false;
        if !config.no_ai && entitlement.allows_ai_analysis() {
            match SmbStructuralAnalyzer::from_embedded() {
                Ok(analyzer) => {
                    storage.append_audit(
                        "engine",
                        "engine.smb_structural",
                        None,
                        "success",
                        Some(&format!(
                            "{} {} loaded from embedded weights",
                            analyzer.id(),
                            analyzer.model_version()
                        )),
                    )?;
                    analyzers.push(Box::new(analyzer));
                    smb_structural_active = true;
                }
                Err(error) => {
                    storage.append_audit(
                        "engine",
                        "engine.smb_structural",
                        None,
                        "failure",
                        Some(&error.to_string()),
                    )?;
                }
            }
        }

        // Zero-day stage model: one learned signal across the exploit chain.
        // It is embedded and bounded to review/hold; rules and corroboration
        // still decide whether anything is blocked.
        let mut zero_day_active = false;
        if !config.no_ai && entitlement.allows_ai_analysis() {
            match ZeroDayAnalyzer::from_embedded() {
                Ok(analyzer) => {
                    storage.append_audit(
                        "engine",
                        "engine.zero_day",
                        None,
                        "success",
                        Some(&format!(
                            "{} {} loaded from embedded weights (reliability {:.2}, stages: {})",
                            analyzer.id(),
                            analyzer.model_version(),
                            analyzer.reliability(),
                            analyzer.stages().join(",")
                        )),
                    )?;
                    analyzers.push(Box::new(analyzer));
                    zero_day_active = true;
                }
                Err(error) => {
                    storage.append_audit(
                        "engine",
                        "engine.zero_day",
                        None,
                        "failure",
                        Some(&error.to_string()),
                    )?;
                }
            }
        }

        // AI-only is not a degraded mode: starting without a model would
        // silently leave every HTTP transaction to the rule analyzer, which is
        // the opposite of what the operator asked for.
        if config.ai_only && (!semantic_active || analyzers.is_empty()) {
            storage.append_audit(
                "engine",
                "engine.ai_only",
                None,
                "failure",
                Some("no semantic AI model is available"),
            )?;
            return Err(EngineError::AiOnlyUnavailable);
        }

        storage.append_audit(
            "engine",
            "engine.start",
            Some(&device_id),
            "success",
            Some(&format!(
                "version {VERSION}; {rules_total} rules ({rules_enabled} enabled); policy {} v{}; tier {}; enforcement {}",
                policy.id,
                policy.version,
                entitlement.tier(),
                config.enforcement.as_str()
            )),
        )?;

        let events = Arc::new(EventEngine::new(
            config.event_queue_capacity,
            config.dedup_window_secs,
        ));
        let adaptive_hold = config.adaptive_hold;
        let signals = crate::signals::load_registry(&storage)?;
        let mut circuit_breaker = CircuitBreaker::new();
        for state in storage.list_circuit_states(1024)? {
            circuit_breaker.restore(&state.context_key, &state.stages, state.last_seen);
        }

        Ok(Self {
            config,
            storage,
            events,
            rules: RwLock::new(Arc::new(rules)),
            risk: RwLock::new(RiskEngine::new(analyzers)),
            policy: RwLock::new(PolicyState {
                digest: policy_json_digest(&policy),
                policy,
            }),
            entitlement,
            license_state,
            ai,
            semantic_active,
            tcp_semantic_active,
            smb_structural_active,
            zero_day_active,
            source_context: RwLock::new(None),
            nexus,
            context: Mutex::new(ContextStore::new(ContextConfig::default())),
            behavior: Mutex::new(BehaviorAnalyzer::new(BehaviorConfig::default())),
            adaptive: Mutex::new(AdaptiveHoldTracker::new(adaptive_hold)),
            sequence: Mutex::new(SequenceTracker::new()),
            circuit: Mutex::new(circuit_breaker),
            shadow_patch: RwLock::new(None),
            survival_cache: Mutex::new(None),
            drift: Mutex::new(DriftMonitor::new()),
            signals: RwLock::new(signals),
            started_at: securitai_core::time::now_millis(),
            counters: Mutex::new(Counters::default()),
        })
    }

    pub fn config(&self) -> &EngineConfig {
        &self.config
    }

    pub fn storage(&self) -> &Storage {
        &self.storage
    }

    pub fn entitlement(&self) -> &dyn Entitlement {
        self.entitlement.as_ref()
    }

    /// Verified licence state used for this process.
    pub fn license_state(&self) -> &LicenseState {
        &self.license_state
    }

    /// Whether a local model bundle is active, locked, disabled or broken.
    pub fn ai_state(&self) -> &AiState {
        &self.ai
    }

    /// The A–F bundle state, when one was configured.
    pub fn nexus_state(&self) -> Option<&NexusState> {
        self.nexus.as_ref()
    }

    /// Whether any local model (static classifier, semantic HTTP model or
    /// NEXUS) is contributing.
    pub fn ai_active(&self) -> bool {
        matches!(self.ai, AiState::Active { .. })
            || self.semantic_active
            || self.tcp_semantic_active
            || self.smb_structural_active
            || self.zero_day_active
            || self.nexus.is_some()
    }

    /// Whether the embedded zero-day stage model is contributing.
    pub fn zero_day_active(&self) -> bool {
        self.zero_day_active
    }

    /// Attaches local application source context. Idempotent refusal protects
    /// the analyzer list from duplicate registration in one process.
    pub fn enable_source_context(&self, context: SourceContext) -> Result<(), EngineError> {
        let mut slot = self
            .source_context
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if slot.is_some() {
            return Err(EngineError::SourceContext(
                "source context is already attached to this engine".to_string(),
            ));
        }
        let context = Arc::new(context);
        let summary = context.summary();
        self.storage.append_audit(
            "engine",
            "engine.source_context",
            None,
            "success",
            Some(&format!("local source context attached: {summary}")),
        )?;
        self.risk
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .push_analyzer(Box::new(SourceContextAnalyzer::new(context.clone())));
        *slot = Some(context);
        Ok(())
    }

    /// The attached application source context, when a gateway loaded one.
    pub fn source_context(&self) -> Option<Arc<SourceContext>> {
        self.source_context
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    pub fn source_context_active(&self) -> bool {
        self.source_context().is_some()
    }

    /// Matches a raw request path against the attached source canaries. The
    /// proxy uses this to answer a canary route locally (decoy 404) when the
    /// operator opted in; the engine still records the canary hold.
    pub fn canary_by_path(&self, path: &str) -> Option<crate::source_context::SourceCanary> {
        self.source_context()?.canary_by_path(path)
    }

    /// Human-readable model state for status/diagnostics. The static HTTP
    /// classifier and NEXUS are separate bundles, so report both rather than
    /// saying "disabled" merely because the static bundle is absent.
    pub fn ai_summary(&self) -> String {
        let mut parts = Vec::new();
        if self.semantic_active {
            parts.push("active: ai-http-semantic (embedded character n-gram model)".to_string());
        } else {
            parts.push(self.ai.summary());
        }
        if self.tcp_semantic_active {
            parts.push("active: ai-tcp-semantic (embedded TCP payload n-gram model)".to_string());
        }
        if self.smb_structural_active {
            parts.push(
                "active: ai-smb-structural (embedded structured SMB event model)".to_string(),
            );
        }
        if self.zero_day_active {
            parts
                .push("active: ai-zeroday (embedded six-stage event model, hold-only)".to_string());
        }
        let summary = parts.join("; ");
        match &self.nexus {
            Some(nexus) => format!("{summary}; NEXUS: {}", nexus.summary()),
            None => summary,
        }
    }

    /// Capability list with the AI entry removed when inference is active.
    fn capabilities(&self) -> Vec<String> {
        let mut items = unavailable_capabilities();
        if self.ai_active() {
            items.retain(|item| !item.starts_with("Local AI inference"));
        }
        items
    }

    /// Number of retained behaviour contexts (diagnostics).
    pub fn context_events(&self) -> usize {
        self.context
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .retained_events()
    }

    pub(crate) fn rules_snapshot(&self) -> Arc<RuleSet> {
        self.rules
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    pub(crate) fn policy_snapshot(&self) -> Policy {
        self.policy
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .policy
            .clone()
    }

    fn policy_snapshot_with_digest(&self) -> (Policy, String) {
        let state = self
            .policy
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        (state.policy.clone(), state.digest.clone())
    }

    fn counters_snapshot(&self) -> Counters {
        *self
            .counters
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Runs the full pipeline synchronously and persists the result.
    ///
    /// Rules see the raw event (injection patterns must be visible); the
    /// database receives a redacted copy. Nothing is blocked at the OS level in
    /// this phase.
    pub fn evaluate(&self, event: &SecurityEvent) -> Result<EvaluatedEvent, EngineError> {
        validate_event(event)?;

        // Repeated-abnormality detection. A detected burst becomes a behaviour
        // event that runs through this same pipeline, so rules and policy stay
        // the only decision path. Recursion depth is bounded because a
        // `system_behavior` event never produces another burst.
        let burst = {
            let mut analyzer = self
                .behavior
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            analyzer.observe(event)
        };
        if let Some(burst_event) = burst {
            if let Err(error) = self.evaluate(&burst_event) {
                self.storage.append_audit(
                    "engine",
                    "behavior.error",
                    Some(&burst_event.event_id.as_string()),
                    "failure",
                    Some(&error.to_string()),
                )?;
            }
        }

        let rules = self.rules_snapshot();
        // In AI-only mode HTTP runs no rule evaluation at all. The rule
        // analyzer is not registered, and this empty evaluation makes the web
        // decision path independent of any signature.
        let mut evaluation = if self.config.ai_only && event.event_type.is_http() {
            RuleEvaluation::default()
        } else {
            rules.evaluate(event)
        };

        // Sequence rules span several events, so the stateful tracker advances
        // them here instead of inside the single-event evaluator.
        if !(self.config.ai_only && event.event_type.is_http()) {
            let mut tracker = self
                .sequence
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            for rule in rules.sequence_candidates(event.event_type) {
                if let Some(matched) = tracker.observe(rule, event, event.timestamp) {
                    evaluation.matches.push(matched);
                }
            }
            sort_matches(&mut evaluation.matches);
        }

        let mut assessment = self
            .risk
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .analyze(event, &evaluation);

        // Source-derived canary routes are local decoys; reaching one is a
        // high-signal hold, never a block on its own.
        if let Some(context) = self.source_context() {
            if let Some(canary) = context.canary_hit(event) {
                let detail = serde_json::to_value(&canary)?;
                merge_hold_signal(
                    &mut assessment,
                    "source-canary",
                    61.0,
                    0.78,
                    "source-canary:route".to_string(),
                    format!(
                        "request reached a deterministic source canary derived from '{}' in {}; hold for review",
                        canary.route, canary.file
                    ),
                    detail,
                );
            }
        }
        // Imported hashed signals and the behaviour circuit breaker are bounded
        // hold contributions; the explicit block gate may later promote a hold
        // only when independent evidence and a deterministic anchor line up.
        let signal_match = self
            .signals
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .match_event(event);
        if let Some(matched) = signal_match {
            crate::signals::apply_match(&mut assessment, &matched);
        }
        // Restore a persisted context on first sight, then track the chain.
        // Only events that can advance a stage touch the breaker; each
        // context restores and writes only when its chain changes.
        let circuit_stage = crate::circuit::classify_stage(event);
        let circuit_key = circuit_stage.and_then(|_| context_key_for(event));
        let persisted = match circuit_key.as_deref() {
            Some(key) if !crate::circuit::is_transient_context_key(key) => {
                let known = self
                    .circuit
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .has_context(key);
                if known {
                    None
                } else {
                    self.storage.circuit_state(key)?
                }
            }
            _ => None,
        };
        let (breach, pending_state) = if circuit_stage.is_some() {
            let mut breaker = self
                .circuit
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some(state) = persisted.as_ref() {
                breaker.restore(&state.context_key, &state.stages, state.last_seen);
            }
            let (breach, changed) = breaker.observe_classified(event, circuit_stage);
            let pending = if changed {
                circuit_key
                    .as_deref()
                    .filter(|key| !crate::circuit::is_transient_context_key(key))
                    .and_then(|key| breaker.snapshot_state(key, securitai_core::time::now_millis()))
            } else {
                None
            };
            (breach, pending)
        } else {
            (None, None)
        };
        if let Some(state) = pending_state {
            self.storage.save_circuit_state(&state)?;
        }
        if let Some(breach) = breach {
            apply_breach(&mut assessment, &breach);
        }
        self.drift
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .observe(&assessment);

        let (mut policy, mut policy_digest_value) = self.policy_snapshot_with_digest();
        if self.config.ai_only && event.event_type.is_http() {
            apply_ai_only_thresholds(&mut policy);
            policy_digest_value = policy_json_digest(&policy);
        }

        let adaptive_client = if self.config.adaptive_hold
            && event.event_type.is_http()
            && event.feature_str("direction") == Some("request")
        {
            event
                .feature_str("remote_address")
                .filter(|client| !client.is_empty())
                .map(str::to_string)
        } else {
            None
        };
        let adaptive_escalate = adaptive_client
            .as_deref()
            .map(|client| {
                self.adaptive
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .should_escalate(client, event.timestamp)
            })
            .unwrap_or(false);

        let mut outcome = PolicyEngine::new().decide(
            &policy,
            self.entitlement.as_ref(),
            event,
            &assessment,
            evaluation.rule_ids(),
        );
        let mut block_gate = evaluate_block_gate(
            policy.block_gate.as_ref(),
            &outcome,
            &assessment,
            &outcome.matched_rule_ids,
        );
        if block_gate.promoted && securitai_policy::is_smb_lsarpc_request(event) {
            block_gate.promoted = false;
            block_gate.decision_after = PolicyDecision::Hold;
            block_gate.reasons.push(
                "SMB lsarpc requests always pass; block-gate promotion suppressed".to_string(),
            );
        }
        if block_gate.promoted
            && outcome.matched_rule_ids.is_empty()
            && securitai_policy::is_smb_afp_metadata_open(event)
        {
            block_gate.promoted = false;
            block_gate.decision_after = PolicyDecision::Hold;
            block_gate.reasons.push(
                "read-only SMB AFP_AfpInfo metadata open passed through for review".to_string(),
            );
        }
        if block_gate.promoted
            && outcome.matched_rule_ids.is_empty()
            && securitai_policy::is_smb_apple_metadata_open(event)
        {
            block_gate.promoted = false;
            block_gate.decision_after = PolicyDecision::Hold;
            block_gate
                .reasons
                .push("SMB Apple metadata stream open passed through for review".to_string());
        }
        if block_gate.promoted
            && outcome.matched_rule_ids.is_empty()
            && securitai_policy::is_smb_normal_delete_request(event)
        {
            block_gate.promoted = false;
            block_gate.decision_after = PolicyDecision::Hold;
            block_gate
                .reasons
                .push("normal SMB delete request passed through for review".to_string());
        }
        if block_gate.promoted
            && outcome.matched_rule_ids.is_empty()
            && securitai_policy::is_smb_low_confidence_ai_positive(event, &assessment)
        {
            block_gate.promoted = false;
            block_gate.decision_after = PolicyDecision::Hold;
            block_gate
                .reasons
                .push("low-confidence AI-only SMB positive passed through for review".to_string());
        }
        if block_gate.promoted {
            outcome.reason = promoted_reason(&block_gate, &outcome.reason);
            outcome.decision = PolicyDecision::Block;
            self.storage.append_audit(
                "engine",
                "block_gate.promote",
                Some(&event.event_id.as_string()),
                "block",
                Some(&format!(
                    "classes=[{}]; risk={:.1}; confidence={:.2}; anchors={}",
                    block_gate.evidence_classes.join(","),
                    block_gate.risk_score,
                    block_gate.confidence,
                    block_gate
                        .evidence
                        .iter()
                        .filter(|item| item.anchor)
                        .map(|item| item.class.as_str())
                        .collect::<Vec<_>>()
                        .join(",")
                )),
            )?;
        }
        if adaptive_escalate
            && outcome.decision == PolicyDecision::Hold
            && !outcome.analysis_failure
            && assessment.confidence >= outcome.thresholds.min_confidence_block
            && policy
                .http
                .request
                .max_decision
                .is_none_or(|cap| cap >= PolicyDecision::Block)
        {
            if let Some(client) = adaptive_client.as_deref() {
                outcome.decision = PolicyDecision::Block;
                outcome.reason = format!(
                    "{}; adaptive hold escalation for client {client} (decayed recent holds reached the beta threshold)",
                    outcome.reason
                );
            }
        }

        // A hash that another host contained is blocked here too. Only events
        // that already carry a SHA-256 pay for the lookup.
        if outcome.decision < PolicyDecision::Block {
            if let Some(sha256) = event.feature_str("sha256") {
                if self.storage.is_blocked_hash(sha256)? {
                    outcome.decision = PolicyDecision::Block;
                    outcome.reason = format!(
                        "{}; fleet blocklist: hash {sha256} was contained on another host",
                        outcome.reason
                    );
                }
            }
        }

        let redacted = event.redacted_clone(&self.config.redaction);
        let detection_id = uuid::Uuid::new_v4().to_string();
        let record = DetectionRecord {
            detection_id: detection_id.clone(),
            event_id: event.event_id,
            decided_at: securitai_core::time::now_millis(),
            decision: outcome.decision,
            assessment: assessment.clone(),
            matched_rule_ids: outcome.matched_rule_ids.clone(),
            reason: outcome.reason.clone(),
            analysis_failure: outcome.analysis_failure,
        };
        // Serialise once: the stored event JSON is also the fingerprint input.
        // The fingerprint records the rule, policy, model and engine state
        // next to the result, and is committed with the detection atomically.
        let event_json = serde_json::to_string(&redacted)?;
        let fingerprint = DecisionFingerprint::capture_with_digests(
            securitai_core::hash::sha256_hex(event_json.as_bytes()),
            self.entitlement.tier(),
            rules.digest().to_string(),
            rules.enabled_count(),
            &policy,
            policy_digest_value,
            &outcome,
            &assessment,
        );
        let fingerprint_json = serde_json::to_string(&fingerprint)?;
        self.storage.record_evaluation_with_fingerprint(
            &redacted,
            &event_json,
            &record,
            &fingerprint_json,
        )?;

        if let Some(client) = adaptive_client.as_deref() {
            self.adaptive
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .observe(client, outcome.decision, event.timestamp);
        }

        if outcome.decision.is_restrictive() {
            self.storage.append_audit(
                "engine",
                "detection.restrictive",
                Some(&event.event_id.as_string()),
                outcome.decision.as_str(),
                Some(&format!(
                    "event_type={}; risk={:.1}; confidence={:.2}; rules={}; reason={}",
                    event.event_type,
                    assessment.risk_score,
                    assessment.confidence,
                    outcome.matched_rule_ids.join(","),
                    outcome.reason
                )),
            )?;
        }

        {
            let mut counters = self
                .counters
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            counters.evaluated += 1;
            match outcome.decision {
                PolicyDecision::Block => counters.blocked += 1,
                PolicyDecision::Hold => counters.held += 1,
                PolicyDecision::Allow | PolicyDecision::AllowAndLog => counters.allowed += 1,
            }
            if outcome.analysis_failure {
                counters.failed_analysis += 1;
            }
        }

        // Incident grouping: a blocked event, or repeated restrictive events in
        // one context, creates or refreshes an incident row.
        let candidate = {
            let mut context = self
                .context
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            context.observe(
                event,
                outcome.decision,
                assessment.risk_score,
                severity_for(assessment.risk_score),
            )
        };
        if let Some(candidate) = candidate {
            let incident_id = uuid::Uuid::new_v4().to_string();
            self.storage.record_incident(
                &incident_id,
                &candidate.title,
                candidate.severity.as_str(),
                &candidate.context_id,
                candidate.first_seen,
                candidate.last_seen,
                candidate.event_count as i64,
            )?;
        }

        Ok(EvaluatedEvent {
            event: redacted,
            evaluation,
            assessment,
            outcome,
            detection_id,
            tier: self.entitlement.tier().to_string(),
            block_gate,
        })
    }

    /// Evaluates one event without persisting a detection or an incident.
    ///
    /// Used by `bench`, `policy diff`, `decision replay` and `counterfactual`:
    /// they must compare decisions without changing the database they read.
    /// Sequence rules are advanced against a throwaway tracker, so a
    /// comparison cannot consume the live sequence state.
    pub fn evaluate_with(
        &self,
        event: &SecurityEvent,
        rules: &RuleSet,
        policy: &Policy,
    ) -> Result<(PolicyOutcome, RiskAssessment), EngineError> {
        validate_event(event)?;
        let mut evaluation = if self.config.ai_only && event.event_type.is_http() {
            RuleEvaluation::default()
        } else {
            rules.evaluate(event)
        };
        if !(self.config.ai_only && event.event_type.is_http()) {
            let mut tracker = SequenceTracker::new();
            for rule in rules.sequence_candidates(event.event_type) {
                if let Some(matched) = tracker.observe(rule, event, event.timestamp) {
                    evaluation.matches.push(matched);
                }
            }
            sort_matches(&mut evaluation.matches);
        }
        let assessment = self
            .risk
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .analyze(event, &evaluation);
        let mut policy = policy.clone();
        if self.config.ai_only && event.event_type.is_http() {
            apply_ai_only_thresholds(&mut policy);
        }
        let outcome = PolicyEngine::new().decide(
            &policy,
            self.entitlement.as_ref(),
            event,
            &assessment,
            evaluation.rule_ids(),
        );
        Ok((outcome, assessment))
    }

    /// Re-evaluates a stored detection and compares both fingerprints.
    pub fn replay(&self, detection_id: &str) -> Result<ReplayReport, EngineError> {
        let stored_json = self
            .storage
            .detection_fingerprint(detection_id)?
            .ok_or_else(|| EngineError::NoFingerprint(detection_id.to_string()))?;
        let stored: DecisionFingerprint = serde_json::from_str(&stored_json)?;
        let explanation = self.storage.explain_decision(detection_id)?;
        let rules = self.rules_snapshot();
        let policy = self.policy_snapshot();
        let (outcome, assessment) = self.evaluate_with(&explanation.event, &rules, &policy)?;
        let mut effective_policy = policy;
        if self.config.ai_only && explanation.event.event_type.is_http() {
            apply_ai_only_thresholds(&mut effective_policy);
        }
        let current = DecisionFingerprint::capture(
            &explanation.event,
            self.entitlement.tier(),
            &rules,
            &effective_policy,
            &outcome,
            &assessment,
        );
        let differences = stored.differences(&current);
        Ok(ReplayReport {
            detection_id: detection_id.to_string(),
            reproducible: differences.is_empty(),
            differences,
            stored,
            current,
        })
    }

    /// Finds the smallest matched-rule change that would lift a restrictive
    /// decision.
    ///
    /// Only matched rules are candidates: a rule that did not match cannot
    /// explain the decision. Removing every matched rule is reported
    /// separately, because the joint effect can differ from any single
    /// removal.
    pub fn counterfactual(&self, detection_id: &str) -> Result<CounterfactualReport, EngineError> {
        let explanation = self.storage.explain_decision(detection_id)?;
        let event = &explanation.event;
        let rules = self.rules_snapshot();
        let policy = self.policy_snapshot();
        let (base, base_assessment) = self.evaluate_with(event, &rules, &policy)?;
        let restrictive = base.decision.is_restrictive();
        let matched = base.matched_rule_ids.clone();
        let mut flips = Vec::new();
        let mut all_rules_removed = None;
        if restrictive && !matched.is_empty() {
            for removed in &matched {
                let kept: Vec<Rule> = rules
                    .rules()
                    .iter()
                    .filter(|rule| &rule.id != removed)
                    .cloned()
                    .collect();
                let candidate = RuleSet::new(kept)?;
                let (outcome, _) = self.evaluate_with(event, &candidate, &policy)?;
                if !outcome.decision.is_restrictive() {
                    flips.push(CounterfactualFlip {
                        removed_rule_ids: vec![removed.clone()],
                        decision: outcome.decision,
                        residual_rule_ids: outcome.matched_rule_ids,
                    });
                }
            }
            let kept: Vec<Rule> = rules
                .rules()
                .iter()
                .filter(|rule| !matched.contains(&rule.id))
                .cloned()
                .collect();
            let candidate = RuleSet::new(kept)?;
            let (outcome, _) = self.evaluate_with(event, &candidate, &policy)?;
            all_rules_removed = Some(outcome.decision);
        }
        let summary = if !restrictive {
            "the decision is not restrictive; no rule change is needed".to_string()
        } else if matched.is_empty() {
            "no rule matched; a rule change alone cannot flip this decision".to_string()
        } else if flips.is_empty() {
            "removing any single matched rule keeps the decision restrictive".to_string()
        } else {
            format!(
                "{} matched rule(s) alone explain the decision: {}",
                flips.len(),
                flips
                    .iter()
                    .map(|flip| flip.removed_rule_ids.join(","))
                    .collect::<Vec<_>>()
                    .join("; ")
            )
        };
        Ok(CounterfactualReport {
            detection_id: detection_id.to_string(),
            decision: base.decision,
            risk_score: base_assessment.risk_score,
            matched_rule_ids: matched,
            flips,
            all_rules_removed,
            explanation: summary,
        })
    }

    /// Scans one regular file: hashes it, builds a file event and evaluates it.
    ///
    /// This is an on-demand scan, not a filesystem watcher; Endpoint Security /
    /// FSEvents integration is Phase 2.
    pub fn scan_file(&self, path: impl AsRef<Path>) -> Result<EvaluatedEvent, EngineError> {
        let path = path.as_ref();
        let metadata = std::fs::metadata(path)?;
        if !metadata.is_file() {
            return Err(EngineError::NotAFile(path.display().to_string()));
        }
        let sha256 = securitai_core::hash::sha256_file(path)?;
        let absolute = path
            .canonicalize()
            .unwrap_or_else(|_| path.to_path_buf())
            .display()
            .to_string();

        let mut event = SecurityEvent::new(EventSource::Endpoint, EventType::FileModified)
            .with_feature("path", absolute.clone())
            .with_feature("sha256", sha256)
            .with_feature("size", metadata.len() as i64)
            .with_feature("mode", "on_demand_scan");
        if let Some(extension) = path.extension().and_then(|value| value.to_str()) {
            event = event.with_feature("extension", extension);
        }
        self.evaluate(&event)
    }

    /// Copies a flagged file into the quarantine store when the policy allows it.
    ///
    /// This is a time-buying measure: it does not stop a process that is already
    /// running, and the user can restore the file. Returns `None` when the
    /// event, path, size or policy does not qualify.
    pub fn auto_contain(
        &self,
        result: &EvaluatedEvent,
        policy: &ContainmentPolicy,
    ) -> Result<Option<ContainmentRecord>, EngineError> {
        if !policy.enabled {
            return Ok(None);
        }
        // Auto-containment is limited to files that were just written. Moving a
        // running executable is a different, riskier action.
        if !matches!(
            result.event.event_type,
            EventType::FileCreated | EventType::FileModified
        ) {
            return Ok(None);
        }
        let Some(path_text) = result.event.feature_str("path") else {
            return Ok(None);
        };
        let candidate = PathBuf::from(path_text);
        let metadata = match std::fs::metadata(&candidate) {
            Ok(metadata) if metadata.is_file() => metadata,
            _ => return Ok(None),
        };
        if !policy.allows_path(&candidate)
            || !policy.allows_extension(&candidate)
            || !policy.allows_size(metadata.len())
        {
            return Ok(None);
        }
        let canonical = candidate
            .canonicalize()
            .unwrap_or_else(|_| candidate.clone());
        let sha256 = match result.event.feature_str("sha256") {
            Some(value) => value.to_string(),
            None => securitai_core::hash::sha256_file(&canonical)?,
        };
        let blocked = self.storage.is_blocked_hash(&sha256)?;
        let decision = result.decision();
        let triggered = blocked
            || decision == PolicyDecision::Block
            || (decision == PolicyDecision::Hold && policy.trigger == ContainmentTrigger::Hold);
        if !triggered {
            return Ok(None);
        }

        let reason = if blocked {
            format!("fleet blocklist: hash {sha256} was contained on another host")
        } else {
            format!("{}: {}", decision.as_str(), result.outcome.reason)
        };
        let effective_decision = if blocked {
            PolicyDecision::Block
        } else {
            decision
        };
        self.engage(
            &canonical,
            &metadata,
            sha256,
            policy,
            effective_decision,
            reason,
            "agent",
            Some(&result.detection_id),
            Some(&result.event.event_id.as_string()),
        )
    }

    /// Contains a file regardless of the event decision.
    ///
    /// The repeat-execution watch uses this after an executable runs more than
    /// the policy threshold. The file is copied, not blocked.
    pub fn force_contain(
        &self,
        path: &Path,
        policy: &ContainmentPolicy,
        reason: &str,
        source: &str,
    ) -> Result<Option<ContainmentRecord>, EngineError> {
        if !policy.enabled {
            return Ok(None);
        }
        let candidate = path.to_path_buf();
        let metadata = match std::fs::metadata(&candidate) {
            Ok(metadata) if metadata.is_file() => metadata,
            _ => return Ok(None),
        };
        if !policy.allows_path(&candidate)
            || !policy.allows_extension(&candidate)
            || !policy.allows_size(metadata.len())
        {
            return Ok(None);
        }
        let canonical = candidate.canonicalize().unwrap_or(candidate);
        let sha256 = securitai_core::hash::sha256_file(&canonical)?;
        self.engage(
            &canonical,
            &metadata,
            sha256,
            policy,
            PolicyDecision::Block,
            reason.to_string(),
            source,
            None,
            None,
        )
    }

    /// True when the fleet shares this hash as contained.
    pub fn is_blocked_hash(&self, sha256: &str) -> Result<bool, EngineError> {
        Ok(self.storage.is_blocked_hash(sha256)?)
    }

    /// Saves a response body that never became a local file.
    ///
    /// The gateway calls this when `--hold-downloads` is on and the body hash
    /// is on the fleet blocklist. The copy is encrypted like every vault item.
    pub fn hold_download(
        &self,
        name: &str,
        bytes: &[u8],
        reason: &str,
        source: &str,
    ) -> Result<ContainmentRecord, EngineError> {
        if bytes.is_empty() {
            return Err(EngineError::Containment(
                "cannot hold an empty download".to_string(),
            ));
        }
        let store = QuarantineStore::open(self.config.data_dir.join("quarantine"))
            .map_err(|error| EngineError::Containment(error.to_string()))?;
        let item = store
            .quarantine_bytes(name, bytes, Some(reason.to_string()))
            .map_err(|error| EngineError::Containment(error.to_string()))?;
        self.storage.insert_quarantine(&QuarantinedFileRecord {
            quarantine_id: item.quarantine_id.clone(),
            original_path: item.original_path.clone(),
            stored_path: item.stored_path.clone(),
            sha256: item.sha256.clone(),
            size_bytes: item.size_bytes,
            reason: item.reason.clone(),
            quarantined_at: item.quarantined_at,
            restored_at: None,
        })?;
        let record = ContainmentRecord {
            containment_id: item.quarantine_id.clone(),
            detection_id: None,
            event_id: None,
            original_path: item.original_path.clone(),
            stored_path: Some(item.stored_path.clone()),
            sha256: item.sha256.clone(),
            size_bytes: item.size_bytes,
            original_mode: None,
            source: source.to_string(),
            decision: PolicyDecision::Block,
            reason: Some(reason.to_string()),
            dry_run: false,
            original_removed: false,
            created_at: item.quarantined_at,
            expires_at: None,
            released_at: None,
            released_by: None,
            second_approver: None,
            release_reason: None,
        };
        self.storage.insert_containment(&record)?;
        self.storage.append_audit(
            "engine",
            "containment.held_download",
            None,
            "success",
            Some(&format!(
                "id={}; name={}; sha256={}",
                record.containment_id, record.original_path, record.sha256
            )),
        )?;
        Ok(record)
    }

    /// Shared copy, journal, tombstone and audit path.
    #[allow(clippy::too_many_arguments)]
    fn engage(
        &self,
        path: &Path,
        metadata: &std::fs::Metadata,
        sha256: String,
        policy: &ContainmentPolicy,
        decision: PolicyDecision,
        reason: String,
        source: &str,
        detection_id: Option<&str>,
        event_id: Option<&str>,
    ) -> Result<Option<ContainmentRecord>, EngineError> {
        let now = securitai_core::time::now_millis();
        let expires_at =
            (policy.ttl_hours > 0).then(|| now + (policy.ttl_hours.min(8760) as i64) * 3_600_000);
        let original_mode = unix_mode(metadata);

        if policy.dry_run {
            let record = ContainmentRecord {
                containment_id: uuid::Uuid::new_v4().to_string(),
                detection_id: detection_id.map(str::to_string),
                event_id: event_id.map(str::to_string),
                original_path: path.display().to_string(),
                stored_path: None,
                sha256,
                size_bytes: metadata.len() as i64,
                original_mode,
                source: source.to_string(),
                decision,
                reason: Some(reason),
                dry_run: true,
                original_removed: false,
                created_at: now,
                expires_at,
                released_at: None,
                released_by: None,
                second_approver: None,
                release_reason: None,
            };
            self.storage.insert_containment(&record)?;
            self.storage.append_audit(
                "engine",
                "containment.dry_run",
                detection_id,
                "success",
                Some(&format!("path={}; source={source}", record.original_path)),
            )?;
            return Ok(Some(record));
        }

        let store = QuarantineStore::open(self.config.data_dir.join("quarantine"))
            .map_err(|error| EngineError::Containment(error.to_string()))?;
        let item = store
            .quarantine(path, Some(reason.clone()), !policy.preserve_original)
            .map_err(|error| EngineError::Containment(error.to_string()))?;

        self.storage.insert_quarantine(&QuarantinedFileRecord {
            quarantine_id: item.quarantine_id.clone(),
            original_path: item.original_path.clone(),
            stored_path: item.stored_path.clone(),
            sha256: item.sha256.clone(),
            size_bytes: item.size_bytes,
            reason: item.reason.clone(),
            quarantined_at: item.quarantined_at,
            restored_at: None,
        })?;

        let mut tombstone_error = None;
        if !policy.preserve_original {
            let notice = Tombstone {
                containment_id: item.quarantine_id.clone(),
                original_path: path.display().to_string(),
                sha256: item.sha256.clone(),
                size_bytes: item.size_bytes,
                reason: item.reason.clone(),
                contained_at: item.quarantined_at,
                restore_command: format!(
                    "securitai contain release {} --by <account> --second <account> --reason <why>",
                    item.quarantine_id
                ),
                execution_blocked: false,
            };
            if let Err(error) = tombstone::write(path, &notice) {
                tombstone_error = Some(error.to_string());
            }
        }

        let record = ContainmentRecord {
            containment_id: item.quarantine_id.clone(),
            detection_id: detection_id.map(str::to_string),
            event_id: event_id.map(str::to_string),
            original_path: item.original_path.clone(),
            stored_path: Some(item.stored_path.clone()),
            sha256: item.sha256.clone(),
            size_bytes: item.size_bytes,
            original_mode,
            source: source.to_string(),
            decision,
            reason: Some(reason),
            dry_run: false,
            original_removed: !policy.preserve_original,
            created_at: item.quarantined_at,
            expires_at,
            released_at: None,
            released_by: None,
            second_approver: None,
            release_reason: None,
        };
        self.storage.insert_containment(&record)?;
        self.storage.append_audit(
            "engine",
            "containment.applied",
            detection_id,
            "success",
            Some(&format!(
                "id={}; path={}; sha256={}; source={source}; original_removed={}{}",
                record.containment_id,
                record.original_path,
                record.sha256,
                record.original_removed,
                tombstone_error
                    .as_ref()
                    .map(|error| format!("; tombstone_error={error}"))
                    .unwrap_or_default()
            )),
        )?;
        Ok(Some(record))
    }

    /// Releases a containment action and restores the original when it was
    /// removed. A dry-run entry is only marked as released.
    pub fn release_containment(
        &self,
        containment_id: &str,
        released_by: &str,
        second_approver: &str,
        reason: &str,
    ) -> Result<ContainmentRecord, EngineError> {
        let released_by = released_by.trim();
        let second_approver = second_approver.trim();
        let reason = reason.trim();
        if released_by.is_empty() || second_approver.is_empty() || reason.is_empty() {
            return Err(EngineError::Containment(
                "a release needs a non-empty --by, --second and --reason".to_string(),
            ));
        }
        if released_by.eq_ignore_ascii_case(second_approver) {
            return Err(EngineError::Containment(
                "--by and --second must name two different people".to_string(),
            ));
        }
        if released_by.len() > 200 || second_approver.len() > 200 || reason.len() > 2000 {
            return Err(EngineError::Containment(
                "release fields are too long (by/second <= 200, reason <= 2000 bytes)".to_string(),
            ));
        }
        // Both names must belong to distinct accounts on this host. This is a
        // stronger check than two different strings; it still does not prove
        // who typed them when two people share one login.
        let (by_uid, second_uid) =
            securitai_enforcement::identity::verify_approvers(released_by, second_approver)
                .map_err(EngineError::Containment)?;
        self.release_containment_inner(
            containment_id,
            released_by,
            second_approver,
            reason,
            "cli",
            Some(&format!("by_uid={by_uid}; second_uid={second_uid}")),
        )
    }

    /// Releases actions whose TTL has passed. The agent loop calls this on
    /// every cycle, so a running agent expires entries without a command.
    pub fn expire_due_containments(&self, limit: usize) -> Result<ContainmentExpiry, EngineError> {
        let now = securitai_core::time::now_millis();
        let expired = self.storage.expired_containments(now, limit)?;
        let mut expiry = ContainmentExpiry::default();
        for item in &expired {
            match self.release_containment_inner(
                &item.containment_id,
                "ttl",
                "system",
                "containment ttl expired",
                "agent",
                None,
            ) {
                Ok(_) => expiry.released.push(item.containment_id.clone()),
                Err(error) => expiry
                    .failures
                    .push(format!("{}: {error}", item.containment_id)),
            }
        }
        Ok(expiry)
    }

    fn release_containment_inner(
        &self,
        containment_id: &str,
        released_by: &str,
        second_approver: &str,
        reason: &str,
        actor: &str,
        approver_note: Option<&str>,
    ) -> Result<ContainmentRecord, EngineError> {
        let record = self
            .storage
            .containment_action(containment_id)?
            .ok_or_else(|| {
                EngineError::Containment(format!("unknown containment id '{containment_id}'"))
            })?;
        if record.released_at.is_some() {
            return Err(EngineError::Containment(format!(
                "containment '{containment_id}' is already released"
            )));
        }
        let now = securitai_core::time::now_millis();
        if record.original_removed {
            let stored_path = record.stored_path.as_ref().ok_or_else(|| {
                EngineError::Containment(format!(
                    "containment '{containment_id}' has no stored copy"
                ))
            })?;
            let item = QuarantineItem {
                quarantine_id: record.containment_id.clone(),
                original_path: record.original_path.clone(),
                stored_path: stored_path.clone(),
                sha256: record.sha256.clone(),
                size_bytes: record.size_bytes,
                reason: record.reason.clone(),
                quarantined_at: record.created_at,
                restored_at: None,
            };
            let store = QuarantineStore::open(self.config.data_dir.join("quarantine"))
                .map_err(|error| EngineError::Containment(error.to_string()))?;
            store
                .restore(&item, None)
                .map_err(|error| EngineError::Containment(error.to_string()))?;
            // The stored copy is 0400; put the user's original mode back.
            if let Some(mode) = record.original_mode {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = std::fs::set_permissions(
                        Path::new(&record.original_path),
                        std::fs::Permissions::from_mode(mode as u32),
                    );
                }
                #[cfg(not(unix))]
                {
                    let _ = mode;
                }
            }
            self.storage
                .mark_quarantine_restored(&record.containment_id, now)?;
            let _ = tombstone::remove(Path::new(&record.original_path));
        }
        if !self.storage.mark_containment_released(
            containment_id,
            now,
            released_by,
            second_approver,
            reason,
        )? {
            return Err(EngineError::Containment(format!(
                "containment '{containment_id}' is already released"
            )));
        }
        self.storage.append_audit(
            actor,
            "containment.release",
            Some(containment_id),
            "success",
            Some(&format!(
                "by={released_by}; second={second_approver}; reason={reason}{}",
                approver_note
                    .map(|note| format!("; {note}"))
                    .unwrap_or_default()
            )),
        )?;
        self.storage
            .containment_action(containment_id)?
            .ok_or_else(|| {
                EngineError::Containment(format!("containment '{containment_id}' disappeared"))
            })
    }

    /// Validates and enqueues one event for asynchronous processing.
    pub async fn ingest(&self, event: SecurityEvent) -> IngestOutcome {
        self.events.ingest(event).await
    }

    /// Drains pending events through [`SecurityEngine::evaluate`].
    pub async fn process_pending(&self, max_events: usize) -> ProcessSummary {
        let summary = self
            .events
            .drain(
                |event| {
                    self.evaluate(event)
                        .map(|_| ())
                        .map_err(|error| error.to_string())
                },
                max_events,
            )
            .await;
        summary
    }

    /// Drains pending events, handing each evaluated result to `on_result`.
    ///
    /// Used by the platform agent so a daemon can report decisions while still
    /// going through the real queue.
    pub async fn process_pending_with<F>(
        &self,
        max_events: usize,
        mut on_result: F,
    ) -> ProcessSummary
    where
        F: FnMut(&EvaluatedEvent),
    {
        let engine = self;
        self.events
            .drain(
                |event| match engine.evaluate(event) {
                    Ok(result) => {
                        on_result(&result);
                        Ok(())
                    }
                    Err(error) => Err(error.to_string()),
                },
                max_events,
            )
            .await
    }

    /// Enqueues a batch, then processes it.
    pub async fn ingest_batch(&self, events: Vec<SecurityEvent>) -> IngestSummary {
        let mut summary = IngestSummary {
            submitted: events.len(),
            ..IngestSummary::default()
        };
        for event in events {
            match self.events.ingest(event).await {
                IngestOutcome::Accepted { .. } => summary.accepted += 1,
                IngestOutcome::Duplicate { .. } => summary.duplicates += 1,
                IngestOutcome::Rejected { reason, .. } => {
                    summary.rejected += 1;
                    if summary.rejections.len() < 5 {
                        summary.rejections.push(reason);
                    }
                }
                IngestOutcome::QueueFull { .. } => summary.queue_full += 1,
            }
        }
        let processed = self
            .events
            .drain(
                |event| {
                    self.evaluate(event)
                        .map(|_| ())
                        .map_err(|error| error.to_string())
                },
                summary.accepted,
            )
            .await;
        summary.processed = processed.processed;
        summary.failed = processed.failed;
        summary
    }

    /// Long-running consumer used by a platform agent daemon (Phase 2).
    pub async fn run(self: Arc<Self>) {
        let engine = self.clone();
        let queue = self.events.clone();
        queue
            .run(move |event| {
                engine
                    .evaluate(event)
                    .map(|_| ())
                    .map_err(|error| error.to_string())
            })
            .await;
    }

    pub fn stop(&self) {
        self.events.stop();
    }

    pub fn metrics(&self) -> EventMetricsSnapshot {
        self.events.metrics()
    }

    // ------------------------------------------------------- rules and policy

    pub fn reload_rules(&self) -> Result<(), EngineError> {
        let rules = RuleSet::new(self.storage.list_rules()?)?;
        *self
            .rules
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Arc::new(rules);
        Ok(())
    }

    /// Installs (or replaces) a rule, signing it with an integrity digest when
    /// the document does not already carry one.
    pub fn install_rule(&self, rule: Rule) -> Result<Rule, EngineError> {
        rule.validate()?;
        rule.verify_integrity()?;
        let signed = if rule.integrity.is_some() {
            rule
        } else {
            rule.with_integrity()
        };
        self.storage.upsert_rule(&signed)?;
        self.reload_rules()?;
        self.storage.append_audit(
            "engine",
            "rule.install",
            Some(&signed.id),
            "success",
            Some(&format!(
                "version {}; risk {}",
                signed.version, signed.risk_score
            )),
        )?;
        Ok(signed)
    }

    pub fn set_rule_enabled(&self, rule_id: &str, enabled: bool) -> Result<(), EngineError> {
        if !self.storage.set_rule_enabled(rule_id, enabled)? {
            return Err(EngineError::Rules(securitai_rules::RuleError::NotFound(
                rule_id.to_string(),
            )));
        }
        self.reload_rules()?;
        self.storage.append_audit(
            "engine",
            if enabled {
                "rule.enable"
            } else {
                "rule.disable"
            },
            Some(rule_id),
            "success",
            None,
        )?;
        Ok(())
    }

    pub fn remove_rule(&self, rule_id: &str) -> Result<(), EngineError> {
        if !self.storage.delete_rule(rule_id)? {
            return Err(EngineError::Rules(securitai_rules::RuleError::NotFound(
                rule_id.to_string(),
            )));
        }
        self.reload_rules()?;
        self.storage
            .append_audit("engine", "rule.remove", Some(rule_id), "success", None)?;
        Ok(())
    }

    /// Installs a virtual patch after two distinct local accounts approve it.
    ///
    /// The names resolve through the host account database, like containment
    /// release approval. This is an additional operational guardrail, not an
    /// MFA proof of who typed the names.
    pub fn install_virtual_patch_with_approval(
        &self,
        rule: Rule,
        ttl_hours: u64,
        first: &str,
        second: &str,
    ) -> Result<VirtualPatchRecord, EngineError> {
        self.install_virtual_patch_with_approval_and_passphrase(
            rule, ttl_hours, first, second, None,
        )
    }

    /// Installs a virtual patch after two distinct local accounts approve it
    /// and, when configured, the approval passphrase matches. `passphrase` is
    /// never logged or stored in clear text.
    pub fn install_virtual_patch_with_approval_and_passphrase(
        &self,
        rule: Rule,
        ttl_hours: u64,
        first: &str,
        second: &str,
        passphrase: Option<&str>,
    ) -> Result<VirtualPatchRecord, EngineError> {
        let first = first.trim();
        let second = second.trim();
        let (first_uid, second_uid, factor) = self
            .verify_approval_pair(first, second, passphrase)
            .map_err(EngineError::VirtualPatch)?;
        let record = self.install_virtual_patch(rule, ttl_hours)?;
        self.storage.append_audit(
            "engine",
            "rule.virtual_patch.approval",
            Some(&record.rule_id),
            "success",
            Some(&format!(
                "approved_by={first}; second_approver={second}; first_uid={first_uid}; second_uid={second_uid}; passphrase_factor={factor}"
            )),
        )?;
        Ok(record)
    }

    /// Emergency removal of a virtual patch by an elevated operator.
    ///
    /// This is the break-glass path: it requires administrator rights and
    /// records both the operator and the reason in the audit chain. Normal
    /// removal remains `remove_virtual_patch`.
    pub fn break_glass_remove_virtual_patch(
        &self,
        rule_id: &str,
        operator: &str,
        reason: &str,
    ) -> Result<(), EngineError> {
        let operator = operator.trim();
        let reason = reason.trim();
        if operator.is_empty() || reason.is_empty() {
            return Err(EngineError::BreakGlass(
                "break-glass removal needs a non-empty operator and reason".to_string(),
            ));
        }
        if operator.len() > 200 || reason.len() > 2000 {
            return Err(EngineError::BreakGlass(
                "break-glass fields are too long (operator <= 200, reason <= 2000 bytes)"
                    .to_string(),
            ));
        }
        if !securitai_enforcement::is_elevated() {
            return Err(EngineError::BreakGlass(
                "break-glass removal requires administrator rights; run this command as root"
                    .to_string(),
            ));
        }
        Err(EngineError::BreakGlass(format!(
            "break-glass removal now needs a time-limited token for '{rule_id}'; issue one with `patch break-glass-issue --operator {operator} --reason ... --ttl-minutes N` and pass --token or {}",
            crate::breakglass::BREAK_GLASS_TOKEN_ENV
        )))
    }

    /// Installs a rule as a time-limited virtual patch.
    ///
    /// The rule is validated and signed like any other rule, then given an
    /// expiry. It is removed on the next bootstrap, agent cycle or explicit
    /// `expire_virtual_patches` call once the TTL has passed. TTL bounds are
    /// 1..=8760 hours so a patch cannot live forever by accident.
    pub fn install_virtual_patch(
        &self,
        rule: Rule,
        ttl_hours: u64,
    ) -> Result<VirtualPatchRecord, EngineError> {
        if !(1..=8760).contains(&ttl_hours) {
            return Err(EngineError::VirtualPatch(
                "ttl_hours must be within 1..=8760 (one year)".to_string(),
            ));
        }
        rule.validate()?;
        rule.verify_integrity()?;
        let signed = if rule.integrity.is_some() {
            rule
        } else {
            rule.with_integrity()
        };
        let now = securitai_core::time::now_millis();
        let expires_at = now + (ttl_hours as i64) * 3_600_000;
        self.storage.upsert_rule(&signed)?;
        self.storage.set_rule_expiry(&signed.id, Some(expires_at))?;
        self.reload_rules()?;
        self.storage.append_audit(
            "engine",
            "rule.virtual_patch",
            Some(&signed.id),
            "success",
            Some(&format!(
                "ttl_hours={ttl_hours}; expires_at={expires_at}; risk={}",
                signed.risk_score
            )),
        )?;
        Ok(VirtualPatchRecord {
            rule_id: signed.id,
            name: signed.name,
            expires_at,
            installed_at: now,
            enabled: signed.enabled,
        })
    }

    /// Lists installed virtual patches, soonest expiry first.
    pub fn list_virtual_patches(&self) -> Result<Vec<VirtualPatchRecord>, EngineError> {
        Ok(self.storage.list_virtual_patches()?)
    }

    /// Removes a virtual patch now. Refuses rules that have no expiry.
    pub fn remove_virtual_patch(&self, rule_id: &str) -> Result<(), EngineError> {
        let is_patch = self
            .storage
            .list_virtual_patches()?
            .iter()
            .any(|patch| patch.rule_id == rule_id);
        if !is_patch {
            return Err(EngineError::VirtualPatch(format!(
                "'{rule_id}' is not a virtual patch"
            )));
        }
        self.storage.delete_rule(rule_id)?;
        self.reload_rules()?;
        self.storage.append_audit(
            "engine",
            "rule.virtual_patch.remove",
            Some(rule_id),
            "success",
            None,
        )?;
        Ok(())
    }

    /// Removes every virtual patch whose TTL has passed.
    pub fn expire_virtual_patches(&self) -> Result<Vec<String>, EngineError> {
        let now = securitai_core::time::now_millis();
        let expired = self.storage.expired_rule_ids(now)?;
        if expired.is_empty() {
            return Ok(expired);
        }
        for rule_id in &expired {
            self.storage.delete_rule(rule_id)?;
            self.storage.append_audit(
                "engine",
                "rule.virtual_patch.expired",
                Some(rule_id),
                "success",
                Some("ttl passed; rule removed"),
            )?;
        }
        self.reload_rules()?;
        Ok(expired)
    }

    pub fn save_policy(&self, policy: Policy) -> Result<(), EngineError> {
        policy.validate()?;
        if policy.advanced.is_some() && !self.entitlement.allows_advanced_policy() {
            return Err(EngineError::EntitlementDenied(
                "advanced policy editing requires the Premium tier".to_string(),
            ));
        }
        self.storage.save_policy(&policy)?;
        let digest = policy_json_digest(&policy);
        *self
            .policy
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = PolicyState {
            policy: policy.clone(),
            digest,
        };
        self.storage.append_audit(
            "engine",
            "policy.update",
            Some(&policy.id),
            "success",
            Some(&format!("version {}", policy.version)),
        )?;
        Ok(())
    }

    /// Saves a policy only after two distinct local accounts approve it.
    pub fn save_policy_with_approval(
        &self,
        policy: Policy,
        first: &str,
        second: &str,
    ) -> Result<(), EngineError> {
        self.save_policy_with_approval_and_passphrase(policy, first, second, None)
    }

    /// Saves a policy after two local accounts and the configured approval
    /// passphrase (when present) approve it.
    pub fn save_policy_with_approval_and_passphrase(
        &self,
        policy: Policy,
        first: &str,
        second: &str,
        passphrase: Option<&str>,
    ) -> Result<(), EngineError> {
        let first = first.trim();
        let second = second.trim();
        let (first_uid, second_uid, factor) = self
            .verify_approval_pair(first, second, passphrase)
            .map_err(EngineError::PolicyApproval)?;
        let policy_id = policy.id.clone();
        self.save_policy(policy)?;
        self.storage.append_audit(
            "engine",
            "policy.update.approval",
            Some(&policy_id),
            "success",
            Some(&format!(
                "approved_by={first}; second_approver={second}; first_uid={first_uid}; second_uid={second_uid}; passphrase_factor={factor}"
            )),
        )?;
        Ok(())
    }

    /// Extends a virtual patch TTL through the same approval path.
    pub fn renew_virtual_patch_with_approval_and_passphrase(
        &self,
        rule_id: &str,
        ttl_hours: u64,
        first: &str,
        second: &str,
        passphrase: Option<&str>,
    ) -> Result<VirtualPatchRecord, EngineError> {
        let first = first.trim();
        let second = second.trim();
        let (first_uid, second_uid, factor) = self
            .verify_approval_pair(first, second, passphrase)
            .map_err(EngineError::VirtualPatch)?;
        if !(1..=8760).contains(&ttl_hours) {
            return Err(EngineError::VirtualPatch(
                "ttl_hours must be within 1..=8760 (one year)".to_string(),
            ));
        }
        if !self
            .storage
            .list_virtual_patches()?
            .iter()
            .any(|patch| patch.rule_id == rule_id)
        {
            return Err(EngineError::VirtualPatch(format!(
                "'{rule_id}' is not a virtual patch"
            )));
        }
        let expires_at = securitai_core::time::now_millis() + (ttl_hours as i64) * 3_600_000;
        self.storage.set_rule_expiry(rule_id, Some(expires_at))?;
        self.storage.append_audit(
            "engine",
            "rule.virtual_patch.renew",
            Some(rule_id),
            "success",
            Some(&format!(
                "ttl_hours={ttl_hours}; expires_at={expires_at}; approved_by={first}; second_approver={second}; first_uid={first_uid}; second_uid={second_uid}; passphrase_factor={factor}"
            )),
        )?;
        self.storage
            .list_virtual_patches()?
            .into_iter()
            .find(|patch| patch.rule_id == rule_id)
            .ok_or_else(|| {
                EngineError::VirtualPatch(format!("'{rule_id}' disappeared after renewal"))
            })
    }

    // ----------------------------------------------------------------- status

    pub fn status(&self) -> Result<StatusSnapshot, EngineError> {
        let stats = self.storage.stats()?;
        let rules = self.rules_snapshot();
        let policy = self.policy_snapshot();
        let counters = self.counters_snapshot();
        let metrics = self.events.metrics();
        let device = self.storage.device_info()?;
        let analyzer_ids: Vec<String> = self
            .risk
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .analyzer_ids()
            .into_iter()
            .map(str::to_string)
            .collect();

        Ok(StatusSnapshot {
            version: VERSION.to_string(),
            started_at: self.started_at,
            uptime_ms: securitai_core::time::now_millis() - self.started_at,
            database_path: self.config.database_path.display().to_string(),
            schema_version: self.storage.schema_version()?,
            enforcement: self.config.enforcement.as_str().to_string(),
            enforcement_note:
                "observe only: decisions are recorded, no OS action is blocked in this phase"
                    .to_string(),
            unavailable_capabilities: self.capabilities(),
            rules_total: rules.len(),
            rules_enabled: rules.enabled_count(),
            policy_id: policy.id,
            policy_version: policy.version,
            tier: self.entitlement.tier().to_string(),
            analysis_sources: analyzer_ids,
            ai: self.ai_summary(),
            nexus: self.nexus.as_ref().map(NexusState::summary),
            storage: stats,
            metrics,
            dead_letters: self.events.dead_letters().len(),
            evaluated: counters.evaluated,
            blocked: counters.blocked,
            held: counters.held,
            allowed: counters.allowed,
            session_analysis_failures: counters.failed_analysis,
            device,
        })
    }

    /// Recent behaviour circuit-breaker telemetry. Read-only.
    pub fn circuit_report(&self) -> CircuitReport {
        self.circuit
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .report()
    }

    /// Hybrid zero-day disagreement/drift telemetry. Read-only.
    pub fn drift_report(&self) -> DriftReport {
        self.drift
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .report()
    }

    /// Summary of imported hashed signals active in this process.
    pub fn signal_status_summary(&self) -> SignalStatus {
        self.signal_status()
    }

    /// Reports exploit-chain invariant coverage and the gaps this build leaves.
    ///
    /// The report is derived from the live rule set, policy, audit chain and
    /// enforcement capabilities. A stage with no working control is reported as
    /// a gap instead of being counted as defence.
    pub fn zeroday_posture(&self) -> Result<ZeroDayPosture, EngineError> {
        let rules = self.rules_snapshot();
        let policy = self.policy_snapshot();
        crate::zeroday::posture(self, &rules, &policy)
    }

    /// Replays fixed invariant probes with the current rules and policy.
    ///
    /// This is read-only: it calls `evaluate_with`, so no event, detection,
    /// incident or audit row is written. A probe fails when the configured
    /// engine no longer restricts that exploit stage.
    pub fn self_check(&self) -> Result<SelfCheckReport, EngineError> {
        let rules = self.rules_snapshot();
        let policy = self.policy_snapshot();
        crate::zeroday::self_check(self, &rules, &policy)
    }

    pub fn diagnostics(&self) -> Result<Diagnostics, EngineError> {
        Ok(Diagnostics {
            integrity: self.storage.integrity_check()?,
            audit: self.storage.verify_audit_chain()?,
            schema_version: self.storage.schema_version()?,
            queue: self.events.queue_stats(),
            dead_letters: self.events.dead_letters(),
            platform: PlatformInfo {
                os: std::env::consts::OS.to_string(),
                arch: std::env::consts::ARCH.to_string(),
                engine_version: VERSION.to_string(),
            },
            redaction_keys: self.config.redaction.sensitive_keys.clone(),
            unavailable_capabilities: self.capabilities(),
            notes: {
                let mut notes = vec![
                    "Enforcement is observe-only: decisions are recorded, and only an explicit `securitai quarantine add` touches a file.".to_string(),
                    "macOS execution blocking needs com.apple.developer.endpoint-security.client (Apple approval) plus a notarised system extension; that hook is absent.".to_string(),
                    "The DNS proxy and HTTP proxy protect only traffic routed through them; system-wide filtering needs a Network Extension.".to_string(),
                    format!("AI analysis: {}.", self.ai_summary()),
                    self.nexus
                        .as_ref()
                        .map(|nexus| format!("NEXUS analysis: {}.", nexus.summary()))
                        .unwrap_or_else(|| "NEXUS analysis: not loaded.".to_string()),
                    format!("Licence: {}.", self.license_state.summary()),
                    format!("Behaviour context retains {} events.", self.context_events()),
                ];
                if securitai_licensing::uses_development_key() {
                    notes.push("Licence and update builds trust the development signing keys; set SECURITAI_LICENSE_PUBKEY and SECURITAI_UPDATE_PUBKEY for a release.".to_string());
                }
                notes
            },
        })
    }

    /// Measures evaluation latency for the local diagnostic report.
    pub fn measure_evaluation(&self, event: &SecurityEvent, iterations: usize) -> (u64, f64) {
        let started = Instant::now();
        for _ in 0..iterations.max(1) {
            let _ = self.evaluate(event);
        }
        let elapsed = started.elapsed();
        let per_event_ms = elapsed.as_secs_f64() * 1_000.0 / iterations.max(1) as f64;
        (iterations.max(1) as u64, per_event_ms)
    }
}

/// Moves the decision boundary down for AI-only HTTP. The AI risk itself is
/// untouched; only the band in which a calibrated model score becomes a block
/// changes, because NEXUS's context-capped models intentionally cap below the
/// default 80-point gateway threshold.
fn apply_ai_only_thresholds(policy: &mut Policy) {
    policy.thresholds.hold_max = policy.thresholds.hold_max.min(AI_ONLY_HOLD_MAX);
    policy.thresholds.log_max = policy.thresholds.log_max.min(policy.thresholds.hold_max);
    policy.thresholds.allow_max = policy.thresholds.allow_max.min(policy.thresholds.log_max);
    if let Some(advanced) = policy.advanced.as_mut() {
        if let Some(thresholds) = advanced.thresholds.as_mut() {
            thresholds.hold_max = thresholds.hold_max.min(AI_ONLY_HOLD_MAX);
            thresholds.log_max = thresholds.log_max.min(thresholds.hold_max);
            thresholds.allow_max = thresholds.allow_max.min(thresholds.log_max);
        }
    }
}

/// Highest priority first, then strongest evidence, then stable by id.
fn sort_matches(matches: &mut [RuleMatch]) {
    matches.sort_by(|left, right| {
        right
            .priority
            .cmp(&left.priority)
            .then_with(|| right.risk_score.cmp(&left.risk_score))
            .then_with(|| left.rule_id.cmp(&right.rule_id))
    });
}

/// Severity implied by a numeric risk score, used for incident grouping.
/// Permission bits recorded before a file is contained.
fn unix_mode(metadata: &std::fs::Metadata) -> Option<i64> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        Some((metadata.permissions().mode() & 0o7777) as i64)
    }
    #[cfg(not(unix))]
    {
        let _ = metadata;
        None
    }
}

fn severity_for(risk: f32) -> Severity {
    if risk >= 85.0 {
        Severity::Critical
    } else if risk >= 70.0 {
        Severity::High
    } else if risk >= 45.0 {
        Severity::Medium
    } else if risk >= 20.0 {
        Severity::Low
    } else {
        Severity::Info
    }
}

fn local_hostname() -> String {
    std::env::var("HOSTNAME")
        .or_else(|_| std::env::var("HOST"))
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| "local".to_string())
}

/// Features that exist in the specification but are deliberately not
/// implemented in this phase. Reported by `status`/`diagnostics` so no caller
/// can mistake the engine for a finished product.
pub fn unavailable_capabilities() -> Vec<String> {
    vec![
        "OS-level execution blocking: needs com.apple.developer.endpoint-security.client (Apple approval), a notarised system extension and root; decisions are recorded, never enforced".to_string(),
        "Automatic quarantine on a decision: same enforcement hook is missing; only explicit `securitai quarantine add` is available".to_string(),
        "System-wide network filtering: needs a Network Extension content filter; the DNS proxy and HTTP proxy only protect traffic sent through them".to_string(),
        "Local AI inference: the configured or conventional model bundles load automatically on every tier; pass --no-ai to run without them".to_string(),
        "Desktop GUI (SwiftUI/Tauri): not built; the loopback web dashboard is the shipped UI".to_string(),
        "Automatic update download: verification, apply and rollback are implemented, fetching is left to the operator".to_string(),
        "TLS interception in the web proxy: it terminates plain HTTP only".to_string(),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use securitai_core::Priority;
    use securitai_rules::{Condition, ConditionOp, MatchMode, RuleAction, RuleMetadata};

    fn workspace() -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("securitai-engine-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn http_event(query: &str) -> SecurityEvent {
        SecurityEvent::new(EventSource::Web, EventType::HttpRequest)
            .with_feature("method", "GET")
            .with_feature("url", "https://example.test/search")
            .with_feature("query", query)
    }

    fn tcp_event(payload: &str) -> SecurityEvent {
        SecurityEvent::new(EventSource::Network, EventType::NetworkConnection)
            .with_feature("remote_address", "127.0.0.1")
            .with_feature("protocol", "tcp")
            .with_feature("direction", "request")
            .with_feature("semantic", format!("\n{payload}"))
    }

    #[test]
    fn bootstrap_seeds_rules_and_policy() {
        let dir = workspace();
        let engine = SecurityEngine::bootstrap(EngineConfig::with_data_dir(&dir)).unwrap();
        let status = engine.status().unwrap();
        assert!(status.rules_total >= 10);
        assert_eq!(status.rules_enabled, status.rules_total);
        assert_eq!(status.policy_id, DEFAULT_POLICY_ID);
        assert_eq!(status.tier, "free");
        assert_eq!(status.enforcement, "observe");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn bootstrap_is_idempotent_and_does_not_duplicate_rules() {
        let dir = workspace();
        let first = SecurityEngine::bootstrap(EngineConfig::with_data_dir(&dir)).unwrap();
        let total = first.status().unwrap().rules_total;
        drop(first);
        let second = SecurityEngine::bootstrap(EngineConfig::with_data_dir(&dir)).unwrap();
        assert_eq!(second.status().unwrap().rules_total, total);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn enforcement_mode_is_refused() {
        let dir = workspace();
        let mut config = EngineConfig::with_data_dir(&dir);
        config.enforcement = EnforcementMode::Enforce;
        match SecurityEngine::bootstrap(config) {
            Err(EngineError::EnforcementUnavailable(mode)) => assert_eq!(mode, "enforce"),
            other => panic!("expected refusal, got {other:?}"),
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn malicious_request_is_blocked_and_persisted() {
        let dir = workspace();
        let engine = SecurityEngine::bootstrap(EngineConfig::with_data_dir(&dir)).unwrap();
        let result = engine
            .evaluate(&http_event("id=1' union select password from users"))
            .unwrap();
        assert_eq!(result.decision(), PolicyDecision::Block);
        assert!(result.assessment.risk_score >= 70.0);
        assert!(result
            .outcome
            .matched_rule_ids
            .contains(&"sec.http.sqli".to_string()));
        assert_eq!(engine.storage().stats().unwrap().detections, 1);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn adaptive_hold_escalates_repeated_holds_for_one_client() {
        let dir = workspace();
        let mut config = EngineConfig::with_data_dir(&dir);
        config.adaptive_hold = true;
        let engine = SecurityEngine::bootstrap(config).unwrap();
        engine
            .install_rule(Rule {
                id: "test.adaptive-hold".to_string(),
                name: "Adaptive hold beta test fixture".to_string(),
                version: 1,
                description: None,
                enabled: true,
                priority: 10,
                event_types: vec![EventType::HttpRequest],
                match_mode: MatchMode::Any,
                conditions: vec![Condition {
                    field: "features.analysis".to_string(),
                    op: ConditionOp::Contains,
                    value: serde_json::json!("adaptive-beta-marker"),
                    case_sensitive: None,
                    description: None,
                }],
                risk_score: 50,
                severity: Severity::Medium,
                action: RuleAction::Review,
                metadata: RuleMetadata::default(),
                integrity: None,
                sequence: None,
            })
            .unwrap();

        let request = || {
            http_event("q=adaptive-beta-marker")
                .with_feature("remote_address", "198.51.100.7")
                .with_feature("direction", "request")
        };
        for index in 1..=3 {
            let result = engine.evaluate(&request()).unwrap();
            assert_eq!(
                result.decision(),
                PolicyDecision::Hold,
                "request {index} should still hold before the beta threshold"
            );
        }
        let escalated = engine.evaluate(&request()).unwrap();
        assert_eq!(escalated.decision(), PolicyDecision::Block);
        assert!(escalated
            .outcome
            .reason
            .contains("adaptive hold escalation"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn newer_builtin_rule_reaches_an_existing_database() {
        let dir = workspace();
        let engine = SecurityEngine::bootstrap(EngineConfig::with_data_dir(&dir)).unwrap();
        let mut previous = securitai_rules::default_rules()
            .unwrap()
            .into_iter()
            .find(|rule| rule.id == "sec.http.sqli")
            .unwrap();
        previous.version = 1;
        previous.metadata.source = "builtin:seruritai".to_string();
        previous.integrity = None;
        engine.storage().upsert_rule(&previous).unwrap();
        drop(engine);

        let engine = SecurityEngine::bootstrap(EngineConfig::with_data_dir(&dir)).unwrap();
        let stored = engine
            .storage()
            .list_rules()
            .unwrap()
            .into_iter()
            .find(|rule| rule.id == "sec.http.sqli")
            .unwrap();
        assert_eq!(stored.version, 3);

        let result = engine
            .evaluate(&http_event("q=1; DROP TABLE users --"))
            .unwrap();
        assert_eq!(result.decision(), PolicyDecision::Block);
        assert!(result
            .outcome
            .matched_rule_ids
            .contains(&"sec.http.sqli".to_string()));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn common_sqli_variants_are_blocked_and_benign_query_is_allowed() {
        let dir = workspace();
        let engine = SecurityEngine::bootstrap(EngineConfig::with_data_dir(&dir)).unwrap();
        for payload in [
            "q=1' OR 1=1 --",
            "q=1; DROP TABLE users --",
            "q=1 UNION SELECT username, password FROM users",
            "q=1' OR '1'='1",
            "q=1' AND 'a'='a",
            "q=1' OR 'x'='x",
            "q=1' AND 2=2 --",
            "q=1' OR 0x31=0x31 --",
            "q=1; TRUNCATE TABLE users --",
            "q=1; UPDATE users SET role='admin' --",
            "q=1' UNION/**/SELECT password FROM users --",
            "q=1' UnIoN\tSeLeCt password FROM users --",
            "q=1' AND BENCHMARK(5000000,MD5(1)) --",
            "q=1' WAITFOR DELAY '00:00:05' --",
            "q=1' OR TRUE --",
            "q=1' OR 1 LIKE 1 --",
            "q=1' AND (SELECT 1 FROM users)=1 --",
            "q=1\" OR \"1\"=\"1 --",
        ] {
            let result = engine.evaluate(&http_event(payload)).unwrap();
            assert_eq!(
                result.decision(),
                PolicyDecision::Block,
                "SQLi payload was not blocked: {payload}"
            );
            assert!(
                result
                    .outcome
                    .matched_rule_ids
                    .contains(&"sec.http.sqli".to_string()),
                "SQLi rule did not match: {payload}"
            );
        }

        for query in [
            "q=union meeting notes",
            "q=2026 서울 김장 축제",
            "q=O’Reilly’s “cookbook”",
            "q=apple OR pear",
            "q=SELECT committee notes",
            "q=DROP by the studio",
            "q=quiet storm & vinyl",
        ] {
            let benign = engine.evaluate(&http_event(query)).unwrap();
            assert_eq!(
                benign.decision(),
                PolicyDecision::Allow,
                "benign query was not allowed: {query}"
            );
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn percent_encoded_sqli_is_blocked_like_the_literal_form() {
        let dir = workspace();
        let engine = SecurityEngine::bootstrap(EngineConfig::with_data_dir(&dir)).unwrap();
        let literal = engine.evaluate(&http_event("q=1' or '1'='1")).unwrap();
        let encoded = engine
            .evaluate(&http_event("q=1%27+OR+%271%27%3D%271"))
            .unwrap();
        assert_eq!(literal.decision(), PolicyDecision::Block);
        assert_eq!(encoded.decision(), PolicyDecision::Block);
        assert!(encoded
            .outcome
            .matched_rule_ids
            .contains(&"sec.http.sqli".to_string()));
        assert_eq!(
            literal.assessment.risk_score, encoded.assessment.risk_score,
            "decoding must not change the risk of the same payload"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn percent_encoded_path_is_inspected_by_path_rules() {
        let dir = workspace();
        let engine = SecurityEngine::bootstrap(EngineConfig::with_data_dir(&dir)).unwrap();
        let event = http_event("q=hello").with_feature("path", "/%77p-admin/%2e%2e/admin");
        let result = engine.evaluate(&event).unwrap();
        assert!(result
            .outcome
            .matched_rule_ids
            .contains(&"sec.http.sensitive-path".to_string()));
        assert_ne!(
            result.decision(),
            PolicyDecision::Allow,
            "an encoded sensitive path must not be allowed silently"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn benign_request_is_allowed() {
        let dir = workspace();
        let engine = SecurityEngine::bootstrap(EngineConfig::with_data_dir(&dir)).unwrap();
        let result = engine.evaluate(&http_event("q=hello")).unwrap();
        assert_eq!(result.decision(), PolicyDecision::Allow);
        // Free runs the embedded semantic model alongside the rules; external
        // Premium bundles are not auto-discovered.
        assert_eq!(
            result.assessment.analysis_source,
            "rules+ai-http-semantic+ai-tcp-semantic+ai-smb-structural+ai-zeroday"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn tcp_semantic_model_contributes_to_network_connections() {
        let dir = workspace();
        let engine = SecurityEngine::bootstrap(EngineConfig::with_data_dir(&dir)).unwrap();
        // This payload is not in any built-in TCP rule condition.  The decision
        // therefore proves that the TCP model is wired in, rather than merely
        // observing a payload the deterministic rules already block.
        let result = engine.evaluate(&tcp_event("x=1; base64 -d")).unwrap();
        assert!(result
            .assessment
            .analysis_source
            .contains("ai-tcp-semantic"));
        assert!(
            result.outcome.matched_rule_ids.is_empty(),
            "the test payload unexpectedly matched a rule: {:?}",
            result.outcome.matched_rule_ids
        );
        assert_eq!(result.decision(), PolicyDecision::Block);
        let contribution = result
            .assessment
            .contributions
            .iter()
            .find(|entry| entry.analyzer == "ai-tcp-semantic")
            .expect("the TCP semantic analyzer must run for a TCP event");
        assert!(
            contribution.risk_score >= 80.0,
            "unexpected TCP semantic risk: {}",
            contribution.risk_score
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn sensitive_features_are_redacted_in_storage() {
        let dir = workspace();
        let engine = SecurityEngine::bootstrap(EngineConfig::with_data_dir(&dir)).unwrap();
        let event = http_event("q=hello").with_feature("authorization", "Bearer secret-token");
        engine.evaluate(&event).unwrap();

        let stored = engine.storage().list_events(10).unwrap();
        assert_eq!(stored.len(), 1);
        assert_eq!(
            stored[0].event.feature_str("authorization"),
            Some(securitai_core::redaction::REDACTED)
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn disabling_a_rule_changes_the_decision() {
        let dir = workspace();
        let engine = SecurityEngine::bootstrap(EngineConfig::with_data_dir(&dir)).unwrap();
        engine.set_rule_enabled("sec.http.sqli", false).unwrap();
        let result = engine
            .evaluate(&http_event("id=1' union select password from users"))
            .unwrap();
        assert_ne!(result.decision(), PolicyDecision::Block);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn scan_file_hashes_and_records() {
        let dir = workspace();
        let engine = SecurityEngine::bootstrap(EngineConfig::with_data_dir(&dir)).unwrap();
        let file = dir.join("notes.txt");
        std::fs::write(&file, b"nothing malicious here").unwrap();
        let result = engine.scan_file(&file).unwrap();
        assert_eq!(result.event.event_type, EventType::FileModified);
        assert_eq!(
            result.event.feature_str("sha256").unwrap().len(),
            64,
            "sha256 must be stored"
        );
        assert!(result.decision() <= PolicyDecision::AllowAndLog);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn scanning_a_directory_is_rejected() {
        let dir = workspace();
        let engine = SecurityEngine::bootstrap(EngineConfig::with_data_dir(&dir)).unwrap();
        assert!(matches!(
            engine.scan_file(&dir),
            Err(EngineError::NotAFile(_))
        ));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn queued_events_are_processed_and_persisted() {
        let dir = workspace();
        let engine = SecurityEngine::bootstrap(EngineConfig::with_data_dir(&dir)).unwrap();
        let events = vec![
            http_event("q=one"),
            http_event("q=two"),
            http_event("q=three"),
        ];
        let summary = engine.ingest_batch(events).await;
        assert_eq!(summary.accepted, 3);
        assert_eq!(summary.processed, 3);
        assert_eq!(engine.storage().stats().unwrap().detections, 3);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn invalid_events_are_rejected_before_the_queue() {
        let dir = workspace();
        let engine = SecurityEngine::bootstrap(EngineConfig::with_data_dir(&dir)).unwrap();
        let invalid = SecurityEvent::new(EventSource::Web, EventType::HttpRequest);
        let summary = engine.ingest_batch(vec![invalid]).await;
        assert_eq!(summary.rejected, 1);
        assert_eq!(summary.accepted, 0);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn advanced_policy_requires_premium() {
        let dir = workspace();
        let engine = SecurityEngine::bootstrap(EngineConfig::with_data_dir(&dir)).unwrap();
        let mut policy = Policy::free_default();
        policy.advanced = Some(securitai_policy::AdvancedPolicy {
            thresholds: None,
            overrides: vec![],
        });
        assert!(matches!(
            engine.save_policy(policy),
            Err(EngineError::EntitlementDenied(_))
        ));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn priority_is_carried_through_the_queue() {
        let dir = workspace();
        let engine = SecurityEngine::bootstrap(EngineConfig::with_data_dir(&dir)).unwrap();
        let event = http_event("q=x").with_priority(Priority::Critical);
        let value = serde_json::to_value(&event).unwrap();
        assert_eq!(value["priority"], serde_json::json!("critical"));
        assert_eq!(
            engine.evaluate(&event).unwrap().event.priority,
            Priority::Critical
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    struct PremiumEntitlement;

    impl securitai_policy::Entitlement for PremiumEntitlement {
        fn tier(&self) -> &'static str {
            "premium"
        }

        fn has_premium(&self) -> bool {
            true
        }
    }

    #[test]
    fn credential_submissions_are_not_blocked_by_the_semantic_model() {
        let dir = workspace();
        // A broken external bundle keeps the embedded semantic model active,
        // which is the AI path that used to block ordinary JSON logins.
        let bundle = dir.join("empty-bundle");
        std::fs::create_dir_all(&bundle).unwrap();
        let mut config = EngineConfig::with_data_dir(&dir);
        config.models_dir = Some(bundle);
        let engine =
            SecurityEngine::bootstrap_with_entitlement(config, Arc::new(PremiumEntitlement))
                .unwrap();
        assert!(engine.ai_active());

        // The middleware abstains for credential and JSON bodies, so the model
        // cannot block them; the rules keep inspecting the full body.
        let event = SecurityEvent::new(EventSource::Web, EventType::ApiRequest)
            .with_feature("method", "POST")
            .with_feature("url", "https://example.test/api/auth/login")
            .with_feature("path", "/api/auth/login")
            .with_feature("semantic", "")
            .with_feature("body", r#"{"username":"admin","password":"admin123"}"#);
        let result = engine.evaluate(&event).unwrap();
        assert_eq!(result.decision(), PolicyDecision::Allow);
        assert!(!result
            .outcome
            .matched_rule_ids
            .contains(&"sec.http.sqli".to_string()));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn wordpress_login_page_is_not_a_sensitive_path() {
        let dir = workspace();
        let engine = SecurityEngine::bootstrap(EngineConfig::with_data_dir(&dir)).unwrap();
        let event = http_event("q=hello")
            .with_feature("url", "https://example.test/wp-login.php")
            .with_feature("path", "/wp-login.php");
        let result = engine.evaluate(&event).unwrap();
        assert_eq!(result.decision(), PolicyDecision::Allow);
        assert!(!result
            .outcome
            .matched_rule_ids
            .contains(&"sec.http.sensitive-path".to_string()));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn ai_state_reports_disabled_locked_and_failed_bundles() {
        let dir = workspace();

        let mut config = EngineConfig::with_data_dir(&dir);
        config.models_dir = None;
        let engine = SecurityEngine::bootstrap(config).unwrap();
        assert!(matches!(engine.ai_state(), AiState::Disabled { .. }));
        // The embedded semantic model is independent of the external bundle
        // and runs on the Free tier.
        assert_eq!(
            engine.status().unwrap().analysis_sources,
            vec![
                "rules".to_string(),
                "ai-http-semantic".to_string(),
                "ai-tcp-semantic".to_string(),
                "ai-smb-structural".to_string(),
                "ai-zeroday".to_string(),
            ]
        );
        drop(engine);

        // A Free licence does not load the external static bundle.
        let mut config = EngineConfig::with_data_dir(&dir);
        config.models_dir = Some(dir.join("bundle"));
        let engine = SecurityEngine::bootstrap(config).unwrap();
        assert!(matches!(engine.ai_state(), AiState::Locked { .. }));
        assert_eq!(
            engine.status().unwrap().analysis_sources,
            vec![
                "rules".to_string(),
                "ai-http-semantic".to_string(),
                "ai-tcp-semantic".to_string(),
                "ai-smb-structural".to_string(),
                "ai-zeroday".to_string(),
            ]
        );
        drop(engine);

        // Premium plus a broken bundle reports the failure instead of guessing.
        let bundle = dir.join("empty-bundle");
        std::fs::create_dir_all(&bundle).unwrap();
        let mut config = EngineConfig::with_data_dir(&dir);
        config.models_dir = Some(bundle);
        let engine =
            SecurityEngine::bootstrap_with_entitlement(config, Arc::new(PremiumEntitlement))
                .unwrap();
        assert!(matches!(engine.ai_state(), AiState::Failed { .. }));
        let status = engine.status().unwrap();
        // The embedded semantic model is independent of the external bundle;
        // a broken exported bundle must not disable the AI-centred HTTP path.
        assert_eq!(
            status.analysis_sources,
            vec![
                "rules".to_string(),
                "ai-http-semantic".to_string(),
                "ai-tcp-semantic".to_string(),
                "ai-smb-structural".to_string(),
                "ai-zeroday".to_string(),
            ]
        );
        assert!(!status
            .unavailable_capabilities
            .iter()
            .any(|item| item.contains("AI")));
        drop(engine);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn no_ai_opt_out_skips_configured_bundles() {
        let dir = workspace();
        let missing = dir.join("not-a-bundle");
        let mut config = EngineConfig::with_data_dir(&dir);
        config.models_dir = Some(missing.clone());
        config.nexus_bundle = Some(missing);
        config.no_ai = true;

        let engine =
            SecurityEngine::bootstrap_with_entitlement(config, Arc::new(PremiumEntitlement))
                .unwrap();
        assert!(matches!(
            engine.ai_state(),
            AiState::Disabled { reason } if reason.contains("--no-ai")
        ));
        assert!(engine.nexus_state().is_none());
        assert_eq!(
            engine.status().unwrap().analysis_sources,
            vec!["rules".to_string()]
        );

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn diagnostics_report_integrity_and_audit_chain() {
        let dir = workspace();
        let engine = SecurityEngine::bootstrap(EngineConfig::with_data_dir(&dir)).unwrap();
        let diagnostics = engine.diagnostics().unwrap();
        assert_eq!(diagnostics.integrity, "ok");
        assert!(diagnostics.audit.valid);
        assert!(diagnostics.audit.entries >= 1);
        assert!(!diagnostics.unavailable_capabilities.is_empty());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

#[cfg(test)]
mod containment_tests {
    use super::*;

    fn workspace() -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("securitai-containment-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// Two real accounts on this host, because release now resolves names.
    #[cfg(unix)]
    fn approvers() -> (String, String) {
        use securitai_enforcement::identity::uid_of;
        let candidate = std::env::var("USER")
            .or_else(|_| std::env::var("LOGNAME"))
            .unwrap_or_else(|_| "root".to_string());
        let first = if uid_of(&candidate).is_some() {
            candidate
        } else {
            "root".to_string()
        };
        let first_uid = uid_of(&first);
        for name in ["nobody", "daemon", "bin", "root"] {
            if let Some(uid) = uid_of(name) {
                if Some(uid) != first_uid {
                    return (first, name.to_string());
                }
            }
        }
        panic!("no second local account is available for the test");
    }

    #[cfg(not(unix))]
    fn approvers() -> (String, String) {
        ("tester".to_string(), "reviewer".to_string())
    }

    fn sample_record(id: &str, expires_at: Option<i64>) -> ContainmentRecord {
        let now = securitai_core::time::now_millis();
        ContainmentRecord {
            containment_id: id.to_string(),
            detection_id: None,
            event_id: None,
            original_path: format!("/tmp/{id}.bin"),
            stored_path: None,
            sha256: "0".repeat(64),
            size_bytes: 1,
            original_mode: None,
            source: "test".to_string(),
            decision: PolicyDecision::Block,
            reason: Some("test".to_string()),
            dry_run: true,
            original_removed: false,
            created_at: now,
            expires_at,
            released_at: None,
            released_by: None,
            second_approver: None,
            release_reason: None,
        }
    }

    #[test]
    fn auto_containment_copies_records_and_releases() {
        let dir = workspace();
        let engine = SecurityEngine::bootstrap(EngineConfig::with_data_dir(&dir)).unwrap();
        let downloads = dir.join("downloads");
        std::fs::create_dir_all(&downloads).unwrap();
        let path = downloads.join("sample.bin");
        std::fs::write(&path, b"payload").unwrap();
        // Mark the hash as contained on another host, which forces a block.
        let sha = securitai_core::hash::sha256_file(&path).unwrap();
        engine
            .storage()
            .upsert_blocked_hash(&sha, "fleet:other-host", 1)
            .unwrap();

        let result = engine.scan_file(&path).unwrap();
        assert_eq!(result.decision(), PolicyDecision::Block);

        let policy = ContainmentPolicy {
            enabled: true,
            preserve_original: false,
            paths: vec![downloads.canonicalize().unwrap()],
            ..ContainmentPolicy::default()
        };
        let record = engine
            .auto_contain(&result, &policy)
            .unwrap()
            .expect("a blocked file is contained");
        assert!(!record.dry_run);
        assert!(record.original_removed);
        assert!(!path.exists(), "the original is moved");
        assert!(securitai_enforcement::tombstone::tombstone_path(&path).exists());
        assert!(engine
            .storage()
            .containment_action(&record.containment_id)
            .unwrap()
            .is_some());
        assert_eq!(engine.storage().containment_summary().unwrap().total, 1);

        let (by, second) = approvers();
        let released = engine
            .release_containment(&record.containment_id, &by, &second, "false positive")
            .unwrap();
        assert!(released.released_at.is_some());
        assert!(path.exists(), "release restores the original");
        assert!(!securitai_enforcement::tombstone::tombstone_path(&path).exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o7777;
            assert_eq!(mode, 0o644, "the original mode is restored");
        }

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn dry_run_records_without_touching_the_file() {
        let dir = workspace();
        let engine = SecurityEngine::bootstrap(EngineConfig::with_data_dir(&dir)).unwrap();
        let path = dir.join("download.bin");
        std::fs::write(&path, b"payload").unwrap();
        let sha = securitai_core::hash::sha256_file(&path).unwrap();
        engine
            .storage()
            .upsert_blocked_hash(&sha, "fleet:other-host", 1)
            .unwrap();
        let result = engine
            .evaluate(
                &SecurityEvent::new(EventSource::Endpoint, EventType::FileCreated)
                    .with_feature("path", path.display().to_string())
                    .with_feature("sha256", sha),
            )
            .unwrap();
        let policy = ContainmentPolicy {
            enabled: true,
            dry_run: true,
            ..ContainmentPolicy::default()
        };
        let record = engine
            .auto_contain(&result, &policy)
            .unwrap()
            .expect("a block decision is recorded");
        assert!(record.dry_run);
        assert!(path.exists());
        assert_eq!(engine.storage().containment_summary().unwrap().dry_run, 1);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn fleet_hash_blocks_a_scan() {
        let dir = workspace();
        let engine = SecurityEngine::bootstrap(EngineConfig::with_data_dir(&dir)).unwrap();
        let path = dir.join("unknown.bin");
        std::fs::write(&path, b"harmless bytes").unwrap();
        let sha = securitai_core::hash::sha256_file(&path).unwrap();
        engine
            .storage()
            .upsert_blocked_hash(&sha, "fleet:other-host", 1)
            .unwrap();
        let result = engine.scan_file(&path).unwrap();
        assert_eq!(result.decision(), PolicyDecision::Block);
        assert!(result.outcome.reason.contains("fleet blocklist"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn repeat_watch_contains_an_allowed_file() {
        let dir = workspace();
        let engine = SecurityEngine::bootstrap(EngineConfig::with_data_dir(&dir)).unwrap();
        let path = dir.join("tool.sh");
        std::fs::write(&path, b"#!/bin/sh\necho hi\n").unwrap();
        let policy = ContainmentPolicy {
            enabled: true,
            preserve_original: false,
            ..ContainmentPolicy::default()
        };
        let record = engine
            .force_contain(
                &path,
                &policy,
                "repeated execution: 3 times in 600s",
                "repeat",
            )
            .unwrap()
            .expect("the repeat watch contains the file");
        assert_eq!(record.source, "repeat");
        assert_eq!(record.decision, PolicyDecision::Block);
        assert!(!path.exists(), "the original is removed after the copy");
        assert!(std::path::Path::new(record.stored_path.as_ref().unwrap()).exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn release_rejects_names_that_are_not_local_accounts() {
        let dir = workspace();
        let engine = SecurityEngine::bootstrap(EngineConfig::with_data_dir(&dir)).unwrap();
        let record = sample_record("release-identity", None);
        engine.storage().insert_containment(&record).unwrap();
        let (by, second) = approvers();

        let error = engine
            .release_containment(
                &record.containment_id,
                "securitai-no-such-account",
                &second,
                "review",
            )
            .unwrap_err();
        assert!(error.to_string().contains("not a local account"));

        engine
            .release_containment(&record.containment_id, &by, &second, "review")
            .unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn expired_actions_are_released_without_a_manual_command() {
        let dir = workspace();
        let engine = SecurityEngine::bootstrap(EngineConfig::with_data_dir(&dir)).unwrap();
        let now = securitai_core::time::now_millis();
        let record = sample_record("ttl-expired", Some(now - 60_000));
        engine.storage().insert_containment(&record).unwrap();

        let expiry = engine.expire_due_containments(10).unwrap();
        assert_eq!(expiry.released, vec![record.containment_id.clone()]);
        assert!(expiry.failures.is_empty());
        let stored = engine
            .storage()
            .containment_action(&record.containment_id)
            .unwrap()
            .unwrap();
        assert_eq!(stored.released_by.as_deref(), Some("ttl"));
        assert!(stored.released_at.is_some());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn held_download_is_journaled() {
        let dir = workspace();
        let engine = SecurityEngine::bootstrap(EngineConfig::with_data_dir(&dir)).unwrap();
        let body = b"MZ fake installer";
        let record = engine
            .hold_download(
                "https://example.test/setup.exe",
                body,
                "fleet blocklist: hash was contained on another host",
                "proxy",
            )
            .unwrap();
        assert_eq!(record.source, "proxy");
        assert_eq!(record.sha256, securitai_core::hash::sha256_hex(body));
        assert!(!record.original_removed);
        assert!(std::path::Path::new(record.stored_path.as_ref().unwrap()).exists());
        assert_eq!(engine.storage().containment_summary().unwrap().total, 1);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

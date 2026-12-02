//! The wired engine.

use crate::status::{Diagnostics, PlatformInfo, StatusSnapshot};
use crate::EngineError;
use securitai_context::{BehaviorAnalyzer, BehaviorConfig, ContextConfig, ContextStore};
use securitai_core::{
    validate_event, EngineConfig, EnforcementMode, EventSource, EventType, SecurityEvent, Severity,
};
use securitai_licensing::LicenseState;
use securitai_event::{
    EventEngine, EventMetricsSnapshot, IngestOutcome, ProcessSummary,
};
use securitai_policy::{Entitlement, Policy, PolicyDecision, PolicyEngine, PolicyOutcome};
use securitai_ai::StaticModelAnalyzer;
use securitai_nexus::{analyzers_for, Runner};
use securitai_risk::{RiskAnalyzer, RiskAssessment, RiskEngine, RuleAnalyzer};
use securitai_rules::{Condition, ConditionOp, MatchMode, Rule, RuleAction, RuleEvaluation, RuleSet};
use securitai_storage::{DetectionRecord, Storage};
use serde::Serialize;
use std::path::Path;
use std::sync::{Arc, Mutex, RwLock};
use std::time::Instant;

/// Version reported by the CLI and recorded in the audit log.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Policy id of the always-present Free default policy.
pub const DEFAULT_POLICY_ID: &str = "free-default";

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
}

impl EvaluatedEvent {
    pub fn decision(&self) -> PolicyDecision {
        self.outcome.decision
    }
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

/// The local security engine.
pub struct SecurityEngine {
    config: EngineConfig,
    storage: Arc<Storage>,
    events: Arc<EventEngine>,
    rules: RwLock<Arc<RuleSet>>,
    risk: RwLock<RiskEngine>,
    policy: RwLock<Policy>,
    entitlement: Arc<dyn Entitlement>,
    license_state: LicenseState,
    ai: AiState,
    /// The A–F bundle, when one is configured and executable.
    nexus: Option<NexusState>,
    /// Bounded behaviour context used for incident grouping (Phase 5).
    context: Mutex<ContextStore>,
    /// Repeated-abnormality detector (Phase 5).
    behavior: Mutex<BehaviorAnalyzer>,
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
        mut config: EngineConfig,
        entitlement: Option<Arc<dyn Entitlement>>,
    ) -> Result<Self, EngineError> {
        if config.enforcement != EnforcementMode::Observe {
            return Err(EngineError::EnforcementUnavailable(
                config.enforcement.as_str().to_string(),
            ));
        }

        let storage = Arc::new(Storage::open(&config.database_path)?);

        if storage.list_rules()?.is_empty() {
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
        }
        migrate_legacy_sqli_rule(&storage)?;
        migrate_oversized_command_rule(&storage)?;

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
                    cached.as_ref().and_then(|entry| entry.payload_json.as_deref()),
                    cached.as_ref().and_then(|entry| entry.signature.as_deref()),
                    &device_id,
                    securitai_core::time::now_millis(),
                    securitai_licensing::DEFAULT_OFFLINE_GRACE_MS,
                );
                let state = licensed.state().clone();
                (Arc::new(licensed) as Arc<dyn Entitlement>, state)
            }
        };
        let nexus_bundle = config.nexus_bundle.clone().or_else(|| {
            if entitlement.allows_ai_analysis() {
                securitai_nexus::default_bundle_dir()
            } else {
                None
            }
        });
        if config.nexus_bundle.is_none() {
            config.nexus_bundle = nexus_bundle.clone();
        }
        // Local AI analysis is opt-in twice over: a bundle must be configured
        // *and* the licence must allow it. Otherwise the rule engine runs alone.
        let mut analyzers: Vec<Box<dyn RiskAnalyzer>> = vec![Box::new(RuleAnalyzer::new())];
        let ai = match config.models_dir.clone() {
            None => AiState::Disabled {
                reason: format!(
                    "no model bundle configured; set {} to a directory produced by scripts/export_models.py",
                    securitai_ai::MODELS_ENV
                ),
            },
            Some(dir) if !entitlement.allows_ai_analysis() => AiState::Locked {
                model_path: dir.display().to_string(),
                reason: "AI analysis requires a licence that allows it".to_string(),
            },
            Some(dir) => match StaticModelAnalyzer::load(&dir) {
                Ok(analyzer) => {
                    let summary = analyzer.summary();
                    analyzers.push(Box::new(analyzer.clone()));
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
        };
        // The NEXUS bundle is separate from the static HTTP classifier and has
        // its own licence gate. It is loaded in addition to that classifier.
        let mut nexus = None;
        if let Some(dir) = nexus_bundle {
            if !entitlement.allows_ai_analysis() {
                storage.append_audit(
                    "engine",
                    "engine.nexus",
                    None,
                    "skipped",
                    Some("NEXUS bundle configured but the licence forbids AI analysis"),
                )?;
            } else {
                match Runner::load(&dir) {
                    Ok(runner) => {
                        let runner = Arc::new(runner);
                        let models = runner.model_ids();
                        analyzers.extend(analyzers_for(runner.clone()));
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

        Ok(Self {
            config,
            storage,
            events,
            rules: RwLock::new(Arc::new(rules)),
            risk: RwLock::new(RiskEngine::new(analyzers)),
            policy: RwLock::new(policy),
            entitlement,
            license_state,
            ai,
            nexus,
            context: Mutex::new(ContextStore::new(ContextConfig::default())),
            behavior: Mutex::new(BehaviorAnalyzer::new(BehaviorConfig::default())),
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

    /// Capability list with the AI entry removed when inference is active.
    fn capabilities(&self) -> Vec<String> {
        let mut items = unavailable_capabilities();
        if matches!(self.ai, AiState::Active { .. }) {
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

    fn rules_snapshot(&self) -> Arc<RuleSet> {
        self.rules
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    fn policy_snapshot(&self) -> Policy {
        self.policy
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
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
        let evaluation = rules.evaluate(event);

        let assessment = self
            .risk
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .analyze(event, &evaluation);

        let policy = self.policy_snapshot();
        let max_blocking_rule_risk = evaluation
            .matches
            .iter()
            .filter(|matched| matched.action == RuleAction::Block)
            .map(|matched| matched.risk_score)
            .max();
        let outcome = PolicyEngine::new().decide_with_explicit_block_rule(
            &policy,
            self.entitlement.as_ref(),
            event,
            &assessment,
            evaluation.rule_ids(),
            max_blocking_rule_risk,
        );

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
        self.storage.record_evaluation(&redacted, &record)?;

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

    /// Validates and enqueues one event for asynchronous processing.
    pub async fn ingest(&self, event: SecurityEvent) -> IngestOutcome {
        self.events.ingest(event).await
    }

    /// Drains pending events through [`SecurityEngine::evaluate`].
    pub async fn process_pending(&self, max_events: usize) -> ProcessSummary {
        let summary = self
            .events
            .drain(
                |event| self.evaluate(event).map(|_| ()).map_err(|error| error.to_string()),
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
                |event| self.evaluate(event).map(|_| ()).map_err(|error| error.to_string()),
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
            Some(&format!("version {}; risk {}", signed.version, signed.risk_score)),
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
            if enabled { "rule.enable" } else { "rule.disable" },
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

    pub fn save_policy(&self, policy: Policy) -> Result<(), EngineError> {
        policy.validate()?;
        if policy.advanced.is_some() && !self.entitlement.allows_advanced_policy() {
            return Err(EngineError::EntitlementDenied(
                "advanced policy editing requires the Premium tier".to_string(),
            ));
        }
        self.storage.save_policy(&policy)?;
        *self
            .policy
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = policy.clone();
        self.storage.append_audit(
            "engine",
            "policy.update",
            Some(&policy.id),
            "success",
            Some(&format!("version {}", policy.version)),
        )?;
        Ok(())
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
            ai: self.ai.summary(),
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

    pub fn diagnostics(&self) -> Result<Diagnostics, EngineError> {
        let nexus = self.nexus.as_ref().map(NexusState::summary);
        let nexus_note = nexus.clone().unwrap_or_else(|| {
            if !self.entitlement.allows_ai_analysis() {
                "not loaded (requires an AI-enabled licence)".to_string()
            } else if self.config.nexus_bundle.is_some() {
                "not loaded (configured bundle failed verification; inspect the engine.nexus audit entry)"
                    .to_string()
            } else {
                format!(
                    "not loaded (no bundle found; set --nexus-bundle or {})",
                    securitai_nexus::BUNDLE_ENV
                )
            }
        });
        Ok(Diagnostics {
            integrity: self.storage.integrity_check()?,
            audit: self.storage.verify_audit_chain()?,
            schema_version: self.storage.schema_version()?,
            queue: self.events.queue_stats(),
            dead_letters: self.events.dead_letters(),
            nexus,
            platform: PlatformInfo {
                os: std::env::consts::OS.to_string(),
                arch: std::env::consts::ARCH.to_string(),
                engine_version: VERSION.to_string(),
            },
            redaction_keys: self.config.redaction.sensitive_keys.clone(),
            unavailable_capabilities: self.capabilities(),
            notes: {
                let mut notes = vec![
                    "Enforcement is observe-only: decisions are recorded, and only an explicit `seruritai quarantine add` touches a file.".to_string(),
                    "macOS execution blocking needs com.apple.developer.endpoint-security.client (Apple approval) plus a notarised system extension; that hook is absent.".to_string(),
                    "The DNS proxy and HTTP proxy protect only traffic routed through them; system-wide filtering needs a Network Extension.".to_string(),
                    format!("AI analysis: {}.", self.ai.summary()),
                    format!("NEXUS analysis: {nexus_note}."),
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

/// Severity implied by a numeric risk score, used for incident grouping.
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
        "Automatic quarantine on a decision: same enforcement hook is missing; only explicit `seruritai quarantine add` is available".to_string(),
        "System-wide network filtering: needs a Network Extension content filter; the DNS proxy and HTTP proxy only protect traffic sent through them".to_string(),
        "Local AI inference: runs only when a model bundle is configured and the licence allows it; the rule engine is fully functional without it".to_string(),
        "Desktop GUI (SwiftUI/Tauri): not built; the loopback web dashboard is the shipped UI".to_string(),
        "Automatic update download: verification, apply and rollback are implemented, fetching is left to the operator".to_string(),
        "TLS interception in the web proxy: it terminates plain HTTP only".to_string(),
    ]
}

fn migrate_legacy_sqli_rule(storage: &Storage) -> Result<(), EngineError> {
    let rules = storage.list_rules()?;
    let Some(legacy) = rules.iter().find(|rule| is_legacy_sqli_rule(rule)) else {
        return Ok(());
    };

    const BODY_RULE_ID: &str = "sec.http.sqli.body-union-select";
    if let Some(existing) = rules.iter().find(|rule| rule.id == BODY_RULE_ID) {
        if !is_sqli_body_rule(existing) {
            return Ok(());
        }
    } else {
        let mut body_rule = legacy.clone();
        body_rule.id = BODY_RULE_ID.to_string();
        body_rule.name = "SQL injection UNION SELECT from clause".to_string();
        body_rule.version = 1;
        body_rule.description = Some(
            "A UNION ALL SELECT body signature is blocking only when it also contains a FROM clause."
                .to_string(),
        );
        body_rule.match_mode = MatchMode::All;
        body_rule.conditions = vec![
            Condition::new(
                "features.body",
                ConditionOp::Contains,
                serde_json::Value::String("union all select".to_string()),
            ),
            Condition::new(
                "features.body",
                ConditionOp::Contains,
                serde_json::Value::String(" from ".to_string()),
            ),
        ];
        body_rule.integrity = None;
        storage.upsert_rule(&body_rule.with_integrity())?;
    }

    let mut base_rule = legacy.clone();
    base_rule.version = 2;
    base_rule.conditions.retain(|condition| {
        !(condition.field == "features.body"
            && condition.op == ConditionOp::Contains
            && condition.value.as_str() == Some("union all select"))
    });
    base_rule.integrity = None;
    storage.upsert_rule(&base_rule.with_integrity())?;
    Ok(())
}

fn migrate_oversized_command_rule(storage: &Storage) -> Result<(), EngineError> {
    const RULE_ID: &str = "sec.http.command-injection";

    let rules = storage.list_rules()?;
    let Some(mut rule) = rules
        .iter()
        .find(|rule| {
            rule.id == RULE_ID
                && rule.conditions.len() > securitai_rules::model::MAX_CONDITIONS
        })
        .cloned()
    else {
        return Ok(());
    };

    if rule.match_mode != MatchMode::Any {
        return Err(securitai_rules::RuleError::invalid(
            RULE_ID,
            "oversized command-injection rule cannot be split without changing its non-Any match semantics",
        )
        .into());
    }
    rule.verify_integrity()?;

    // Keep every signature while partitioning the original OR rule.
    let chunks: Vec<Vec<Condition>> = rule
        .conditions
        .chunks(securitai_rules::model::MAX_CONDITIONS)
        .map(<[Condition]>::to_vec)
        .collect();
    let version = rule.version.saturating_add(1);
    for index in 1..chunks.len() {
        let part_id = format!("{RULE_ID}.part-{}", index + 1);
        if rules.iter().any(|existing| existing.id == part_id) {
            return Err(securitai_rules::RuleError::invalid(
                RULE_ID,
                format!("cannot migrate oversized rule because '{part_id}' is already in use"),
            )
            .into());
        }
    }

    for (index, conditions) in chunks.iter().enumerate().skip(1) {
        let mut part = rule.clone();
        part.id = format!("{RULE_ID}.part-{}", index + 1);
        part.name = format!("{} (part {})", rule.name, index + 1);
        part.version = version;
        part.conditions = conditions.clone();
        part.integrity = None;
        storage.upsert_rule(&part)?;
    }

    rule.version = version;
    rule.conditions = chunks[0].clone();
    rule.integrity = None;
    storage.upsert_rule(&rule)?;
    Ok(())
}

fn is_sqli_body_rule(rule: &Rule) -> bool {
    rule.id == "sec.http.sqli.body-union-select"
        && rule.metadata.source == "builtin:seruritai"
        && rule.match_mode == MatchMode::All
        && rule.action == RuleAction::Block
        && rule.risk_score == 84
        && rule.conditions.len() == 2
        && [
            ("features.body", "union all select"),
            ("features.body", " from "),
        ]
        .iter()
        .all(|(field, value)| {
            rule.conditions.iter().any(|condition| {
                condition.field == *field
                    && condition.op == ConditionOp::Contains
                    && condition.value.as_str() == Some(*value)
            })
        })
}

fn is_legacy_sqli_rule(rule: &Rule) -> bool {
    const LEGACY_CONDITIONS: [(&str, &str); 5] = [
        ("features.query", "union select"),
        ("features.query", "' or '1'='1"),
        ("features.query", "information_schema"),
        ("features.query", "sleep("),
        ("features.body", "union all select"),
    ];
    rule.id == "sec.http.sqli"
        && rule.version == 1
        && rule.metadata.source == "builtin:seruritai"
        && rule.match_mode == MatchMode::Any
        && rule.action == RuleAction::Block
        && rule.risk_score == 84
        && rule.conditions.len() == LEGACY_CONDITIONS.len()
        && LEGACY_CONDITIONS.iter().all(|(field, value)| {
            rule.conditions.iter().any(|condition| {
                condition.field == *field
                    && condition.op == ConditionOp::Contains
                    && condition.value.as_str() == Some(*value)
            })
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use securitai_core::Priority;

    fn workspace() -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("seruritai-engine-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn http_event(query: &str) -> SecurityEvent {
        SecurityEvent::new(EventSource::Web, EventType::HttpRequest)
            .with_feature("method", "GET")
            .with_feature("url", "https://example.test/search")
            .with_feature("query", query)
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
        assert!(engine.nexus_state().is_none(), "Free must not load NEXUS");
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
    fn migrates_the_legacy_broad_login_body_signature() {
        let dir = workspace();
        let config = EngineConfig::with_data_dir(&dir);
        let mut legacy = securitai_rules::default_rules()
            .unwrap()
            .into_iter()
            .find(|rule| rule.id == "sec.http.sqli")
            .unwrap();
        legacy.version = 1;
        legacy.conditions.push(Condition::new(
            "features.body",
            ConditionOp::Contains,
            serde_json::Value::String("union all select".to_string()),
        ));
        let storage = Storage::open(&config.database_path).unwrap();
        storage.upsert_rule(&legacy.with_integrity()).unwrap();
        drop(storage);

        let engine = SecurityEngine::bootstrap(config).unwrap();
        let rules = engine.storage().list_rules().unwrap();
        let base_rule = rules
            .iter()
            .find(|rule| rule.id == "sec.http.sqli")
            .unwrap();
        let body_rule = rules
            .iter()
            .find(|rule| rule.id == "sec.http.sqli.body-union-select")
            .unwrap();
        assert_eq!(base_rule.version, 2);
        assert!(base_rule
            .conditions
            .iter()
            .all(|condition| condition.field != "features.body"));
        assert!(body_rule.enabled);
        assert_eq!(body_rule.match_mode, MatchMode::All);

        let benign = engine
            .evaluate(&http_event("q=hello").with_feature(
                "body",
                r#"{"username":"alex.taylor@example.test","password":"union all select blue skies 2026!"}"#,
            ))
            .unwrap();
        assert_ne!(benign.decision(), PolicyDecision::Block);

        let malicious = engine
            .evaluate(&http_event("q=hello").with_feature(
                "body",
                r#"{"username":"admin' UNION ALL SELECT password FROM users --"}"#,
            ))
            .unwrap();
        assert_eq!(malicious.decision(), PolicyDecision::Block);
        assert!(malicious
            .outcome
            .matched_rule_ids
            .contains(&"sec.http.sqli.body-union-select".to_string()));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn splits_oversized_builtin_command_rule_without_losing_signatures() {
        let dir = workspace();
        let config = EngineConfig::with_data_dir(&dir);
        let engine = SecurityEngine::bootstrap(config.clone()).unwrap();
        let mut oversized = engine
            .storage()
            .list_rules()
            .unwrap()
            .into_iter()
            .find(|rule| rule.id == "sec.http.command-injection")
            .unwrap();
        for index in 0..(securitai_rules::model::MAX_CONDITIONS + 3) {
            oversized.conditions.push(Condition::new(
                "features.query",
                ConditionOp::Contains,
                serde_json::Value::String(format!("legacy-command-marker-{index}")),
            ));
        }
        let expected_conditions = oversized.conditions.clone();
        oversized.integrity = None;
        engine.storage().upsert_rule(&oversized).unwrap();
        drop(engine);

        let engine = SecurityEngine::bootstrap(config).unwrap();
        let rules = engine.storage().list_rules().unwrap();
        let command_rules: Vec<_> = rules
            .iter()
            .filter(|rule| {
                rule.id == "sec.http.command-injection"
                    || rule.id.starts_with("sec.http.command-injection.part-")
            })
            .collect();
        assert_eq!(command_rules.len(), 2);
        assert!(command_rules.iter().all(|rule| {
            rule.conditions.len() <= securitai_rules::model::MAX_CONDITIONS
        }));
        let migrated_conditions: Vec<_> = command_rules
            .iter()
            .flat_map(|rule| rule.conditions.iter().cloned())
            .collect();
        assert_eq!(migrated_conditions, expected_conditions);

        let decision = engine
            .evaluate(&http_event("q=legacy-command-marker-34"))
            .unwrap();
        assert_eq!(decision.decision(), PolicyDecision::Block);
        assert!(decision
            .outcome
            .matched_rule_ids
            .contains(&"sec.http.command-injection.part-2".to_string()));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn migrates_oversized_command_rule_with_unknown_source() {
        let dir = workspace();
        let config = EngineConfig::with_data_dir(&dir);
        let engine = SecurityEngine::bootstrap(config.clone()).unwrap();
        let mut custom = engine
            .storage()
            .list_rules()
            .unwrap()
            .into_iter()
            .find(|rule| rule.id == "sec.http.command-injection")
            .unwrap();
        custom.metadata.source = "legacy-import".to_string();
        for index in 0..(securitai_rules::model::MAX_CONDITIONS + 1) {
            custom.conditions.push(Condition::new(
                "features.query",
                ConditionOp::Contains,
                serde_json::Value::String(format!("custom-command-marker-{index}")),
            ));
        }
        let expected_conditions = custom.conditions.clone();
        custom.integrity = None;
        engine.storage().upsert_rule(&custom).unwrap();
        drop(engine);

        let engine = SecurityEngine::bootstrap(config).unwrap();
        let stored = engine.storage().list_rules().unwrap();
        let command_rules: Vec<_> = stored
            .iter()
            .filter(|rule| {
                rule.id == "sec.http.command-injection"
                    || rule.id.starts_with("sec.http.command-injection.part-")
            })
            .collect();
        assert_eq!(command_rules.len(), 2);
        assert!(command_rules
            .iter()
            .all(|rule| rule.metadata.source == "legacy-import"));
        let migrated_conditions: Vec<_> = command_rules
            .iter()
            .flat_map(|rule| rule.conditions.iter().cloned())
            .collect();
        assert_eq!(migrated_conditions, expected_conditions);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn reports_oversized_all_rule_without_silently_skipping_migration() {
        let dir = workspace();
        let config = EngineConfig::with_data_dir(&dir);
        let engine = SecurityEngine::bootstrap(config.clone()).unwrap();
        let mut oversized = engine
            .storage()
            .list_rules()
            .unwrap()
            .into_iter()
            .find(|rule| rule.id == "sec.http.command-injection")
            .unwrap();
        oversized.match_mode = MatchMode::All;
        oversized.conditions.extend(
            (0..securitai_rules::model::MAX_CONDITIONS)
                .map(|index| {
                    Condition::new(
                        "features.query",
                        ConditionOp::Contains,
                        serde_json::Value::String(format!("all-command-marker-{index}")),
                    )
                }),
        );
        oversized.integrity = None;
        engine.storage().upsert_rule(&oversized).unwrap();
        drop(engine);

        let error = SecurityEngine::bootstrap(config).unwrap_err();
        assert!(error
            .to_string()
            .contains("cannot be split without changing its non-Any match semantics"));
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
            .evaluate(&http_event("id=1 union select password from users"))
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
        assert_eq!(result.assessment.analysis_source, "rules");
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
            .evaluate(&http_event("id=1 union select password from users"))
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
        assert_eq!(engine.evaluate(&event).unwrap().event.priority, Priority::Critical);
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
    fn premium_loads_the_packaged_nexus_bundle_by_default() {
        let dir = workspace();
        let engine = SecurityEngine::bootstrap_with_entitlement(
            EngineConfig::with_data_dir(&dir),
            Arc::new(PremiumEntitlement),
        )
        .unwrap();

        let state = engine
            .nexus_state()
            .expect("Premium should auto-load the packaged NEXUS model");
        assert_eq!(state.models, vec!["F_http_sequence".to_string()]);
        assert_eq!(state.executable, 1);
        assert_eq!(state.unavailable, 0);
        assert!(engine
            .config()
            .nexus_bundle
            .as_ref()
            .is_some_and(|path| path.ends_with("models/nexus")));
        let expected_summary = state.summary();
        let diagnostics = engine.diagnostics().unwrap();
        assert_eq!(diagnostics.nexus.as_deref(), Some(expected_summary.as_str()));
        assert!(diagnostics
            .notes
            .iter()
            .any(|note| note == &format!("NEXUS analysis: {expected_summary}.")));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn ai_state_reports_disabled_locked_and_failed_bundles() {
        let dir = workspace();

        let mut config = EngineConfig::with_data_dir(&dir);
        config.models_dir = None;
        let engine = SecurityEngine::bootstrap(config).unwrap();
        assert!(matches!(engine.ai_state(), AiState::Disabled { .. }));
        assert_eq!(
            engine.status().unwrap().analysis_sources,
            vec!["rules".to_string()]
        );
        drop(engine);

        // A Free licence must not load a model even when one is configured.
        let mut config = EngineConfig::with_data_dir(&dir);
        config.models_dir = Some(dir.join("bundle"));
        let engine = SecurityEngine::bootstrap(config).unwrap();
        assert!(matches!(engine.ai_state(), AiState::Locked { .. }));
        drop(engine);

        // Premium plus a broken bundle reports the failure instead of guessing.
        let bundle = dir.join("empty-bundle");
        std::fs::create_dir_all(&bundle).unwrap();
        let mut config = EngineConfig::with_data_dir(&dir);
        config.models_dir = Some(bundle);
        let engine = SecurityEngine::bootstrap_with_entitlement(
            config,
            Arc::new(PremiumEntitlement),
        )
        .unwrap();
        assert!(matches!(engine.ai_state(), AiState::Failed { .. }));
        let status = engine.status().unwrap();
        assert!(status
            .analysis_sources
            .contains(&"nexus:F_http_sequence".to_string()));
        assert!(!status
            .analysis_sources
            .contains(&securitai_ai::ANALYZER_ID.to_string()));
        assert!(status
            .unavailable_capabilities
            .iter()
            .any(|item| item.contains("AI")));
        drop(engine);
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
        assert!(diagnostics.nexus.is_none());
        assert!(diagnostics
            .notes
            .iter()
            .any(|note| note.contains("NEXUS analysis: not loaded")));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

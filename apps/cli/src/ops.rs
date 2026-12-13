//! The operational commands added in this phase.
//!
//! Every command here either reads the database (replay, diff, incidents,
//! fleet export) or writes an *explicit*, reversible artefact (a WAF ruleset,
//! a bench report, a contain action, a model slot). None of them changes the
//! live detection path.

use crate::{boxed_error, hmac_sha256, open_engine, open_storage, EXIT_ERROR, EXIT_OK};
use securitai_cli_spec::{
    BenchCommand, ContainCommand, DecisionCommand, FleetCommand, IncidentsCommand, ThrottleCommand,
};
use securitai_core::hash;
use securitai_core::SecurityEvent;
use securitai_rules::{compile_waf, Rule, RuleSet, WafTarget};
use securitai_runtime::SecurityEngine;
use securitai_throttle::{Scope, StoredThrottle};
use std::collections::BTreeMap;
use std::path::Path;
use std::time::Instant;

// ---------------------------------------------------------------- decision

pub fn handle_decision(
    db: Option<&Path>,
    command: DecisionCommand,
    json: bool,
) -> Result<u8, Box<dyn std::error::Error>> {
    match command {
        DecisionCommand::Replay { detection_id } => {
            let engine = open_engine(db)?;
            let report = engine.replay(&detection_id)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
                return Ok(EXIT_OK);
            }
            println!("detection      {}", report.detection_id);
            println!(
                "reproducible   {}",
                if report.reproducible { "yes" } else { "no" }
            );
            println!(
                "decision       {} -> {}",
                report.stored.decision.as_str(),
                report.current.decision.as_str()
            );
            if report.differences.is_empty() {
                println!("differences    none");
            } else {
                println!("differences    {}", report.differences.len());
                for difference in &report.differences {
                    println!("  - {difference}");
                }
            }
            Ok(EXIT_OK)
        }
        DecisionCommand::Counterfactual { detection_id } => {
            let engine = open_engine(db)?;
            let report = engine.counterfactual(&detection_id)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
                return Ok(EXIT_OK);
            }
            println!("detection      {}", report.detection_id);
            println!("decision       {}", report.decision.as_str());
            println!("risk           {:.1}", report.risk_score);
            println!(
                "matched rules  {}",
                if report.matched_rule_ids.is_empty() {
                    "none".to_string()
                } else {
                    report.matched_rule_ids.join(",")
                }
            );
            println!("explanation    {}", report.explanation);
            for flip in &report.flips {
                println!(
                    "  removing {} -> {} (still matched: {})",
                    flip.removed_rule_ids.join(","),
                    flip.decision.as_str(),
                    if flip.residual_rule_ids.is_empty() {
                        "none".to_string()
                    } else {
                        flip.residual_rule_ids.join(",")
                    }
                );
            }
            if let Some(decision) = report.all_rules_removed {
                println!("all removed    {}", decision.as_str());
            }
            Ok(EXIT_OK)
        }
    }
}

// ------------------------------------------------------------------- bench

#[derive(Debug, serde::Deserialize)]
#[serde(untagged)]
enum CorpusDocument {
    List(Vec<CorpusEntry>),
    Wrapped { events: Vec<CorpusEntry> },
}

#[derive(Debug, serde::Deserialize)]
struct CorpusEntry {
    /// `attack` or `benign`.
    label: String,
    event: SecurityEvent,
}

impl CorpusEntry {
    fn is_attack(&self) -> bool {
        let label = self.label.trim().to_ascii_lowercase();
        matches!(label.as_str(), "attack" | "malicious" | "true" | "1")
    }
}

#[derive(Debug, Clone, serde::Serialize)]
struct BenchReport {
    engine_version: String,
    event_schema: u32,
    tier: String,
    corpus_sha256: String,
    events: usize,
    attacks: usize,
    benign: usize,
    caught: usize,
    false_positives: usize,
    tpr: f64,
    fpr: f64,
    p50_ms: f64,
    p95_ms: f64,
    fp_budget: Option<f64>,
    min_tpr: Option<f64>,
    gate: Option<bool>,
}

impl BenchReport {
    fn render(&self) -> String {
        serde_json::to_string_pretty(self).unwrap_or_else(|_| "{}".to_string())
    }
}

pub fn handle_bench(
    db: Option<&Path>,
    command: BenchCommand,
    json: bool,
) -> Result<u8, Box<dyn std::error::Error>> {
    match command {
        BenchCommand::Reproduce { corpus, out } => {
            let report = run_bench(db, &corpus, None, None)?;
            write_report(&report, out.as_deref(), json)?;
            println!(
                "tpr {:.4}  fpr {:.4}  p50 {:.2}ms  p95 {:.2}ms",
                report.tpr, report.fpr, report.p50_ms, report.p95_ms
            );
            Ok(EXIT_OK)
        }
        BenchCommand::Gate {
            corpus,
            fp_budget,
            min_tpr,
        } => {
            if !(0.0..=1.0).contains(&fp_budget) || !(0.0..=1.0).contains(&min_tpr) {
                return Err(boxed_error(
                    "--fp-budget and --min-tpr must be within 0..=1",
                ));
            }
            let report = run_bench(db, &corpus, Some(fp_budget), Some(min_tpr))?;
            let passed = report.gate.unwrap_or(false);
            if json {
                println!("{}", report.render());
            } else {
                println!("corpus           {}", report.corpus_sha256);
                println!(
                    "attacks          {}/{} caught (tpr {:.4}, need >= {:.4})",
                    report.caught, report.attacks, report.tpr, min_tpr
                );
                println!(
                    "benign           {}/{} flagged (fpr {:.4}, budget {:.4})",
                    report.false_positives, report.benign, report.fpr, fp_budget
                );
                println!(
                    "latency          p50 {:.2}ms  p95 {:.2}ms",
                    report.p50_ms, report.p95_ms
                );
                println!("result           {}", if passed { "PASS" } else { "FAIL" });
            }
            Ok(if passed { EXIT_OK } else { EXIT_ERROR })
        }
    }
}

fn run_bench(
    db: Option<&Path>,
    corpus: &Path,
    fp_budget: Option<f64>,
    min_tpr: Option<f64>,
) -> Result<BenchReport, Box<dyn std::error::Error>> {
    let raw = std::fs::read(corpus)
        .map_err(|error| boxed_error(format!("cannot read {}: {error}", corpus.display())))?;
    let entries = match serde_json::from_slice::<CorpusDocument>(&raw) {
        Ok(CorpusDocument::List(entries)) => entries,
        Ok(CorpusDocument::Wrapped { events }) => events,
        Err(error) => {
            return Err(boxed_error(format!(
                "corpus must be a JSON array or {{\"events\": [...]}} of {{\"label\", \"event\"}}: {error}"
            )))
        }
    };
    let engine = open_engine(db)?;
    let rules = RuleSet::new(engine.storage().list_rules()?)?;
    let policy = engine
        .storage()
        .load_policy(securitai_runtime::DEFAULT_POLICY_ID)?
        .unwrap_or_default();

    let mut attacks = 0usize;
    let mut benign = 0usize;
    let mut caught = 0usize;
    let mut false_positives = 0usize;
    let mut latencies = Vec::with_capacity(entries.len());
    for entry in &entries {
        let started = Instant::now();
        let (outcome, _) = engine.evaluate_with(&entry.event, &rules, &policy)?;
        latencies.push(started.elapsed().as_secs_f64() * 1_000.0);
        let flagged = outcome.decision.is_restrictive();
        if entry.is_attack() {
            attacks += 1;
            if flagged {
                caught += 1;
            }
        } else {
            benign += 1;
            if flagged {
                false_positives += 1;
            }
        }
    }
    latencies.sort_by(|left, right| left.partial_cmp(right).unwrap_or(std::cmp::Ordering::Equal));
    let tpr = ratio(caught, attacks);
    let fpr = ratio(false_positives, benign);
    let gate = fp_budget
        .zip(min_tpr)
        .map(|(budget, recall)| fpr <= budget && (attacks == 0 || tpr >= recall));
    Ok(BenchReport {
        engine_version: securitai_runtime::VERSION.to_string(),
        event_schema: securitai_core::SCHEMA_VERSION,
        tier: engine.entitlement().tier().to_string(),
        corpus_sha256: hash::sha256_hex(&raw),
        events: entries.len(),
        attacks,
        benign,
        caught,
        false_positives,
        tpr,
        fpr,
        p50_ms: percentile(&latencies, 0.50),
        p95_ms: percentile(&latencies, 0.95),
        fp_budget,
        min_tpr,
        gate,
    })
}

fn ratio(numerator: usize, denominator: usize) -> f64 {
    if denominator == 0 {
        0.0
    } else {
        numerator as f64 / denominator as f64
    }
}

fn percentile(sorted: &[f64], quantile: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let index = ((sorted.len() as f64 * quantile).ceil() as usize)
        .saturating_sub(1)
        .min(sorted.len() - 1);
    sorted[index]
}

fn write_report(
    report: &BenchReport,
    out: Option<&Path>,
    json: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    match out {
        Some(path) => {
            std::fs::write(path, report.render()).map_err(|error| {
                boxed_error(format!("cannot write {}: {error}", path.display()))
            })?;
            if !json {
                println!("report           {}", path.display());
                println!("corpus sha256    {}", report.corpus_sha256);
                println!("engine           {}", report.engine_version);
                println!(
                    "attacks          {}/{} caught",
                    report.caught, report.attacks
                );
                println!(
                    "benign           {}/{} flagged",
                    report.false_positives, report.benign
                );
            }
            Ok(())
        }
        None => {
            println!("{}", report.render());
            Ok(())
        }
    }
}

// ------------------------------------------------------------------ policy

pub fn handle_policy_export(
    db: Option<&Path>,
    target: &str,
    out: Option<&Path>,
    json: bool,
) -> Result<u8, Box<dyn std::error::Error>> {
    let waf = WafTarget::parse(target).ok_or_else(|| {
        boxed_error(format!(
            "unknown WAF target '{target}'; use coraza, modsecurity or cloudflare"
        ))
    })?;
    let engine = open_engine(db)?;
    let rules = RuleSet::new(engine.storage().list_rules()?)?;
    let policy = engine
        .storage()
        .load_policy(securitai_runtime::DEFAULT_POLICY_ID)?
        .unwrap_or_default();
    let body = compile_waf(waf, &rules);
    let banner = format!(
        "# Securitai policy {} v{} (tier {}, thresholds allow {:.0}/log {:.0}/hold {:.0})\n",
        policy.id,
        policy.version,
        engine.entitlement().tier(),
        policy.thresholds.allow_max,
        policy.thresholds.log_max,
        policy.thresholds.hold_max
    );
    let text = format!("{banner}{body}");
    match out {
        Some(path) => {
            std::fs::write(path, &text).map_err(|error| {
                boxed_error(format!("cannot write {}: {error}", path.display()))
            })?;
            if json {
                println!(
                    "{}",
                    serde_json::json!({
                        "target": waf.as_str(),
                        "path": path.display().to_string(),
                        "bytes": text.len(),
                    })
                );
            } else {
                println!("exported {} rules to {}", waf.as_str(), path.display());
            }
        }
        None => print!("{text}"),
    }
    Ok(EXIT_OK)
}

#[derive(Debug, Clone, serde::Serialize)]
struct PolicyChange {
    event_id: String,
    event_type: String,
    from: String,
    to: String,
    from_risk: f32,
    to_risk: f32,
}

pub fn handle_policy_diff(
    db: Option<&Path>,
    policy_file: Option<&Path>,
    rules_file: Option<&Path>,
    limit: usize,
    json: bool,
) -> Result<u8, Box<dyn std::error::Error>> {
    if policy_file.is_none() && rules_file.is_none() {
        return Err(boxed_error(
            "policy diff needs --policy <file> and/or --rules <file>",
        ));
    }
    let engine = open_engine(db)?;
    let current_rules = RuleSet::new(engine.storage().list_rules()?)?;
    let current_policy = engine
        .storage()
        .load_policy(securitai_runtime::DEFAULT_POLICY_ID)?
        .unwrap_or_default();

    let candidate_policy = match policy_file {
        Some(path) => {
            let raw = std::fs::read_to_string(path)
                .map_err(|error| boxed_error(format!("cannot read {}: {error}", path.display())))?;
            let policy: securitai_policy::Policy = serde_json::from_str(&raw).map_err(|error| {
                boxed_error(format!("invalid policy {}: {error}", path.display()))
            })?;
            policy.validate().map_err(|error| {
                boxed_error(format!("invalid policy {}: {error}", path.display()))
            })?;
            policy
        }
        None => current_policy.clone(),
    };
    let candidate_rules = match rules_file {
        Some(path) => read_candidate_rules(path)?,
        None => current_rules.clone(),
    };

    // The *stored* decision is compared with the candidate's recomputation.
    // Comparing two recomputations would hide the effect of a sequence rule,
    // because a sequence spans several events and cannot complete on one.
    let detections = engine
        .storage()
        .latest_decisions(limit, &securitai_storage::DecisionFilter::default())?;
    let mut changes = Vec::new();
    let mut unchanged = 0usize;
    let mut drift = 0usize;
    for stored in &detections {
        let explanation = engine.storage().explain_decision(&stored.detection_id)?;
        let event = &explanation.event;
        let (current, _) = engine.evaluate_with(event, &current_rules, &current_policy)?;
        if current.decision != stored.decision {
            drift += 1;
        }
        let (after, after_risk) =
            engine.evaluate_with(event, &candidate_rules, &candidate_policy)?;
        if stored.decision == after.decision {
            unchanged += 1;
            continue;
        }
        changes.push(PolicyChange {
            event_id: stored.event_id.clone(),
            event_type: event.event_type.as_str().to_string(),
            from: stored.decision.as_str().to_string(),
            to: after.decision.as_str().to_string(),
            from_risk: stored.risk_score,
            to_risk: after_risk.risk_score,
        });
    }
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "detections": detections.len(),
                "unchanged": unchanged,
                "changed": changes.len(),
                "current_drift": drift,
                "changes": changes,
            }))?
        );
        return Ok(EXIT_OK);
    }
    println!(
        "detections {}  unchanged {}  changed {}  current drift {}",
        detections.len(),
        unchanged,
        changes.len(),
        drift
    );
    for change in &changes {
        println!(
            "  {} {:<18} {} ({:.1}) -> {} ({:.1})",
            &change.event_id[..8.min(change.event_id.len())],
            change.event_type,
            change.from,
            change.from_risk,
            change.to,
            change.to_risk
        );
    }
    Ok(EXIT_OK)
}

// ----------------------------------------------------------------- contain

/// Reads a candidate rule pack for comparison.
///
/// A candidate is not installed: an operator editing `rules list --json`
/// output would otherwise fail on the stale integrity digest of an edited
/// rule. The digest is cleared for the comparison only; `rules install`
/// still verifies it.
fn read_candidate_rules(path: &Path) -> Result<RuleSet, Box<dyn std::error::Error>> {
    let raw = std::fs::read_to_string(path)
        .map_err(|error| boxed_error(format!("cannot read {}: {error}", path.display())))?;
    let value: serde_json::Value = serde_json::from_str(&raw)
        .map_err(|error| boxed_error(format!("invalid rules {}: {error}", path.display())))?;
    let list = value.get("rules").cloned().unwrap_or(value);
    let mut rules: Vec<Rule> = serde_json::from_value(list)
        .map_err(|error| boxed_error(format!("invalid rules {}: {error}", path.display())))?;
    for rule in &mut rules {
        rule.integrity = None;
    }
    Ok(RuleSet::new(rules)?)
}

fn containment_key(path: &Path) -> String {
    format!("containment.mode.{}", path.display())
}

pub fn handle_contain(
    db: Option<&Path>,
    command: ContainCommand,
    json: bool,
) -> Result<u8, Box<dyn std::error::Error>> {
    match command {
        ContainCommand::File { path, dry_run } => {
            let canonical = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
            let outcome = securitai_enforcement::contain_file(&canonical, dry_run)?;
            if !dry_run {
                let storage = open_storage(db)?;
                // Stored in octal so `contain restore` can read it back with
                // `from_str_radix(.., 8)`; the decimal form was not an octal
                // mode.
                storage.set_setting(
                    &containment_key(&canonical),
                    &format!("{:o}", outcome.original_mode),
                )?;
                storage.append_audit(
                    "cli",
                    "contain.file",
                    Some(&canonical.display().to_string()),
                    "success",
                    Some(&format!(
                        "mode {:o} -> {:o}; quarantine attribute {}",
                        outcome.original_mode,
                        outcome.new_mode,
                        if outcome.quarantine_attribute {
                            "written"
                        } else {
                            "not available"
                        }
                    )),
                )?;
            }
            if json {
                println!("{}", serde_json::to_string_pretty(&outcome)?);
            } else {
                println!("path           {}", outcome.path.display());
                println!(
                    "mode           {:o} -> {:o}{}",
                    outcome.original_mode,
                    outcome.new_mode,
                    if outcome.dry_run { " (dry run)" } else { "" }
                );
                println!(
                    "quarantine     {}",
                    if outcome.quarantine_attribute {
                        "attribute written (Gatekeeper will evaluate it)"
                    } else if cfg!(target_os = "macos") {
                        "not written"
                    } else {
                        "not applicable on this platform"
                    }
                );
                println!("scope          time-buying measure, not a kernel block; restore restores the mode");
            }
            Ok(EXIT_OK)
        }
        ContainCommand::List { limit } => {
            let storage = open_storage(db)?;
            let items = storage.list_containment(limit)?;
            let summary = storage.containment_summary()?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "summary": summary,
                        "actions": items,
                    }))?
                );
                return Ok(EXIT_OK);
            }
            if items.is_empty() {
                println!("no containment actions");
                return Ok(EXIT_OK);
            }
            for item in &items {
                println!(
                    "{}  {}  {:<6}  {}{}{}",
                    item.containment_id,
                    securitai_core::time::format_rfc3339_millis(item.created_at),
                    item.decision.as_str(),
                    item.original_path,
                    if item.dry_run { "  [dry run]" } else { "" },
                    if item.released_at.is_some() {
                        "  [released]"
                    } else {
                        ""
                    },
                );
            }
            println!(
                "\n{} action(s): {} dry run, {} released, {} original file(s) moved",
                summary.total, summary.dry_run, summary.released, summary.original_removed
            );
            Ok(EXIT_OK)
        }
        ContainCommand::Release {
            id,
            by,
            second,
            reason,
        } => {
            let engine = open_engine(db)?;
            let record = engine.release_containment(&id, &by, &second, &reason)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&record)?);
            } else {
                println!("released      {}", record.containment_id);
                println!("path          {}", record.original_path);
                println!(
                    "original      {}",
                    if record.original_removed {
                        "restored from quarantine"
                    } else {
                        "was kept in place"
                    }
                );
                println!("approved by   {} and {}", by, second);
            }
            Ok(EXIT_OK)
        }
        ContainCommand::Expire { limit } => {
            let engine = open_engine(db)?;
            let now = securitai_core::time::now_millis();
            let expired = engine.storage().expired_containments(now, limit)?;
            let mut released = Vec::new();
            let mut failures = Vec::new();
            for item in &expired {
                match engine.release_containment(
                    &item.containment_id,
                    "ttl",
                    "system",
                    "containment ttl expired",
                ) {
                    Ok(_) => released.push(item.containment_id.clone()),
                    Err(error) => failures.push(format!("{}: {error}", item.containment_id)),
                }
            }
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "released": released,
                        "failures": failures,
                    }))?
                );
            } else if expired.is_empty() {
                println!("no containment action has passed its ttl");
            } else {
                println!("released     {}", released.len());
                for failure in &failures {
                    println!("failed       {failure}");
                }
            }
            Ok(EXIT_OK)
        }
        ContainCommand::Restore { path, mode } => {
            let canonical = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
            let storage = open_storage(db)?;
            let saved = storage.get_setting(&containment_key(&canonical))?;
            let mode = match mode {
                Some(text) => parse_mode(&text)?,
                None => match saved {
                    Some(text) => parse_mode(&text)?,
                    None => {
                        return Err(boxed_error(format!(
                            "no saved mode for {}; pass --mode <octal>",
                            canonical.display()
                        )))
                    }
                },
            };
            let outcome = securitai_enforcement::restore_file(&canonical, mode, false)?;
            storage.append_audit(
                "cli",
                "contain.restore",
                Some(&canonical.display().to_string()),
                "success",
                Some(&format!("mode {:o}", outcome.new_mode)),
            )?;
            if json {
                println!("{}", serde_json::to_string_pretty(&outcome)?);
            } else {
                println!(
                    "restored       {} to {:o}",
                    outcome.path.display(),
                    outcome.new_mode
                );
            }
            Ok(EXIT_OK)
        }
    }
}

fn parse_mode(text: &str) -> Result<u32, Box<dyn std::error::Error>> {
    let trimmed = text.trim();
    let digits = trimmed.strip_prefix("0o").unwrap_or(trimmed);
    u32::from_str_radix(digits, 8)
        .map_err(|_| boxed_error(format!("'{text}' is not an octal mode (for example 755)")))
}

// --------------------------------------------------------------- incidents

pub fn handle_incidents(
    db: Option<&Path>,
    command: Option<IncidentsCommand>,
    limit: usize,
    json: bool,
) -> Result<u8, Box<dyn std::error::Error>> {
    match command {
        Some(IncidentsCommand::Timeline { id, limit }) => {
            let storage = open_storage(db)?;
            let incident = storage
                .incident(&id)?
                .ok_or_else(|| boxed_error(format!("unknown incident '{id}'")))?;
            let Some(context_id) = incident.context_id.as_deref() else {
                return Err(boxed_error(format!(
                    "incident '{id}' has no context; nothing to correlate"
                )));
            };
            let rows = storage.context_timeline(context_id, limit)?;
            let event_ids: Vec<String> = rows.iter().map(|row| row.event_id.clone()).collect();
            let contained = storage.containments_for_events(&event_ids)?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "incident": incident,
                        "context_id": context_id,
                        "events": rows,
                        "containment": contained,
                    }))?
                );
                return Ok(EXIT_OK);
            }
            println!(
                "{}  {}  {} event(s)  {}",
                incident.severity, incident.status, incident.event_count, incident.title
            );
            println!();
            for row in &rows {
                println!(
                    "{}  {:<20} {:<12} {:>5}  {}",
                    securitai_core::time::format_rfc3339_millis(row.timestamp),
                    row.event_type,
                    row.decision
                        .map(|decision| decision.as_str())
                        .unwrap_or("unevaluated"),
                    row.risk_score
                        .map(|risk| format!("{risk:.0}"))
                        .unwrap_or_else(|| "-".to_string()),
                    row.summary
                );
            }
            if !contained.is_empty() {
                println!();
                println!("containment actions");
                for item in &contained {
                    println!(
                        "{}  {:<7} {}  {}{}{}",
                        securitai_core::time::format_rfc3339_millis(item.created_at),
                        item.decision.as_str(),
                        item.original_path,
                        if item.dry_run { "[dry run] " } else { "" },
                        if item.original_removed {
                            "(original moved)"
                        } else {
                            "(original kept)"
                        },
                        if item.released_at.is_some() {
                            " [released]"
                        } else {
                            ""
                        },
                    );
                }
            }
            Ok(EXIT_OK)
        }
        Some(IncidentsCommand::List { limit: list_limit }) => list_incidents(db, list_limit, json),
        None => list_incidents(db, limit, json),
    }
}

fn list_incidents(
    db: Option<&Path>,
    limit: usize,
    json: bool,
) -> Result<u8, Box<dyn std::error::Error>> {
    let engine = open_engine(db)?;
    let incidents = engine.storage().list_incidents(limit)?;
    if json {
        println!("{}", serde_json::to_string_pretty(&incidents)?);
    } else if incidents.is_empty() {
        println!("no incidents recorded; a block or repeated holds in one context create them");
    } else {
        for incident in &incidents {
            println!(
                "{}  {:<8} {:<7} {:>3} events  {}",
                securitai_core::time::format_rfc3339_millis(incident.last_seen),
                incident.severity,
                incident.status,
                incident.event_count,
                incident.title
            );
        }
    }
    Ok(EXIT_OK)
}

// ------------------------------------------------------------------- model

#[derive(Debug, serde::Deserialize)]
struct ModelManifest {
    files: Vec<ModelManifestFile>,
}

#[derive(Debug, serde::Deserialize)]
struct ModelManifestFile {
    path: String,
    sha256: String,
}

fn load_manifest(
    bundle: &Path,
) -> Result<(Vec<ModelManifestFile>, String), Box<dyn std::error::Error>> {
    let path = bundle.join("manifest.json");
    let raw = std::fs::read(&path)
        .map_err(|error| boxed_error(format!("cannot read {}: {error}", path.display())))?;
    let value: serde_json::Value = serde_json::from_slice(&raw)
        .map_err(|error| boxed_error(format!("invalid {}: {error}", path.display())))?;
    let files: Vec<ModelManifestFile> = if value.get("files").is_some() {
        serde_json::from_value::<ModelManifest>(value)
            .map_err(|error| {
                boxed_error(format!("invalid files[] in {}: {error}", path.display()))
            })?
            .files
    } else {
        serde_json::from_value(value).map_err(|error| {
            boxed_error(format!(
                "{} must be {{\"files\": [{{\"path\", \"sha256\"}}]}} or such an array: {error}",
                path.display()
            ))
        })?
    };
    if files.is_empty() {
        return Err(boxed_error(format!("{} lists no files", path.display())));
    }
    Ok((files, hash::sha256_hex(&raw)))
}

pub fn handle_model_activate(
    db: Option<&Path>,
    bundle: &Path,
    slot: &str,
    dry_run: bool,
    json: bool,
) -> Result<u8, Box<dyn std::error::Error>> {
    if !matches!(slot, "a" | "b") {
        return Err(boxed_error("--slot must be a or b"));
    }
    let bundle = bundle
        .canonicalize()
        .map_err(|error| boxed_error(format!("cannot resolve {}: {error}", bundle.display())))?;
    if !bundle.is_dir() {
        return Err(boxed_error(format!(
            "{} is not a directory",
            bundle.display()
        )));
    }
    let (files, manifest_sha256) = load_manifest(&bundle)?;
    let mut mismatched = Vec::new();
    for file in &files {
        let relative = Path::new(&file.path);
        if relative.is_absolute()
            || relative
                .components()
                .any(|component| matches!(component, std::path::Component::ParentDir))
        {
            return Err(boxed_error(format!(
                "manifest path '{}' must stay inside the bundle",
                file.path
            )));
        }
        let path = bundle.join(relative);
        let actual = hash::sha256_file(&path)
            .map_err(|error| boxed_error(format!("cannot hash {}: {error}", path.display())))?;
        if !actual.eq_ignore_ascii_case(&file.sha256) {
            mismatched.push(format!(
                "{}: declared {} but found {actual}",
                file.path, file.sha256
            ));
        }
    }
    if !mismatched.is_empty() {
        return Err(boxed_error(format!(
            "bundle {} failed verification: {}",
            bundle.display(),
            mismatched.join("; ")
        )));
    }
    let record = serde_json::json!({
        "bundle": bundle.display().to_string(),
        "manifest_sha256": manifest_sha256,
        "files": files.len(),
        "activated_at": securitai_core::time::now_millis(),
    });
    if !dry_run {
        let storage = open_storage(db)?;
        storage.set_setting(&format!("model.slot.{slot}"), &record.to_string())?;
        storage.set_setting("model.active", slot)?;
        storage.append_audit(
            "cli",
            "model.activate",
            Some(&bundle.display().to_string()),
            "success",
            Some(&format!("slot {slot}; manifest {manifest_sha256}")),
        )?;
    }
    if json {
        println!("{}", serde_json::to_string_pretty(&record)?);
    } else {
        println!("bundle       {}", bundle.display());
        println!("files        {} verified", files.len());
        println!("manifest     {manifest_sha256}");
        println!(
            "slot         {slot}{}",
            if dry_run { " (dry run)" } else { " activated" }
        );
        println!("rollback     securitai model rollback");
    }
    Ok(EXIT_OK)
}

pub fn handle_model_rollback(
    db: Option<&Path>,
    json: bool,
) -> Result<u8, Box<dyn std::error::Error>> {
    let storage = open_storage(db)?;
    let active = storage.get_setting("model.active")?.ok_or_else(|| {
        boxed_error("no model slot is active; activate one with `model activate`")
    })?;
    let other = if active == "a" { "b" } else { "a" };
    if storage
        .get_setting(&format!("model.slot.{other}"))?
        .is_none()
    {
        return Err(boxed_error(format!(
            "slot {other} has never been activated; nothing to roll back to"
        )));
    }
    storage.set_setting("model.active", other)?;
    storage.append_audit(
        "cli",
        "model.rollback",
        None,
        "success",
        Some(&format!("slot {active} -> {other}")),
    )?;
    if json {
        println!(
            "{}",
            serde_json::json!({ "active": other, "previous": active })
        );
    } else {
        println!("active slot  {other} (was {active})");
    }
    Ok(EXIT_OK)
}

// ------------------------------------------------------------------- fleet

#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
struct FleetCounts {
    events: u64,
    detections: u64,
    blocked: u64,
    held: u64,
    allowed: u64,
    analysis_failures: u64,
    incidents: u64,
    quarantined: u64,
    audit_entries: u64,
    rules: u64,
    transactions: u64,
}

impl FleetCounts {
    fn add(&mut self, other: &FleetCounts) {
        self.events += other.events;
        self.detections += other.detections;
        self.blocked += other.blocked;
        self.held += other.held;
        self.allowed += other.allowed;
        self.analysis_failures += other.analysis_failures;
        self.incidents += other.incidents;
        self.quarantined += other.quarantined;
        self.audit_entries += other.audit_entries;
        self.rules += other.rules;
        self.transactions += other.transactions;
    }
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct FleetRollup {
    version: u32,
    generated_at: i64,
    device_id: String,
    hostname: String,
    tier: String,
    /// Number of hosts folded into this rollup (1 for an export).
    sources: u64,
    counts: FleetCounts,
    /// SHA-256 digests another host contained. File bodies never travel.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    blocked_hashes: Vec<String>,
    digest: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    signature: Option<String>,
}

impl FleetRollup {
    fn canonical(&self) -> String {
        let mut copy = self.clone();
        copy.digest = String::new();
        copy.signature = None;
        serde_json::to_string(&copy).unwrap_or_default()
    }

    fn sign_digest(&mut self) {
        self.digest = hash::sha256_hex(self.canonical().as_bytes());
    }
}

fn read_key(path: Option<&Path>) -> Result<Option<Vec<u8>>, Box<dyn std::error::Error>> {
    match path {
        Some(path) => {
            let key = std::fs::read(path).map_err(|error| {
                boxed_error(format!("cannot read key {}: {error}", path.display()))
            })?;
            let key: Vec<u8> = key
                .into_iter()
                .filter(|byte| !byte.is_ascii_whitespace())
                .collect();
            if key.is_empty() {
                return Err(boxed_error(format!("key file {} is empty", path.display())));
            }
            Ok(Some(key))
        }
        None => Ok(None),
    }
}

pub fn handle_fleet(
    db: Option<&Path>,
    command: FleetCommand,
    json: bool,
) -> Result<u8, Box<dyn std::error::Error>> {
    match command {
        FleetCommand::Export { out, key } => {
            let key = read_key(key.as_deref())?;
            let engine = open_engine(db)?;
            let stats = engine.storage().stats()?;
            let device = engine
                .storage()
                .device_info()?
                .unwrap_or(securitai_storage::DeviceInfo {
                    device_id: "unknown".to_string(),
                    hostname: "unknown".to_string(),
                    platform: std::env::consts::OS.to_string(),
                    arch: std::env::consts::ARCH.to_string(),
                    app_version: securitai_runtime::VERSION.to_string(),
                    registered_at: 0,
                    updated_at: 0,
                });
            let mut rollup = FleetRollup {
                version: 1,
                generated_at: securitai_core::time::now_millis(),
                device_id: device.device_id,
                hostname: device.hostname,
                tier: engine.entitlement().tier().to_string(),
                sources: 1,
                counts: FleetCounts {
                    events: stats.events as u64,
                    detections: stats.detections as u64,
                    blocked: stats.blocked as u64,
                    held: stats.held as u64,
                    allowed: stats.allowed as u64,
                    analysis_failures: stats.analysis_failures as u64,
                    incidents: stats.incidents as u64,
                    quarantined: stats.quarantined as u64,
                    audit_entries: stats.audit_entries as u64,
                    rules: stats.rules as u64,
                    transactions: stats.transactions as u64,
                },
                blocked_hashes: fleet_hashes(&engine)?,
                digest: String::new(),
                signature: None,
            };
            rollup.sign_digest();
            if let Some(key) = key.as_deref() {
                rollup.signature = Some(hmac_sha256(key, rollup.digest.as_bytes()));
            }
            let text = serde_json::to_string_pretty(&rollup)?;
            std::fs::write(&out, &text)
                .map_err(|error| boxed_error(format!("cannot write {}: {error}", out.display())))?;
            if json {
                println!("{}", serde_json::to_string_pretty(&rollup)?);
            } else {
                println!("exported     {}", out.display());
                println!("device       {} ({})", rollup.hostname, rollup.device_id);
                println!("detections   {}", rollup.counts.detections);
                println!("digest       {}", rollup.digest);
                println!(
                    "signature    {}",
                    if rollup.signature.is_some() {
                        "HMAC-SHA256 (key given)"
                    } else {
                        "none (pass --key to sign)"
                    }
                );
                println!(
                    "note         counters and blocked hashes only; no event bodies leave this host"
                );
            }
            Ok(EXIT_OK)
        }
        FleetCommand::Merge { inputs, out, key } => {
            if inputs.is_empty() {
                return Err(boxed_error("fleet merge needs at least one input file"));
            }
            let key = read_key(key.as_deref())?;
            let mut merged = FleetRollup {
                version: 1,
                generated_at: securitai_core::time::now_millis(),
                device_id: "merged".to_string(),
                hostname: "merged".to_string(),
                tier: "unknown".to_string(),
                sources: 0,
                counts: FleetCounts::default(),
                blocked_hashes: Vec::new(),
                digest: String::new(),
                signature: None,
            };
            for input in &inputs {
                let raw = std::fs::read_to_string(input).map_err(|error| {
                    boxed_error(format!("cannot read {}: {error}", input.display()))
                })?;
                let rollup: FleetRollup = serde_json::from_str(&raw).map_err(|error| {
                    boxed_error(format!("invalid rollup {}: {error}", input.display()))
                })?;
                if rollup.version != 1 {
                    return Err(boxed_error(format!(
                        "{} has unsupported rollup version {}",
                        input.display(),
                        rollup.version
                    )));
                }
                let mut check = rollup.clone();
                check.digest = String::new();
                check.signature = None;
                let expected = hash::sha256_hex(check.canonical().as_bytes());
                if !expected.eq_ignore_ascii_case(&rollup.digest) {
                    return Err(boxed_error(format!(
                        "{} failed its digest check; the file was modified",
                        input.display()
                    )));
                }
                if let Some(key) = key.as_deref() {
                    let signature = rollup.signature.as_deref().ok_or_else(|| {
                        boxed_error(format!(
                            "{} is not signed but --key was given",
                            input.display()
                        ))
                    })?;
                    let expected = hmac_sha256(key, rollup.digest.as_bytes());
                    if !expected.eq_ignore_ascii_case(signature) {
                        return Err(boxed_error(format!(
                            "{} failed its signature check",
                            input.display()
                        )));
                    }
                }
                if merged.sources == 0 {
                    merged.tier = rollup.tier.clone();
                }
                merged.sources += rollup.sources.max(1);
                merged.counts.add(&rollup.counts);
                merged.blocked_hashes.extend(rollup.blocked_hashes);
            }
            merged.blocked_hashes.sort();
            merged.blocked_hashes.dedup();
            merged.blocked_hashes.truncate(10_000);
            merged.sign_digest();
            if let Some(key) = key.as_deref() {
                merged.signature = Some(hmac_sha256(key, merged.digest.as_bytes()));
            }
            std::fs::write(&out, serde_json::to_string_pretty(&merged)?)
                .map_err(|error| boxed_error(format!("cannot write {}: {error}", out.display())))?;
            if json {
                println!("{}", serde_json::to_string_pretty(&merged)?);
            } else {
                println!(
                    "merged       {} host(s) into {}",
                    merged.sources,
                    out.display()
                );
                println!("detections   {}", merged.counts.detections);
                println!("hashes       {}", merged.blocked_hashes.len());
                println!("digest       {}", merged.digest);
            }
            Ok(EXIT_OK)
        }
        FleetCommand::Import { input, key } => {
            let key = read_key(key.as_deref())?;
            let raw = std::fs::read_to_string(&input).map_err(|error| {
                boxed_error(format!("cannot read {}: {error}", input.display()))
            })?;
            let rollup: FleetRollup = serde_json::from_str(&raw).map_err(|error| {
                boxed_error(format!("invalid rollup {}: {error}", input.display()))
            })?;
            if rollup.version != 1 {
                return Err(boxed_error(format!(
                    "{} has unsupported rollup version {}",
                    input.display(),
                    rollup.version
                )));
            }
            let mut check = rollup.clone();
            check.digest = String::new();
            check.signature = None;
            let expected = hash::sha256_hex(check.canonical().as_bytes());
            if !expected.eq_ignore_ascii_case(&rollup.digest) {
                return Err(boxed_error(format!(
                    "{} failed its digest check; the file was modified",
                    input.display()
                )));
            }
            if let Some(key) = key.as_deref() {
                let signature = rollup.signature.as_deref().ok_or_else(|| {
                    boxed_error(format!(
                        "{} is not signed but --key was given",
                        input.display()
                    ))
                })?;
                if !hmac_sha256(key, rollup.digest.as_bytes()).eq_ignore_ascii_case(signature) {
                    return Err(boxed_error(format!(
                        "{} failed its signature check",
                        input.display()
                    )));
                }
            }
            let engine = open_engine(db)?;
            let now = securitai_core::time::now_millis();
            for sha256 in &rollup.blocked_hashes {
                if sha256.len() != 64 || !sha256.chars().all(|c| c.is_ascii_hexdigit()) {
                    return Err(boxed_error(format!(
                        "{} contains an invalid SHA-256 value",
                        input.display()
                    )));
                }
                engine.storage().upsert_blocked_hash(
                    &sha256.to_ascii_lowercase(),
                    &format!("fleet:{}", rollup.hostname),
                    now,
                )?;
            }
            engine.storage().append_audit(
                "cli",
                "fleet.import_hashes",
                None,
                "success",
                Some(&format!(
                    "source={}; hashes={}",
                    rollup.hostname,
                    rollup.blocked_hashes.len()
                )),
            )?;
            if json {
                println!(
                    "{}",
                    serde_json::json!({
                        "source": rollup.hostname,
                        "imported": rollup.blocked_hashes.len(),
                        "stored": engine.storage().blocked_hash_count()?,
                    })
                );
            } else {
                println!(
                    "imported     {} hash(es) from {}",
                    rollup.blocked_hashes.len(),
                    rollup.hostname
                );
                println!("stored       {}", engine.storage().blocked_hash_count()?);
                println!("next         new scans and contained files match this list");
            }
            Ok(EXIT_OK)
        }
    }
}

/// Blocked hashes this host knows: fleet imports plus active containment.
fn fleet_hashes(engine: &SecurityEngine) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    let mut hashes: Vec<String> = engine
        .storage()
        .list_blocked_hashes(10_000)?
        .into_iter()
        .map(|item| item.sha256)
        .collect();
    for action in engine.storage().list_containment(500)? {
        if action.dry_run || action.released_at.is_some() {
            continue;
        }
        hashes.push(action.sha256);
    }
    hashes.sort();
    hashes.dedup();
    hashes.truncate(10_000);
    Ok(hashes)
}

// ----------------------------------------------------------------- throttle

/// A ban as it travels between fleet hosts. The client key is the same
/// opaque SHA-256 digest the database stores, never a plaintext address.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
struct ThrottleBan {
    client_key: String,
    banned_until: i64,
    strikes: u32,
    last_seen: i64,
    reason: String,
    scope: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct ThrottleExport {
    version: u32,
    generated_at: i64,
    device_id: String,
    hostname: String,
    bans: Vec<ThrottleBan>,
    digest: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    signature: Option<String>,
}

impl ThrottleExport {
    fn canonical(&self) -> String {
        let mut copy = self.clone();
        copy.digest = String::new();
        copy.signature = None;
        serde_json::to_string(&copy).unwrap_or_default()
    }

    fn sign_digest(&mut self) {
        self.digest = hash::sha256_hex(self.canonical().as_bytes());
    }
}

fn load_throttle_export(
    path: &Path,
    key: Option<&[u8]>,
) -> Result<ThrottleExport, Box<dyn std::error::Error>> {
    let raw = std::fs::read_to_string(path)
        .map_err(|error| boxed_error(format!("cannot read {}: {error}", path.display())))?;
    let export: ThrottleExport = serde_json::from_str(&raw)
        .map_err(|error| boxed_error(format!("invalid bans file {}: {error}", path.display())))?;
    if export.version != 1 {
        return Err(boxed_error(format!(
            "{} has unsupported bans version {}",
            path.display(),
            export.version
        )));
    }
    let expected = hash::sha256_hex(export.canonical().as_bytes());
    if !expected.eq_ignore_ascii_case(&export.digest) {
        return Err(boxed_error(format!(
            "{} failed its digest check; the file was modified",
            path.display()
        )));
    }
    if let Some(key) = key {
        let signature = export.signature.as_deref().ok_or_else(|| {
            boxed_error(format!(
                "{} is not signed but --key was given",
                path.display()
            ))
        })?;
        let expected = hmac_sha256(key, export.digest.as_bytes());
        if !expected.eq_ignore_ascii_case(signature) {
            return Err(boxed_error(format!(
                "{} failed its signature check",
                path.display()
            )));
        }
    }
    for ban in &export.bans {
        if ban.client_key.len() != 64 || !ban.client_key.chars().all(|ch| ch.is_ascii_hexdigit()) {
            return Err(boxed_error(format!(
                "{} contains an invalid client key",
                path.display()
            )));
        }
        Scope::parse(&ban.scope)
            .map_err(|error| boxed_error(format!("{}: {error}", path.display())))?;
    }
    Ok(export)
}

fn merge_throttle_ban(existing: &mut ThrottleBan, incoming: &ThrottleBan) {
    let existing_scope = Scope::parse(&existing.scope).unwrap_or(Scope::Both);
    let incoming_scope = Scope::parse(&incoming.scope).unwrap_or(Scope::Both);
    existing.scope = existing_scope.union(incoming_scope).as_str().to_string();
    if incoming.banned_until > existing.banned_until {
        existing.banned_until = incoming.banned_until;
        existing.reason = incoming.reason.clone();
    }
    existing.strikes = existing.strikes.max(incoming.strikes);
    existing.last_seen = existing.last_seen.max(incoming.last_seen);
}

pub fn handle_throttle(
    db: Option<&Path>,
    command: ThrottleCommand,
    json: bool,
) -> Result<u8, Box<dyn std::error::Error>> {
    let storage = open_storage(db)?;
    let now = securitai_core::time::now_millis();
    match command {
        ThrottleCommand::List { active, limit } => {
            let records = storage.throttle_records(active, now)?;
            let records: Vec<_> = records.into_iter().take(limit).collect();
            if json {
                let rows: Vec<_> = records
                    .iter()
                    .map(|record| {
                        serde_json::json!({
                            "client_key": record.client_key,
                            "banned_until": record.banned_until,
                            "retry_after_ms": record.banned_until.saturating_sub(now),
                            "strikes": record.strikes,
                            "scope": record.scope.as_str(),
                            "reason": record.reason,
                        })
                    })
                    .collect();
                println!("{}", serde_json::to_string_pretty(&rows)?);
                return Ok(EXIT_OK);
            }
            if records.is_empty() {
                println!("no client bans in this database");
                return Ok(EXIT_OK);
            }
            println!("{} ban(s):", records.len());
            for record in records {
                println!(
                    "  {}  {:>5}s left  strikes {}  {:<4}  {}",
                    &record.client_key[..12.min(record.client_key.len())],
                    record.banned_until.saturating_sub(now) / 1000,
                    record.strikes,
                    record.scope.as_str(),
                    record.reason
                );
            }
            Ok(EXIT_OK)
        }
        ThrottleCommand::Unban { client } => lift_client_ban(&storage, &client, "unban", json),
        ThrottleCommand::Reset { client } => lift_client_ban(&storage, &client, "reset", json),
        ThrottleCommand::Export { out, key } => {
            let key = read_key(key.as_deref())?;
            let records = storage.throttle_records(true, now)?;
            let device = storage
                .device_info()?
                .unwrap_or(securitai_storage::DeviceInfo {
                    device_id: "unknown".to_string(),
                    hostname: "unknown".to_string(),
                    platform: std::env::consts::OS.to_string(),
                    arch: std::env::consts::ARCH.to_string(),
                    app_version: env!("CARGO_PKG_VERSION").to_string(),
                    registered_at: 0,
                    updated_at: 0,
                });
            let mut export = ThrottleExport {
                version: 1,
                generated_at: now,
                device_id: device.device_id,
                hostname: device.hostname,
                bans: records.iter().map(ThrottleBan::from).collect(),
                digest: String::new(),
                signature: None,
            };
            export.sign_digest();
            if let Some(key) = key.as_deref() {
                export.signature = Some(hmac_sha256(key, export.digest.as_bytes()));
            }
            std::fs::write(&out, serde_json::to_string_pretty(&export)?)
                .map_err(|error| boxed_error(format!("cannot write {}: {error}", out.display())))?;
            if json {
                println!("{}", serde_json::to_string_pretty(&export)?);
            } else {
                println!(
                    "exported     {} ban(s) to {}",
                    export.bans.len(),
                    out.display()
                );
                println!("digest       {}", export.digest);
                println!(
                    "signature    {}",
                    if export.signature.is_some() {
                        "HMAC-SHA256 (key given)"
                    } else {
                        "none (pass --key to sign)"
                    }
                );
                println!("note         only hashed client keys leave this host");
            }
            Ok(EXIT_OK)
        }
        ThrottleCommand::Merge { inputs, out, key } => {
            let key = read_key(key.as_deref())?;
            let mut bans: BTreeMap<String, ThrottleBan> = BTreeMap::new();
            for input in &inputs {
                let export = load_throttle_export(input, key.as_deref())?;
                for ban in export.bans {
                    if ban.banned_until <= now {
                        continue;
                    }
                    match bans.get_mut(&ban.client_key) {
                        Some(existing) => merge_throttle_ban(existing, &ban),
                        None => {
                            bans.insert(ban.client_key.clone(), ban);
                        }
                    }
                }
            }
            let mut merged = ThrottleExport {
                version: 1,
                generated_at: now,
                device_id: "merged".to_string(),
                hostname: "merged".to_string(),
                bans: bans.into_values().collect(),
                digest: String::new(),
                signature: None,
            };
            merged.sign_digest();
            if let Some(key) = key.as_deref() {
                merged.signature = Some(hmac_sha256(key, merged.digest.as_bytes()));
            }
            std::fs::write(&out, serde_json::to_string_pretty(&merged)?)
                .map_err(|error| boxed_error(format!("cannot write {}: {error}", out.display())))?;
            if json {
                println!("{}", serde_json::to_string_pretty(&merged)?);
            } else {
                println!(
                    "merged       {} ban(s) from {} file(s) into {}",
                    merged.bans.len(),
                    inputs.len(),
                    out.display()
                );
                println!("digest       {}", merged.digest);
            }
            Ok(EXIT_OK)
        }
        ThrottleCommand::Import { input, key } => {
            let key = read_key(key.as_deref())?;
            let export = load_throttle_export(&input, key.as_deref())?;
            let mut bans: BTreeMap<String, ThrottleBan> = storage
                .throttle_records(false, now)?
                .into_iter()
                .map(|record| {
                    let ban = ThrottleBan::from(&record);
                    (ban.client_key.clone(), ban)
                })
                .collect();
            let mut imported = 0usize;
            for ban in export.bans {
                if ban.banned_until <= now {
                    continue;
                }
                match bans.get_mut(&ban.client_key) {
                    Some(existing) => merge_throttle_ban(existing, &ban),
                    None => {
                        bans.insert(ban.client_key.clone(), ban);
                    }
                }
                imported += 1;
            }
            for ban in bans.values() {
                if ban.banned_until <= now {
                    continue;
                }
                let scope = Scope::parse(&ban.scope).map_err(boxed_error)?;
                storage.save_throttle(&StoredThrottle {
                    client_key: ban.client_key.clone(),
                    banned_until: ban.banned_until,
                    strikes: ban.strikes,
                    last_seen: ban.last_seen,
                    reason: ban.reason.clone(),
                    scope,
                })?;
            }
            let _ = storage.append_audit(
                "throttle",
                "import",
                None,
                "success",
                Some(&format!(
                    "{imported} ban(s) imported from {}",
                    input.display()
                )),
            );
            if json {
                println!(
                    "{}",
                    serde_json::json!({
                        "imported": imported,
                        "stored": bans.len(),
                        "source": input.display().to_string(),
                    })
                );
            } else {
                println!("imported     {imported} ban(s) from {}", input.display());
                println!("stored       {} active ban(s) remain", bans.len());
            }
            Ok(EXIT_OK)
        }
    }
}

impl From<&StoredThrottle> for ThrottleBan {
    fn from(record: &StoredThrottle) -> Self {
        Self {
            client_key: record.client_key.clone(),
            banned_until: record.banned_until,
            strikes: record.strikes,
            last_seen: record.last_seen,
            reason: record.reason.clone(),
            scope: record.scope.as_str().to_string(),
        }
    }
}

fn lift_client_ban(
    storage: &securitai_storage::Storage,
    client: &str,
    action: &str,
    json: bool,
) -> Result<u8, Box<dyn std::error::Error>> {
    let key = securitai_throttle::client_key_from_text(client).map_err(boxed_error)?;
    let removed = storage.delete_throttle(&key)?;
    let _ = storage.append_audit(
        "operator",
        &format!("throttle.{action}"),
        Some(&key),
        if removed { "success" } else { "not_found" },
        None,
    );
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "client_key": key,
                "removed": removed,
                "action": action,
            }))?
        );
    } else if removed {
        println!("{action:<10}  {}", &key[..12.min(key.len())]);
        println!("note        the in-memory window lives in the gateway process; restart or wait one window for it to clear");
    } else {
        println!("no ban recorded for {}", &key[..12.min(key.len())]);
    }
    Ok(EXIT_OK)
}

// ----------------------------------------------------------------- explain

pub fn explain_counterfactual(
    engine: &SecurityEngine,
    detection_id: &str,
    json: bool,
) -> Result<u8, Box<dyn std::error::Error>> {
    let report = engine.counterfactual(detection_id)?;
    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
        return Ok(EXIT_OK);
    }
    println!("decision      {}", report.decision.as_str());
    println!("explanation   {}", report.explanation);
    for flip in &report.flips {
        println!(
            "  removing {} -> {}",
            flip.removed_rule_ids.join(","),
            flip.decision.as_str()
        );
    }
    if let Some(decision) = report.all_rules_removed {
        println!("all removed   {}", decision.as_str());
    }
    Ok(EXIT_OK)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ban(until: i64, strikes: u32, scope: &str, reason: &str) -> ThrottleBan {
        ThrottleBan {
            client_key: "a".repeat(64),
            banned_until: until,
            strikes,
            last_seen: until.saturating_sub(1_000),
            reason: reason.to_string(),
            scope: scope.to_string(),
        }
    }

    #[test]
    fn fleet_merge_keeps_the_longest_ban_widest_scope_and_most_strikes() {
        let mut first = ban(50_000, 2, "http", "short");
        let second = ban(60_000, 4, "tcp", "long");
        merge_throttle_ban(&mut first, &second);
        assert_eq!(first.banned_until, 60_000);
        assert_eq!(first.reason, "long");
        assert_eq!(first.strikes, 4);
        assert_eq!(first.scope, "both");

        let shorter = ban(40_000, 1, "http", "stale");
        merge_throttle_ban(&mut first, &shorter);
        assert_eq!(
            first.banned_until, 60_000,
            "a stale file must not shorten a ban"
        );
        assert_eq!(first.reason, "long");
        assert_eq!(first.strikes, 4);
    }
}

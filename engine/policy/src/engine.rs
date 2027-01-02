//! The decision function itself.

use crate::decision::PolicyDecision;
use crate::entitlement::Entitlement;
use crate::model::{default_failure_decision, Policy, PolicyThresholds};
use securitai_core::{EventType, SecurityEvent};
use securitai_risk::{AnalysisStatus, RiskAssessment};
use serde::Serialize;

/// Everything the caller needs to explain, log and audit one decision.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct PolicyOutcome {
    pub decision: PolicyDecision,
    pub reason: String,
    /// True when the decision came from the analysis-failure fallback.
    pub analysis_failure: bool,
    /// True when a Premium advanced override was actually applied.
    pub advanced_applied: bool,
    /// True when advanced overrides existed but the entitlement denied them.
    pub advanced_ignored: bool,
    pub thresholds: PolicyThresholds,
    pub matched_rule_ids: Vec<String>,
    /// Ceiling that limited this event, when one applied. A block gate may
    /// not promote a hold above this ceiling.
    pub applied_max_decision: Option<PolicyDecision>,
}

#[derive(Debug, Default, Clone, Copy)]
pub struct PolicyEngine;

impl PolicyEngine {
    pub fn new() -> Self {
        Self
    }

    pub fn decide(
        &self,
        policy: &Policy,
        entitlement: &dyn Entitlement,
        event: &SecurityEvent,
        assessment: &RiskAssessment,
        matched_rule_ids: Vec<String>,
    ) -> PolicyOutcome {
        let advanced = policy.advanced.as_ref();
        let advanced_applied = advanced.is_some() && entitlement.allows_advanced_policy();
        let advanced_ignored = advanced.is_some() && !advanced_applied;

        let thresholds = if advanced_applied {
            advanced
                .and_then(|advanced| advanced.thresholds.clone())
                .unwrap_or_else(|| policy.thresholds.clone())
        } else {
            policy.thresholds.clone()
        };

        let advanced_override = if advanced_applied {
            advanced.and_then(|advanced| {
                advanced
                    .overrides
                    .iter()
                    .find(|entry| entry.event_type == event.event_type)
            })
        } else {
            None
        };
        let basic_override = policy.failure_policy_for(event.event_type);

        // Web traffic is decided per direction: a permitted request says
        // nothing about whether its response is safe to deliver.
        let direction = if event.event_type.is_http_response() {
            Some(&policy.http.response)
        } else if matches!(
            event.event_type,
            EventType::HttpRequest | EventType::ApiRequest
        ) {
            Some(&policy.http.request)
        } else {
            None
        };

        let failure_decision = advanced_override
            .and_then(|entry| entry.on_analysis_failure)
            .or_else(|| direction.and_then(|entry| entry.on_analysis_failure))
            .or_else(|| basic_override.and_then(|entry| entry.on_analysis_failure))
            .unwrap_or_else(|| default_failure_decision(event.event_type));

        let direction_cap = direction.and_then(|entry| entry.max_decision);
        let max_decision = match (advanced_applied, advanced_override) {
            (true, Some(entry)) => entry.max_decision.or(direction_cap),
            _ => direction_cap,
        };

        let mut outcome = PolicyOutcome {
            decision: PolicyDecision::Allow,
            reason: String::new(),
            analysis_failure: false,
            advanced_applied,
            advanced_ignored,
            thresholds: thresholds.clone(),
            matched_rule_ids,
            applied_max_decision: max_decision,
        };

        if assessment.status == AnalysisStatus::Failed {
            outcome.decision = failure_decision;
            if let Some(cap) = max_decision {
                outcome.decision = outcome.decision.capped_at(cap);
            }
            outcome.analysis_failure = true;
            outcome.reason = format!(
                "analysis unavailable (source: {}, status: {}); fallback policy for {} is {}",
                assessment.analysis_source,
                assessment.status.as_str(),
                event.event_type,
                outcome.decision.as_str()
            );
            return outcome;
        }

        let risk = assessment.risk_score;
        let confidence = assessment.confidence;

        // Confidence gates the *action*, never invents risk. A zero-risk event
        // from a weak channel is logged, not held: holding every benign remote
        // observation would make the default policy unusable, and a genuinely
        // broken analyser is already surfaced as `AnalysisStatus::Failed`.
        let (mut decision, reason) = if risk > thresholds.hold_max {
            if confidence >= thresholds.min_confidence_block {
                (
                    PolicyDecision::Block,
                    format!(
                        "risk {risk:.1} above the block threshold {:.1} with sufficient confidence {confidence:.2}",
                        thresholds.hold_max
                    ),
                )
            } else {
                (
                    PolicyDecision::Hold,
                    format!(
                        "risk {risk:.1} is above the block threshold {:.1} but confidence {confidence:.2} is below {:.2}",
                        thresholds.hold_max, thresholds.min_confidence_block
                    ),
                )
            }
        } else if risk > thresholds.log_max {
            let limited = if confidence < thresholds.min_confidence_allow {
                "; additional inspection needed because confidence is low"
            } else {
                ""
            };
            (
                PolicyDecision::Hold,
                format!(
                    "risk {risk:.1} in the review band ({:.1}, {:.1}]; confidence {confidence:.2}{limited}",
                    thresholds.log_max, thresholds.hold_max
                ),
            )
        } else if risk > thresholds.allow_max {
            (
                PolicyDecision::AllowAndLog,
                format!(
                    "risk {risk:.1} in the low-risk band ({:.1}, {:.1}]",
                    thresholds.allow_max, thresholds.log_max
                ),
            )
        } else if confidence >= thresholds.min_confidence_allow {
            (
                PolicyDecision::Allow,
                format!(
                    "risk {risk:.1} at or below the allow threshold {:.1}",
                    thresholds.allow_max
                ),
            )
        } else {
            (
                PolicyDecision::AllowAndLog,
                format!(
                    "risk {risk:.1} is below the allow threshold {:.1} but confidence {confidence:.2} is below {:.2}: logged for review",
                    thresholds.allow_max, thresholds.min_confidence_allow
                ),
            )
        };

        // A partially failed analysis is not allowed to look as clean as a
        // complete one: keep at least a log entry.
        if assessment.status == AnalysisStatus::Partial {
            let upgraded = decision.at_least(PolicyDecision::AllowAndLog);
            if upgraded != decision {
                decision = upgraded;
            }
        }

        if let Some(cap) = max_decision {
            decision = decision.capped_at(cap);
        }

        outcome.decision = decision;
        outcome.reason = reason;

        // macOS Finder opens the LSA pipe (\lsarpc) on IPC$ during every
        // normal mount.  The SMB structural model scores that CREATE as an
        // attack, so an lsarpc request must always reach the server.  Keep
        // the event, its risk score and the matched rules for review, but
        // never close the connection for it.
        if outcome.decision == PolicyDecision::Block && is_smb_lsarpc_request(event) {
            outcome.decision = PolicyDecision::Hold;
            outcome.reason = format!(
                "{}; SMB lsarpc request always passes through the SMB gateway",
                outcome.reason
            );
        }

        // macOS opens this exact AFP metadata stream during ordinary SMB
        // access. Keep an AI-only positive for a read-only open visible for
        // review, but do not let it close the share; matched rules and
        // requests with mutating or executable access retain their decision.
        if outcome.decision == PolicyDecision::Block
            && outcome.matched_rule_ids.is_empty()
            && assessment.status == AnalysisStatus::Complete
            && is_smb_afp_metadata_open(event)
        {
            outcome.decision = PolicyDecision::Hold;
            outcome.reason = format!(
                "{}; read-only SMB AFP_AfpInfo metadata open passed through for review",
                outcome.reason
            );
        }

        // Finder also opens read-only `com.apple.*` metadata streams (for
        // example the folder icon stream) while browsing an SMB share.
        // Keep an AI-only positive for those read-only Apple metadata opens
        // visible for review; matched rules, writes, executable streams,
        // admin shares and IPC$ retain their decision.
        if outcome.decision == PolicyDecision::Block
            && outcome.matched_rule_ids.is_empty()
            && assessment.status == AnalysisStatus::Complete
            && is_smb_apple_metadata_open(event)
        {
            outcome.decision = PolicyDecision::Hold;
            outcome.reason = format!(
                "{}; SMB Apple metadata stream open passed through for review",
                outcome.reason
            );
        }

        // Finder overwrites, moves and deletes files with delete-disposition
        // SET_INFO and delete-on-close CREATE requests. The structural model
        // scores every delete near 1.0. Keep the request visible for review
        // instead of closing the share when no rule matched and no other
        // high-risk sign is present.
        if outcome.decision == PolicyDecision::Block
            && outcome.matched_rule_ids.is_empty()
            && assessment.status == AnalysisStatus::Complete
            && is_smb_normal_delete_request(event)
        {
            outcome.decision = PolicyDecision::Hold;
            outcome.reason = format!(
                "{}; normal SMB delete request on a shared folder passed through for review",
                outcome.reason
            );
        }

        // The SMB structural model is trained on synthetic attack traces.
        // Ordinary Finder sequences (a metadata write followed by a folder
        // open or SET_INFO) land just above its 0.5 decision threshold.
        // An AI-only positive at that probability must stay visible for
        // review, not close a live SMB session.  Only high-confidence
        // structural positives keep the block when no rule matched.
        if outcome.decision == PolicyDecision::Block
            && outcome.matched_rule_ids.is_empty()
            && assessment.status == AnalysisStatus::Complete
            && is_smb_low_confidence_ai_positive(event, assessment)
        {
            let probability = smb_structural_probability(assessment).unwrap_or(0.0);
            outcome.decision = PolicyDecision::Hold;
            outcome.reason = format!(
                "{}; AI-only SMB positive (p={probability:.2}) is below the {SMB_AI_ONLY_BLOCK_MIN_PROBABILITY:.2} block bar on a normal share and passed through for review",
                outcome.reason
            );
        }

        // No hard-coded shape allow-list.  A single static-model view is not
        // enough to block a web request: after a domain shift it flags
        // ordinary business JSON (addresses, Korean HTML, telemetry, CSV) as
        // attacks.  The semantic model is a second, independent view of the
        // same payload.  Keep the AI-only block only when semantic analysis
        // also says `attack`; static-only positives fall back to review and
        // rules are never downgraded.  This restores the semantic model's
        // authority without a structure allow-list.
        if outcome.decision == PolicyDecision::Block
            && outcome.matched_rule_ids.is_empty()
            && matches!(
                event.event_type,
                EventType::HttpRequest | EventType::ApiRequest
            )
            && !semantic_attack(&assessment)
        {
            outcome.decision = PolicyDecision::AllowAndLog;
            outcome.reason =
                "AI-only web positive without a matching rule or semantic attack; logged for review"
                    .to_string();
        }

        outcome
    }
}

/// True for an SMB client request that targets the LSA named pipe
/// (`\lsarpc`) on IPC$.  The SMB proxy must forward these requests.
pub fn is_smb_lsarpc_request(event: &SecurityEvent) -> bool {
    if !matches!(event.event_type, EventType::NetworkConnection) {
        return false;
    }
    if !event
        .feature_str("protocol")
        .is_some_and(|protocol| protocol.eq_ignore_ascii_case("smb"))
    {
        return false;
    }
    if event
        .feature_str("smb_direction")
        .is_some_and(|direction| !direction.eq_ignore_ascii_case("request"))
    {
        return false;
    }
    let pipe = event
        .feature_str("smb_pipe")
        .is_some_and(|pipe| pipe.eq_ignore_ascii_case("lsarpc"));
    let path = event
        .feature_str("smb_share")
        .is_some_and(|share| share.eq_ignore_ascii_case("IPC$"))
        && event
            .feature_str("smb_path")
            .is_some_and(|path| path.eq_ignore_ascii_case("lsarpc"));
    pipe || path
}

/// True only for a read-only SMB CREATE of macOS's AFP metadata stream on a
/// normal share. This shape is passed through for review rather than blocked
/// on an AI-only positive.
pub fn is_smb_afp_metadata_open(event: &SecurityEvent) -> bool {
    if !matches!(event.event_type, EventType::NetworkConnection)
        || !event
            .feature_str("protocol")
            .is_some_and(|protocol| protocol.eq_ignore_ascii_case("smb"))
        || !event
            .feature_str("smb_direction")
            .is_some_and(|direction| direction.eq_ignore_ascii_case("request"))
        || !event
            .feature_str("smb_command")
            .is_some_and(|command| command.eq_ignore_ascii_case("create"))
        || !event
            .feature_str("smb_path")
            .is_some_and(|path| path.eq_ignore_ascii_case(":AFP_AfpInfo"))
        || event
            .feature("smb_ads")
            .and_then(serde_json::Value::as_bool)
            != Some(true)
        || event
            .feature("smb_admin_share")
            .and_then(serde_json::Value::as_bool)
            != Some(false)
        || event
            .feature("smb_executable")
            .and_then(serde_json::Value::as_bool)
            != Some(false)
        || event
            .feature("smb_delete_on_close")
            .and_then(serde_json::Value::as_bool)
            != Some(false)
        || event.feature_i64("smb_create_disposition") != Some(1)
        || event
            .feature("smb_truncated")
            .and_then(serde_json::Value::as_bool)
            != Some(false)
        || event
            .feature("smb_opaque")
            .and_then(serde_json::Value::as_bool)
            != Some(false)
    {
        return false;
    }

    let Some(share) = event.feature_str("smb_share") else {
        return false;
    };
    if share.is_empty() || share.eq_ignore_ascii_case("IPC$") {
        return false;
    }

    let admin_tree = event
        .feature("smb_seq_admin")
        .and_then(serde_json::Value::as_bool);
    let service_pipe = event
        .feature("smb_seq_service_pipe")
        .and_then(serde_json::Value::as_bool);
    let ipc_lsarpc_only = event
        .feature("smb_seq_ipc_lsarpc_only")
        .and_then(serde_json::Value::as_bool)
        == Some(true);
    if admin_tree.is_none()
        || service_pipe.is_none()
        || ((admin_tree == Some(true) || service_pipe == Some(true)) && !ipc_lsarpc_only)
    {
        return false;
    }

    for feature in [
        "smb_seq_write",
        "smb_seq_exec_write",
        "smb_seq_shadow",
        "smb_seq_rename_exec",
    ] {
        if event.feature(feature).and_then(serde_json::Value::as_bool) != Some(false) {
            return false;
        }
    }

    // FILE_WRITE_DATA, FILE_APPEND_DATA, FILE_WRITE_EA, FILE_DELETE_CHILD,
    // FILE_EXECUTE, FILE_WRITE_ATTRIBUTES, DELETE, WRITE_DAC, WRITE_OWNER,
    // ACCESS_SYSTEM_SECURITY, MAXIMUM_ALLOWED, GENERIC_ALL/EXECUTE/WRITE.
    const MUTATING_OR_EXECUTABLE_ACCESS: u32 = 0x730D_0176;
    let Some(access) = event.feature_i64("smb_desired_access") else {
        return false;
    };
    access >= 0 && (access as u32) & MUTATING_OR_EXECUTABLE_ACCESS == 0
}

/// True only for an SMB CREATE of a macOS Finder metadata stream
/// (`com.apple.*` or `AFP_AfpInfo`) on a normal share. Finder reads these
/// streams while browsing and writes them (for example
/// `com.apple.provenance`) while copying files. Executable streams,
/// delete-on-close, admin shares, IPC$, anonymous sessions and the other
/// high-risk structural signs never match.
pub fn is_smb_apple_metadata_open(event: &SecurityEvent) -> bool {
    if !matches!(event.event_type, EventType::NetworkConnection)
        || !event
            .feature_str("protocol")
            .is_some_and(|protocol| protocol.eq_ignore_ascii_case("smb"))
        || !event
            .feature_str("smb_direction")
            .is_some_and(|direction| direction.eq_ignore_ascii_case("request"))
        || !event
            .feature_str("smb_command")
            .is_some_and(|command| command.eq_ignore_ascii_case("create"))
        || event
            .feature("smb_ads")
            .and_then(serde_json::Value::as_bool)
            != Some(true)
        || event
            .feature("smb_admin_share")
            .and_then(serde_json::Value::as_bool)
            != Some(false)
        || event
            .feature("smb_executable")
            .and_then(serde_json::Value::as_bool)
            != Some(false)
        || event
            .feature("smb_delete_on_close")
            .and_then(serde_json::Value::as_bool)
            != Some(false)
        || event
            .feature("smb_pass_the_hash")
            .and_then(serde_json::Value::as_bool)
            != Some(false)
        || event
            .feature("smb_anonymous")
            .and_then(serde_json::Value::as_bool)
            != Some(false)
        || event
            .feature("smb_fsrvp")
            .and_then(serde_json::Value::as_bool)
            != Some(false)
        || event
            .feature("smb_seq_exec_write")
            .and_then(serde_json::Value::as_bool)
            != Some(false)
        || event
            .feature("smb_seq_shadow")
            .and_then(serde_json::Value::as_bool)
            != Some(false)
        || event
            .feature("smb_seq_rename_exec")
            .and_then(serde_json::Value::as_bool)
            != Some(false)
        || event.feature_i64("smb_create_disposition") != Some(1)
        || event
            .feature("smb_truncated")
            .and_then(serde_json::Value::as_bool)
            != Some(false)
        || event
            .feature("smb_opaque")
            .and_then(serde_json::Value::as_bool)
            != Some(false)
    {
        return false;
    }

    let Some(share) = event.feature_str("smb_share") else {
        return false;
    };
    if share.is_empty() || share.eq_ignore_ascii_case("IPC$") {
        return false;
    }

    let Some(path) = event.feature_str("smb_path") else {
        return false;
    };
    let Some((_, stream)) = path.rsplit_once(':') else {
        return false;
    };
    let stream = stream.split('#').next().unwrap_or(stream);
    let apple_stream = stream.eq_ignore_ascii_case("AFP_AfpInfo")
        || stream.to_ascii_lowercase().starts_with("com.apple.");
    !stream.is_empty() && apple_stream
}

/// True only for a normal SMB delete or overwrite request on a shared
/// folder: a `SET_INFO` delete-disposition request or a `CREATE` with
/// FILE_DELETE_ON_CLOSE. Finder sends these while it overwrites or removes
/// files on a share. Rules, admin shares, IPC$, ADS, executable paths,
/// anonymous or pass-the-hash sessions, FSRVP, shadow copies, rename
/// sequences and rename requests with a target never match.
pub fn is_smb_normal_delete_request(event: &SecurityEvent) -> bool {
    if !matches!(event.event_type, EventType::NetworkConnection)
        || !event
            .feature_str("protocol")
            .is_some_and(|protocol| protocol.eq_ignore_ascii_case("smb"))
        || !event
            .feature_str("smb_direction")
            .is_some_and(|direction| direction.eq_ignore_ascii_case("request"))
        || !event.feature_str("smb_command").is_some_and(|command| {
            command.eq_ignore_ascii_case("set_info") || command.eq_ignore_ascii_case("create")
        })
        || event
            .feature("smb_delete_on_close")
            .and_then(serde_json::Value::as_bool)
            != Some(true)
        || event
            .feature("smb_admin_share")
            .and_then(serde_json::Value::as_bool)
            != Some(false)
        || event
            .feature("smb_ads")
            .and_then(serde_json::Value::as_bool)
            != Some(false)
        || event
            .feature("smb_executable")
            .and_then(serde_json::Value::as_bool)
            != Some(false)
        || event
            .feature("smb_pass_the_hash")
            .and_then(serde_json::Value::as_bool)
            != Some(false)
        || event
            .feature("smb_anonymous")
            .and_then(serde_json::Value::as_bool)
            != Some(false)
        || event
            .feature("smb_fsrvp")
            .and_then(serde_json::Value::as_bool)
            != Some(false)
        || event
            .feature("smb_seq_exec_write")
            .and_then(serde_json::Value::as_bool)
            != Some(false)
        || event
            .feature("smb_seq_shadow")
            .and_then(serde_json::Value::as_bool)
            != Some(false)
        || event
            .feature("smb_seq_rename_exec")
            .and_then(serde_json::Value::as_bool)
            != Some(false)
        || event.feature_str("smb_rename_to").is_some()
    {
        return false;
    }

    let Some(share) = event.feature_str("smb_share") else {
        return false;
    };
    !share.is_empty() && !share.eq_ignore_ascii_case("IPC$")
}

/// Minimum SMB structural-model probability for an AI-only block on a live
/// SMB session. Normal Finder and SMB client traffic after a write scores up
/// to about 0.97 in the structural model (for example an IPC$ DFS referral
/// followed by seq_admin_tree + seq_write + SET_INFO), while the model's
/// dangerous combinations score 0.98 or higher. Without a deterministic rule,
/// only those high-confidence positives should close the connection.
const SMB_AI_ONLY_BLOCK_MIN_PROBABILITY: f64 = 0.98;

/// Extensions that the SMB structural model treats as a ransomware rename.
const SMB_RANSOM_EXTENSIONS: &[&str] = &[
    "locked",
    "encrypted",
    "crypt",
    "ransom",
    "pay",
    "enc",
    "zepto",
    "locky",
    "wncry",
    "cerber",
];

/// Extensions that the SMB structural model and proxy treat as executable or
/// script payloads.
const SMB_EXECUTABLE_EXTENSIONS: &[&str] = &[
    "exe", "dll", "scr", "msi", "com", "pif", "bat", "cmd", "ps1", "vbs", "js", "hta", "jar", "py",
    "sh", "lnk",
];

fn smb_extension(path: &str) -> Option<String> {
    let name = path.rsplit(['\\', '/']).next()?;
    let (_, extension) = name.rsplit_once('.')?;
    Some(extension.to_ascii_lowercase())
}

/// True when an SMB request carries an explicit high-risk structural sign.
/// Such a request keeps its block even when the model probability is below the
/// AI-only bar, so a benign-looking score cannot weaken these signals.
fn is_smb_high_risk_structural_request(event: &SecurityEvent) -> bool {
    for feature in [
        "smb_delete_on_close",
        "smb_ads",
        "smb_executable",
        "smb_pass_the_hash",
        "smb_anonymous",
        "smb_fsrvp",
        "smb_seq_exec_write",
        "smb_seq_shadow",
        "smb_seq_rename_exec",
    ] {
        if event.feature(feature).and_then(serde_json::Value::as_bool) != Some(true) {
            continue;
        }
        // A read-only macOS Finder metadata stream is the one ADS shape
        // that normal browsing produces. Every other ADS keeps the block.
        if feature == "smb_ads" && is_smb_apple_metadata_open(event) {
            continue;
        }
        // Finder's normal delete and overwrite requests carry a delete
        // disposition. They stay eligible for the review guard below only
        // when no other high-risk sign is present.
        if feature == "smb_delete_on_close" && is_smb_normal_delete_request(event) {
            continue;
        }
        return true;
    }
    event.feature_str("smb_rename_to").is_some_and(|target| {
        smb_extension(target).is_some_and(|extension| {
            SMB_RANSOM_EXTENSIONS.contains(&extension.as_str())
                || SMB_EXECUTABLE_EXTENSIONS.contains(&extension.as_str())
        })
    })
}

fn smb_structural_probability(assessment: &RiskAssessment) -> Option<f64> {
    assessment
        .contributions
        .iter()
        .find(|contribution| contribution.analyzer == "ai-smb-structural")
        .and_then(|contribution| contribution.detail.as_ref())
        .and_then(|detail| detail.get("probability"))
        .and_then(serde_json::Value::as_f64)
}

/// True for an SMB request on a normal (non-admin) share whose block comes
/// only from a low-confidence SMB structural model positive.
pub fn is_smb_low_confidence_ai_positive(
    event: &SecurityEvent,
    assessment: &RiskAssessment,
) -> bool {
    if !matches!(event.event_type, EventType::NetworkConnection) {
        return false;
    }
    if !event
        .feature_str("protocol")
        .is_some_and(|protocol| protocol.eq_ignore_ascii_case("smb"))
    {
        return false;
    }
    if event.feature_str("smb_command").is_none() {
        return false;
    }
    if event
        .feature_str("smb_direction")
        .is_some_and(|direction| !direction.eq_ignore_ascii_case("request"))
    {
        return false;
    }
    if event
        .feature("smb_admin_share")
        .and_then(serde_json::Value::as_bool)
        == Some(true)
    {
        return false;
    }
    if event
        .feature_str("smb_share")
        .is_some_and(|share| share.eq_ignore_ascii_case("IPC$"))
    {
        return false;
    }
    if is_smb_high_risk_structural_request(event) {
        return false;
    }
    smb_structural_probability(assessment)
        .is_some_and(|probability| probability < SMB_AI_ONLY_BLOCK_MIN_PROBABILITY)
}

/// The semantic bundle carries `block_threshold`, calibrated on a separate
/// normal corpus with a false-positive budget.  The policy reads it from the
/// analyser detail rather than hard-coding a score chosen on the benchmark,
/// so changing the model/calibration changes the decision without a code
/// change.  A bundle without the field cannot grant an AI-only block.
fn semantic_attack(assessment: &RiskAssessment) -> bool {
    assessment.contributions.iter().any(|contribution| {
        if contribution.analyzer != "ai-http-semantic" {
            return false;
        }
        let Some(detail) = contribution.detail.as_ref() else {
            return false;
        };
        let threshold = detail
            .get("block_threshold")
            .and_then(|value| value.as_f64());
        let probability = detail.get("probability").and_then(|value| value.as_f64());
        detail.get("prediction").and_then(|value| value.as_str()) == Some("attack")
            && threshold
                .zip(probability)
                .is_some_and(|(threshold, probability)| probability >= threshold)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::entitlement::StaticEntitlement;
    use crate::model::{AdvancedPolicy, EventTypePolicy};
    use securitai_core::{EventSource, EventType, Evidence, Recommendation, SecurityEvent};
    use securitai_risk::{AnalysisStatus, AnalyzerContribution};

    fn semantic_contribution(
        prediction: &str,
        probability: f64,
        block_threshold: f64,
    ) -> AnalyzerContribution {
        AnalyzerContribution {
            analyzer: "ai-http-semantic".to_string(),
            risk_score: 98.0,
            confidence: 0.95,
            weight: 0.98,
            status: AnalysisStatus::Complete,
            error: None,
            detail: Some(serde_json::json!({
                "prediction": prediction,
                "probability": probability,
                "block_threshold": block_threshold
            })),
        }
    }

    #[test]
    fn ai_only_web_block_needs_a_semantic_attack() {
        let policy = Policy::free_default();

        let mut below = assessment(98.0, 0.95);
        below
            .contributions
            .push(semantic_contribution("attack", 0.9998, 0.9999));
        let logged = PolicyEngine::new().decide(
            &policy,
            &StaticEntitlement::free(),
            &event(EventType::HttpRequest),
            &below,
            vec![],
        );
        assert_eq!(logged.decision, PolicyDecision::AllowAndLog);

        let mut above = assessment(98.0, 0.95);
        above
            .contributions
            .push(semantic_contribution("attack", 0.99995, 0.9999));
        let blocked = PolicyEngine::new().decide(
            &policy,
            &StaticEntitlement::free(),
            &event(EventType::HttpRequest),
            &above,
            vec![],
        );
        assert_eq!(blocked.decision, PolicyDecision::Block);

        let mut no_bundle = assessment(98.0, 0.95);
        no_bundle
            .contributions
            .push(semantic_contribution("attack", 1.0, 1.0));
        no_bundle.contributions[1].detail = Some(serde_json::json!({
            "prediction": "attack",
            "probability": 1.0
        }));
        let logged_without_threshold = PolicyEngine::new().decide(
            &policy,
            &StaticEntitlement::free(),
            &event(EventType::HttpRequest),
            &no_bundle,
            vec![],
        );
        assert_eq!(
            logged_without_threshold.decision,
            PolicyDecision::AllowAndLog
        );
    }

    fn event(event_type: EventType) -> SecurityEvent {
        let mut event = SecurityEvent::new(EventSource::Endpoint, event_type);
        if event_type.is_http() {
            event = event
                .with_feature("method", "GET")
                .with_feature("url", "https://example.test/item");
        }
        if event_type.is_file() {
            event = event.with_feature("path", "/tmp/report.pdf");
        }
        if event_type.is_process() {
            event = event.with_feature("path", "/tmp/installer.sh");
        }
        event
    }

    fn assessment(risk: f32, confidence: f32) -> RiskAssessment {
        RiskAssessment {
            risk_score: risk,
            confidence,
            uncertainty: 1.0 - confidence,
            evidence: vec![Evidence::new("rule:test", "test evidence", risk / 100.0)],
            recommended_action: if risk > 80.0 {
                Recommendation::Block
            } else {
                Recommendation::Allow
            },
            analysis_source: "rules".to_string(),
            status: AnalysisStatus::Complete,
            contributions: vec![AnalyzerContribution {
                analyzer: "rules".to_string(),
                risk_score: risk,
                confidence,
                weight: 1.0,
                status: AnalysisStatus::Complete,
                error: None,
                detail: None,
            }],
        }
    }

    fn decide(event_type: EventType, risk: f32, confidence: f32) -> PolicyOutcome {
        let policy = Policy::free_default();
        PolicyEngine::new().decide(
            &policy,
            &StaticEntitlement::free(),
            &event(event_type),
            &assessment(risk, confidence),
            vec!["rule.test".to_string()],
        )
    }

    #[test]
    fn normal_event_is_allowed() {
        let outcome = decide(EventType::FileCreated, 0.0, 0.7);
        assert_eq!(outcome.decision, PolicyDecision::Allow);
        assert!(!outcome.analysis_failure);
    }

    #[test]
    fn low_risk_is_allowed_and_logged() {
        let outcome = decide(EventType::FileCreated, 30.0, 0.75);
        assert_eq!(outcome.decision, PolicyDecision::AllowAndLog);
    }

    #[test]
    fn mid_risk_is_held_for_review() {
        let outcome = decide(EventType::ProcessExecution, 60.0, 0.8);
        assert_eq!(outcome.decision, PolicyDecision::Hold);
    }

    #[test]
    fn strong_evidence_is_blocked() {
        let outcome = decide(EventType::HttpRequest, 88.0, 0.85);
        assert_eq!(outcome.decision, PolicyDecision::Block);
        assert_eq!(outcome.matched_rule_ids, vec!["rule.test".to_string()]);
    }

    #[test]
    fn ai_only_web_block_is_logged_not_blocked() {
        let policy = Policy::free_default();
        let http = PolicyEngine::new().decide(
            &policy,
            &StaticEntitlement::free(),
            &event(EventType::HttpRequest),
            &assessment(98.0, 0.95),
            vec![],
        );
        assert_eq!(http.decision, PolicyDecision::AllowAndLog);
        assert!(
            http.reason.contains("AI-only web positive"),
            "{}",
            http.reason
        );

        let with_rule = PolicyEngine::new().decide(
            &policy,
            &StaticEntitlement::free(),
            &event(EventType::HttpRequest),
            &assessment(98.0, 0.95),
            vec!["sec.http.xss".to_string()],
        );
        assert_eq!(with_rule.decision, PolicyDecision::Block);

        // Non-web events keep the AI-only block: this change removes the
        // unilateral block only where the HTTP rules can corroborate it.
        let file = PolicyEngine::new().decide(
            &policy,
            &StaticEntitlement::free(),
            &event(EventType::FileCreated),
            &assessment(98.0, 0.95),
            vec![],
        );
        assert_eq!(file.decision, PolicyDecision::Block);
    }

    #[test]
    fn smb_lsarpc_request_is_never_blocked() {
        let policy = Policy::free_default();
        let mut lsarpc = event(EventType::NetworkConnection)
            .with_feature("protocol", "smb")
            .with_feature("smb_direction", "request")
            .with_feature("smb_share", "IPC$")
            .with_feature("smb_path", "lsarpc")
            .with_feature("smb_pipe", "lsarpc");
        let outcome = PolicyEngine::new().decide(
            &policy,
            &StaticEntitlement::free(),
            &lsarpc,
            &assessment(96.0, 0.9),
            vec!["sec.smb.service-pipe".to_string()],
        );
        assert_eq!(outcome.decision, PolicyDecision::Hold);
        assert!(
            outcome.reason.contains("SMB lsarpc request always passes"),
            "{}",
            outcome.reason
        );

        // Another service pipe keeps the normal block.
        lsarpc = lsarpc
            .with_feature("smb_path", "svcctl")
            .with_feature("smb_pipe", "svcctl");
        let other = PolicyEngine::new().decide(
            &policy,
            &StaticEntitlement::free(),
            &lsarpc,
            &assessment(96.0, 0.9),
            vec!["sec.smb.service-pipe".to_string()],
        );
        assert_eq!(other.decision, PolicyDecision::Block);

        // A response is not a request and keeps the normal block.
        let response = event(EventType::NetworkConnection)
            .with_feature("protocol", "smb")
            .with_feature("smb_direction", "response")
            .with_feature("smb_share", "IPC$")
            .with_feature("smb_path", "lsarpc")
            .with_feature("smb_pipe", "lsarpc");
        let response = PolicyEngine::new().decide(
            &policy,
            &StaticEntitlement::free(),
            &response,
            &assessment(96.0, 0.9),
            vec![],
        );
        assert_eq!(response.decision, PolicyDecision::Block);
    }

    #[test]
    fn read_only_afp_metadata_open_only_softens_ai_only_blocks() {
        let policy = Policy::free_default();
        let afp = event(EventType::NetworkConnection)
            .with_feature("protocol", "smb")
            .with_feature("smb_direction", "request")
            .with_feature("smb_command", "CREATE")
            .with_feature("smb_share", "NAS")
            .with_feature("smb_path", ":AFP_AfpInfo")
            .with_feature("smb_ads", true)
            .with_feature("smb_admin_share", false)
            .with_feature("smb_executable", false)
            .with_feature("smb_delete_on_close", false)
            .with_feature("smb_create_disposition", 1)
            .with_feature("smb_desired_access", 129)
            .with_feature("smb_compound", true)
            .with_feature("smb_truncated", false)
            .with_feature("smb_opaque", false)
            .with_feature("smb_seq_admin", true)
            .with_feature("smb_seq_write", false)
            .with_feature("smb_seq_exec_write", false)
            .with_feature("smb_seq_shadow", false)
            .with_feature("smb_seq_service_pipe", true)
            .with_feature("smb_seq_ipc_lsarpc_only", true)
            .with_feature("smb_seq_rename_exec", false);
        assert!(is_smb_afp_metadata_open(&afp));

        let ai_only = PolicyEngine::new().decide(
            &policy,
            &StaticEntitlement::free(),
            &afp,
            &assessment(96.0, 0.9),
            vec![],
        );
        assert_eq!(ai_only.decision, PolicyDecision::Hold);
        assert!(ai_only.reason.contains("AFP_AfpInfo metadata open"));

        let rule_block = PolicyEngine::new().decide(
            &policy,
            &StaticEntitlement::free(),
            &afp,
            &assessment(96.0, 0.9),
            vec!["sec.smb.ads-executable".to_string()],
        );
        assert_eq!(rule_block.decision, PolicyDecision::Block);

        let dangerous = [
            afp.clone().with_feature("smb_desired_access", 0x82),
            afp.clone().with_feature("smb_desired_access", 0x10000),
            afp.clone().with_feature("smb_delete_on_close", true),
            afp.clone().with_feature("smb_create_disposition", 4),
            afp.clone()
                .with_feature("smb_path", ":payload.exe")
                .with_feature("smb_executable", true),
            afp.clone()
                .with_feature("smb_admin_share", true)
                .with_feature("smb_share", "ADMIN$"),
            afp.clone().with_feature("smb_seq_write", true),
            afp.clone().with_feature("smb_seq_ipc_lsarpc_only", false),
            afp.clone().with_feature("smb_desired_access", 0x0200_0000),
        ];
        for event in dangerous {
            assert!(
                !is_smb_afp_metadata_open(&event),
                "dangerous neighboring request matched the AFP exception: {:?}",
                event.features
            );
            let outcome = PolicyEngine::new().decide(
                &policy,
                &StaticEntitlement::free(),
                &event,
                &assessment(96.0, 0.9),
                vec![],
            );
            assert_eq!(outcome.decision, PolicyDecision::Block);
        }
    }

    fn finder_icon_stream_event() -> SecurityEvent {
        event(EventType::NetworkConnection)
            .with_feature("protocol", "smb")
            .with_feature("smb_direction", "request")
            .with_feature("smb_command", "CREATE")
            .with_feature("smb_share", "NAS")
            .with_feature("smb_path", "00-문서:com.apple.icon.folder#S")
            .with_feature("smb_ads", true)
            .with_feature("smb_admin_share", false)
            .with_feature("smb_executable", false)
            .with_feature("smb_delete_on_close", false)
            .with_feature("smb_create_disposition", 1)
            .with_feature("smb_desired_access", 129)
            .with_feature("smb_compound", true)
            .with_feature("smb_truncated", false)
            .with_feature("smb_opaque", false)
            .with_feature("smb_pass_the_hash", false)
            .with_feature("smb_anonymous", false)
            .with_feature("smb_fsrvp", false)
            .with_feature("smb_seq_admin", true)
            .with_feature("smb_seq_write", true)
            .with_feature("smb_seq_exec_write", false)
            .with_feature("smb_seq_shadow", false)
            .with_feature("smb_seq_service_pipe", true)
            .with_feature("smb_seq_ipc_lsarpc_only", true)
            .with_feature("smb_seq_rename_exec", false)
    }

    #[test]
    fn apple_metadata_stream_open_passes_for_review() {
        let policy = Policy::free_default();
        let engine = PolicyEngine::new();
        let icon = finder_icon_stream_event();
        assert!(is_smb_apple_metadata_open(&icon));
        assert!(!is_smb_high_risk_structural_request(&icon));

        let outcome = engine.decide(
            &policy,
            &StaticEntitlement::free(),
            &icon,
            &smb_structural_assessment(92.0, 0.61, 0.8258),
            vec![],
        );
        assert_eq!(outcome.decision, PolicyDecision::Hold);
        assert!(
            outcome.reason.contains("Apple metadata stream open"),
            "{}",
            outcome.reason
        );

        // macOS copies `com.apple.provenance` with write access.
        let provenance = icon
            .clone()
            .with_feature("smb_path", "blob.bin:com.apple.provenance")
            .with_feature("smb_desired_access", 1114240u32);
        assert!(is_smb_apple_metadata_open(&provenance));
        assert!(!is_smb_high_risk_structural_request(&provenance));
        let outcome = engine.decide(
            &policy,
            &StaticEntitlement::free(),
            &provenance,
            &smb_structural_assessment(92.0, 0.61, 0.5413),
            vec![],
        );
        assert_eq!(outcome.decision, PolicyDecision::Hold);
        assert!(
            outcome.reason.contains("Apple metadata stream open"),
            "{}",
            outcome.reason
        );

        let ruled = engine.decide(
            &policy,
            &StaticEntitlement::free(),
            &icon,
            &smb_structural_assessment(92.0, 0.61, 0.8258),
            vec!["sec.smb.ads-executable".to_string()],
        );
        assert_eq!(ruled.decision, PolicyDecision::Block);

        let dangerous = [
            icon.clone().with_feature("smb_delete_on_close", true),
            icon.clone().with_feature("smb_executable", true),
            icon.clone()
                .with_feature("smb_path", "secret.txt:payload")
                .with_feature("smb_executable", false),
            icon.clone()
                .with_feature("smb_path", "tool.exe:com.apple.icon.folder")
                .with_feature("smb_executable", true),
            icon.clone().with_feature("smb_anonymous", true),
            icon.clone().with_feature("smb_pass_the_hash", true),
            icon.clone().with_feature("smb_fsrvp", true),
            icon.clone().with_feature("smb_seq_exec_write", true),
            icon.clone().with_feature("smb_seq_shadow", true),
            icon.clone().with_feature("smb_seq_rename_exec", true),
            icon.clone()
                .with_feature("smb_admin_share", true)
                .with_feature("smb_share", "ADMIN$"),
            icon.clone().with_feature("smb_share", "IPC$"),
            icon.clone().with_feature("smb_create_disposition", 4),
        ];
        for event in dangerous {
            assert!(
                !is_smb_apple_metadata_open(&event),
                "dangerous neighboring request matched the Apple metadata exception: {:?}",
                event.features
            );
            let outcome = engine.decide(
                &policy,
                &StaticEntitlement::free(),
                &event,
                &smb_structural_assessment(92.0, 0.61, 0.70),
                vec![],
            );
            assert_eq!(outcome.decision, PolicyDecision::Block);
        }
    }

    fn finder_delete_event() -> SecurityEvent {
        event(EventType::NetworkConnection)
            .with_feature("protocol", "smb")
            .with_feature("smb_version", 2)
            .with_feature("smb_direction", "request")
            .with_feature("smb_command", "SET_INFO")
            .with_feature("smb_share", "NAS")
            .with_feature("smb_admin_share", false)
            .with_feature("smb_ads", false)
            .with_feature("smb_executable", false)
            .with_feature("smb_delete_on_close", true)
            .with_feature("smb_compound", true)
            .with_feature("smb_truncated", false)
            .with_feature("smb_opaque", false)
            .with_feature("smb_pass_the_hash", false)
            .with_feature("smb_anonymous", false)
            .with_feature("smb_fsrvp", false)
            .with_feature("smb_seq_admin", true)
            .with_feature("smb_seq_write", true)
            .with_feature("smb_seq_exec_write", false)
            .with_feature("smb_seq_shadow", false)
            .with_feature("smb_seq_service_pipe", true)
            .with_feature("smb_seq_ipc_lsarpc_only", true)
            .with_feature("smb_seq_rename_exec", false)
    }

    #[test]
    fn normal_delete_request_passes_for_review() {
        let policy = Policy::free_default();
        let engine = PolicyEngine::new();
        let delete = finder_delete_event();
        assert!(is_smb_normal_delete_request(&delete));
        assert!(!is_smb_high_risk_structural_request(&delete));

        let outcome = engine.decide(
            &policy,
            &StaticEntitlement::free(),
            &delete,
            &smb_structural_assessment(92.0, 0.65, 0.9975),
            vec![],
        );
        assert_eq!(outcome.decision, PolicyDecision::Hold);
        assert!(
            outcome.reason.contains("normal SMB delete request"),
            "{}",
            outcome.reason
        );

        // smbclient deletes with CREATE FILE_DELETE_ON_CLOSE.
        let create = delete
            .clone()
            .with_feature("smb_command", "CREATE")
            .with_feature("smb_path", "notes.txt")
            .with_feature("smb_desired_access", 65536u32)
            .with_feature("smb_create_options", 4096)
            .with_feature("smb_create_disposition", 1);
        assert!(is_smb_normal_delete_request(&create));
        let outcome = engine.decide(
            &policy,
            &StaticEntitlement::free(),
            &create,
            &smb_structural_assessment(92.0, 0.61, 0.9969),
            vec![],
        );
        assert_eq!(outcome.decision, PolicyDecision::Hold);

        let ruled = engine.decide(
            &policy,
            &StaticEntitlement::free(),
            &delete,
            &smb_structural_assessment(92.0, 0.65, 0.9975),
            vec!["sec.smb.mass-delete".to_string()],
        );
        assert_eq!(ruled.decision, PolicyDecision::Block);

        let dangerous = [
            delete
                .clone()
                .with_feature("smb_admin_share", true)
                .with_feature("smb_share", "ADMIN$"),
            delete.clone().with_feature("smb_share", "IPC$"),
            delete.clone().with_feature("smb_ads", true),
            delete.clone().with_feature("smb_executable", true),
            delete.clone().with_feature("smb_anonymous", true),
            delete.clone().with_feature("smb_pass_the_hash", true),
            delete.clone().with_feature("smb_fsrvp", true),
            delete.clone().with_feature("smb_seq_exec_write", true),
            delete.clone().with_feature("smb_seq_shadow", true),
            delete.clone().with_feature("smb_seq_rename_exec", true),
            delete
                .clone()
                .with_feature("smb_rename_to", "finance\\q3.docx.locked"),
        ];
        for event in dangerous {
            assert!(
                !is_smb_normal_delete_request(&event),
                "dangerous delete matched the normal-delete exception: {:?}",
                event.features
            );
            let outcome = engine.decide(
                &policy,
                &StaticEntitlement::free(),
                &event,
                &smb_structural_assessment(92.0, 0.65, 0.70),
                vec![],
            );
            assert_eq!(outcome.decision, PolicyDecision::Block);
        }
    }

    fn smb_request(command: &str) -> SecurityEvent {
        event(EventType::NetworkConnection)
            .with_feature("protocol", "smb")
            .with_feature("smb_version", 2)
            .with_feature("smb_command", command)
            .with_feature("smb_direction", "request")
            .with_feature("smb_share", "NAS")
            .with_feature("smb_admin_share", false)
            .with_feature("smb_seq_admin", true)
            .with_feature("smb_seq_service_pipe", true)
            .with_feature("smb_seq_write", true)
    }

    fn smb_structural_assessment(risk: f32, confidence: f32, probability: f64) -> RiskAssessment {
        let mut assessment = assessment(risk, confidence);
        assessment.contributions.push(AnalyzerContribution {
            analyzer: "ai-smb-structural".to_string(),
            risk_score: 100.0,
            confidence: 0.9,
            weight: 0.92,
            status: AnalysisStatus::Complete,
            error: None,
            detail: Some(serde_json::json!({
                "probability": probability,
                "prediction": "attack"
            })),
        });
        assessment
    }

    #[test]
    fn low_confidence_ai_only_smb_blocks_pass_through_for_review() {
        let policy = Policy::free_default();
        let engine = PolicyEngine::new();

        for (command, probability) in [
            ("CREATE", 0.7072),
            ("SET_INFO", 0.7262),
            ("CREATE", 0.9157),
            ("SET_INFO", 0.9670),
        ] {
            let outcome = engine.decide(
                &policy,
                &StaticEntitlement::free(),
                &smb_request(command),
                &smb_structural_assessment(92.0, 0.61, probability),
                vec![],
            );
            assert_eq!(outcome.decision, PolicyDecision::Hold, "{command}");
            assert!(
                outcome.reason.contains("AI-only SMB positive"),
                "{}",
                outcome.reason
            );
        }

        let high = engine.decide(
            &policy,
            &StaticEntitlement::free(),
            &smb_request("SET_INFO").with_feature("smb_rename_to", "finance\\q3.docx.locked"),
            &smb_structural_assessment(96.0, 0.95, 0.998),
            vec![],
        );
        assert_eq!(high.decision, PolicyDecision::Block);

        // Explicit dangerous signs keep the block even at a lower probability.
        let dangerous = [
            (
                smb_request("SET_INFO").with_feature("smb_rename_to", "finance\\q3.docx.locked"),
                0.50,
            ),
            (
                smb_request("SET_INFO").with_feature("smb_rename_to", "tools\\run.exe"),
                0.60,
            ),
            (
                smb_request("CREATE").with_feature("smb_delete_on_close", true),
                0.70,
            ),
            (smb_request("CREATE").with_feature("smb_ads", true), 0.70),
            (
                smb_request("CREATE").with_feature("smb_executable", true),
                0.70,
            ),
            (
                smb_request("CREATE").with_feature("smb_seq_shadow", true),
                0.70,
            ),
        ];
        for (event, probability) in dangerous {
            let outcome = engine.decide(
                &policy,
                &StaticEntitlement::free(),
                &event,
                &smb_structural_assessment(92.0, 0.61, probability),
                vec![],
            );
            assert_eq!(
                outcome.decision,
                PolicyDecision::Block,
                "dangerous SMB request was softened: {:?}",
                event.features
            );
        }

        let ruled = engine.decide(
            &policy,
            &StaticEntitlement::free(),
            &smb_request("CREATE"),
            &smb_structural_assessment(92.0, 0.61, 0.7072),
            vec!["sec.smb.service-pipe".to_string()],
        );
        assert_eq!(ruled.decision, PolicyDecision::Block);

        let admin = engine.decide(
            &policy,
            &StaticEntitlement::free(),
            &smb_request("CREATE")
                .with_feature("smb_share", "ADMIN$")
                .with_feature("smb_admin_share", true),
            &smb_structural_assessment(92.0, 0.61, 0.7072),
            vec![],
        );
        assert_eq!(admin.decision, PolicyDecision::Block);
    }

    #[test]
    fn high_risk_without_confidence_is_only_held() {
        let outcome = decide(EventType::HttpRequest, 95.0, 0.55);
        assert_eq!(outcome.decision, PolicyDecision::Hold);
        assert!(outcome.reason.contains("confidence"), "{}", outcome.reason);
    }

    #[test]
    fn very_low_confidence_with_zero_risk_is_logged_not_held() {
        let outcome = decide(EventType::FileCreated, 0.0, 0.2);
        assert_eq!(outcome.decision, PolicyDecision::AllowAndLog);
        assert!(outcome.reason.contains("confidence"), "{}", outcome.reason);
    }

    #[test]
    fn low_confidence_in_the_review_band_is_held() {
        let outcome = decide(EventType::FileCreated, 60.0, 0.2);
        assert_eq!(outcome.decision, PolicyDecision::Hold);
        assert!(
            outcome.reason.contains("additional inspection"),
            "{}",
            outcome.reason
        );
    }

    #[test]
    fn analysis_failure_uses_the_event_type_fallback() {
        let policy = Policy::free_default();
        let mut failed = assessment(0.0, 0.0);
        failed.status = AnalysisStatus::Failed;
        failed.analysis_source = "none".to_string();

        let process = PolicyEngine::new().decide(
            &policy,
            &StaticEntitlement::free(),
            &event(EventType::ProcessExecution),
            &failed,
            vec![],
        );
        assert_eq!(process.decision, PolicyDecision::Hold);
        assert!(process.analysis_failure);

        let dns = PolicyEngine::new().decide(
            &policy,
            &StaticEntitlement::free(),
            &event(EventType::DnsQuery),
            &failed,
            vec![],
        );
        assert_eq!(dns.decision, PolicyDecision::AllowAndLog);
        assert_ne!(dns.decision, PolicyDecision::Block);
    }

    #[test]
    fn partial_analysis_is_at_least_logged() {
        let mut partial = assessment(0.0, 0.7);
        partial.status = AnalysisStatus::Partial;
        let policy = Policy::free_default();
        let outcome = PolicyEngine::new().decide(
            &policy,
            &StaticEntitlement::free(),
            &event(EventType::FileCreated),
            &partial,
            vec![],
        );
        assert_eq!(outcome.decision, PolicyDecision::AllowAndLog);
    }

    #[test]
    fn advanced_policy_is_ignored_for_free_users() {
        let mut policy = Policy::free_default();
        policy.advanced = Some(AdvancedPolicy {
            thresholds: Some(PolicyThresholds {
                allow_max: 95.0,
                log_max: 96.0,
                hold_max: 97.0,
                ..PolicyThresholds::default()
            }),
            overrides: vec![EventTypePolicy {
                event_type: EventType::HttpRequest,
                on_analysis_failure: Some(PolicyDecision::Allow),
                max_decision: Some(PolicyDecision::Allow),
            }],
        });
        policy.validate().unwrap();

        let outcome = PolicyEngine::new().decide(
            &policy,
            &StaticEntitlement::free(),
            &event(EventType::HttpRequest),
            &assessment(88.0, 0.85),
            vec!["rule.test".to_string()],
        );
        assert_eq!(outcome.decision, PolicyDecision::Block);
        assert!(outcome.advanced_ignored);
        assert!(!outcome.advanced_applied);
    }

    #[test]
    fn advanced_policy_applies_for_premium_users() {
        let mut policy = Policy::free_default();
        policy.advanced = Some(AdvancedPolicy {
            thresholds: Some(PolicyThresholds {
                allow_max: 95.0,
                log_max: 96.0,
                hold_max: 97.0,
                ..PolicyThresholds::default()
            }),
            overrides: vec![],
        });
        policy.validate().unwrap();

        let outcome = PolicyEngine::new().decide(
            &policy,
            &StaticEntitlement::premium(),
            &event(EventType::HttpRequest),
            &assessment(88.0, 0.85),
            vec![],
        );
        // Relaxed thresholds (allow_max 95) keep a risk-88 request at allow.
        assert_eq!(outcome.decision, PolicyDecision::Allow);
        assert!(outcome.advanced_applied);
    }

    #[test]
    fn advanced_override_can_cap_the_decision() {
        let mut policy = Policy::free_default();
        policy.advanced = Some(AdvancedPolicy {
            thresholds: None,
            overrides: vec![EventTypePolicy {
                event_type: EventType::HttpRequest,
                on_analysis_failure: None,
                max_decision: Some(PolicyDecision::AllowAndLog),
            }],
        });
        policy.validate().unwrap();

        let outcome = PolicyEngine::new().decide(
            &policy,
            &StaticEntitlement::premium(),
            &event(EventType::HttpRequest),
            &assessment(95.0, 0.9),
            vec![],
        );
        assert_eq!(outcome.decision, PolicyDecision::AllowAndLog);
    }
}

//! Structured SMB event classifier.
//!
//! Unlike the TCP payload model, this analyzer never sees raw SMB bytes.  The
//! SMB gateway parses each SMB1/SMB2 message, tracks tree/file context and
//! emits a fixed set of named features (command, share class, path class,
//! access mask, IOCTL, NTLMSSP shape, and the preceding connection sequence).
//! The model is a logistic regression over those indicators, trained in the
//! external training project.
//!
//! The analyzer abstains unless `protocol=smb` and a parsed command are
//! present.  It also abstains for SMB3 encrypted (`opaque`) events: the gateway
//! cannot see the command inside them, so scoring them would be guessing.

use securitai_core::{EventType, Evidence, Recommendation, SecurityEvent};
use securitai_risk::{AnalysisInput, AnalyzerError, AnalyzerOutput, RiskAnalyzer};
use serde::Deserialize;
use serde_json::json;
use std::collections::{HashMap, HashSet};

/// Stable identifier recorded in `analysis_source`.
pub const SMB_STRUCTURAL_ANALYZER_ID: &str = "ai-smb-structural";

const EMBEDDED_MODEL: &str = include_str!("../../../models/ai-smb-structural/model.json");

const EXEC_EXTENSIONS: &[&str] = &["exe", "dll", "scr", "msi", "com", "pif"];
const SCRIPT_EXTENSIONS: &[&str] = &[
    "bat", "cmd", "ps1", "vbs", "js", "hta", "jar", "py", "sh", "lnk",
];
const DOC_EXTENSIONS: &[&str] = &[
    "doc", "docx", "xls", "xlsx", "ppt", "pptx", "pdf", "txt", "csv", "rtf", "odt",
];
const ARCHIVE_EXTENSIONS: &[&str] = &["zip", "rar", "7z", "tar", "gz", "bz2"];
const RANSOM_EXTENSIONS: &[&str] = &[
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
const SERVICE_PIPES: &[&str] = &[
    "svcctl", "winreg", "samr", "lsarpc", "atsvc", "spoolss", "netlogon",
];
const CREDENTIAL_PIPES: &[&str] = &["samr", "winreg", "lsarpc"];

#[derive(Debug, thiserror::Error)]
pub enum SmbStructuralError {
    #[error("invalid embedded SMB structural model: {0}")]
    Model(#[from] serde_json::Error),
    #[error("embedded SMB structural model is inconsistent: {0}")]
    Invalid(&'static str),
}

#[derive(Debug, Clone, Deserialize)]
struct SmbStructuralModel {
    schema: u32,
    model_version: String,
    #[serde(default)]
    trained_at: Option<String>,
    kind: String,
    bias: f64,
    threshold: f64,
    #[serde(default = "default_positive_risk")]
    positive_risk: f64,
    #[serde(default = "default_positive_confidence")]
    positive_confidence: f64,
    #[serde(default)]
    block_threshold: Option<f64>,
    feature_schema: Vec<String>,
    weights: HashMap<String, f64>,
}

fn default_positive_risk() -> f64 {
    100.0
}

fn default_positive_confidence() -> f64 {
    0.90
}

impl SmbStructuralModel {
    fn from_embedded() -> Result<Self, SmbStructuralError> {
        let model: Self = serde_json::from_str(EMBEDDED_MODEL)?;
        if model.schema != 1 || model.kind != "structured-logistic" {
            return Err(SmbStructuralError::Invalid(
                "expected schema 1 and kind structured-logistic",
            ));
        }
        if model.model_version.is_empty()
            || model.weights.is_empty()
            || model.feature_schema.is_empty()
        {
            return Err(SmbStructuralError::Invalid(
                "model version, weights and feature schema must not be empty",
            ));
        }
        if !model.bias.is_finite()
            || !(0.0..=1.0).contains(&model.threshold)
            || !(0.0..=100.0).contains(&model.positive_risk)
            || !(0.0..=1.0).contains(&model.positive_confidence)
            || model
                .block_threshold
                .is_some_and(|threshold| !(0.0..=1.0).contains(&threshold))
        {
            return Err(SmbStructuralError::Invalid(
                "model parameters are outside their valid ranges",
            ));
        }
        let schema: HashSet<&str> = model.feature_schema.iter().map(String::as_str).collect();
        if schema.len() != model.feature_schema.len() {
            return Err(SmbStructuralError::Invalid(
                "feature schema contains duplicate names",
            ));
        }
        if model
            .weights
            .keys()
            .any(|name| !schema.contains(name.as_str()))
        {
            return Err(SmbStructuralError::Invalid(
                "a weight refers to a feature outside the schema",
            ));
        }
        if model.feature_schema.len() != FEATURE_SCHEMA.len()
            || !model
                .feature_schema
                .iter()
                .all(|name| FEATURE_SCHEMA.contains(&name.as_str()))
        {
            return Err(SmbStructuralError::Invalid(
                "the embedded schema differs from the analyzer feature set",
            ));
        }
        if model.weights.values().any(|weight| !weight.is_finite()) {
            return Err(SmbStructuralError::Invalid(
                "a weight is not a finite number",
            ));
        }
        Ok(model)
    }

    fn probability(
        &self,
        features: &[&str],
        schema: &HashSet<&str>,
    ) -> (f64, f64, usize, Vec<String>) {
        let mut sum = self.bias;
        let mut matched = 0usize;
        let mut unknown = Vec::new();
        for feature in features {
            if let Some(weight) = self.weights.get(*feature) {
                sum += weight;
                matched += 1;
            } else if !schema.contains(feature) {
                unknown.push((*feature).to_string());
            }
        }
        let probability = 1.0 / (1.0 + (-sum).exp());
        (probability, sum, matched, unknown)
    }
}

/// The embedded structured SMB classifier.
#[derive(Debug, Clone)]
pub struct SmbStructuralAnalyzer {
    model: SmbStructuralModel,
    schema: HashSet<&'static str>,
}

impl SmbStructuralAnalyzer {
    pub fn from_embedded() -> Result<Self, SmbStructuralError> {
        let model = SmbStructuralModel::from_embedded()?;
        // The schema is owned by the embedded model for validation; the copy
        // here only makes per-event unknown-feature checks cheap.
        let schema: HashSet<&'static str> = model
            .feature_schema
            .iter()
            .filter_map(|name| known_feature_name(name))
            .collect();
        Ok(Self { model, schema })
    }

    pub fn model_version(&self) -> &str {
        &self.model.model_version
    }

    pub fn trained_at(&self) -> Option<&str> {
        self.model.trained_at.as_deref()
    }

    pub fn threshold(&self) -> f64 {
        self.model.threshold
    }

    pub fn score_event(&self, event: &SecurityEvent) -> Option<(f64, f64)> {
        let features = feature_names(event)?;
        let (probability, score, _, _) = self.model.probability(&features, &self.schema);
        Some((probability, score))
    }
}

impl RiskAnalyzer for SmbStructuralAnalyzer {
    fn id(&self) -> &'static str {
        SMB_STRUCTURAL_ANALYZER_ID
    }

    fn reliability(&self) -> f32 {
        0.92
    }

    fn analyze(&self, input: &AnalysisInput<'_>) -> Result<AnalyzerOutput, AnalyzerError> {
        let Some(features) = feature_names(input.event) else {
            return Ok(AnalyzerOutput::new(0.0, 0.0, 1.0));
        };

        let (probability, score, matched, unknown) =
            self.model.probability(&features, &self.schema);
        let positive = probability >= self.model.threshold;
        let risk = if positive {
            self.model.positive_risk
        } else {
            probability * 100.0
        }
        .clamp(0.0, 100.0) as f32;
        let confidence = if positive {
            probability.max(self.model.positive_confidence)
        } else {
            (1.0 - probability).max(0.02)
        } as f32;
        let prediction = if positive { "attack" } else { "normal" };

        let mut top: Vec<(&str, f64)> = features
            .iter()
            .filter_map(|feature| {
                self.model
                    .weights
                    .get(*feature)
                    .map(|weight| (*feature, *weight))
            })
            .collect();
        top.sort_by(|left, right| {
            right
                .1
                .abs()
                .partial_cmp(&left.1.abs())
                .unwrap_or(std::cmp::Ordering::Equal)
        });
        let top: Vec<_> = top
            .into_iter()
            .take(6)
            .map(|(feature, weight)| json!({"feature": feature, "weight": weight}))
            .collect();

        let evidence = vec![
            Evidence::new(
                format!("{SMB_STRUCTURAL_ANALYZER_ID}:label"),
                format!(
                    "SMB structural model predicted '{prediction}' (p={probability:.4}, score={score:.4})"
                ),
                confidence,
            ),
            Evidence::new(
                format!("{SMB_STRUCTURAL_ANALYZER_ID}:model"),
                format!(
                    "{} structured SMB model {}",
                    self.model.model_version,
                    self.model.trained_at.as_deref().unwrap_or("unknown")
                ),
                1.0,
            ),
        ];
        let mut output = AnalyzerOutput::new(risk, confidence, 1.0 - confidence)
            .with_evidence(evidence)
            .with_detail(json!({
                "engine": "smb-structural-logistic",
                "model_id": SMB_STRUCTURAL_ANALYZER_ID,
                "model_version": self.model.model_version,
                "probability": probability,
                "raw_score": score,
                "threshold": self.model.threshold,
                "block_threshold": self.model.block_threshold,
                "prediction": prediction,
                "matched_features": matched,
                "features": features,
                "unknown_features": unknown,
                "top_features": top,
            }));
        output = if positive {
            output.with_recommendation(Recommendation::Block)
        } else {
            output.with_recommendation(Recommendation::Allow)
        };
        Ok(output)
    }
}

/// The structured model is for parsed SMB network events only.
pub fn applies_to(event: &SecurityEvent) -> bool {
    matches!(event.event_type, EventType::NetworkConnection)
        && event
            .feature_str("protocol")
            .is_some_and(|protocol| protocol.eq_ignore_ascii_case("smb"))
        && event.feature_str("smb_command").is_some()
        // The model was trained on request events; response bodies are not a
        // protocol action and are left to the rules.
        && event
            .feature_str("smb_direction")
            .is_none_or(|direction| direction.eq_ignore_ascii_case("request"))
        && !event
            .feature("smb_opaque")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false)
}

fn known_feature_name(name: &str) -> Option<&'static str> {
    FEATURE_SCHEMA
        .iter()
        .copied()
        .find(|feature| *feature == name)
}

/// Every feature the extractor can emit.  Keeping this list in the analyzer
/// means a model/schema mismatch is detected at construction time rather than
/// silently scoring an event with unknown indicators.
const FEATURE_SCHEMA: &[&str] = &[
    "version=1",
    "version=2",
    "version=3",
    "direction=request",
    "direction=response",
    "command=negotiate",
    "command=session_setup",
    "command=tree_connect",
    "command=create",
    "command=read",
    "command=write",
    "command=set_info",
    "command=ioctl",
    "command=close",
    "command=other",
    "share=admin",
    "share=ipc",
    "share=normal",
    "share=unknown",
    "path=exec",
    "path=script",
    "path=doc",
    "path=archive",
    "path=other",
    "path=none",
    "pipe=service",
    "pipe=credential",
    "pipe=other",
    "pipe=none",
    "ioctl=snapshot",
    "ioctl=pipe_transceive",
    "ioctl=fsrvp",
    "ioctl=copychunk",
    "ioctl=validate",
    "ioctl=other",
    "ioctl=none",
    "access=delete",
    "access=write_dac",
    "access=write_owner",
    "access=generic_all",
    "access=write_data",
    "access=none",
    "disposition=supersede",
    "disposition=open",
    "disposition=create",
    "disposition=open_if",
    "disposition=overwrite",
    "disposition=overwrite_if",
    "disposition=none",
    "depth=0",
    "depth=1",
    "depth=2",
    "depth=3plus",
    "data=none",
    "data=small",
    "data=medium",
    "data=large",
    "status=error",
    "signing=required",
    "flag=ads",
    "flag=delete_on_close",
    "flag=pass_the_hash",
    "flag=anonymous",
    "flag=fsrvp",
    "flag=compound",
    "flag=truncated",
    "flag=rename",
    "flag=rename_exec",
    "flag=rename_ransom",
    "flag=admin_exec",
    "seq=admin_tree",
    "seq=write",
    "seq=exec_write",
    "seq=shadow",
    "seq=service_pipe",
    "seq=rename_exec",
];

fn feature_names(event: &SecurityEvent) -> Option<Vec<&'static str>> {
    if !applies_to(event) {
        return None;
    }

    let command = event.feature_str("smb_command")?;
    let direction = event
        .feature_str("smb_direction")
        .unwrap_or("request")
        .to_ascii_lowercase();
    let mut features = Vec::with_capacity(28);

    features.push(match event.feature_i64("smb_version").unwrap_or(2) {
        1 => "version=1",
        2 => "version=2",
        _ => "version=3",
    });
    features.push(if direction == "response" {
        "direction=response"
    } else {
        "direction=request"
    });
    features.push(match command.to_ascii_lowercase().as_str() {
        "negotiate" => "command=negotiate",
        "session_setup" => "command=session_setup",
        "tree_connect" => "command=tree_connect",
        "create" => "command=create",
        "read" => "command=read",
        "write" => "command=write",
        "set_info" => "command=set_info",
        "ioctl" => "command=ioctl",
        "close" => "command=close",
        _ => "command=other",
    });

    let admin = feature_bool(event, "smb_admin_share");
    let share = event.feature_str("smb_share");
    features.push(if admin {
        "share=admin"
    } else if share.is_some_and(|value| value.eq_ignore_ascii_case("IPC$")) {
        "share=ipc"
    } else if share.is_some() {
        "share=normal"
    } else {
        "share=unknown"
    });

    let path = event.feature_str("smb_path");
    features.push(path_class(path));
    features.push(match event.feature_str("smb_pipe") {
        Some(pipe) if is_credential_pipe(pipe) => "pipe=credential",
        Some(pipe) if is_service_pipe(pipe) => "pipe=service",
        Some(_) => "pipe=other",
        None => "pipe=none",
    });
    features.push(ioctl_class(event));
    features.extend(access_features(event.feature_i64("smb_desired_access")));
    features.push(disposition_class(
        event.feature_i64("smb_create_disposition"),
    ));
    features.push(depth_class(path));
    features.push(data_class(event.feature_i64("smb_data_len")));

    if direction == "response" && event.feature_i64("smb_status").unwrap_or(0) != 0 {
        features.push("status=error");
    }
    if feature_bool(event, "smb_signing_required") {
        features.push("signing=required");
    }

    let rename = event.feature_str("smb_rename_to");
    if path.is_some_and(|value| value.contains(':')) {
        features.push("flag=ads");
    }
    if feature_bool(event, "smb_delete_on_close") {
        features.push("flag=delete_on_close");
    }
    if feature_bool(event, "smb_pass_the_hash") {
        features.push("flag=pass_the_hash");
    }
    if feature_bool(event, "smb_anonymous") {
        features.push("flag=anonymous");
    }
    if feature_bool(event, "smb_fsrvp") {
        features.push("flag=fsrvp");
    }
    if feature_bool(event, "smb_compound") {
        features.push("flag=compound");
    }
    if feature_bool(event, "smb_truncated") {
        features.push("flag=truncated");
    }
    if let Some(rename) = rename {
        features.push("flag=rename");
        if is_executable_path(rename) {
            features.push("flag=rename_exec");
        }
        if extension(rename)
            .is_some_and(|extension| RANSOM_EXTENSIONS.contains(&extension.as_str()))
        {
            features.push("flag=rename_ransom");
        }
    }
    if admin && feature_bool(event, "smb_executable") {
        features.push("flag=admin_exec");
    }

    for (feature, key) in [
        ("seq=admin_tree", "smb_seq_admin"),
        ("seq=write", "smb_seq_write"),
        ("seq=exec_write", "smb_seq_exec_write"),
        ("seq=shadow", "smb_seq_shadow"),
        ("seq=service_pipe", "smb_seq_service_pipe"),
        ("seq=rename_exec", "smb_seq_rename_exec"),
    ] {
        if feature_bool(event, key) {
            features.push(feature);
        }
    }
    Some(features)
}

fn feature_bool(event: &SecurityEvent, key: &str) -> bool {
    event
        .feature(key)
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false)
}

fn extension(path: &str) -> Option<String> {
    let name = path.rsplit(['\\', '/']).next()?;
    let (_, extension) = name.rsplit_once('.')?;
    Some(extension.to_ascii_lowercase())
}

fn is_executable_path(path: &str) -> bool {
    extension(path).is_some_and(|extension| {
        EXEC_EXTENSIONS.contains(&extension.as_str())
            || SCRIPT_EXTENSIONS.contains(&extension.as_str())
    })
}

fn is_service_pipe(name: &str) -> bool {
    SERVICE_PIPES.contains(&name.to_ascii_lowercase().as_str())
}

fn is_credential_pipe(name: &str) -> bool {
    CREDENTIAL_PIPES.contains(&name.to_ascii_lowercase().as_str())
}

fn path_class(path: Option<&str>) -> &'static str {
    let Some(path) = path else {
        return "path=none";
    };
    let Some(extension) = extension(path) else {
        return "path=none";
    };
    if EXEC_EXTENSIONS.contains(&extension.as_str()) {
        "path=exec"
    } else if SCRIPT_EXTENSIONS.contains(&extension.as_str()) {
        "path=script"
    } else if DOC_EXTENSIONS.contains(&extension.as_str()) {
        "path=doc"
    } else if ARCHIVE_EXTENSIONS.contains(&extension.as_str()) {
        "path=archive"
    } else {
        "path=other"
    }
}

fn ioctl_class(event: &SecurityEvent) -> &'static str {
    if feature_bool(event, "smb_fsrvp") {
        return "ioctl=fsrvp";
    }
    match event.feature_str("smb_ioctl") {
        None => "ioctl=none",
        Some("FSCTL_SRV_ENUMERATE_SNAPSHOTS") => "ioctl=snapshot",
        Some("FSCTL_PIPE_TRANSCEIVE") => "ioctl=pipe_transceive",
        Some("FSCTL_SRV_COPYCHUNK" | "FSCTL_SRV_COPYCHUNK_WRITE") => "ioctl=copychunk",
        Some("FSCTL_VALIDATE_NEGOTIATE_INFO") => "ioctl=validate",
        Some(_) => "ioctl=other",
    }
}

fn access_features(access: Option<i64>) -> Vec<&'static str> {
    let Some(access) = access else {
        return vec!["access=none"];
    };
    let mut features = Vec::new();
    if access & 0x0001_0000 != 0 {
        features.push("access=delete");
    }
    if access & 0x0004_0000 != 0 {
        features.push("access=write_dac");
    }
    if access & 0x0008_0000 != 0 {
        features.push("access=write_owner");
    }
    if access & 0x1000_0000 != 0 {
        features.push("access=generic_all");
    }
    if access & 0x0000_0002 != 0 {
        features.push("access=write_data");
    }
    if features.is_empty() {
        features.push("access=none");
    }
    features
}

fn disposition_class(disposition: Option<i64>) -> &'static str {
    match disposition {
        Some(0) => "disposition=supersede",
        Some(1) => "disposition=open",
        Some(2) => "disposition=create",
        Some(3) => "disposition=open_if",
        Some(4) => "disposition=overwrite",
        Some(5) => "disposition=overwrite_if",
        _ => "disposition=none",
    }
}

fn depth_class(path: Option<&str>) -> &'static str {
    let depth = path
        .map(|path| path.chars().filter(|character| *character == '\\').count())
        .unwrap_or(0);
    match depth {
        0 => "depth=0",
        1 => "depth=1",
        2 => "depth=2",
        _ => "depth=3plus",
    }
}

fn data_class(length: Option<i64>) -> &'static str {
    match length.unwrap_or(0) {
        length if length <= 0 => "data=none",
        length if length <= 4096 => "data=small",
        length if length <= 1024 * 1024 => "data=medium",
        _ => "data=large",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use securitai_core::{EventSource, SecurityEvent};

    fn smb(command: &str) -> SecurityEvent {
        SecurityEvent::new(EventSource::Network, EventType::NetworkConnection)
            .with_feature("protocol", "smb")
            .with_feature("smb_version", 2)
            .with_feature("smb_command", command)
            .with_feature("smb_direction", "request")
            .with_feature("smb_share", "public")
    }

    #[test]
    fn embedded_smb_model_separates_structural_scenarios() {
        let analyzer = SmbStructuralAnalyzer::from_embedded().unwrap();
        let threshold = analyzer.threshold();

        let benign = [
            smb("read")
                .with_feature("smb_path", "reports/q3.docx")
                .with_feature("smb_data_len", 120_000),
            smb("read")
                .with_feature("smb_share", "ADMIN$")
                .with_feature("smb_admin_share", true)
                .with_feature("smb_path", "logs/app.txt")
                .with_feature("smb_seq_admin", true),
            smb("ioctl").with_feature("smb_ioctl", "FSCTL_SRV_ENUMERATE_SNAPSHOTS"),
            smb("set_info")
                .with_feature("smb_path", "docs/a.docx")
                .with_feature("smb_rename_to", "docs/final.docx")
                .with_feature("smb_seq_write", true),
        ];
        for event in benign {
            let (probability, _) = analyzer.score_event(&event).unwrap();
            assert!(
                probability < threshold,
                "benign SMB event scored {probability}: {}",
                event.feature_str("smb_command").unwrap_or("?")
            );
        }

        let attacks = [
            smb("create")
                .with_feature("smb_share", "ADMIN$")
                .with_feature("smb_admin_share", true)
                .with_feature("smb_path", "PSEXESVC.exe")
                .with_feature("smb_executable", true)
                .with_feature("smb_desired_access", 0x0012_019F)
                .with_feature("smb_create_disposition", 5)
                .with_feature("smb_seq_admin", true),
            smb("set_info")
                .with_feature("smb_share", "finance")
                .with_feature("smb_path", "finance/q3.docx")
                .with_feature("smb_rename_to", "finance/q3.docx.locked")
                .with_feature("smb_delete_on_close", true)
                .with_feature("smb_desired_access", 0x0001_0000)
                .with_feature("smb_seq_write", true),
            smb("ioctl")
                .with_feature("smb_fsrvp", true)
                .with_feature("smb_ioctl", "FSCTL_PIPE_TRANSCEIVE")
                .with_feature("smb_seq_shadow", true),
            smb("session_setup").with_feature("smb_pass_the_hash", true),
            smb("create")
                .with_feature("smb_path", "invoices/a.pdf:payload.exe")
                .with_feature("smb_executable", true),
            smb("session_setup").with_feature("smb_anonymous", true),
        ];
        for event in attacks {
            let (probability, _) = analyzer.score_event(&event).unwrap();
            assert!(
                probability >= threshold,
                "attack SMB event scored {probability}: {}",
                event.feature_str("smb_command").unwrap_or("?")
            );
        }
    }

    #[test]
    fn every_emitted_feature_is_in_the_embedded_schema() {
        let analyzer = SmbStructuralAnalyzer::from_embedded().unwrap();
        let event = smb("create")
            .with_feature("smb_share", "ADMIN$")
            .with_feature("smb_admin_share", true)
            .with_feature("smb_path", "invoices/a.pdf:payload.exe")
            .with_feature("smb_executable", true)
            .with_feature("smb_desired_access", 0x1001_0002)
            .with_feature("smb_create_disposition", 4)
            .with_feature("smb_delete_on_close", true)
            .with_feature("smb_pass_the_hash", true)
            .with_feature("smb_anonymous", true)
            .with_feature("smb_fsrvp", true)
            .with_feature("smb_compound", true)
            .with_feature("smb_truncated", true)
            .with_feature("smb_rename_to", "x.locked")
            .with_feature("smb_seq_admin", true)
            .with_feature("smb_seq_write", true)
            .with_feature("smb_seq_exec_write", true)
            .with_feature("smb_seq_shadow", true)
            .with_feature("smb_seq_service_pipe", true)
            .with_feature("smb_seq_rename_exec", true);
        for feature in feature_names(&event).unwrap() {
            assert!(
                analyzer.schema.contains(feature),
                "analyzer emitted an unknown feature: {feature}"
            );
        }
    }

    #[test]
    fn opaque_and_non_smb_events_abstain() {
        let analyzer = SmbStructuralAnalyzer::from_embedded().unwrap();
        let opaque = smb("SMB3 encrypted").with_feature("smb_opaque", true);
        assert!(analyzer.score_event(&opaque).is_none());
        let response = smb("create").with_feature("smb_direction", "response");
        assert!(analyzer.score_event(&response).is_none());
        let tcp = SecurityEvent::new(EventSource::Network, EventType::NetworkConnection)
            .with_feature("protocol", "tcp")
            .with_feature("smb_command", "create");
        assert!(analyzer.score_event(&tcp).is_none());
    }
}

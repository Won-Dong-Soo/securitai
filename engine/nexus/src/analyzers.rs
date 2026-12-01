//! The models as [`RiskAnalyzer`]s.
//!
//! Feature construction happens in the proxy (which is the only component that
//! sees the bytes and the request window) and travels on the event:
//!
//! | feature | written by | read by |
//! |---|---|---|
//! | `pe_features` (97 floats) | proxy, only when a body parses as a PE | A |
//! | `flow_window` (≤16 observations) | proxy ring buffer per client IP and destination | B |
//! | `flow_now` (one observation) | current proxy transaction | C |
//! | `host_graph` (x/src/dst/weight) | client/destination-scoped host window | E |
//!
//! A model whose input is absent contributes **nothing** (`confidence 0`,
//! `uncertainty 1`, and `applicable: false` in its detail) rather than a score
//! computed from placeholder numbers.

use crate::applicability::{Direction, ModelRole, APPLICABILITY};
use crate::flow::{self, FlowObservation};
use crate::graph::HostGraph;
use crate::runtime::{Feeds, Runner};
use crate::NexusError;
use securitai_core::{EventType, Evidence, Recommendation, SecurityEvent};
use securitai_risk::{AnalysisInput, AnalyzerError, AnalyzerOutput, RiskAnalyzer};
use serde_json::Value;
use std::sync::Arc;

/// Risk ceiling implied by a model's declared role.
fn risk_ceiling(role: ModelRole) -> f32 {
    match role {
        ModelRole::Payload => 100.0,
        ModelRole::ContextCapped => 79.0,
        ModelRole::RecordOnly | ModelRole::NotApplicable => 0.0,
    }
}

/// One model bound to one direction.
pub struct NexusAnalyzer {
    runner: Arc<Runner>,
    model_id: &'static str,
    app: &'static crate::applicability::Applicability,
}

impl NexusAnalyzer {
    pub fn new(
        runner: Arc<Runner>,
        app: &'static crate::applicability::Applicability,
    ) -> Self {
        Self {
            runner,
            model_id: app.model_id,
            app,
        }
    }

    fn applies_to(&self, event: &SecurityEvent) -> bool {
        // Whether this model inspects the event's direction at all.
        self.app.directions.contains(&direction_of(event))
    }
}

impl RiskAnalyzer for NexusAnalyzer {
    fn id(&self) -> &'static str {
        match self.model_id {
            "A_static_ember" => "nexus:A_static_ember",
            "B_temporal_cse2018" => "nexus:B_temporal_cse2018",
            "C_flow_cicids2017" => "nexus:C_flow_cicids2017",
            "C_flow_unsw_nb15" => "nexus:C_flow_unsw_nb15",
            "D_semantic_hdfs" => "nexus:D_semantic_hdfs",
            "E_graph_optc" => "nexus:E_graph_optc",
            "E_graph_hdfs" => "nexus:E_graph_hdfs",
            "F_http_sequence" => "nexus:F_http_sequence",
            _ => "nexus:unknown",
        }
    }

    fn reliability(&self) -> f32 {
        self.app.weight
    }

    fn is_available(&self) -> bool {
        self.runner.is_available(self.model_id)
    }

    fn analyze(&self, input: &AnalysisInput<'_>) -> Result<AnalyzerOutput, AnalyzerError> {
        let direction = direction_of(input.event);
        if !self.applies_to(input.event) {
            return Ok(self.not_applicable(
                "this direction is not inspected by this model",
                direction,
            ));
        }
        if self.app.role == ModelRole::NotApplicable {
            return Ok(self.not_applicable(self.app.reason, direction));
        }

        let started = std::time::Instant::now();
        let (feeds, ood, note) = match self.build_feeds(input.event) {
            Ok(Some(value)) => value,
            Ok(None) => {
                return Ok(self.not_applicable(
                    "the input this model needs was not observed for this transaction",
                    direction,
                ))
            }
            Err(error) => return Err(AnalyzerError::new(self.id(), error.to_string())),
        };

        let output = self
            .runner
            .infer(self.model_id, &feeds)
            .map_err(|error| AnalyzerError::new(self.id(), describe(&error)))?;

        let positive = output.positive_probability.unwrap_or(0.0).clamp(0.0, 1.0);
        let confidence = output.confidence().clamp(0.0, 1.0);
        let ceiling = risk_ceiling(self.app.role);
        let risk = (positive * 100.0).min(ceiling);

        let detail = serde_json::json!({
            "model_id": self.model_id,
            "model_version": output.label.clone(),
            "label": output.label,
            "applicable": true,
            "ood": ood,
            "role": format!("{:?}", self.app.role).to_lowercase(),
            "ceiling": ceiling,
            "processing_us": output.elapsed_us,
            "engine": self.runner.engine_for(self.model_id),
            "note": note,
            "direction": direction_of(input.event).as_str(),
        });

        let mut evidence = vec![Evidence::new(
            format!("{}:score", self.id()),
            format!(
                "{} = {:.3} (risk {:.1}, ceiling {:.0}{})",
                self.app.model_id,
                positive,
                risk,
                ceiling,
                if ood { ", out-of-distribution input" } else { "" }
            ),
            confidence,
        )];
        for missing in &note_missing(&feeds) {
            evidence.push(Evidence::new(
                format!("{}:missing", self.id()),
                format!("not observable from web traffic: {missing}"),
                0.5,
            ));
        }

        let mut out = AnalyzerOutput::new(risk, confidence, (1.0 - confidence).clamp(0.0, 1.0))
            .with_evidence(evidence)
            .with_detail(detail);
        let recommendation_threshold = self
            .runner
            .entry(self.model_id)
            .and_then(|entry| entry.risk_threshold)
            .unwrap_or(0.5);
        if positive >= recommendation_threshold {
            let recommendation = match self.app.max_recommendation {
                Recommendation::Block => Recommendation::Block,
                Recommendation::Review => Recommendation::Review,
                _ => Recommendation::Allow,
            };
            out = out.with_recommendation(recommendation);
        } else {
            out = out.with_recommendation(Recommendation::Allow);
        }
        let _ = started;
        Ok(out)
    }
}

fn describe(error: &NexusError) -> String {
    error.to_string()
}

fn note_missing(feeds: &Feeds) -> Vec<&'static str> {
    match feeds {
        Feeds::Sequence { .. } => vec!["packet counts, inter-arrival times, TCP flags"],
        Feeds::Features { .. } => vec!["packet-level flow statistics"],
        _ => Vec::new(),
    }
}

impl NexusAnalyzer {
    fn not_applicable(&self, reason: &str, direction: Direction) -> AnalyzerOutput {
        AnalyzerOutput::new(0.0, 0.0, 1.0)
            .with_detail(serde_json::json!({
                "model_id": self.model_id,
                "applicable": false,
                "reason": reason,
                "direction": direction.as_str(),
            }))
            .not_applicable()
    }

    /// Builds the model input from what the proxy recorded, or explains why it
    /// cannot. `None` means "not observed", never "assume zero".
    fn build_feeds(
        &self,
        event: &SecurityEvent,
    ) -> Result<Option<(Feeds, bool, &'static str)>, NexusError> {
        match self.model_id {
            "A_static_ember" => {
                let Some(features) = event.feature("pe_features").and_then(Value::as_array) else {
                    return Ok(None);
                };
                let values: Vec<f32> = features
                    .iter()
                    .filter_map(Value::as_f64)
                    .map(|value| value as f32)
                    .collect();
                if values.len() != crate::pe::FEATURE_WIDTH {
                    return Err(NexusError::Input(
                        self.model_id.to_string(),
                        format!(
                            "pe_features has {} values, expected {}",
                            values.len(),
                            crate::pe::FEATURE_WIDTH
                        ),
                    ));
                }
                Ok(Some((
                    Feeds::Features {
                        width: values.len(),
                        values,
                    },
                    // The vector is recomputed from the body rather than taken
                    // from EMBER's extractor, so it is flagged as approximate.
                    true,
                    "features recomputed from the transferred file; EMBER instrumentation values are approximated",
                )))
            }
            "B_temporal_cse2018" => {
                let Some(window) = event.feature("flow_window").and_then(Value::as_array) else {
                    return Ok(None);
                };
                let observations: Vec<FlowObservation> =
                    window.iter().filter_map(parse_observation).collect();
                if observations.is_empty() {
                    return Ok(None);
                }
                let (mean, std) = self.sequence_preprocessing();
                let features = flow::cse_window(&observations, &mean, &std)
                    .map_err(|error| NexusError::Input(self.model_id.to_string(), error))?;
                let ood = features.is_ood();
                Ok(Some((
                    Feeds::Sequence {
                        time: 16,
                        width: flow::CSE_FEATURES.len(),
                        values: features.values,
                    },
                    ood,
                    "16-request window; packet-level columns are not observable",
                )))
            }
            "C_flow_cicids2017" | "C_flow_unsw_nb15" => {
                let Some(observation) = event.feature("flow_now").and_then(parse_observation) else {
                    return Ok(None);
                };
                let features = if self.model_id == "C_flow_cicids2017" {
                    flow::cicids2017(&observation)
                } else {
                    flow::unsw_nb15(&observation)
                };
                let ood = features.is_ood();
                Ok(Some((
                    Feeds::Features {
                        width: features.values.len(),
                        values: features.values,
                    },
                    ood,
                    "transaction-level flow statistics; packet columns are placeholders",
                )))
            }
            "E_graph_optc" | "E_graph_hdfs" => {
                let Some(graph) = event.feature("host_graph").and_then(parse_graph) else {
                    return Ok(None);
                };
                let width = if self.model_id.ends_with("hdfs") { 5 } else { 17 };
                Ok(Some((
                    Feeds::Graph {
                        x_width: width,
                        x: graph.x,
                        src: graph.src,
                        dst: graph.dst,
                        weight: graph.weight,
                    },
                    true,
                    "host graph built from web transactions, not the provenance graph the model was trained on",
                )))
            }
            "F_http_sequence" => {
                let Some(sequence) = event.feature("http_sequence").and_then(Value::as_array) else {
                    return Ok(None);
                };
                if sequence.len() != crate::http_sequence::WINDOW_LEN {
                    return Err(NexusError::Input(
                        self.model_id.to_string(),
                        format!(
                            "http_sequence has {} rows, expected {}",
                            sequence.len(),
                            crate::http_sequence::WINDOW_LEN
                        ),
                    ));
                }
                let mut rows = Vec::with_capacity(crate::http_sequence::WINDOW_LEN);
                for (row_index, row) in sequence.iter().enumerate() {
                    let Some(values) = row.as_array() else {
                        return Err(NexusError::Input(
                            self.model_id.to_string(),
                            format!("http_sequence row {row_index} is not an array"),
                        ));
                    };
                    if values.len() != crate::http_sequence::FEATURE_WIDTH {
                        return Err(NexusError::Input(
                            self.model_id.to_string(),
                            format!(
                                "http_sequence row {row_index} has {} features, expected {}",
                                values.len(),
                                crate::http_sequence::FEATURE_WIDTH
                            ),
                        ));
                    }
                    let mut parsed = [0.0; crate::http_sequence::FEATURE_WIDTH];
                    for (feature_index, value) in values.iter().enumerate() {
                        let Some(value) = value.as_f64() else {
                            return Err(NexusError::Input(
                                self.model_id.to_string(),
                                format!(
                                    "http_sequence value at row {row_index}, feature {feature_index} is not numeric"
                                ),
                            ));
                        };
                        parsed[feature_index] = value as f32;
                    }
                    rows.push(parsed);
                }
                let preprocessing = self
                    .runner
                    .entry(self.model_id)
                    .and_then(|entry| entry.preprocessing.as_ref())
                    .filter(|preprocessing| {
                        preprocessing.mean.len() == crate::http_sequence::FEATURE_WIDTH
                            && preprocessing.std.len() == crate::http_sequence::FEATURE_WIDTH
                    })
                    .ok_or_else(|| {
                        NexusError::Input(
                            self.model_id.to_string(),
                            "the bundle has no 16-feature normalization contract".into(),
                        )
                    })?;
                let values = crate::http_sequence::normalize_sequence(
                    &rows,
                    &preprocessing.mean,
                    &preprocessing.std,
                )
                .map_err(|error| NexusError::Input(self.model_id.to_string(), error))?;
                Ok(Some((
                    Feeds::Sequence {
                        time: crate::http_sequence::WINDOW_LEN,
                        width: crate::http_sequence::FEATURE_WIDTH,
                        values,
                    },
                    false,
                    "16-request HTTP sequence with request-time response fields zeroed; only completed proxy transactions are retained",
                )))
            }
            _ => Ok(None),
        }
    }

    fn sequence_preprocessing(&self) -> (Vec<f32>, Vec<f32>) {
        match self.runner.entry(self.model_id) {
            Some(entry) => match entry.preprocessing.as_ref() {
                Some(preprocessing) if !preprocessing.mean.is_empty() => (
                    preprocessing.mean.clone(),
                    preprocessing.std.clone(),
                ),
                _ => (vec![0.0; flow::CSE_FEATURES.len()], vec![1.0; flow::CSE_FEATURES.len()]),
            },
            None => (vec![0.0; flow::CSE_FEATURES.len()], vec![1.0; flow::CSE_FEATURES.len()]),
        }
    }
}

fn parse_observation(value: &Value) -> Option<FlowObservation> {
    Some(FlowObservation {
        dst_port: value.get("dst_port")?.as_u64()?.min(u16::MAX as u64) as u16,
        duration_us: value.get("duration_us")?.as_u64()?,
        bytes_fwd: value.get("bytes_fwd")?.as_u64()?,
        bytes_bwd: value.get("bytes_bwd")?.as_u64()?,
        request_count: value
            .get("requests")
            .and_then(Value::as_u64)
            .unwrap_or(1)
            .min(u32::MAX as u64) as u32,
        more_fragments: false,
    })
}

fn parse_graph(value: &Value) -> Option<HostGraph> {
    let x: Vec<f32> = value
        .get("x")?
        .as_array()?
        .iter()
        .filter_map(Value::as_f64)
        .map(|value| value as f32)
        .collect();
    let src: Vec<i64> = value
        .get("src")?
        .as_array()?
        .iter()
        .filter_map(Value::as_i64)
        .collect();
    let dst: Vec<i64> = value
        .get("dst")?
        .as_array()?
        .iter()
        .filter_map(Value::as_i64)
        .collect();
    let weight: Vec<f32> = value
        .get("weight")?
        .as_array()?
        .iter()
        .filter_map(Value::as_f64)
        .map(|value| value as f32)
        .collect();
    let x_width = value.get("x_width")?.as_u64()? as usize;
    if x_width == 0 || x.len() % x_width != 0 {
        return None;
    }
    Some(HostGraph {
        nodes: x.len() / x_width,
        x,
        src,
        dst,
        weight,
        host_node: 1,
    })
}

/// Builds one analyzer per executable model. Each analyzer inspects the event
/// types listed in its applicability row, so registering a model twice (once
/// per direction) would double every inference and every recorded row.
pub fn analyzers_for(runner: Arc<Runner>) -> Vec<Box<dyn RiskAnalyzer>> {
    APPLICABILITY
        .iter()
        .filter(|entry| runner.is_available(entry.model_id))
        .map(|entry| {
            Box::new(NexusAnalyzer::new(runner.clone(), entry)) as Box<dyn RiskAnalyzer>
        })
        .collect()
}

/// Which direction an event belongs to, as the models see it.
fn direction_of(event: &SecurityEvent) -> Direction {
    if event.event_type == EventType::HttpResponse {
        Direction::Response
    } else {
        Direction::Request
    }
}

/// A one-line description of what will run, for `models status`.
pub fn availability_report(runner: &Runner) -> serde_json::Value {
    let models: Vec<serde_json::Value> = APPLICABILITY
        .iter()
        .map(|entry| {
            let included = runner.entry(entry.model_id).is_some();
            let unavailable_reason = if included {
                runner.unavailable().get(entry.model_id).cloned()
            } else {
                Some("not included in this bundle".to_string())
            };
            serde_json::json!({
                "model_id": entry.model_id,
                "role": format!("{:?}", entry.role),
                "engine": runner.engine_for(entry.model_id),
                "included_in_bundle": included,
                "available": runner.is_available(entry.model_id),
                "unavailable_reason": unavailable_reason,
                "weight": entry.weight,
                "max_recommendation": entry.max_recommendation,
                "directions": entry.directions.iter().map(|d| d.as_str()).collect::<Vec<_>>(),
                "reason": entry.reason,
            })
        })
        .collect();
    serde_json::json!({
        "bundle": {"models": runner.model_ids().len()},
        "executable": runner.model_ids().len() - runner.unavailable().len(),
        "unavailable": runner.unavailable().len(),
        "models": models,
    })
}

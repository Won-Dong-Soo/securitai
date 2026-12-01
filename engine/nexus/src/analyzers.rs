//! The models as [`RiskAnalyzer`]s.
//!
//! Feature construction happens in the proxy (which is the only component that
//! sees the bytes and the request window) and travels on the event:
//!
//! | feature | written by | read by |
//! |---|---|---|
//! | `pe_features` (97 floats) | proxy, only when a body parses as a PE | A |
//! | `flow_window` (≤16 observations) | proxy ring buffer per destination | B |
//! | `flow_now` (one observation) | proxy | C |
//! | `http_window` (16 requests × 16 features) | proxy per-client HTTP session | F |
//! | `host_graph` (x/src/dst/weight) | proxy host window | E |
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

/// A model may declare an operating threshold in the bundle. Scores below it
/// remain visible in the evidence but cannot raise a hold on their own.
fn calibrated_risk(positive: f32, threshold: Option<f32>, ceiling: f32) -> f32 {
    if matches!(threshold, Some(threshold) if positive < threshold) {
        0.0
    } else {
        (positive * 100.0).min(ceiling)
    }
}

#[cfg(test)]
mod risk_tests {
    use super::calibrated_risk;

    #[test]
    fn below_threshold_scores_do_not_become_risk() {
        assert_eq!(calibrated_risk(0.70, Some(0.9), 79.0), 0.0);
        assert_eq!(calibrated_risk(0.899, Some(0.9), 79.0), 0.0);
    }

    #[test]
    fn above_threshold_scores_keep_their_probability_risk() {
        assert!((calibrated_risk(0.95, Some(0.9), 79.0) - 79.0).abs() < 0.001);
        assert!((calibrated_risk(0.95, None, 100.0) - 95.0).abs() < 0.001);
    }
}

/// One model bound to one direction.
pub struct NexusAnalyzer {
    runner: Arc<Runner>,
    model_id: &'static str,
    app: &'static crate::applicability::Applicability,
}

impl NexusAnalyzer {
    pub fn new(runner: Arc<Runner>, app: &'static crate::applicability::Applicability) -> Self {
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
            "F_http_sequence" => "nexus:F_http_sequence",
            "C_flow_cicids2017" => "nexus:C_flow_cicids2017",
            "C_flow_unsw_nb15" => "nexus:C_flow_unsw_nb15",
            "D_semantic_hdfs" => "nexus:D_semantic_hdfs",
            "E_graph_optc" => "nexus:E_graph_optc",
            "E_graph_hdfs" => "nexus:E_graph_hdfs",
            _ => "nexus:unknown",
        }
    }

    fn reliability(&self) -> f32 {
        self.app.weight
    }

    fn is_available(&self) -> bool {
        self.app.role != ModelRole::NotApplicable && self.runner.is_available(self.model_id)
    }

    fn analyze(&self, input: &AnalysisInput<'_>) -> Result<AnalyzerOutput, AnalyzerError> {
        let direction = direction_of(input.event);
        if !self.applies_to(input.event) {
            return Ok(
                self.not_applicable("this direction is not inspected by this model", direction)
            );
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
        let threshold = self.decision_threshold();
        let risk = calibrated_risk(positive, threshold, ceiling);
        let below_threshold = matches!(threshold, Some(threshold) if positive < threshold);

        let detail = serde_json::json!({
            "model_id": self.model_id,
            "model_version": output.label.clone(),
            "label": output.label,
            "applicable": true,
            "ood": ood,
            "role": format!("{:?}", self.app.role).to_lowercase(),
            "ceiling": ceiling,
            "threshold": threshold,
            "above_threshold": !below_threshold,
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
                if ood {
                    ", out-of-distribution input"
                } else if below_threshold {
                    ", below the model's validated threshold"
                } else {
                    ""
                }
            ),
            confidence,
        )];
        for missing in &note_missing(self.model_id, &feeds) {
            evidence.push(Evidence::new(
                format!("{}:missing", self.id()),
                format!("not observable from web traffic: {missing}"),
                0.5,
            ));
        }

        let mut out = AnalyzerOutput::new(risk, confidence, (1.0 - confidence).clamp(0.0, 1.0))
            .with_evidence(evidence)
            .with_detail(detail);
        if risk >= 50.0 {
            out = out.with_recommendation(if ceiling >= 100.0 {
                Recommendation::Block
            } else {
                Recommendation::Review
            });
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

fn note_missing(model_id: &str, feeds: &Feeds) -> Vec<&'static str> {
    if model_id == "F_http_sequence" {
        // F is built entirely from what the proxy observes, so nothing in its
        // input is a placeholder.
        return Vec::new();
    }
    match feeds {
        Feeds::Sequence { .. } => vec!["packet counts, inter-arrival times, TCP flags"],
        Feeds::Features { .. } => vec!["packet-level flow statistics"],
        _ => Vec::new(),
    }
}

impl NexusAnalyzer {
    fn not_applicable(&self, reason: &str, direction: Direction) -> AnalyzerOutput {
        AnalyzerOutput::new(0.0, 0.0, 1.0).with_detail(serde_json::json!({
            "model_id": self.model_id,
            "applicable": false,
            "reason": reason,
            "direction": direction.as_str(),
        }))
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
            "F_http_sequence" => {
                let Some(window) = event.feature("http_window") else {
                    return Ok(None);
                };
                let time = window.get("time").and_then(Value::as_u64).unwrap_or(0) as usize;
                let width = window.get("width").and_then(Value::as_u64).unwrap_or(0) as usize;
                let values: Vec<f32> = window
                    .get("values")
                    .and_then(Value::as_array)
                    .map(|items| {
                        items
                            .iter()
                            .filter_map(Value::as_f64)
                            .map(|value| value as f32)
                            .collect()
                    })
                    .unwrap_or_default();
                if time != 16
                    || width != crate::http::FEATURES.len()
                    || values.len() != time * width
                {
                    return Err(NexusError::Input(
                        self.model_id.to_string(),
                        format!(
                            "http_window has shape {time}x{width} with {} values, expected 16x{}",
                            values.len(),
                            crate::http::FEATURES.len()
                        ),
                    ));
                }
                let preprocessing = self
                    .runner
                    .entry(self.model_id)
                    .and_then(|entry| entry.preprocessing.as_ref())
                    .ok_or_else(|| {
                        NexusError::Input(
                            self.model_id.to_string(),
                            "bundle entry has no mean/std preprocessing".to_string(),
                        )
                    })?;
                if preprocessing.mean.len() != width || preprocessing.std.len() != width {
                    return Err(NexusError::Input(
                        self.model_id.to_string(),
                        format!(
                            "preprocessing has {} mean / {} std values, expected {width}",
                            preprocessing.mean.len(),
                            preprocessing.std.len()
                        ),
                    ));
                }
                let mut normalized = Vec::with_capacity(values.len());
                for (index, value) in values.iter().enumerate() {
                    let column = index % width;
                    let std = preprocessing.std[column];
                    if !value.is_finite() || !std.is_finite() || std <= 0.0 {
                        return Err(NexusError::Input(
                            self.model_id.to_string(),
                            format!("http_window column {column} has a non-finite value or scale"),
                        ));
                    }
                    normalized.push((value - preprocessing.mean[column]) / std);
                }
                Ok(Some((
                    Feeds::Sequence {
                        time,
                        width,
                        values: normalized,
                    },
                    false,
                    "16-request HTTP window; the newest timestep is response-blind, as in training",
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
                let Some(observation) = event.feature("flow_now").and_then(parse_observation)
                else {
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
                let width = if self.model_id.ends_with("hdfs") {
                    5
                } else {
                    17
                };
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
            _ => Ok(None),
        }
    }

    /// Gating is opt-in: only an explicit `risk_threshold` in the bundle may
    /// suppress a model's risk. Validation metrics stay descriptive and must
    /// not silently change another model's decision behavior.
    fn decision_threshold(&self) -> Option<f32> {
        self.runner
            .entry(self.model_id)
            .and_then(|entry| entry.risk_threshold)
            .filter(|value| value.is_finite() && *value > 0.0 && *value <= 1.0)
    }

    fn sequence_preprocessing(&self) -> (Vec<f32>, Vec<f32>) {
        match self.runner.entry(self.model_id) {
            Some(entry) => match entry.preprocessing.as_ref() {
                Some(preprocessing) if !preprocessing.mean.is_empty() => {
                    (preprocessing.mean.clone(), preprocessing.std.clone())
                }
                _ => (
                    vec![0.0; flow::CSE_FEATURES.len()],
                    vec![1.0; flow::CSE_FEATURES.len()],
                ),
            },
            None => (
                vec![0.0; flow::CSE_FEATURES.len()],
                vec![1.0; flow::CSE_FEATURES.len()],
            ),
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

/// Builds one analyzer per executable model that can contribute. Each analyzer
/// inspects the event types listed in its applicability row, so registering a
/// model twice (once per direction) would double every inference and every
/// recorded row. Models marked `NotApplicable` are deliberately excluded: they
/// would otherwise report an unavailable analyzer on every transaction and
/// downgrade the whole assessment to `partial`.
pub fn analyzers_for(runner: Arc<Runner>) -> Vec<Box<dyn RiskAnalyzer>> {
    APPLICABILITY
        .iter()
        .filter(|entry| {
            entry.role != ModelRole::NotApplicable && runner.is_available(entry.model_id)
        })
        .map(|entry| Box::new(NexusAnalyzer::new(runner.clone(), entry)) as Box<dyn RiskAnalyzer>)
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
            serde_json::json!({
                "model_id": entry.model_id,
                "role": format!("{:?}", entry.role),
                "engine": runner.engine_for(entry.model_id),
                "available": runner.is_available(entry.model_id),
                "unavailable_reason": runner.unavailable().get(entry.model_id),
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

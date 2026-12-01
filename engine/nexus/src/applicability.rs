//! What each model may contribute to a web decision.
//!
//! This table is the implementation of "do not assume a model can do something
//! before checking". It was written from the exported bundle and its metrics,
//! and from neutral-input probes run against the actual ONNX graphs:
//!
//! * `A_static_ember` — all-zero features → benign 0.998. Missing PE structure
//!   reads as "no evidence", which is the behaviour a detector should have.
//! * `B_temporal_cse2018` — all-zero window → malicious 0.9995, and its test set
//!   is 99.85 % positive. It is a *sequence-of-attacks* model, not a per-request
//!   classifier; on HTTP-derived features it is out of distribution, so it is
//!   recorded but no longer allowed to add a constant risk to every request.
//! * `F_http_sequence` — the HTTP-native 16-request GRU. Its input is built
//!   from the same request features the proxy records, including a
//!   response-blind newest timestep, so its domain matches the traffic it sees.
//! * `C_flow_*` — zero flows → benign, but a uniform 0.1 vector → malicious
//!   0.82. Arbitrary numeric inputs flip it, so it is capped at review.
//! * `D_semantic_hdfs` — all tokens out-of-vocabulary → anomaly 0.992. Its
//!   vocabulary is HDFS log templates; HTTP has no representation in it.
//! * `E_graph_*` — an empty graph returns ≈0.6. It needs a graph that matches
//!   its training construction, which HTTP does not provide.

use securitai_core::Recommendation;

/// How a model is allowed to influence a web decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModelRole {
    /// Its input domain matches the observed payload (PE bytes): full signal.
    Payload,
    /// Structurally valid but out-of-distribution for HTTP: capped at review.
    ContextCapped,
    /// Executed and recorded for completeness, never used for a decision.
    RecordOnly,
    /// Not applicable to web traffic at all; reported with a reason.
    NotApplicable,
}

#[derive(Debug, Clone, Copy)]
pub struct Applicability {
    pub model_id: &'static str,
    pub role: ModelRole,
    /// Directions this model is executed for.
    pub directions: &'static [Direction],
    /// Highest recommendation this model may produce on its own.
    pub max_recommendation: Recommendation,
    /// Weight applied to its risk score before aggregation.
    pub weight: f32,
    pub reason: &'static str,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    Request,
    Response,
}

impl Direction {
    pub fn as_str(&self) -> &'static str {
        match self {
            Direction::Request => "request",
            Direction::Response => "response",
        }
    }
}

/// The honest applicability matrix for the eight exported graphs.
pub const APPLICABILITY: [Applicability; 8] = [
    Applicability {
        model_id: "A_static_ember",
        role: ModelRole::Payload,
        directions: &[Direction::Request, Direction::Response],
        max_recommendation: Recommendation::Block,
        weight: 1.0,
        reason: "trained on EMBER PE features; applied only when the body parses as a PE file",
    },
    Applicability {
        model_id: "B_temporal_cse2018",
        role: ModelRole::RecordOnly,
        directions: &[Direction::Request],
        max_recommendation: Recommendation::Allow,
        weight: 0.0,
        reason: "16-flow GRU trained on CSE-CIC-IDS2018; every HTTP-derived window is out of distribution (neutral input scores 0.9995), so its score is recorded but never decisive",
    },
    Applicability {
        model_id: "F_http_sequence",
        role: ModelRole::ContextCapped,
        directions: &[Direction::Request],
        max_recommendation: Recommendation::Review,
        weight: 0.6,
        reason: "HTTP-native 16-request GRU trained on the CAPEC HTTP corpus; the newest timestep is response-blind so training matches request-time inference",
    },
    Applicability {
        model_id: "C_flow_cicids2017",
        role: ModelRole::ContextCapped,
        directions: &[Direction::Request],
        max_recommendation: Recommendation::Review,
        weight: 0.30,
        reason: "flow tabular model trained on CICIDS2017; packet-level fields are not observable in an HTTP proxy",
    },
    Applicability {
        model_id: "C_flow_unsw_nb15",
        role: ModelRole::RecordOnly,
        directions: &[Direction::Request],
        max_recommendation: Recommendation::Allow,
        weight: 0.0,
        reason: "alternate flow domain; executed for comparison only and disabled for decisions by default",
    },
    Applicability {
        model_id: "D_semantic_hdfs",
        role: ModelRole::NotApplicable,
        directions: &[],
        max_recommendation: Recommendation::Allow,
        weight: 0.0,
        reason: "32-token vocabulary of HDFS log templates; every HTTP token is out-of-vocabulary and the graph answers 'anomaly' 0.992 on such input",
    },
    Applicability {
        model_id: "E_graph_optc",
        role: ModelRole::RecordOnly,
        directions: &[Direction::Request],
        max_recommendation: Recommendation::Allow,
        weight: 0.0,
        reason: "provenance-graph GCN; a host graph built from HTTP traffic is not the graph it was trained on, so its score is recorded but never decisive",
    },
    Applicability {
        model_id: "E_graph_hdfs",
        role: ModelRole::NotApplicable,
        directions: &[],
        max_recommendation: Recommendation::Allow,
        weight: 0.0,
        reason: "HDFS block↔datanode graph model; no HTTP equivalent",
    },
];

pub fn for_model(model_id: &str) -> Option<&'static Applicability> {
    APPLICABILITY
        .iter()
        .find(|entry| entry.model_id.eq_ignore_ascii_case(model_id))
}

/// Models executed for a direction, with their declared caps.
pub fn for_direction(direction: Direction) -> Vec<&'static Applicability> {
    APPLICABILITY
        .iter()
        .filter(|entry| entry.directions.contains(&direction))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_payload_model_may_reach_block() {
        let blockers: Vec<&str> = APPLICABILITY
            .iter()
            .filter(|entry| entry.max_recommendation == Recommendation::Block)
            .map(|entry| entry.model_id)
            .collect();
        assert_eq!(blockers, vec!["A_static_ember"]);
    }

    #[test]
    fn the_hdfs_models_are_declared_not_applicable() {
        for id in ["D_semantic_hdfs", "E_graph_hdfs"] {
            let entry = for_model(id).unwrap();
            assert_eq!(entry.role, ModelRole::NotApplicable);
            assert!(entry.directions.is_empty());
        }
    }

    #[test]
    fn every_model_in_the_bundle_has_an_entry() {
        assert_eq!(APPLICABILITY.len(), 8);
    }

    #[test]
    fn the_http_sequence_model_is_request_only_and_capped_at_review() {
        let entry = for_model("F_http_sequence").unwrap();
        assert_eq!(entry.role, ModelRole::ContextCapped);
        assert_eq!(entry.directions, &[Direction::Request]);
        assert_eq!(entry.max_recommendation, Recommendation::Review);
    }

    #[test]
    fn the_out_of_domain_flow_model_no_longer_contributes_risk() {
        let entry = for_model("B_temporal_cse2018").unwrap();
        assert_eq!(entry.role, ModelRole::RecordOnly);
        assert_eq!(entry.weight, 0.0);
    }

    #[test]
    fn response_direction_only_includes_models_that_can_see_a_body() {
        let ids: Vec<&str> = for_direction(Direction::Response)
            .iter()
            .map(|entry| entry.model_id)
            .collect();
        assert_eq!(ids, vec!["A_static_ember"]);
    }
}

//! What each model may contribute to a web decision.
//!
//! This table is the implementation of "do not assume a model can do something
//! before checking". It was written from the exported bundle and its metrics,
//! and from neutral-input probes run against the actual ONNX graphs:
//!
//! * `A_static_ember` — all-zero features → benign 0.998. Missing PE structure
//!   reads as "no evidence", which is the behaviour a detector should have.
//! * `B_temporal_cse2018` — all-zero window → malicious 0.9995, and its test set
//!   is 99.85 % positive. It requires timestamped network flows, not HTTP requests.
//! * `C_flow_*` — trained on packet-derived flow statistics that the HTTP proxy
//!   does not observe; these models are not run on proxy transactions.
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
    /// Compatible HTTP context, but capped at review.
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
        role: ModelRole::NotApplicable,
        directions: &[],
        max_recommendation: Recommendation::Allow,
        weight: 0.0,
        reason: "16-flow GRU trained on timestamped CSE-CIC-IDS2018 network flows; the HTTP proxy does not observe its packet-level input contract",
    },
    Applicability {
        model_id: "C_flow_cicids2017",
        role: ModelRole::NotApplicable,
        directions: &[],
        max_recommendation: Recommendation::Allow,
        weight: 0.0,
        reason: "CICIDS2017 model requires packet-derived flow statistics that are not observed by the HTTP proxy",
    },
    Applicability {
        model_id: "C_flow_unsw_nb15",
        role: ModelRole::NotApplicable,
        directions: &[],
        max_recommendation: Recommendation::Allow,
        weight: 0.0,
        reason: "UNSW-NB15 model requires network-flow fields not observed by the HTTP proxy",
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
        role: ModelRole::NotApplicable,
        directions: &[],
        max_recommendation: Recommendation::Allow,
        weight: 0.0,
        reason: "OpTC subject-level provenance GCN; the graph built from HTTP transactions is not its training-domain provenance graph",
    },
    Applicability {
        model_id: "E_graph_hdfs",
        role: ModelRole::NotApplicable,
        directions: &[],
        max_recommendation: Recommendation::Allow,
        weight: 0.0,
        reason: "HDFS block↔datanode graph model; no HTTP equivalent",
    },
    Applicability {
        model_id: "F_http_sequence",
        role: ModelRole::ContextCapped,
        directions: &[Direction::Request],
        max_recommendation: Recommendation::Review,
        weight: 0.15,
        reason: "HTTP-native 16-request sequence model; request-time status and response bytes are zeroed, and its contribution cannot independently block",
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
    fn models_without_http_inputs_are_declared_not_applicable() {
        for id in [
            "B_temporal_cse2018",
            "C_flow_cicids2017",
            "C_flow_unsw_nb15",
            "D_semantic_hdfs",
            "E_graph_hdfs",
            "E_graph_optc",
        ] {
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
    fn response_direction_only_includes_models_that_can_see_a_body() {
        let ids: Vec<&str> = for_direction(Direction::Response)
            .iter()
            .map(|entry| entry.model_id)
            .collect();
        assert_eq!(ids, vec!["A_static_ember"]);
    }

    #[test]
    fn only_pe_payload_and_http_sequence_models_are_invoked_by_the_proxy() {
        let ids: Vec<&str> = APPLICABILITY
            .iter()
            .filter(|entry| !entry.directions.is_empty())
            .map(|entry| entry.model_id)
            .collect();
        assert_eq!(ids, vec!["A_static_ember", "F_http_sequence"]);
    }

    #[test]
    fn http_sequence_is_request_only_and_cannot_recommend_block() {
        let entry = for_model("F_http_sequence").unwrap();
        assert_eq!(entry.role, ModelRole::ContextCapped);
        assert_eq!(entry.directions, &[Direction::Request]);
        assert_eq!(entry.max_recommendation, Recommendation::Review);
        assert_eq!(entry.weight, 0.15);
    }
}

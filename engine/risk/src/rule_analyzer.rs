//! Static rule analyser: turns matched rules into a neutral analyser output.

use crate::analyzer::{AnalysisInput, AnalyzerError, AnalyzerOutput, RiskAnalyzer};
use securitai_core::{Evidence, Recommendation};
use securitai_rules::RuleAction;

/// Deterministic analyser over the declarative rule engine.
#[derive(Debug, Default, Clone, Copy)]
pub struct RuleAnalyzer;

impl RuleAnalyzer {
    pub fn new() -> Self {
        Self
    }
}

impl RiskAnalyzer for RuleAnalyzer {
    fn id(&self) -> &'static str {
        "rules"
    }

    fn analyze(&self, input: &AnalysisInput<'_>) -> Result<AnalyzerOutput, AnalyzerError> {
        let evaluation = input.rules;

        if evaluation.is_empty() {
            // No rule fired. This is information, not proof of innocence, so
            // confidence stays modest and uncertainty stays non-zero.
            return Ok(
                AnalyzerOutput::new(0.0, 0.55, 0.45).with_recommendation(Recommendation::Allow)
            );
        }

        let max_risk = evaluation.max_risk() as f32;
        let match_count = evaluation.matches.len() as f32;

        // Average share of a rule's conditions that matched. A rule that fires
        // on its only condition is as certain as it gets; a catch-all rule with
        // no conditions contributes 0 and relies on its own risk score.
        let mut ratio_sum = 0.0f32;
        let mut ratio_count = 0.0f32;
        for matched in &evaluation.matches {
            if matched.total_conditions > 0 {
                ratio_sum += matched.matched_conditions as f32 / matched.total_conditions as f32;
                ratio_count += 1.0;
            }
        }
        let condition_ratio = if ratio_count > 0.0 {
            ratio_sum / ratio_count
        } else {
            0.0
        };

        // A blocking rule is deterministic evidence, not a probabilistic
        // opinion: a partial condition match must not turn a known SQLi/XSS
        // signature into a low-confidence hold just because a probabilistic
        // model has no opinion about the event.
        let confidence = if evaluation.has_blocking_match() {
            0.97
        } else {
            (0.58 + 0.06 * match_count.min(4.0) + 0.08 * condition_ratio).min(0.97)
        };
        let uncertainty = 1.0 - confidence;

        let recommendation = if evaluation.has_blocking_match() {
            Recommendation::Block
        } else if evaluation
            .matches
            .iter()
            .any(|matched| matched.action == RuleAction::Review)
        {
            Recommendation::Review
        } else {
            Recommendation::Allow
        };

        let mut evidence: Vec<Evidence> = evaluation.evidence();
        evidence.sort_by(|left, right| {
            right
                .weight
                .partial_cmp(&left.weight)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| left.origin.cmp(&right.origin))
        });

        Ok(AnalyzerOutput {
            risk_score: max_risk,
            confidence,
            uncertainty,
            evidence,
            recommendation: Some(recommendation),
            detail: None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use securitai_core::{EventSource, EventType, SecurityEvent, Severity};
    use securitai_rules::{load_rules, RuleEvaluation, RuleMatch};

    fn event() -> SecurityEvent {
        SecurityEvent::new(EventSource::Web, EventType::HttpRequest)
            .with_feature("method", "GET")
            .with_feature("url", "https://example.test/item?id=1")
            .with_feature("query", "id=1 union select password from users")
            // The proxy fills `analysis` with the normalised method, target,
            // body and headers; rules match against that field.
            .with_feature(
                "analysis",
                "GET /item?id=1%20union%20select%20password%20from%20users",
            )
    }

    fn matched_rule(id: &str, risk: u8, action: RuleAction) -> RuleMatch {
        RuleMatch {
            rule_id: id.into(),
            rule_name: id.into(),
            version: 1,
            priority: 50,
            risk_score: risk,
            severity: Severity::High,
            action,
            matched_conditions: 1,
            total_conditions: 1,
            traces: vec![],
        }
    }

    #[test]
    fn no_match_yields_allow_with_uncertainty() {
        let analyzer = RuleAnalyzer::new();
        let event = event();
        let evaluation = RuleEvaluation::default();
        let output = analyzer
            .analyze(&AnalysisInput {
                event: &event,
                rules: &evaluation,
            })
            .unwrap();
        assert_eq!(output.risk_score, 0.0);
        assert!(output.confidence > 0.0);
        assert!(output.uncertainty > 0.0);
        assert_eq!(output.recommendation, Some(Recommendation::Allow));
        assert!(output.evidence.is_empty());
    }

    #[test]
    fn blocking_match_recommends_block() {
        let analyzer = RuleAnalyzer::new();
        let event = event();
        let evaluation = RuleEvaluation {
            inspected_rules: 3,
            matches: vec![matched_rule("sec.http.sqli", 84, RuleAction::Block)],
        };
        let output = analyzer
            .analyze(&AnalysisInput {
                event: &event,
                rules: &evaluation,
            })
            .unwrap();
        assert_eq!(output.risk_score, 84.0);
        assert_eq!(output.recommendation, Some(Recommendation::Block));
        assert!(output.confidence >= 0.7, "{}", output.confidence);
        assert_eq!(output.evidence.len(), 1);
    }

    #[test]
    fn review_match_recommends_review() {
        let analyzer = RuleAnalyzer::new();
        let event = event();
        let evaluation = RuleEvaluation {
            inspected_rules: 1,
            matches: vec![matched_rule("r.review", 40, RuleAction::Review)],
        };
        let output = analyzer
            .analyze(&AnalysisInput {
                event: &event,
                rules: &evaluation,
            })
            .unwrap();
        assert_eq!(output.recommendation, Some(Recommendation::Review));
    }

    #[test]
    fn builtin_library_marks_sqli_as_blocking() {
        let rules =
            securitai_rules::RuleSet::new(load_rules(securitai_rules::DEFAULT_RULES_JSON).unwrap())
                .unwrap();
        let evaluation = rules.evaluate(&event());
        let analyzer = RuleAnalyzer::new();
        let output = analyzer
            .analyze(&AnalysisInput {
                event: &event(),
                rules: &evaluation,
            })
            .unwrap();
        assert!(evaluation.has_blocking_match());
        assert!(output.risk_score >= 80.0);
    }
}

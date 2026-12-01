//! Securitai Security — risk engine.
//!
//! The risk engine converts one or more analyser outputs into a single
//! [`RiskAssessment`]. Rule-based analysis and (later) local AI analysis share
//! the same [`RiskAnalyzer`] trait, so adding an analyser never changes the
//! policy contract.
//!
//! Scores are **not** averaged. See [`aggregator`] for the documented formula:
//! the strongest weighted signal dominates, corroborating analysers add a
//! bounded bonus, and a failed analyser raises uncertainty instead of silently
//! pulling the score down.

pub mod aggregator;
pub mod analyzer;
pub mod rule_analyzer;

pub use aggregator::{
    AnalysisStatus, AnalyzerContribution, EventTypeWeights, RiskAssessment, RiskConfig, RiskEngine,
};
pub use analyzer::{AnalysisInput, AnalyzerError, AnalyzerOutput, RiskAnalyzer};
pub use rule_analyzer::RuleAnalyzer;

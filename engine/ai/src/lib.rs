//! Securitai Security — local model inference.
//!
//! This crate serves the HTTP classifier that ships as sklearn joblib files.
//! The joblib is converted once by `scripts/export_models.py` into a plain
//! bundle (vocabulary, IDF, one-hot categories, coefficients); inference itself
//! runs here, in Rust, with no Python, no network and no model downloads.
//!
//! Design rules:
//! * inference only — nothing in this crate fits, trains or fine-tunes anything;
//! * the bundle is verified (SHA-256 per blob) before use;
//! * a model-only risk signal is bounded by the bundle's declared reliability,
//!   so it cannot block traffic by itself;
//! * artefacts that cannot be reproduced faithfully are reported, not guessed.

pub mod analyzer;
pub mod bundle;
pub mod features;
pub mod logistic;
pub mod semantic;
pub mod smb_structural;
pub mod tcp_semantic;
pub mod text;
pub mod zeroday;

pub use analyzer::{
    applies_to, ClassProbability, ModelScore, ModelSummary, StaticModelAnalyzer, ANALYZER_ID,
};
pub use bundle::{Bundle, BundleError, ParityReport};
pub use features::EventRow;
pub use semantic::{request_document, SemanticError, SemanticHttpAnalyzer, SEMANTIC_ANALYZER_ID};
pub use smb_structural::{SmbStructuralAnalyzer, SmbStructuralError, SMB_STRUCTURAL_ANALYZER_ID};
pub use tcp_semantic::{TcpSemanticAnalyzer, TcpSemanticError, TCP_SEMANTIC_ANALYZER_ID};
pub use zeroday::{ZeroDayAnalyzer, ZeroDayError, ZeroDayScore, ZERODAY_ANALYZER_ID};

use std::path::PathBuf;

/// Environment variable that points at the exported bundle.
pub const MODELS_ENV: &str = "SECURITAI_MODELS_DIR";

/// The conventional bundle location when nothing is configured.
pub const DEFAULT_BUNDLE: &str = "models/export";

/// Resolves the bundle directory: `$SECURITAI_MODELS_DIR`, else the
/// conventional `models/export` next to the working directory.
pub fn default_bundle_dir() -> PathBuf {
    std::env::var_os(MODELS_ENV)
        .map(PathBuf::from)
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| PathBuf::from(DEFAULT_BUNDLE))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_default_location_follows_the_environment() {
        // Only the fallback is asserted: the variable is process-wide and other
        // tests must not depend on this one.
        if std::env::var_os(MODELS_ENV).is_none() {
            assert_eq!(default_bundle_dir(), PathBuf::from(DEFAULT_BUNDLE));
        }
    }

    /// Replays the production bundle's reference rows against the Rust
    /// implementation. It is `#[ignore]`d because the bundle is a git-ignored
    /// 28 MB export of the 4.4 GB joblib models; the committed fixture in
    /// `tests/parity.rs` is what runs on every `cargo test`. Run this one
    /// explicitly with `cargo test -p securitai-ai -- --ignored`.
    #[test]
    #[ignore = "requires models/export from scripts/export_models.py"]
    fn exported_bundle_matches_the_sklearn_reference() {
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join(DEFAULT_BUNDLE);
        let bundle = Bundle::load(&dir).expect("load exported bundle");
        let report = bundle.verify_parity().expect("parity fixture");
        assert_eq!(report.rows, 5);
        assert!(report.preprocessed_matches, "row 0 sparse vector differs");
        assert!(
            report.max_preprocessed_deviation < 1e-9,
            "row 0 values deviate by {}",
            report.max_preprocessed_deviation
        );
        assert_eq!(report.predicted_matches, report.rows);
        assert!(
            report.max_probability_deviation < 1e-6,
            "probabilities deviate by {}",
            report.max_probability_deviation
        );
        assert!(report.is_pass());
    }
}

//! Securitai Security — NEXUS model runtime.
//!
//! Serves the trained models (A–F, eight ONNX files) with `tract`, in-process
//! and offline. Nothing here trains, fine-tunes or rewrites a model: the bundle
//! is read-only input, verified by SHA-256 before use.
//!
//! ## What these models actually are
//!
//! Measured from the bundle and the training metrics, not from the model names:
//!
//! | model | input | trained on |
//! |---|---|---|
//! | `A_static_ember` | 97 static PE features | EMBER 2018 |
//! | `B_temporal_cse2018` | 16 × 12 flow window | CSE-CIC-IDS2018 |
//! | `C_flow_cicids2017` / `C_flow_unsw_nb15` | 24 / 26 flow statistics | CICIDS2017, UNSW-NB15 |
//! | `D_semantic_hdfs` | 32 log-template tokens | LogHub HDFS |
//! | `E_graph_optc` / `E_graph_hdfs` | node features + edges | OpTC provenance, HDFS blocks |
//! | `F_http_sequence` | 16 × 16 request window | CAPEC HTTP corpus |
//!
//! Only F was trained on HTTP requests. [`applicability`] records that
//! honestly and decides what each model may contribute to a web decision,
//! instead of feeding every model numbers it never saw in training.

pub mod analyzers;
pub mod applicability;
pub mod flow;
pub mod graph;
pub mod http;
pub mod manifest;
pub mod pe;
pub mod runtime;
pub mod tree;

pub use analyzers::{analyzers_for, availability_report, NexusAnalyzer};
pub use applicability::{Direction, ModelRole, APPLICABILITY};
pub use manifest::{BundleFiles, Manifest, ModelEntry};
pub use runtime::{Feeds, ModelOutput, NexusError, Runner};
pub use tree::TreeEnsemble;

/// Environment variable pointing at the NEXUS bundle directory.
pub const BUNDLE_ENV: &str = "SECURITAI_NEXUS_BUNDLE";

/// Default bundle location.
///
/// `$SECURITAI_NEXUS_BUNDLE` wins. Otherwise the bundle committed under
/// `models/nexus` is used when present, so a source checkout is self-contained.
/// The training project's read-only export remains the last fallback.
pub fn default_bundle_dir() -> Option<std::path::PathBuf> {
    if let Some(dir) = std::env::var_os(BUNDLE_ENV) {
        let path = std::path::PathBuf::from(dir);
        if !path.as_os_str().is_empty() {
            return Some(path);
        }
    }
    let local = std::path::PathBuf::from("models").join("nexus");
    if local.join("nexus_bundle.json").is_file() {
        return Some(local);
    }
    let home = std::env::var_os("HOME").map(std::path::PathBuf::from)?;
    let fallback = home
        .join("securitai-aitraining")
        .join("artifacts")
        .join("nexus");
    fallback.is_dir().then_some(fallback)
}

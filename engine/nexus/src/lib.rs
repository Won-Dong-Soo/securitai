//! Seruritai Security — NEXUS model runtime.
//!
//! Serves the six previously trained model families (A–F, eight ONNX files) with
//! `tract`, in-process and offline. Nothing here trains, fine-tunes or rewrites
//! a model: the bundle is read-only input, verified by SHA-256 before use.
//!
//! ## What these models actually are
//!
//! Measured from the bundle and the training metrics, not from the A–F names:
//!
//! | model | input | trained on |
//! |---|---|---|
//! | `A_static_ember` | 97 static PE features | EMBER 2018 |
//! | `B_temporal_cse2018` | 16 × 12 flow window | CSE-CIC-IDS2018 |
//! | `C_flow_cicids2017` / `C_flow_unsw_nb15` | 24 / 26 flow statistics | CICIDS2017, UNSW-NB15 |
//! | `D_semantic_hdfs` | 32 log-template tokens | LogHub HDFS |
//! | `E_graph_optc` / `E_graph_hdfs` | node features + edges | OpTC provenance, HDFS blocks |
//! | `F_http_sequence` | 16 × 16 HTTP request sequence | CAPEC HTTP corpus |
//!
//! The proxy runs A only when a transferred body parses as a PE file and F on
//! HTTP request sequences. The flow, HDFS, and provenance models remain
//! discoverable in the bundle but are not invoked on HTTP traffic.

pub mod analyzers;
pub mod applicability;
pub mod flow;
pub mod graph;
pub mod http_sequence;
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

/// Resolves the model bundle in this order: explicit environment override,
/// the bundle shipped with this Securitai checkout, then the legacy training
/// project export.
pub fn default_bundle_dir() -> Option<std::path::PathBuf> {
    default_bundle_dir_from(
        std::env::var_os(BUNDLE_ENV),
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")),
    )
}

fn default_bundle_dir_from(
    configured: Option<std::ffi::OsString>,
    manifest_dir: &std::path::Path,
) -> Option<std::path::PathBuf> {
    if let Some(dir) = configured {
        let path = std::path::PathBuf::from(dir);
        if !path.as_os_str().is_empty() {
            return Some(path);
        }
    }
    let packaged = manifest_dir.join("../../models/nexus");
    if packaged.is_dir() {
        return Some(packaged);
    }
    let home = std::env::var_os("HOME").map(std::path::PathBuf::from)?;
    let fallback = home
        .join("securitai-aitraining")
        .join("artifacts")
        .join("nexus");
    fallback.is_dir().then_some(fallback)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packaged_bundle_is_the_default_without_an_override() {
        let bundle = default_bundle_dir_from(None, std::path::Path::new(env!("CARGO_MANIFEST_DIR")))
            .expect("packaged NEXUS bundle should be discoverable");

        assert!(bundle.join("manifest.json").is_file());
        assert!(bundle.join("nexus_bundle.json").is_file());
        let manifest: serde_json::Value =
            serde_json::from_slice(&std::fs::read(bundle.join("manifest.json")).unwrap()).unwrap();
        let compatibility_manifest: serde_json::Value =
            serde_json::from_slice(&std::fs::read(bundle.join("nexus_bundle.json")).unwrap())
                .unwrap();
        assert_eq!(manifest, compatibility_manifest);
        let runner = Runner::load(&bundle).expect("packaged NEXUS models should load");
        assert_eq!(runner.model_ids().len(), 8);
        assert!(runner.is_available("F_http_sequence"));
        assert!(runner.is_available("A_static_ember"));
        assert!(!runner.is_available("D_semantic_hdfs"));
        let report = availability_report(&runner);
        assert_eq!(report["executable"], 7);
        assert_eq!(report["unavailable"], 1);
        assert_eq!(report["bundle"]["models"], 8);
        assert!(
            report["models"]
                .as_array()
                .unwrap()
                .iter()
                .find(|model| model["model_id"] == "D_semantic_hdfs")
                .unwrap()["unavailable_reason"]
                .as_str()
                .unwrap()
                .contains("the inference library panicked on this input")
        );
    }

    #[test]
    fn explicit_bundle_override_takes_precedence() {
        let override_path = std::path::PathBuf::from("/custom/nexus");
        assert_eq!(
            default_bundle_dir_from(
                Some(override_path.clone().into_os_string()),
                std::path::Path::new(env!("CARGO_MANIFEST_DIR")),
            ),
            Some(override_path)
        );
    }
}

//! The model bundle manifest (`manifest.json`) and its integrity checks.
//!
//! The manifest is produced by the training project and is treated as
//! read-only input: this crate never rewrites weights, re-trains, or invents
//! architecture. Every entry is verified by SHA-256 before it is executed, and
//! the applicability of each model to web traffic is declared explicitly —
//! a model is only used where its declared domain matches what the gateway can
//! actually observe.

use serde::Deserialize;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Deserialize)]
pub struct Manifest {
    #[serde(default)]
    pub format: String,
    #[serde(default)]
    pub created_at: Option<String>,
    #[serde(default)]
    pub runtime: Option<String>,
    #[serde(default)]
    pub models: BTreeMap<String, ModelEntry>,
    #[serde(default)]
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ModelEntry {
    pub onnx: String,
    #[serde(default)]
    pub sha256: String,
    #[serde(default)]
    pub task: String,
    /// Feature names (flow models) or a feature count (A).
    #[serde(default)]
    pub features: Option<serde_json::Value>,
    #[serde(default)]
    pub labels: Vec<String>,
    #[serde(default)]
    pub seq_len: Option<usize>,
    #[serde(default)]
    pub risk_threshold: Option<f32>,
    #[serde(default)]
    pub preprocessing: Option<Preprocessing>,
    #[serde(default)]
    pub metrics: Option<serde_json::Value>,
    #[serde(default)]
    pub source: Option<String>,
}

impl ModelEntry {
    pub fn feature_width(&self) -> Option<usize> {
        match self.features.as_ref()? {
            serde_json::Value::Number(number) => number.as_u64().map(|value| value as usize),
            serde_json::Value::Array(items) => Some(items.len()),
            _ => None,
        }
    }

    pub fn test_roc_auc(&self) -> Option<f64> {
        let metrics = self.metrics.as_ref()?;
        metrics
            .get("test")
            .and_then(|test| test.get("roc_auc"))
            .and_then(|value| value.as_f64())
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct Preprocessing {
    #[serde(default)]
    pub mean: Vec<f32>,
    #[serde(default)]
    pub std: Vec<f32>,
}

/// A loaded, hash-verified model file.
#[derive(Debug, Clone)]
pub struct ModelFile {
    pub id: String,
    pub entry: ModelEntry,
    pub path: PathBuf,
    pub bytes: u64,
    pub sha256_ok: bool,
}

#[derive(Debug, Clone)]
pub struct BundleFiles {
    pub root: PathBuf,
    pub manifest: Manifest,
    pub models: BTreeMap<String, ModelFile>,
}

impl BundleFiles {
    pub fn load(root: impl AsRef<Path>) -> Result<Self, String> {
        let root = root.as_ref().to_path_buf();
        let manifest_path = root.join("manifest.json");
        let legacy_manifest_path = root.join("nexus_bundle.json");
        let (manifest_path, text) = match std::fs::read_to_string(&manifest_path) {
            Ok(text) => (manifest_path, text),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                let text =
                    std::fs::read_to_string(&legacy_manifest_path).map_err(|legacy_error| {
                        format!(
                            "cannot read {} ({error}) or legacy {} ({legacy_error})",
                            manifest_path.display(),
                            legacy_manifest_path.display()
                        )
                    })?;
                (legacy_manifest_path, text)
            }
            Err(error) => {
                return Err(format!("cannot read {}: {error}", manifest_path.display()));
            }
        };
        let manifest: Manifest = serde_json::from_str(&text)
            .map_err(|error| format!("cannot parse {}: {error}", manifest_path.display()))?;
        if manifest.models.is_empty() {
            return Err(format!(
                "{} declares no models; refusing to start",
                manifest_path.display()
            ));
        }

        let mut models = BTreeMap::new();
        for (id, entry) in &manifest.models {
            let path = root.join("models").join(&entry.onnx);
            let bytes = std::fs::read(&path)
                .map_err(|error| format!("cannot read {}: {error}", path.display()))?;
            if entry.sha256.is_empty() {
                return Err(format!(
                    "{}: sha256 is missing; refusing to load an unverified model",
                    path.display()
                ));
            }
            let digest = securitai_core::hash::sha256_hex(&bytes);
            let sha256_ok = entry.sha256.eq_ignore_ascii_case(&digest);
            if !sha256_ok {
                // Refuse to run a bundle whose weights do not match the
                // manifest: silently running modified models would make every
                // verdict unverifiable.
                return Err(format!(
                    "{}: sha256 mismatch (manifest {} , file {})",
                    path.display(),
                    entry.sha256,
                    digest
                ));
            }
            models.insert(
                id.clone(),
                ModelFile {
                    id: id.clone(),
                    entry: entry.clone(),
                    path: path.clone(),
                    bytes: bytes.len() as u64,
                    sha256_ok,
                },
            );
        }

        Ok(Self {
            root,
            manifest,
            models,
        })
    }

    pub fn verified(&self) -> bool {
        self.models.values().all(|model| model.sha256_ok)
    }

    pub fn get(&self, id: &str) -> Option<&ModelFile> {
        self.models.get(id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refuses_model_bundles_without_declared_hashes() {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root =
            std::env::temp_dir().join(format!("nexus-missing-hash-{}-{nonce}", std::process::id()));
        std::fs::create_dir_all(root.join("models")).unwrap();
        std::fs::write(root.join("models/model.onnx"), b"model bytes").unwrap();
        std::fs::write(
            root.join("manifest.json"),
            r#"{"models":{"model":{"onnx":"model.onnx"}}}"#,
        )
        .unwrap();

        let error = BundleFiles::load(&root).unwrap_err();
        assert!(error.contains("sha256 is missing"), "{error}");

        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn prefers_manifest_json_and_falls_back_to_legacy_nexus_bundle_json() {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "nexus-manifest-names-{}-{nonce}",
            std::process::id()
        ));
        std::fs::create_dir_all(root.join("models")).unwrap();
        let model_bytes = b"model bytes";
        std::fs::write(root.join("models/model.onnx"), model_bytes).unwrap();
        let sha256 = securitai_core::hash::sha256_hex(model_bytes);
        let manifest_for = |id: &str| {
            let mut models = serde_json::Map::new();
            models.insert(
                id.to_string(),
                serde_json::json!({"onnx":"model.onnx","sha256":sha256}),
            );
            serde_json::to_string(&serde_json::json!({"models":models})).unwrap()
        };
        std::fs::write(root.join("manifest.json"), manifest_for("primary")).unwrap();
        std::fs::write(root.join("nexus_bundle.json"), manifest_for("legacy")).unwrap();

        let bundle = BundleFiles::load(&root).expect("manifest.json should be preferred");
        assert!(bundle.models.contains_key("primary"));
        assert!(!bundle.models.contains_key("legacy"));

        std::fs::remove_file(root.join("manifest.json")).unwrap();
        let bundle = BundleFiles::load(&root).expect("legacy manifest should remain supported");
        assert!(bundle.models.contains_key("legacy"));
        assert!(!bundle.models.contains_key("primary"));

        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn feature_width_accepts_a_count_or_a_list() {
        let mut entry: ModelEntry = serde_json::from_str(
            r#"{"onnx":"a.onnx","features":97,"labels":["benign","malicious"]}"#,
        )
        .unwrap();
        assert_eq!(entry.feature_width(), Some(97));
        entry.features = Some(serde_json::json!(["a", "b", "c"]));
        assert_eq!(entry.feature_width(), Some(3));
    }

    #[test]
    fn test_auc_is_read_from_the_manifest_metrics() {
        let entry: ModelEntry = serde_json::from_str(
            r#"{"onnx":"a.onnx","metrics":{"test":{"roc_auc":0.9214}}}"#,
        )
        .unwrap();
        assert!((entry.test_roc_auc().unwrap() - 0.9214).abs() < 1e-9);
    }
}

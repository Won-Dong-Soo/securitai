//! Loading and integrity-checking an exported model bundle.
//!
//! The bundle is plain data produced by `scripts/export_models.py`: a manifest,
//! the vocabulary, an IDF vector, one-hot categories and the classifier
//! coefficients. Nothing here trains, fits or downloads anything, and every
//! blob named with a SHA-256 is verified before use, so a tampered bundle is
//! refused instead of silently changing scores.

use crate::features::{
    CategoricalBlock, EventRow, NumericBlock, CATEGORICAL_COLUMNS, NUMERIC_COLUMNS, TEXT_COLUMNS,
};
use crate::logistic::Logistic;
use crate::text::Vectorizer;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

#[derive(Debug, thiserror::Error)]
pub enum BundleError {
    #[error("cannot read {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("invalid model bundle: {0}")]
    Json(#[from] serde_json::Error),
    #[error("unsupported model bundle schema {0}; this build reads schema 1")]
    Schema(u32),
    #[error("model bundle integrity check failed for {0}")]
    Integrity(String),
    #[error("model bundle layout error: {0}")]
    Layout(String),
}

#[derive(Debug, Clone, Deserialize)]
pub struct BlobRef {
    pub file: String,
    #[serde(default)]
    pub sha256: Option<String>,
    #[serde(default)]
    pub bytes: Option<u64>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct TextSpec {
    pub status: String,
    pub columns: Vec<String>,
    pub ngram_range: [usize; 2],
    pub lowercase: bool,
    pub sublinear_tf: bool,
    pub norm: String,
    pub token_pattern: String,
    pub terms: usize,
    pub vocab: BlobRef,
    pub idf: BlobRef,
}

#[derive(Debug, Clone, Deserialize)]
pub struct NumericSpec {
    pub columns: Vec<String>,
    pub medians: Vec<f64>,
    pub indicator_columns: Vec<usize>,
    pub scale: Vec<f64>,
    pub center: Vec<f64>,
    pub with_mean: bool,
    pub n_features: usize,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CategoricalSpec {
    pub columns: Vec<String>,
    pub fill: Vec<String>,
    pub offsets: Vec<usize>,
    pub n_features: usize,
    pub handle_unknown: String,
    pub file: BlobRef,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ClassifierSpec {
    pub status: String,
    pub kind: String,
    pub classes: Vec<i64>,
    pub labels: Vec<String>,
    pub n_features: usize,
    pub coef: BlobRef,
    pub intercept: BlobRef,
    /// `"row"` when sklearn normalised the sigmoids (single-label multiclass
    /// OvR); anything else keeps the raw per-class sigmoids.
    #[serde(default)]
    pub probability_normalization: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ScoringSpec {
    pub reliability: f32,
    #[serde(default)]
    pub note: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Manifest {
    pub schema: u32,
    #[serde(default)]
    pub generated_at: Option<String>,
    #[serde(default)]
    pub sklearn_version: Option<String>,
    pub model_version: String,
    #[serde(default)]
    pub trained_at: Option<String>,
    pub text: TextSpec,
    pub numeric: NumericSpec,
    pub categorical: CategoricalSpec,
    pub classifier: ClassifierSpec,
    pub scoring: ScoringSpec,
    #[serde(default)]
    pub network_anomaly_detector: Option<serde_json::Value>,
    #[serde(default)]
    pub behavior_feature_extractor: Option<serde_json::Value>,
    #[serde(default)]
    pub parity: Option<serde_json::Value>,
}

impl Manifest {
    /// One line per bundled artifact, for `model status`.
    pub fn artifacts(&self) -> Vec<(String, String)> {
        let mut rows = vec![
            (
                "http text (tf-idf)".to_string(),
                format!(
                    "{} ({} terms, {}-grams)",
                    self.text.status, self.text.terms, self.text.ngram_range[1]
                ),
            ),
            (
                "http numeric".to_string(),
                format!("served ({} + indicators)", NUMERIC_COLUMNS.len()),
            ),
            (
                "http categorical".to_string(),
                format!("served ({} one-hot columns)", self.categorical.n_features),
            ),
            (
                "http classifier".to_string(),
                format!("{} ({})", self.classifier.status, self.classifier.kind),
            ),
        ];
        for (name, value) in [
            ("network anomaly", &self.network_anomaly_detector),
            ("behaviour extractor", &self.behavior_feature_extractor),
        ] {
            if let Some(value) = value {
                let status = value
                    .get("status")
                    .and_then(|status| status.as_str())
                    .unwrap_or("unknown");
                let reason = value
                    .get("reason")
                    .and_then(|reason| reason.as_str())
                    .unwrap_or("");
                rows.push((name.to_string(), format!("{status}: {reason}")));
            }
        }
        rows
    }
}

#[derive(Debug, Deserialize)]
struct CategoriesFile {
    #[serde(default)]
    columns: Vec<String>,
    categories: Vec<Vec<String>>,
}

/// A loaded, verified model bundle.
#[derive(Debug)]
pub struct Bundle {
    dir: PathBuf,
    pub manifest: Manifest,
    vectorizer: Vectorizer,
    numeric: NumericBlock,
    categorical: CategoricalBlock,
    logistic: Logistic,
}

impl Bundle {
    pub fn load(dir: impl AsRef<Path>) -> Result<Self, BundleError> {
        let dir = dir.as_ref().to_path_buf();
        let manifest: Manifest = serde_json::from_slice(&read(&dir.join("manifest.json"))?)?;
        if manifest.schema != 1 {
            return Err(BundleError::Schema(manifest.schema));
        }
        if manifest.text.status != "served" || manifest.classifier.status != "served" {
            return Err(BundleError::Layout(format!(
                "this loader only serves exported blocks (text={}, classifier={})",
                manifest.text.status, manifest.classifier.status
            )));
        }
        check_columns(&manifest.text.columns, &TEXT_COLUMNS, "text")?;
        check_columns(&manifest.numeric.columns, &NUMERIC_COLUMNS, "numeric")?;
        check_columns(
            &manifest.categorical.columns,
            &CATEGORICAL_COLUMNS,
            "categorical",
        )?;

        verify_blob(&dir, &manifest.text.vocab)?;
        verify_blob(&dir, &manifest.text.idf)?;
        verify_blob(&dir, &manifest.categorical.file)?;
        verify_blob(&dir, &manifest.classifier.coef)?;
        verify_blob(&dir, &manifest.classifier.intercept)?;

        let vocabulary = read(&dir.join(&manifest.text.vocab.file))?;
        let vocabulary = String::from_utf8(vocabulary)
            .map_err(|error| BundleError::Layout(format!("vocabulary is not UTF-8: {error}")))?;
        let terms: Vec<String> = vocabulary.lines().map(str::to_string).collect();
        if terms.len() != manifest.text.terms {
            return Err(BundleError::Layout(format!(
                "vocabulary has {} terms but the manifest says {}",
                terms.len(),
                manifest.text.terms
            )));
        }
        let idf = read_f64(&dir.join(&manifest.text.idf.file))?;
        let vectorizer = Vectorizer::new(
            terms,
            idf,
            (manifest.text.ngram_range[0], manifest.text.ngram_range[1]),
            manifest.text.lowercase,
            manifest.text.sublinear_tf,
            &manifest.text.norm,
        )
        .map_err(BundleError::Layout)?;

        let numeric = NumericBlock::new(
            manifest.numeric.medians.clone(),
            manifest.numeric.indicator_columns.clone(),
            manifest.numeric.scale.clone(),
            manifest.numeric.center.clone(),
            manifest.numeric.with_mean,
        )
        .map_err(BundleError::Layout)?;
        if numeric.width() != manifest.numeric.n_features {
            return Err(BundleError::Layout(format!(
                "numeric block is {} wide but the manifest says {}",
                numeric.width(),
                manifest.numeric.n_features
            )));
        }

        let categories: CategoriesFile =
            serde_json::from_slice(&read(&dir.join(&manifest.categorical.file.file))?)?;
        if !categories.columns.is_empty() {
            check_columns(&categories.columns, &CATEGORICAL_COLUMNS, "categorical")?;
        }
        let categorical = CategoricalBlock::new(
            manifest.categorical.fill.clone(),
            categories.categories,
            manifest.categorical.offsets.clone(),
        )
        .map_err(BundleError::Layout)?;
        if categorical.width() != manifest.categorical.n_features {
            return Err(BundleError::Layout(format!(
                "categorical block is {} wide but the manifest says {}",
                categorical.width(),
                manifest.categorical.n_features
            )));
        }

        let coef = read_f64(&dir.join(&manifest.classifier.coef.file))?;
        let intercept = read_f64(&dir.join(&manifest.classifier.intercept.file))?;
        let normalize_row = manifest
            .classifier
            .probability_normalization
            .as_deref()
            .map(|mode| mode == "row")
            .unwrap_or(false);
        let logistic = Logistic::new(
            manifest.classifier.classes.clone(),
            manifest.classifier.labels.clone(),
            manifest.classifier.n_features,
            coef,
            intercept,
            normalize_row,
        )
        .map_err(BundleError::Layout)?;
        let width = vectorizer.len() + numeric.width() + categorical.width();
        if width != logistic.n_features() {
            return Err(BundleError::Layout(format!(
                "preprocessing produces {width} features but the classifier expects {}",
                logistic.n_features()
            )));
        }

        Ok(Self {
            dir,
            manifest,
            vectorizer,
            numeric,
            categorical,
            logistic,
        })
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn model_version(&self) -> &str {
        &self.manifest.model_version
    }

    pub fn labels(&self) -> &[String] {
        self.logistic.labels()
    }

    pub fn reliability(&self) -> f32 {
        self.manifest.scoring.reliability.clamp(0.0, 1.0)
    }

    pub fn feature_width(&self) -> usize {
        self.logistic.n_features()
    }

    pub fn text_terms(&self) -> usize {
        self.vectorizer.len()
    }

    pub fn normal_index(&self) -> usize {
        self.logistic.normal_index()
    }

    /// The full preprocessed feature vector for one row: text block, then
    /// numeric, then categorical, exactly like the `ColumnTransformer`.
    pub fn feature_vector(&self, row: &EventRow) -> Vec<(u32, f64)> {
        let mut features = self.vectorizer.transform(&row.text_document());
        let text_width = self.vectorizer.len() as u32;
        for (index, value) in self.numeric.transform(&row.numeric) {
            features.push((text_width + index, value));
        }
        let numeric_width = self.numeric.width() as u32;
        for (index, value) in self.categorical.transform(&row.categorical) {
            features.push((text_width + numeric_width + index, value));
        }
        features.sort_unstable_by_key(|(index, _)| *index);
        features
    }

    pub fn scores(&self, row: &EventRow) -> Vec<f64> {
        self.logistic.scores(&self.feature_vector(row))
    }

    pub fn probabilities(&self, row: &EventRow) -> Vec<f64> {
        self.logistic.probabilities(&self.feature_vector(row))
    }

    pub fn predict(&self, row: &EventRow) -> usize {
        self.logistic.predict(&self.feature_vector(row))
    }

    /// Replays the recorded sklearn reference rows and reports how far the Rust
    /// implementation is from them.
    pub fn verify_parity(&self) -> Result<ParityReport, BundleError> {
        let path = self
            .manifest
            .parity
            .as_ref()
            .and_then(|parity| parity.get("file"))
            .and_then(|file| file.as_str())
            .ok_or_else(|| BundleError::Layout("the manifest has no parity fixture".into()))?;
        let fixture: ParityFixture = serde_json::from_slice(&read(&self.dir.join(path))?)?;
        let mut report = ParityReport {
            rows: fixture.rows.len(),
            max_probability_deviation: 0.0,
            predicted_matches: 0,
            preprocessed_matches: false,
            max_preprocessed_deviation: 0.0,
        };
        if fixture.probabilities.len() != fixture.rows.len()
            || fixture.predicted.len() != fixture.rows.len()
        {
            return Err(BundleError::Layout(
                "parity fixture rows and reference outputs differ in length".into(),
            ));
        }
        let mut rows = Vec::new();
        for (position, raw) in fixture.rows.iter().enumerate() {
            let row = EventRow::from_columns(raw);
            let probabilities = self.probabilities(&row);
            if probabilities.len() != fixture.probabilities[position].len() {
                return Err(BundleError::Layout(
                    "class count differs from the fixture".into(),
                ));
            }
            for (actual, expected) in probabilities.iter().zip(&fixture.probabilities[position]) {
                let deviation = (actual - expected).abs();
                if deviation > report.max_probability_deviation {
                    report.max_probability_deviation = deviation;
                }
            }
            if self.predict(&row) == fixture.predicted[position] as usize {
                report.predicted_matches += 1;
            }
            rows.push(row);
        }

        if let Some(first) = rows.first() {
            let features = self.feature_vector(first);
            if features.len() != fixture.preprocessed_row0.len() {
                return Err(BundleError::Layout(format!(
                    "row 0 has {} active features, the fixture has {}",
                    features.len(),
                    fixture.preprocessed_row0.len()
                )));
            }
            report.preprocessed_matches = true;
            for ((actual_index, actual_value), entry) in
                features.iter().zip(&fixture.preprocessed_row0)
            {
                if (*actual_index as usize) != entry[0] as usize {
                    report.preprocessed_matches = false;
                }
                let deviation = (actual_value - entry[1]).abs();
                if deviation > report.max_preprocessed_deviation {
                    report.max_preprocessed_deviation = deviation;
                }
            }
        }
        Ok(report)
    }
}

#[derive(Debug)]
pub struct ParityReport {
    pub rows: usize,
    pub max_probability_deviation: f64,
    pub predicted_matches: usize,
    pub preprocessed_matches: bool,
    pub max_preprocessed_deviation: f64,
}

impl ParityReport {
    /// The port is accepted when every probability is within 1e-6 of sklearn,
    /// every prediction agrees, and the first row's sparse vector matches.
    pub fn is_pass(&self) -> bool {
        self.max_probability_deviation <= 1e-6
            && self.predicted_matches == self.rows
            && self.preprocessed_matches
            && self.max_preprocessed_deviation <= 1e-9
    }
}

#[derive(Debug, Deserialize)]
struct ParityFixture {
    rows: Vec<serde_json::Map<String, serde_json::Value>>,
    probabilities: Vec<Vec<f64>>,
    predicted: Vec<i64>,
    #[serde(default)]
    preprocessed_row0: Vec<[f64; 2]>,
}

fn check_columns(actual: &[String], expected: &[&str], block: &str) -> Result<(), BundleError> {
    if actual.len() != expected.len()
        || actual
            .iter()
            .zip(expected)
            .any(|(actual, expected)| actual != expected)
    {
        return Err(BundleError::Layout(format!(
            "{block} columns {actual:?} do not match the engine mapping {expected:?}"
        )));
    }
    Ok(())
}

fn read(path: &Path) -> Result<Vec<u8>, BundleError> {
    std::fs::read(path).map_err(|source| BundleError::Io {
        path: path.to_path_buf(),
        source,
    })
}

fn read_f64(path: &Path) -> Result<Vec<f64>, BundleError> {
    let bytes = read(path)?;
    if bytes.len() % 8 != 0 {
        return Err(BundleError::Layout(format!(
            "{} is {} bytes, not a multiple of 8",
            path.display(),
            bytes.len()
        )));
    }
    Ok(bytes
        .chunks_exact(8)
        .map(|chunk| f64::from_le_bytes(chunk.try_into().expect("8-byte chunk")))
        .collect())
}

fn verify_blob(dir: &Path, blob: &BlobRef) -> Result<(), BundleError> {
    let Some(expected) = &blob.sha256 else {
        return Ok(());
    };
    let bytes = read(&dir.join(&blob.file))?;
    let actual = hex(Sha256::digest(&bytes));
    if !actual.eq_ignore_ascii_case(expected) {
        return Err(BundleError::Integrity(blob.file.clone()));
    }
    if let Some(expected_bytes) = blob.bytes {
        if bytes.len() as u64 != expected_bytes {
            return Err(BundleError::Integrity(format!(
                "{} is {} bytes, expected {expected_bytes}",
                blob.file,
                bytes.len()
            )));
        }
    }
    Ok(())
}

fn hex(bytes: impl AsRef<[u8]>) -> String {
    let mut out = String::with_capacity(64);
    for byte in bytes.as_ref() {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

//! JSON export of the local database.

use serde::Serialize;
use std::path::PathBuf;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ExportSummary {
    pub path: PathBuf,
    pub events: usize,
    pub detections: usize,
    pub incidents: usize,
    pub quarantined_files: usize,
    pub rules: usize,
    pub policies: usize,
    pub audit_logs: usize,
}

/// The exported document shape.
#[derive(Debug, Serialize)]
pub struct ExportBundle {
    pub format: &'static str,
    pub schema_version: i64,
    pub exported_at: i64,
    pub note: &'static str,
    pub events: Vec<serde_json::Value>,
    pub detections: Vec<serde_json::Value>,
    pub incidents: Vec<serde_json::Value>,
    pub quarantined_files: Vec<serde_json::Value>,
    pub rules: Vec<serde_json::Value>,
    pub policies: Vec<serde_json::Value>,
    pub audit_logs: Vec<serde_json::Value>,
}

pub const EXPORT_FORMAT: &str = "seruritai.export.v1";
pub const EXPORT_NOTE: &str =
    "Feature values already redacted at insert time; no file contents or credentials are stored.";

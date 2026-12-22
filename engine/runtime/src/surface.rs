//! Attack surface inventory.
//!
//! The cheapest defence against an unknown bug is code that cannot be reached.
//! This module walks directories only to describe what is there: high-risk
//! file types, macro documents, archives and files whose execute bit does not
//! match their type. It never changes or executes a file. Reduction stays an
//! explicit operator action.

use serde::Serialize;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// Upper bound on files inspected in one scan.
const MAX_FILES: usize = 20_000;
/// Upper bound on recursion depth so a deep tree cannot stall the scan.
const MAX_DEPTH: usize = 12;

/// One file or file type that increases the attack surface.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SurfaceFinding {
    pub path: String,
    pub category: String,
    pub reason: String,
    pub size_bytes: u64,
    pub executable: bool,
}

/// What an attack-surface scan found.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SurfaceReport {
    pub scanned_at: i64,
    pub roots: Vec<String>,
    pub files_scanned: usize,
    /// True when the file or finding limit stopped the scan early.
    pub truncated: bool,
    pub counts: BTreeMap<String, usize>,
    pub findings: Vec<SurfaceFinding>,
    pub recommendations: Vec<String>,
}

/// Default user folders, when they exist.
pub fn default_roots() -> Vec<PathBuf> {
    let home = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE"));
    let Some(home) = home else {
        return Vec::new();
    };
    let home = PathBuf::from(home);
    ["Downloads", "Desktop", "Documents"]
        .iter()
        .map(|name| home.join(name))
        .filter(|path| path.is_dir())
        .collect()
}

/// Scans `roots` and returns a read-only report. Findings are capped at
/// `limit`; the scan stops and sets `truncated` when either bound is reached.
pub fn scan(roots: &[PathBuf], limit: usize) -> SurfaceReport {
    let limit = limit.max(1);
    let mut report = SurfaceReport {
        scanned_at: securitai_core::time::now_millis(),
        roots: roots
            .iter()
            .map(|path| path.display().to_string())
            .collect(),
        files_scanned: 0,
        truncated: false,
        counts: BTreeMap::new(),
        findings: Vec::new(),
        recommendations: Vec::new(),
    };

    let mut stack: Vec<(PathBuf, usize)> = roots
        .iter()
        .filter(|root| root.is_dir())
        .map(|root| (root.to_path_buf(), 0))
        .collect();

    while let Some((dir, depth)) = stack.pop() {
        if report.files_scanned >= MAX_FILES || report.findings.len() >= limit {
            report.truncated = true;
            break;
        }
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        let mut children = Vec::new();
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(file_type) = entry.file_type() else {
                continue;
            };
            if file_type.is_symlink() {
                continue;
            }
            if file_type.is_dir() {
                if depth < MAX_DEPTH && !is_skipped_dir(&path) {
                    children.push(path);
                }
                continue;
            }
            if !file_type.is_file() {
                continue;
            }
            report.files_scanned += 1;
            if report.files_scanned > MAX_FILES {
                report.truncated = true;
                break;
            }
            let Ok(metadata) = entry.metadata() else {
                continue;
            };
            let extension = path
                .extension()
                .and_then(|value| value.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            let executable = is_executable(&metadata);
            if let Some((category, reason)) = category_for_extension(&extension) {
                *report.counts.entry(category.to_string()).or_insert(0) += 1;
                if category != "archive" {
                    push_finding(
                        &mut report,
                        &path,
                        category,
                        reason,
                        metadata.len(),
                        executable,
                        limit,
                    );
                }
            } else if executable && !extension.is_empty() {
                *report
                    .counts
                    .entry("executable_bit".to_string())
                    .or_insert(0) += 1;
                push_finding(
                    &mut report,
                    &path,
                    "executable_bit",
                    "non-executable file type has execute permission",
                    metadata.len(),
                    executable,
                    limit,
                );
            }
            if report.findings.len() >= limit {
                report.truncated = true;
                break;
            }
        }
        for child in children.into_iter().rev() {
            stack.push((child, depth + 1));
        }
    }

    report
        .findings
        .sort_by(|left, right| left.path.cmp(&right.path));
    report.recommendations = recommendations(&report.counts);
    report
}

fn push_finding(
    report: &mut SurfaceReport,
    path: &Path,
    category: &str,
    reason: &str,
    size_bytes: u64,
    executable: bool,
    limit: usize,
) {
    if report.findings.len() >= limit {
        return;
    }
    report.findings.push(SurfaceFinding {
        path: path.display().to_string(),
        category: category.to_string(),
        reason: reason.to_string(),
        size_bytes,
        executable,
    });
}

fn is_skipped_dir(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|value| value.to_str()) else {
        return false;
    };
    name.starts_with('.') || name == "node_modules" || name == "target"
}

#[cfg(unix)]
fn is_executable(metadata: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::PermissionsExt;
    metadata.permissions().mode() & 0o111 != 0
}

#[cfg(not(unix))]
fn is_executable(_metadata: &std::fs::Metadata) -> bool {
    false
}

fn category_for_extension(extension: &str) -> Option<(&'static str, &'static str)> {
    match extension {
        "exe" | "msi" | "dmg" | "pkg" | "com" | "scr" | "bat" | "cmd" | "dll" | "so" | "dylib" => {
            Some((
                "executable",
                "installable or loadable executable type in a user directory",
            ))
        }
        "sh" | "bash" | "zsh" | "command" | "scpt" | "applescript" | "vbs" | "vbe" | "js"
        | "jse" | "wsf" | "ps1" => Some((
            "script",
            "script type that runs with the current user's rights",
        )),
        "docm" | "dotm" | "xlsm" | "xltm" | "xlam" | "xlsb" | "pptm" | "potm" => Some((
            "macro_document",
            "document with embedded macros; a common exploit carrier",
        )),
        "zip" | "rar" | "7z" | "tar" | "gz" | "tgz" | "bz2" | "xz" | "iso" | "img" => {
            Some(("archive", "archive that can carry an executable payload"))
        }
        _ => None,
    }
}

fn recommendations(counts: &BTreeMap<String, usize>) -> Vec<String> {
    let mut items = Vec::new();
    if counts.get("executable").copied().unwrap_or(0) > 0
        || counts.get("script").copied().unwrap_or(0) > 0
    {
        items.push(
            "Move installers and scripts out of download folders, or mount those folders noexec."
                .to_string(),
        );
    }
    if counts.get("macro_document").copied().unwrap_or(0) > 0 {
        items.push(
            "Block macros for documents from outside the organisation and open them in a sandbox."
                .to_string(),
        );
    }
    if counts.get("executable_bit").copied().unwrap_or(0) > 0 {
        items.push("Remove the execute bit from downloaded documents (chmod -x).".to_string());
    }
    if counts.get("archive").copied().unwrap_or(0) > 0 {
        items.push(
            "Inspect archives before extraction; extracted files inherit no trust.".to_string(),
        );
    }
    if items.is_empty() {
        items.push(
            "No high-risk file type was found in the scanned folders; keep the watched scope small."
                .to_string(),
        );
    }
    items
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "securitai-surface-{label}-{}-{}",
            std::process::id(),
            securitai_core::time::now_millis()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn scan_classifies_high_risk_files_without_touching_them() {
        let dir = temp_dir("classify");
        std::fs::write(dir.join("setup.exe"), b"MZ").unwrap();
        std::fs::write(dir.join("run.sh"), b"#!/bin/sh\n").unwrap();
        std::fs::write(dir.join("invoice.docm"), b"macro").unwrap();
        std::fs::write(dir.join("notes.txt"), b"plain").unwrap();
        std::fs::write(dir.join("bundle.zip"), b"PK").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let pdf = dir.join("report.pdf");
            std::fs::write(&pdf, b"%PDF").unwrap();
            std::fs::set_permissions(&pdf, std::fs::Permissions::from_mode(0o755)).unwrap();
        }

        let report = scan(std::slice::from_ref(&dir), 100);
        assert_eq!(report.files_scanned, 6);
        assert!(!report.truncated);
        assert_eq!(report.counts.get("executable"), Some(&1));
        assert_eq!(report.counts.get("script"), Some(&1));
        assert_eq!(report.counts.get("macro_document"), Some(&1));
        assert_eq!(report.counts.get("archive"), Some(&1));
        assert!(report
            .findings
            .iter()
            .any(|finding| finding.category == "executable"));
        assert!(report
            .findings
            .iter()
            .any(|finding| finding.category == "macro_document"));
        assert!(!report
            .findings
            .iter()
            .any(|finding| finding.path.ends_with("notes.txt")));
        #[cfg(unix)]
        assert_eq!(report.counts.get("executable_bit"), Some(&1));
        assert!(!report.recommendations.is_empty());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn finding_limit_marks_the_report_truncated() {
        let dir = temp_dir("limit");
        for index in 0..5 {
            std::fs::write(dir.join(format!("script-{index}.sh")), b"echo").unwrap();
        }
        let report = scan(std::slice::from_ref(&dir), 2);
        assert!(report.truncated);
        assert_eq!(report.findings.len(), 2);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

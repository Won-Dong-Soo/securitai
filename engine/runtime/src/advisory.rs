//! Offline SBOM advisory matching.
//!
//! This module matches the embedded SBOM against an operator-supplied JSON
//! advisory feed. It never contacts a network service. A feed is rejected when
//! it is schema-unknown, stale, expired, or has a bad digest/signature. VEX
//! statuses other than `affected` suppress a match and are counted.
//!
//! Version matching is deliberately simple: exact versions or numeric
//! `introduced`/`fixed` bounds. Unparseable versions do not match. No match is
//! not proof that a component is unaffected.

use crate::signals::{constant_time_eq, hmac_sha256_hex};
use crate::{EngineError, SecurityEngine};
use securitai_core::hash::sha256_hex;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

pub const ADVISORY_FEED_SCHEMA: u32 = 1;
const MAX_FEED_BYTES: usize = 4 * 1024 * 1024;
const MAX_ADVISORIES: usize = 5_000;
const MAX_VERSIONS: usize = 100;
const MAX_MATCHES: usize = 1_000;
const MAX_FEED_AGE_DAYS: u32 = 365;
const FUTURE_SKEW_MS: i64 = 5 * 60_000;
const AFFECTED_STATUSES: &[&str] = &["affected"];
const SUPPRESSED_STATUSES: &[&str] = &["not_affected", "fixed", "resolved", "under_investigation"];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdvisoryEntry {
    pub id: String,
    pub package: String,
    #[serde(default)]
    pub versions: Vec<String>,
    #[serde(default)]
    pub introduced: Option<String>,
    #[serde(default)]
    pub fixed: Option<String>,
    #[serde(default = "default_severity")]
    pub severity: String,
    #[serde(default)]
    pub summary: String,
    /// VEX-like status: `affected` (default), `not_affected`, `fixed`,
    /// `resolved` or `under_investigation`.
    #[serde(default)]
    pub status: Option<String>,
}

fn default_severity() -> String {
    "unknown".to_string()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdvisoryFeed {
    pub schema: u32,
    pub generated_at: i64,
    #[serde(default)]
    pub expires_at: Option<i64>,
    #[serde(default)]
    pub source: String,
    pub advisories: Vec<AdvisoryEntry>,
    #[serde(default)]
    pub digest: String,
    #[serde(default)]
    pub signature: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SbomAdvisoryMatch {
    pub advisory_id: String,
    pub package: String,
    pub version: String,
    pub fixed: Option<String>,
    pub severity: String,
    pub summary: String,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct AdvisoryReport {
    pub generated_at: i64,
    pub feed_generated_at: i64,
    pub feed_age_hours: f64,
    pub feed_source: String,
    pub schema: u32,
    pub advisories_total: usize,
    pub vex_excluded: usize,
    pub components_checked: usize,
    pub matches: Vec<SbomAdvisoryMatch>,
    pub digest_verified: bool,
    pub signed: bool,
    pub max_age_days: u32,
    pub notes: Vec<String>,
}

fn canonical_feed_payload(feed: &AdvisoryFeed) -> String {
    let mut entries: Vec<&AdvisoryEntry> = feed.advisories.iter().collect();
    entries.sort_by(|left, right| {
        left.id
            .cmp(&right.id)
            .then_with(|| left.package.cmp(&right.package))
            .then_with(|| left.versions.cmp(&right.versions))
    });
    let mut out = format!(
        "schema={}\ngenerated_at={}\nexpires_at={}\nsource={}\n",
        feed.schema,
        feed.generated_at,
        feed.expires_at.map(|v| v.to_string()).unwrap_or_default(),
        feed.source
    );
    for entry in entries {
        out.push_str(&format!(
            "{}|{}|{}|{}|{}|{}|{}|{}|{}\n",
            entry.id,
            entry.package,
            entry.versions.join(","),
            entry.introduced.clone().unwrap_or_default(),
            entry.fixed.clone().unwrap_or_default(),
            entry.severity,
            entry.summary,
            entry.status.clone().unwrap_or_default(),
            ""
        ));
    }
    out
}

pub fn advisory_feed_digest(feed: &AdvisoryFeed) -> String {
    sha256_hex(canonical_feed_payload(feed).as_bytes())
}

/// Builds a feed with a computed digest and optional HMAC-SHA256 signature.
pub fn build_advisory_feed(
    source: &str,
    generated_at: i64,
    expires_at: Option<i64>,
    advisories: Vec<AdvisoryEntry>,
    key: Option<&[u8]>,
) -> Result<AdvisoryFeed, String> {
    if key.is_some_and(|value| value.is_empty()) {
        return Err("signing key must not be empty".to_string());
    }
    let mut feed = AdvisoryFeed {
        schema: ADVISORY_FEED_SCHEMA,
        generated_at,
        expires_at,
        source: source.to_string(),
        advisories,
        digest: String::new(),
        signature: None,
    };
    feed.digest = advisory_feed_digest(&feed);
    if let Some(key) = key {
        feed.signature = Some(hmac_sha256_hex(key, feed.digest.as_bytes()));
    }
    Ok(feed)
}

fn parse_version(value: &str) -> Option<(u64, u64, u64)> {
    let trimmed = value.trim().trim_start_matches(['v', 'V']);
    let core = trimmed.split(['-', '+']).next().unwrap_or(trimmed);
    let mut parts = core.split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let minor = parts.next().unwrap_or("0").parse::<u64>().ok()?;
    let patch = parts.next().unwrap_or("0").parse::<u64>().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some((major, minor, patch))
}

fn advisory_matches_version(entry: &AdvisoryEntry, version: &str) -> bool {
    if entry
        .versions
        .iter()
        .any(|candidate| candidate.trim().eq_ignore_ascii_case(version.trim()))
    {
        return true;
    }
    if entry.introduced.is_none() && entry.fixed.is_none() {
        return false;
    }
    let Some(installed) = parse_version(version) else {
        return false;
    };
    if let Some(fixed) = entry.fixed.as_deref().and_then(parse_version) {
        if installed >= fixed {
            return false;
        }
    }
    if let Some(introduced) = entry.introduced.as_deref().and_then(parse_version) {
        if installed < introduced {
            return false;
        }
    }
    true
}

pub fn validate_advisory_feed(
    raw: &str,
    key: Option<&[u8]>,
    max_age_days: u32,
    now: i64,
) -> Result<(AdvisoryFeed, AdvisoryReport), String> {
    if raw.len() > MAX_FEED_BYTES {
        return Err(format!(
            "advisory feed is larger than {MAX_FEED_BYTES} bytes"
        ));
    }
    let feed: AdvisoryFeed = serde_json::from_str(raw)
        .map_err(|error| format!("invalid advisory feed JSON: {error}"))?;
    if feed.schema != ADVISORY_FEED_SCHEMA {
        return Err(format!(
            "unsupported advisory feed schema {} (expected {ADVISORY_FEED_SCHEMA})",
            feed.schema
        ));
    }
    if feed.advisories.len() > MAX_ADVISORIES {
        return Err(format!(
            "advisory feed has more than {MAX_ADVISORIES} advisories"
        ));
    }
    if feed.source.len() > 200 {
        return Err("advisory feed source exceeds 200 characters".to_string());
    }
    if feed.generated_at > now + FUTURE_SKEW_MS {
        return Err("advisory feed generated_at is in the future".to_string());
    }
    if feed.expires_at.is_some_and(|expires| expires <= now) {
        return Err("advisory feed has expired".to_string());
    }
    let max_age_days = max_age_days.clamp(1, MAX_FEED_AGE_DAYS);
    let age_ms = now.saturating_sub(feed.generated_at).max(0);
    let max_age_ms = i64::from(max_age_days) * 86_400_000;
    if age_ms > max_age_ms {
        return Err(format!(
            "advisory feed is stale: generated {} hour(s) ago (limit {} day(s)); refresh the offline feed",
            age_ms / 3_600_000,
            max_age_days
        ));
    }
    let computed = advisory_feed_digest(&feed);
    let digest_verified = if feed.digest.is_empty() {
        false
    } else {
        if !constant_time_eq(&feed.digest, &computed) {
            return Err("advisory feed digest does not match its contents".to_string());
        }
        true
    };
    match (&feed.signature, key) {
        (Some(signature), Some(key)) => {
            if key.is_empty() {
                return Err("feed key must not be empty".to_string());
            }
            let expected = hmac_sha256_hex(key, computed.as_bytes());
            if !constant_time_eq(signature, &expected) {
                return Err("advisory feed signature does not match the key".to_string());
            }
        }
        (Some(_), None) => {
            return Err("advisory feed is signed; provide --feed-key to verify it".to_string())
        }
        (None, Some(_)) => {
            return Err(
                "a feed key was provided but the advisory feed is unsigned; remove --feed-key or sign the feed"
                    .to_string(),
            )
        }
        (None, None) => {}
    }
    let mut seen_ids = BTreeSet::new();
    for entry in &feed.advisories {
        let id = entry.id.trim();
        if id.is_empty() || id.len() > 128 {
            return Err("advisory id must be 1..=128 characters".to_string());
        }
        if !seen_ids.insert(id.to_string()) {
            return Err(format!("duplicate advisory id '{id}'"));
        }
        if entry.package.trim().is_empty() || entry.package.len() > 200 {
            return Err(format!(
                "advisory '{id}' needs a package name (1..=200 characters)"
            ));
        }
        if entry.versions.len() > MAX_VERSIONS {
            return Err(format!(
                "advisory '{id}' has more than {MAX_VERSIONS} explicit versions"
            ));
        }
        let severity = entry.severity.trim().to_ascii_lowercase();
        if !matches!(
            severity.as_str(),
            "critical" | "high" | "medium" | "low" | "unknown"
        ) {
            return Err(format!(
                "advisory '{id}' has unknown severity '{}'",
                entry.severity
            ));
        }
        if let Some(status) = entry.status.as_deref() {
            let status = status.trim().to_ascii_lowercase();
            if !AFFECTED_STATUSES.contains(&status.as_str())
                && !SUPPRESSED_STATUSES.contains(&status.as_str())
            {
                return Err(format!("advisory '{id}' has unknown VEX/status '{status}'"));
            }
        }
    }
    let report = AdvisoryReport {
        generated_at: now,
        feed_generated_at: feed.generated_at,
        feed_age_hours: age_ms as f64 / 3_600_000.0,
        feed_source: feed.source.clone(),
        schema: feed.schema,
        advisories_total: feed.advisories.len(),
        vex_excluded: 0,
        components_checked: 0,
        matches: Vec::new(),
        digest_verified,
        signed: feed.signature.is_some(),
        max_age_days,
        notes: vec![
            "offline advisory feed only; no network CVE service is queried".to_string(),
            "version matching uses exact versions or numeric introduced/fixed bounds, not full semver ranges"
                .to_string(),
            "a non-match is not proof that a component is unaffected".to_string(),
        ],
    };
    Ok((feed, report))
}

fn sbom_components() -> Vec<(String, String)> {
    let document = crate::sbom::cyclonedx(crate::sbom::EMBEDDED_CARGO_LOCK, crate::VERSION);
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    if let Some(components) = document
        .get("components")
        .and_then(serde_json::Value::as_array)
    {
        for component in components {
            let Some(name) = component.get("name").and_then(serde_json::Value::as_str) else {
                continue;
            };
            let Some(version) = component.get("version").and_then(serde_json::Value::as_str) else {
                continue;
            };
            if seen.insert((name.to_string(), version.to_string())) {
                out.push((name.to_string(), version.to_string()));
            }
        }
    }
    out
}

impl SecurityEngine {
    /// Assesses the embedded SBOM against an offline advisory feed.
    pub fn assess_advisories(
        &self,
        raw: &str,
        key: Option<&[u8]>,
        max_age_days: u32,
    ) -> Result<AdvisoryReport, EngineError> {
        let now = securitai_core::time::now_millis();
        let (feed, mut report) =
            validate_advisory_feed(raw, key, max_age_days, now).map_err(EngineError::Advisory)?;
        let components = sbom_components();
        report.components_checked = components.len();
        for entry in &feed.advisories {
            let status = entry
                .status
                .as_deref()
                .unwrap_or("affected")
                .trim()
                .to_ascii_lowercase();
            let applicable = matches!(status.as_str(), "affected" | "");
            if !applicable {
                report.vex_excluded += 1;
                continue;
            }
            for (name, version) in &components {
                if !entry.package.trim().eq_ignore_ascii_case(name) {
                    continue;
                }
                if !advisory_matches_version(entry, version) {
                    continue;
                }
                if report.matches.len() >= MAX_MATCHES {
                    return Ok(report);
                }
                report.matches.push(SbomAdvisoryMatch {
                    advisory_id: entry.id.clone(),
                    package: name.clone(),
                    version: version.clone(),
                    fixed: entry.fixed.clone(),
                    severity: entry.severity.to_ascii_lowercase(),
                    summary: entry.summary.clone(),
                });
            }
        }
        report.matches.sort_by(|left, right| {
            left.advisory_id
                .cmp(&right.advisory_id)
                .then_with(|| left.package.cmp(&right.package))
                .then_with(|| left.version.cmp(&right.version))
        });
        report.notes.push(format!(
            "{} advisory match(es) found across {} component(s); {} suppressions by VEX/status",
            report.matches.len(),
            report.components_checked,
            report.vex_excluded
        ));
        Ok(report)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::EngineConfig;

    #[test]
    fn feed_matches_exact_and_range_versions_with_vex_suppression() {
        let now = securitai_core::time::now_millis();
        let feed = build_advisory_feed(
            "test-feed",
            now - 3_600_000,
            None,
            vec![
                AdvisoryEntry {
                    id: "CVE-TEST-RANGE".to_string(),
                    package: "serde".to_string(),
                    versions: Vec::new(),
                    introduced: Some("0.1.0".to_string()),
                    fixed: Some("99.0.0".to_string()),
                    severity: "high".to_string(),
                    summary: "range test".to_string(),
                    status: Some("affected".to_string()),
                },
                AdvisoryEntry {
                    id: "CVE-TEST-VEX".to_string(),
                    package: "serde".to_string(),
                    versions: Vec::new(),
                    introduced: Some("0.1.0".to_string()),
                    fixed: Some("99.0.0".to_string()),
                    severity: "critical".to_string(),
                    summary: "suppressed".to_string(),
                    status: Some("not_affected".to_string()),
                },
            ],
            Some(b"feed-key"),
        )
        .unwrap();
        let raw = serde_json::to_string(&feed).unwrap();
        let dir = std::env::temp_dir().join(format!("securitai-advisory-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let engine = SecurityEngine::bootstrap(EngineConfig::with_data_dir(&dir)).unwrap();
        let report = engine
            .assess_advisories(&raw, Some(b"feed-key"), 30)
            .unwrap();
        assert!(report.digest_verified);
        assert!(report.signed);
        assert_eq!(report.vex_excluded, 1);
        assert!(report
            .matches
            .iter()
            .any(|item| item.advisory_id == "CVE-TEST-RANGE"));
        assert!(!report
            .matches
            .iter()
            .any(|item| item.advisory_id == "CVE-TEST-VEX"));
        assert!(engine.assess_advisories(&raw, Some(b"wrong"), 30).is_err());
        assert!(engine.assess_advisories(&raw, None, 30).is_err());

        let mut tampered = feed.clone();
        tampered.advisories[0].summary = "tampered".to_string();
        let raw = serde_json::to_string(&tampered).unwrap();
        assert!(engine
            .assess_advisories(&raw, Some(b"feed-key"), 30)
            .unwrap_err()
            .to_string()
            .contains("digest"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn stale_and_expired_feeds_are_rejected() {
        let now = securitai_core::time::now_millis();
        let old =
            build_advisory_feed("old", now - 40 * 86_400_000, None, Vec::new(), None).unwrap();
        assert!(
            validate_advisory_feed(&serde_json::to_string(&old).unwrap(), None, 30, now)
                .unwrap_err()
                .contains("stale")
        );
        let expired =
            build_advisory_feed("old", now - 1_000, Some(now - 1), Vec::new(), None).unwrap();
        assert!(
            validate_advisory_feed(&serde_json::to_string(&expired).unwrap(), None, 30, now)
                .unwrap_err()
                .contains("expired")
        );
    }
}

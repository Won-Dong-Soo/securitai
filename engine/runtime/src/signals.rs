//! Privacy-preserving zero-day signal exchange.
//!
//! A bundle contains only SHA-256 hashes of event indicators (never payloads,
//! source text, host names or file contents), a validity window, a digest and
//! an optional HMAC-SHA256 signature. Import is a two-step operation: a preview
//! validates the bundle and reports counts, then an explicit apply stores the
//! hashes locally. A local match contributes a bounded hold signal; it never
//! blocks by itself, and counts only as a non-anchor corroborator under an
//! explicitly enabled block gate.
//!
//! The exchange is file-based and deliberately offline. There is no network
//! transport, central server, reputation authority or automatic propagation.

use crate::{EngineError, SecurityEngine};
use securitai_core::hash::sha256_hex;
use securitai_core::SecurityEvent;
use securitai_storage::Storage;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::path::{Path, PathBuf};

pub const SIGNAL_BUNDLE_SCHEMA: u32 = 1;
pub const SIGNAL_REVOCATION_SCHEMA: u32 = 1;
pub const SIGNAL_SETTING_KEY: &str = "zeroday.signals.imported.v1";
pub const SIGNAL_REVOCATION_SETTING_KEY: &str = "zeroday.signals.revoked.v1";
pub const SIGNAL_SEEN_SETTING_KEY: &str = "zeroday.signals.seen.v1";
const MAX_SEEN_DIGESTS: usize = 500;
const MAX_REVOCATIONS: usize = 10_000;
const MAX_SIGNAL_ITEMS: usize = 10_000;
const MAX_TTL_DAYS: u32 = 30;
const MAX_BUNDLE_BYTES: usize = 2 * 1024 * 1024;
const MAX_SOURCE_LEN: usize = 128;
const SIGNAL_KINDS: &[&str] = &[
    "http_payload",
    "dns_query",
    "process_command",
    "network_endpoint",
    "file_sha256",
    "file_path",
    "behavior",
];
const SIGNAL_HOLD_RISK: f32 = 58.0;
const SIGNAL_HOLD_CONFIDENCE: f32 = 0.75;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignalItem {
    pub kind: String,
    pub hash: String,
    pub first_seen: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignalBundle {
    pub schema: u32,
    pub generated_at: i64,
    pub expires_at: i64,
    pub source: String,
    pub items: Vec<SignalItem>,
    pub digest: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct StoredSignalSet {
    expires_at: i64,
    items: Vec<SignalItem>,
}

#[derive(Debug, Clone, Default)]
pub struct SignalRegistry {
    items: HashSet<(String, String)>,
    revoked: HashSet<(String, String)>,
    expires_at: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignalMatch {
    pub kind: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SignalStatus {
    pub active: bool,
    pub items: usize,
    pub expires_at: Option<i64>,
    pub by_kind: BTreeMap<String, usize>,
    pub revoked: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SignalImportReport {
    pub schema: u32,
    pub generated_at: i64,
    pub expires_at: i64,
    pub source: String,
    pub items: usize,
    pub by_kind: BTreeMap<String, usize>,
    pub signed: bool,
    pub applied: bool,
    pub summary: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignalRevocation {
    pub kind: String,
    pub hash: String,
    pub revoked_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignalRevocationList {
    pub schema: u32,
    pub generated_at: i64,
    pub expires_at: i64,
    pub source: String,
    pub revoked: Vec<SignalRevocation>,
    pub digest: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SignalFetchEntry {
    pub file: String,
    pub digest: String,
    pub items: usize,
    pub signed: bool,
    pub applied: bool,
    pub skipped_seen: bool,
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SignalFetchReport {
    pub directory: String,
    pub files: usize,
    pub valid: usize,
    pub invalid: usize,
    pub items: usize,
    pub applied_bundles: usize,
    pub skipped_seen: usize,
    pub revocations_applied: usize,
    pub entries: Vec<SignalFetchEntry>,
    pub summary: String,
}

impl SignalRegistry {
    #[cfg(test)]
    fn from_items(expires_at: i64, items: &[SignalItem]) -> Self {
        Self::from_parts(expires_at, items, HashSet::new())
    }

    fn from_parts(
        expires_at: i64,
        items: &[SignalItem],
        revoked: HashSet<(String, String)>,
    ) -> Self {
        let mut set = HashSet::new();
        for item in items {
            let key = (item.kind.clone(), item.hash.clone());
            if !revoked.contains(&key) {
                set.insert(key);
            }
        }
        Self {
            items: set,
            revoked,
            expires_at: Some(expires_at),
        }
    }

    pub fn len(&self) -> usize {
        self.items.len()
    }

    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    pub fn is_active(&self, now: i64) -> bool {
        !self.items.is_empty() && self.expires_at.is_some_and(|expires| expires > now)
    }

    pub fn match_event(&self, event: &SecurityEvent) -> Option<SignalMatch> {
        if self.items.is_empty() {
            return None;
        }
        if self
            .expires_at
            .is_some_and(|expires| expires <= securitai_core::time::now_millis())
        {
            return None;
        }
        for (kind, hash) in event_indicators(event) {
            let key = (kind.clone(), hash);
            if self.revoked.contains(&key) {
                continue;
            }
            if self.items.contains(&key) {
                return Some(SignalMatch { kind });
            }
        }
        None
    }

    pub fn status(&self) -> SignalStatus {
        let mut by_kind = BTreeMap::new();
        for (kind, _) in &self.items {
            *by_kind.entry(kind.clone()).or_insert(0) += 1;
        }
        SignalStatus {
            active: self.is_active(securitai_core::time::now_millis()),
            items: self.items.len(),
            expires_at: self.expires_at,
            by_kind,
            revoked: self.revoked.len(),
        }
    }
}

fn indicator_hash(kind: &str, value: &str) -> String {
    sha256_hex(format!("securitai-signal-v1\0{kind}\0{value}").as_bytes())
}

fn take_chars(value: &str, limit: usize) -> String {
    value.chars().take(limit).collect()
}

/// Hashed indicators extracted from one event. The same function runs at export
/// and import time so a bundle never needs the original payload.
pub fn event_indicators(event: &SecurityEvent) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut push = |kind: &str, value: &str| {
        let value = value.trim();
        if !value.is_empty() {
            out.push((kind.to_string(), indicator_hash(kind, value)));
        }
    };
    match event.event_type {
        securitai_core::EventType::HttpRequest | securitai_core::EventType::ApiRequest => {
            let method = event
                .feature_str("method")
                .unwrap_or("")
                .to_ascii_lowercase();
            let path = event.feature_str("path").unwrap_or("");
            let query = event.feature_str("query").unwrap_or("");
            let body = event
                .feature_str("body")
                .or_else(|| event.feature_str("request_body"))
                .unwrap_or("");
            let combined = take_chars(
                &format!("{method}|{path}|{query}|{body}").to_lowercase(),
                4096,
            );
            push("http_payload", &combined);
        }
        securitai_core::EventType::DnsQuery => {
            if let Some(query) = event.feature_str("query") {
                push("dns_query", &query.to_lowercase());
            }
        }
        securitai_core::EventType::ProcessExecution | securitai_core::EventType::ProcessCreated => {
            let path = event
                .feature_str("path")
                .or_else(|| event.feature_str("executable"))
                .or(event.subject.executable.as_deref())
                .unwrap_or("");
            let arguments = event
                .feature_str("arguments")
                .or_else(|| event.feature_str("cmdline"))
                .unwrap_or("");
            push(
                "process_command",
                &format!(
                    "{}|{}",
                    path.to_ascii_lowercase(),
                    take_chars(arguments, 2048).to_ascii_lowercase()
                ),
            );
        }
        securitai_core::EventType::NetworkConnection => {
            let address = event.feature_str("remote_address").unwrap_or("");
            let port = event.feature_i64("remote_port").unwrap_or(0);
            push("network_endpoint", &format!("{address}|{port}"));
        }
        securitai_core::EventType::FileCreated
        | securitai_core::EventType::FileModified
        | securitai_core::EventType::FileDeleted => {
            if let Some(sha256) = event.feature_str("sha256") {
                push("file_sha256", &sha256.to_ascii_lowercase());
            } else if let Some(path) = event.feature_str("path") {
                push("file_path", &path.to_ascii_lowercase());
            }
        }
        securitai_core::EventType::SystemBehavior => {
            let behavior = event.feature_str("behavior").unwrap_or("");
            let count = event.feature_i64("count").unwrap_or(0);
            push(
                "behavior",
                &format!("{}|{}", behavior.to_ascii_lowercase(), count),
            );
        }
        _ => {}
    }
    out
}

fn canonical_payload(bundle: &SignalBundle) -> String {
    let mut items: Vec<&SignalItem> = bundle.items.iter().collect();
    items.sort_by(|left, right| {
        left.kind
            .cmp(&right.kind)
            .then_with(|| left.hash.cmp(&right.hash))
            .then_with(|| left.first_seen.cmp(&right.first_seen))
    });
    let mut out = format!(
        "schema={}\ngenerated_at={}\nexpires_at={}\nsource={}\n",
        bundle.schema, bundle.generated_at, bundle.expires_at, bundle.source
    );
    for item in items {
        out.push_str(&format!(
            "{}:{}:{}\n",
            item.kind, item.hash, item.first_seen
        ));
    }
    out
}

fn bundle_digest(bundle: &SignalBundle) -> String {
    sha256_hex(canonical_payload(bundle).as_bytes())
}

pub(crate) fn hmac_sha256_hex(key: &[u8], message: &[u8]) -> String {
    let mut key_block = [0u8; 64];
    if key.len() > key_block.len() {
        key_block[..32].copy_from_slice(&Sha256::digest(key));
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }
    let mut inner = Sha256::new();
    for byte in key_block {
        inner.update([byte ^ 0x36]);
    }
    inner.update(message);
    let inner = inner.finalize();
    let mut outer = Sha256::new();
    for byte in key_block {
        outer.update([byte ^ 0x5c]);
    }
    outer.update(inner);
    securitai_core::hash::to_hex(&outer.finalize())
}

pub(crate) fn constant_time_eq(left: &str, right: &str) -> bool {
    if left.len() != right.len() {
        return false;
    }
    left.bytes()
        .zip(right.bytes())
        .fold(0u8, |acc, (a, b)| acc | (a ^ b))
        == 0
}

pub(crate) fn export_bundle_with_min_hits(
    storage: &Storage,
    ttl_days: u32,
    key: Option<&[u8]>,
    min_hits: u32,
) -> Result<SignalBundle, EngineError> {
    if key.is_some_and(|value| value.is_empty()) {
        return Err(EngineError::SignalExchange(
            "signing key must not be empty".to_string(),
        ));
    }
    let min_hits = min_hits.clamp(1, 100) as usize;
    let revoked = load_revoked_set(storage)?;
    let ttl_days = ttl_days.clamp(1, MAX_TTL_DAYS);
    let now = securitai_core::time::now_millis();
    let expires_at = now + i64::from(ttl_days) * 86_400_000;
    let detections = storage.list_detections(500)?;
    let mut collected: BTreeMap<(String, String), (i64, usize)> = BTreeMap::new();
    for detection in detections {
        if !detection.decision.is_restrictive() {
            continue;
        }
        let explanation = storage.explain_decision(&detection.detection_id)?;
        for (kind, hash) in event_indicators(&explanation.event) {
            if revoked.contains(&(kind.clone(), hash.clone())) {
                continue;
            }
            collected
                .entry((kind, hash))
                .and_modify(|(first_seen, count)| {
                    *first_seen = (*first_seen).min(explanation.event.timestamp);
                    *count = count.saturating_add(1);
                })
                .or_insert((explanation.event.timestamp, 1));
            if collected.len() >= MAX_SIGNAL_ITEMS * 4 {
                break;
            }
        }
        if collected.len() >= MAX_SIGNAL_ITEMS * 4 {
            break;
        }
    }
    let mut items: Vec<SignalItem> = collected
        .into_iter()
        .filter(|(_, (_, count))| *count >= min_hits)
        .take(MAX_SIGNAL_ITEMS)
        .map(|((kind, hash), (first_seen, _))| SignalItem {
            kind,
            hash,
            first_seen,
        })
        .collect();
    items.sort_by(|left, right| {
        left.kind
            .cmp(&right.kind)
            .then_with(|| left.hash.cmp(&right.hash))
    });
    let mut bundle = SignalBundle {
        schema: SIGNAL_BUNDLE_SCHEMA,
        generated_at: now,
        expires_at,
        source: "local".to_string(),
        items,
        digest: String::new(),
        signature: None,
    };
    bundle.digest = bundle_digest(&bundle);
    if let Some(key) = key {
        bundle.signature = Some(hmac_sha256_hex(key, bundle.digest.as_bytes()));
    }
    Ok(bundle)
}

pub(crate) fn parse_and_validate(
    raw: &str,
    key: Option<&[u8]>,
) -> Result<(SignalBundle, BTreeMap<String, usize>), String> {
    if raw.len() > MAX_BUNDLE_BYTES {
        return Err(format!(
            "signal bundle is larger than {MAX_BUNDLE_BYTES} bytes"
        ));
    }
    let bundle: SignalBundle = serde_json::from_str(raw)
        .map_err(|error| format!("invalid signal bundle JSON: {error}"))?;
    if bundle.schema != SIGNAL_BUNDLE_SCHEMA {
        return Err(format!(
            "unsupported signal bundle schema {} (expected {SIGNAL_BUNDLE_SCHEMA})",
            bundle.schema
        ));
    }
    let now = securitai_core::time::now_millis();
    if bundle.expires_at <= now {
        return Err(format!(
            "signal bundle expired at {} (now {now})",
            bundle.expires_at
        ));
    }
    if bundle.generated_at > bundle.expires_at {
        return Err("signal bundle generated_at is after expires_at".to_string());
    }
    if bundle.source.len() > MAX_SOURCE_LEN {
        return Err(format!(
            "signal bundle source exceeds {MAX_SOURCE_LEN} characters"
        ));
    }
    if bundle.items.len() > MAX_SIGNAL_ITEMS {
        return Err(format!(
            "signal bundle has more than {MAX_SIGNAL_ITEMS} items"
        ));
    }
    let mut seen = BTreeSet::new();
    let mut by_kind: BTreeMap<String, usize> = BTreeMap::new();
    for item in &bundle.items {
        if !SIGNAL_KINDS.contains(&item.kind.as_str()) {
            return Err(format!("unknown signal kind '{}'", item.kind));
        }
        if item.hash.len() != 64 || !item.hash.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(format!(
                "signal hash for kind '{}' is not 64 hex characters",
                item.kind
            ));
        }
        if !seen.insert((item.kind.clone(), item.hash.clone())) {
            return Err(format!("duplicate signal item for kind '{}'", item.kind));
        }
        *by_kind.entry(item.kind.clone()).or_insert(0) += 1;
    }
    let computed = bundle_digest(&bundle);
    if !constant_time_eq(&bundle.digest, &computed) {
        return Err("signal bundle digest does not match its contents".to_string());
    }
    match (&bundle.signature, key) {
        (Some(signature), Some(key)) => {
            if key.is_empty() {
                return Err("signing key must not be empty".to_string());
            }
            let expected = hmac_sha256_hex(key, bundle.digest.as_bytes());
            if !constant_time_eq(signature, &expected) {
                return Err("signal bundle signature does not match the key".to_string());
            }
        }
        (Some(_), None) => {
            return Err("signal bundle is signed; provide --key to verify it".to_string());
        }
        (None, Some(_)) => {
            return Err(
                "a key was provided but the signal bundle is unsigned; remove --key or export a signed bundle"
                    .to_string(),
            );
        }
        (None, None) => {}
    }
    Ok((bundle, by_kind))
}

fn load_revoked_items(storage: &Storage) -> Result<Vec<SignalRevocation>, EngineError> {
    let Some(raw) = storage.get_setting(SIGNAL_REVOCATION_SETTING_KEY)? else {
        return Ok(Vec::new());
    };
    let mut items: Vec<SignalRevocation> = serde_json::from_str(&raw).unwrap_or_default();
    items.sort_by(|left, right| {
        left.kind
            .cmp(&right.kind)
            .then_with(|| left.hash.cmp(&right.hash))
    });
    items.truncate(MAX_REVOCATIONS);
    Ok(items)
}

fn load_revoked_set(storage: &Storage) -> Result<HashSet<(String, String)>, EngineError> {
    Ok(load_revoked_items(storage)?
        .into_iter()
        .map(|item| (item.kind, item.hash))
        .collect())
}

fn save_revoked_items(storage: &Storage, items: &[SignalRevocation]) -> Result<(), EngineError> {
    let mut sorted = items.to_vec();
    sorted.sort_by(|left, right| {
        left.kind
            .cmp(&right.kind)
            .then_with(|| left.hash.cmp(&right.hash))
    });
    sorted.truncate(MAX_REVOCATIONS);
    storage.set_setting(
        SIGNAL_REVOCATION_SETTING_KEY,
        &serde_json::to_string(&sorted)?,
    )?;
    Ok(())
}

/// Applies a bundle by merging its hashes with any active stored set. Revoked
/// hashes are filtered out. Returns the number of stored hashes after merge.
pub(crate) fn apply_bundle(storage: &Storage, bundle: &SignalBundle) -> Result<usize, EngineError> {
    let revoked = load_revoked_set(storage)?;
    let now = securitai_core::time::now_millis();
    let mut merged: BTreeMap<(String, String), SignalItem> = BTreeMap::new();
    let mut expires_at = bundle.expires_at;
    if let Some(raw) = storage.get_setting(SIGNAL_SETTING_KEY)? {
        if let Ok(stored) = serde_json::from_str::<StoredSignalSet>(&raw) {
            if stored.expires_at > now {
                expires_at = expires_at.max(stored.expires_at);
                for item in stored.items {
                    let key = (item.kind.clone(), item.hash.clone());
                    if !revoked.contains(&key) {
                        merged.entry(key).or_insert(item);
                    }
                }
            }
        }
    }
    for item in &bundle.items {
        let key = (item.kind.clone(), item.hash.clone());
        if revoked.contains(&key) {
            continue;
        }
        merged
            .entry(key)
            .and_modify(|existing| {
                existing.first_seen = existing.first_seen.min(item.first_seen);
            })
            .or_insert_with(|| item.clone());
    }
    let mut items: Vec<SignalItem> = merged.into_values().take(MAX_SIGNAL_ITEMS).collect();
    items.sort_by(|left, right| {
        left.kind
            .cmp(&right.kind)
            .then_with(|| left.hash.cmp(&right.hash))
    });
    let stored = StoredSignalSet { expires_at, items };
    storage.set_setting(SIGNAL_SETTING_KEY, &serde_json::to_string(&stored)?)?;
    Ok(stored.items.len())
}

pub(crate) fn load_registry(storage: &Storage) -> Result<SignalRegistry, EngineError> {
    let revoked = load_revoked_set(storage)?;
    let Some(raw) = storage.get_setting(SIGNAL_SETTING_KEY)? else {
        return Ok(SignalRegistry::from_parts(0, &[], revoked));
    };
    let stored: StoredSignalSet = match serde_json::from_str(&raw) {
        Ok(stored) => stored,
        Err(_) => return Ok(SignalRegistry::from_parts(0, &[], revoked)),
    };
    if stored.expires_at <= securitai_core::time::now_millis() {
        return Ok(SignalRegistry::from_parts(stored.expires_at, &[], revoked));
    }
    Ok(SignalRegistry::from_parts(
        stored.expires_at,
        &stored.items,
        revoked,
    ))
}

fn revocation_digest(list: &SignalRevocationList) -> String {
    let mut entries: Vec<&SignalRevocation> = list.revoked.iter().collect();
    entries.sort_by(|left, right| {
        left.kind
            .cmp(&right.kind)
            .then_with(|| left.hash.cmp(&right.hash))
    });
    let mut out = format!(
        "schema={}\ngenerated_at={}\nexpires_at={}\nsource={}\n",
        list.schema, list.generated_at, list.expires_at, list.source
    );
    for entry in entries {
        out.push_str(&format!(
            "{}:{}:{}\n",
            entry.kind, entry.hash, entry.revoked_at
        ));
    }
    sha256_hex(out.as_bytes())
}

pub(crate) fn export_revocation_list(
    storage: &Storage,
    ttl_days: u32,
    key: Option<&[u8]>,
) -> Result<SignalRevocationList, EngineError> {
    if key.is_some_and(|value| value.is_empty()) {
        return Err(EngineError::SignalExchange(
            "signing key must not be empty".to_string(),
        ));
    }
    let now = securitai_core::time::now_millis();
    let ttl_days = ttl_days.clamp(1, MAX_TTL_DAYS);
    let mut list = SignalRevocationList {
        schema: SIGNAL_REVOCATION_SCHEMA,
        generated_at: now,
        expires_at: now + i64::from(ttl_days) * 86_400_000,
        source: "local".to_string(),
        revoked: load_revoked_items(storage)?,
        digest: String::new(),
        signature: None,
    };
    list.digest = revocation_digest(&list);
    if let Some(key) = key {
        list.signature = Some(hmac_sha256_hex(key, list.digest.as_bytes()));
    }
    Ok(list)
}

pub(crate) fn parse_revocation_list(
    raw: &str,
    key: Option<&[u8]>,
) -> Result<SignalRevocationList, String> {
    if raw.len() > MAX_BUNDLE_BYTES {
        return Err(format!(
            "signal revocation list is larger than {MAX_BUNDLE_BYTES} bytes"
        ));
    }
    let list: SignalRevocationList = serde_json::from_str(raw)
        .map_err(|error| format!("invalid signal revocation JSON: {error}"))?;
    if list.schema != SIGNAL_REVOCATION_SCHEMA {
        return Err(format!(
            "unsupported signal revocation schema {} (expected {SIGNAL_REVOCATION_SCHEMA})",
            list.schema
        ));
    }
    let now = securitai_core::time::now_millis();
    if list.expires_at <= now {
        return Err(format!(
            "signal revocation list expired at {} (now {now})",
            list.expires_at
        ));
    }
    if list.generated_at > list.expires_at {
        return Err("signal revocation generated_at is after expires_at".to_string());
    }
    if list.revoked.len() > MAX_REVOCATIONS {
        return Err(format!(
            "signal revocation list has more than {MAX_REVOCATIONS} entries"
        ));
    }
    let mut seen = BTreeSet::new();
    for entry in &list.revoked {
        if !SIGNAL_KINDS.contains(&entry.kind.as_str()) {
            return Err(format!("unknown signal kind '{}'", entry.kind));
        }
        if entry.hash.len() != 64 || !entry.hash.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(format!(
                "revoked signal hash for kind '{}' is not 64 hex characters",
                entry.kind
            ));
        }
        if !seen.insert((entry.kind.clone(), entry.hash.clone())) {
            return Err(format!(
                "duplicate revoked signal item for kind '{}'",
                entry.kind
            ));
        }
    }
    let computed = revocation_digest(&list);
    if !constant_time_eq(&list.digest, &computed) {
        return Err("signal revocation digest does not match its contents".to_string());
    }
    match (&list.signature, key) {
        (Some(signature), Some(key)) => {
            if key.is_empty() {
                return Err("signing key must not be empty".to_string());
            }
            let expected = hmac_sha256_hex(key, list.digest.as_bytes());
            if !constant_time_eq(signature, &expected) {
                return Err("signal revocation signature does not match the key".to_string());
            }
        }
        (Some(_), None) => {
            return Err("signal revocation is signed; provide --key to verify it".to_string())
        }
        (None, Some(_)) => {
            return Err(
                "a key was provided but the signal revocation list is unsigned; remove --key"
                    .to_string(),
            )
        }
        (None, None) => {}
    }
    Ok(list)
}

fn seen_digests(storage: &Storage) -> Result<Vec<String>, EngineError> {
    let Some(raw) = storage.get_setting(SIGNAL_SEEN_SETTING_KEY)? else {
        return Ok(Vec::new());
    };
    Ok(serde_json::from_str(&raw).unwrap_or_default())
}

fn remember_seen_digest(storage: &Storage, digest: &str) -> Result<(), EngineError> {
    let mut seen = seen_digests(storage)?;
    if !seen.iter().any(|item| item == digest) {
        seen.push(digest.to_string());
        if seen.len() > MAX_SEEN_DIGESTS {
            let excess = seen.len() - MAX_SEEN_DIGESTS;
            seen.drain(0..excess);
        }
        storage.set_setting(SIGNAL_SEEN_SETTING_KEY, &serde_json::to_string(&seen)?)?;
    }
    Ok(())
}

pub(crate) fn report_for(
    bundle: &SignalBundle,
    by_kind: BTreeMap<String, usize>,
    applied: bool,
) -> SignalImportReport {
    let summary = if applied {
        format!(
            "validated and applied {} hashed signal(s) across {} kind(s); expires at {}",
            bundle.items.len(),
            by_kind.len(),
            bundle.expires_at
        )
    } else {
        format!(
            "validated {} hashed signal(s) across {} kind(s); preview only, nothing was applied",
            bundle.items.len(),
            by_kind.len()
        )
    };
    SignalImportReport {
        schema: bundle.schema,
        generated_at: bundle.generated_at,
        expires_at: bundle.expires_at,
        source: bundle.source.clone(),
        items: bundle.items.len(),
        by_kind,
        signed: bundle.signature.is_some(),
        applied,
        summary,
    }
}

/// Applies a matched imported signal to an assessment as a bounded hold.
/// Under an explicitly enabled block gate it can be one non-anchor
/// corroborator, never the anchor itself.
pub(crate) fn apply_match(assessment: &mut securitai_risk::RiskAssessment, matched: &SignalMatch) {
    let detail = serde_json::json!({
        "kind": matched.kind,
        "source": "imported-signal-bundle",
        "bounded": "hold-only-without-gate"
    });
    crate::triage::merge_hold_signal(
        assessment,
        "signal-exchange",
        SIGNAL_HOLD_RISK,
        SIGNAL_HOLD_CONFIDENCE,
        "signal-exchange:indicator".to_string(),
        format!(
            "an imported hashed zero-day signal matched a local '{}' indicator; hold for review (corroborator only, never a block anchor)",
            matched.kind
        ),
        detail,
    );
}

impl SecurityEngine {
    /// Exports hashed indicators from recent restrictive detections. No payload
    /// or source text leaves the database. Signing is optional.
    pub fn export_signal_bundle(
        &self,
        ttl_days: u32,
        key: Option<&[u8]>,
    ) -> Result<SignalBundle, EngineError> {
        self.export_signal_bundle_with_min_hits(ttl_days, key, 1)
    }

    /// Exports only indicators seen at least `min_hits` times. This is a simple
    /// k-anonymity style filter on local observation counts; it does not remove
    /// hash correlation risk.
    pub fn export_signal_bundle_with_min_hits(
        &self,
        ttl_days: u32,
        key: Option<&[u8]>,
        min_hits: u32,
    ) -> Result<SignalBundle, EngineError> {
        let bundle = export_bundle_with_min_hits(self.storage(), ttl_days, key, min_hits)?;
        self.storage().append_audit(
            "engine",
            "zeroday.signals.export",
            None,
            "success",
            Some(&format!(
                "items={}; signed={}; expires_at={}; min_hits={}",
                bundle.items.len(),
                bundle.signature.is_some(),
                bundle.expires_at,
                min_hits.clamp(1, 100)
            )),
        )?;
        Ok(bundle)
    }

    /// Validates a signal bundle from JSON. With `apply = false` (preview) it
    /// only reports what the bundle contains. With `apply = true` it merges the
    /// hashes locally and reloads the in-memory registry.
    pub fn import_signal_bundle(
        &self,
        raw: &str,
        key: Option<&[u8]>,
        apply: bool,
    ) -> Result<SignalImportReport, EngineError> {
        let (bundle, by_kind) =
            parse_and_validate(raw, key).map_err(EngineError::SignalExchange)?;
        if apply {
            let stored_items = apply_bundle(self.storage(), &bundle)?;
            let registry = load_registry(self.storage())?;
            *self
                .signals
                .write()
                .unwrap_or_else(|poisoned| poisoned.into_inner()) = registry;
            self.storage().append_audit(
                "engine",
                "zeroday.signals.import",
                None,
                "success",
                Some(&format!(
                    "incoming_items={}; stored_items={stored_items}; signed={}; expires_at={}",
                    bundle.items.len(),
                    bundle.signature.is_some(),
                    bundle.expires_at
                )),
            )?;
        }
        Ok(report_for(&bundle, by_kind, apply))
    }

    /// Publishes a signed bundle into a local feed directory. Signing is
    /// mandatory for directory transport; there is still no network service.
    pub fn publish_signal_bundle(
        &self,
        dir: &Path,
        ttl_days: u32,
        key: Option<&[u8]>,
        min_hits: u32,
    ) -> Result<PathBuf, EngineError> {
        let key = key.ok_or_else(|| {
            EngineError::SignalExchange(
                "publishing to a signal feed requires --key so receivers can verify the bundle"
                    .to_string(),
            )
        })?;
        let bundle = export_bundle_with_min_hits(self.storage(), ttl_days, Some(key), min_hits)?;
        std::fs::create_dir_all(dir)?;
        let digest_short: String = bundle.digest.chars().take(12).collect();
        let path = dir.join(format!(
            "signals-{}-{digest_short}.json",
            bundle.generated_at
        ));
        let temp = path.with_extension("json.tmp");
        std::fs::write(&temp, serde_json::to_string_pretty(&bundle)?)?;
        std::fs::rename(&temp, &path)?;
        self.storage().append_audit(
            "engine",
            "zeroday.signals.publish",
            Some(&path.display().to_string()),
            "success",
            Some(&format!(
                "items={}; signed=true; dir={}",
                bundle.items.len(),
                dir.display()
            )),
        )?;
        Ok(path)
    }

    /// Validates and optionally applies every bundle in a local feed directory.
    /// A `revocations.json` file, when present, must verify and is applied too.
    /// Preview mode performs no writes.
    pub fn fetch_signal_directory(
        &self,
        dir: &Path,
        key: Option<&[u8]>,
        apply: bool,
    ) -> Result<SignalFetchReport, EngineError> {
        if !dir.is_dir() {
            return Err(EngineError::SignalExchange(format!(
                "signal feed directory '{}' does not exist or is not a directory",
                dir.display()
            )));
        }
        let mut paths: Vec<PathBuf> = std::fs::read_dir(dir)?
            .filter_map(Result::ok)
            .map(|entry| entry.path())
            .filter(|path| {
                path.extension().and_then(|ext| ext.to_str()) == Some("json")
                    && path.file_name().and_then(|name| name.to_str()) != Some("revocations.json")
            })
            .collect();
        paths.sort();
        let seen: BTreeSet<String> = seen_digests(self.storage())?.into_iter().collect();
        let mut entries = Vec::new();
        let mut valid = 0usize;
        let mut invalid = 0usize;
        let mut items_total = 0usize;
        let mut applied_bundles = 0usize;
        let mut skipped_seen = 0usize;
        let mut revocations_applied = 0usize;
        let mut pending_bundles: Vec<SignalBundle> = Vec::new();
        for path in &paths {
            let file = path
                .file_name()
                .and_then(|name| name.to_str())
                .unwrap_or("?")
                .to_string();
            let raw = match std::fs::read_to_string(path) {
                Ok(raw) => raw,
                Err(error) => {
                    invalid += 1;
                    entries.push(SignalFetchEntry {
                        file,
                        digest: String::new(),
                        items: 0,
                        signed: false,
                        applied: false,
                        skipped_seen: false,
                        error: Some(format!("cannot read file: {error}")),
                    });
                    continue;
                }
            };
            match parse_and_validate(&raw, key) {
                Ok((bundle, _by_kind)) => {
                    valid += 1;
                    items_total += bundle.items.len();
                    let already_seen = seen.contains(&bundle.digest);
                    if already_seen {
                        skipped_seen += 1;
                    }
                    entries.push(SignalFetchEntry {
                        file,
                        digest: bundle.digest.clone(),
                        items: bundle.items.len(),
                        signed: bundle.signature.is_some(),
                        applied: false,
                        skipped_seen: already_seen,
                        error: None,
                    });
                    if !already_seen {
                        pending_bundles.push(bundle);
                    }
                }
                Err(error) => {
                    invalid += 1;
                    entries.push(SignalFetchEntry {
                        file,
                        digest: String::new(),
                        items: 0,
                        signed: false,
                        applied: false,
                        skipped_seen: false,
                        error: Some(error),
                    });
                }
            }
        }
        // Revocation list is verified even in preview so a corrupt or badly
        // signed revocation feed is visible before applying anything.
        let revocations_path = dir.join("revocations.json");
        let mut pending_revocations: Option<Vec<SignalRevocation>> = None;
        if revocations_path.exists() {
            let raw = std::fs::read_to_string(&revocations_path)?;
            let list = parse_revocation_list(&raw, key).map_err(EngineError::SignalExchange)?;
            pending_revocations = Some(list.revoked);
        }
        if apply {
            for bundle in &pending_bundles {
                apply_bundle(self.storage(), bundle)?;
                remember_seen_digest(self.storage(), &bundle.digest)?;
                applied_bundles += 1;
                if let Some(entry) = entries
                    .iter_mut()
                    .find(|entry| entry.digest == bundle.digest && !entry.applied)
                {
                    entry.applied = true;
                }
            }
            if let Some(incoming) = pending_revocations {
                let mut existing = load_revoked_items(self.storage())?;
                let mut added = 0usize;
                for item in incoming {
                    if !existing
                        .iter()
                        .any(|known| known.kind == item.kind && known.hash == item.hash)
                    {
                        existing.push(item);
                        added += 1;
                    }
                }
                save_revoked_items(self.storage(), &existing)?;
                // Remove revoked hashes from the stored set immediately.
                if let Some(raw) = self.storage().get_setting(SIGNAL_SETTING_KEY)? {
                    if let Ok(mut stored) = serde_json::from_str::<StoredSignalSet>(&raw) {
                        let revoked: HashSet<(String, String)> = existing
                            .iter()
                            .map(|item| (item.kind.clone(), item.hash.clone()))
                            .collect();
                        stored.items.retain(|item| {
                            !revoked.contains(&(item.kind.clone(), item.hash.clone()))
                        });
                        self.storage()
                            .set_setting(SIGNAL_SETTING_KEY, &serde_json::to_string(&stored)?)?;
                    }
                }
                revocations_applied = existing.len();
                let _ = added;
            }
            let registry = load_registry(self.storage())?;
            *self
                .signals
                .write()
                .unwrap_or_else(|poisoned| poisoned.into_inner()) = registry;
            self.storage().append_audit(
                "engine",
                "zeroday.signals.fetch",
                Some(&dir.display().to_string()),
                "success",
                Some(&format!(
                    "files={}; valid={valid}; invalid={invalid}; applied_bundles={applied_bundles}; skipped_seen={skipped_seen}; revocations_applied={revocations_applied}",
                    paths.len()
                )),
            )?;
        }
        let summary = format!(
            "{} file(s): {valid} valid, {invalid} invalid, {items_total} item(s); {} bundle(s) {}; revocations {}",
            paths.len(),
            applied_bundles,
            if apply { format!("applied (skipped {skipped_seen} already seen)") } else { "ready (preview; use --apply)".to_string() },
            if apply { format!("{revocations_applied} total active") } else { "previewed".to_string() }
        );
        Ok(SignalFetchReport {
            directory: dir.display().to_string(),
            files: paths.len(),
            valid,
            invalid,
            items: items_total,
            applied_bundles,
            skipped_seen,
            revocations_applied,
            entries,
            summary,
        })
    }

    /// Adds one hashed indicator to the local revocation set and removes it from
    /// the stored bundle set. Requires a local account name for audit.
    pub fn revoke_signal(
        &self,
        kind: &str,
        hash: &str,
        by: &str,
    ) -> Result<SignalStatus, EngineError> {
        let kind = kind.trim();
        if !SIGNAL_KINDS.contains(&kind) {
            return Err(EngineError::SignalExchange(format!(
                "unknown signal kind '{kind}'"
            )));
        }
        let hash = hash.trim().to_ascii_lowercase();
        if hash.len() != 64 || !hash.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(EngineError::SignalExchange(
                "revoked signal hash must be 64 hex characters".to_string(),
            ));
        }
        let by = by.trim();
        if by.is_empty() || by.len() > 200 {
            return Err(EngineError::SignalExchange(
                "revocation needs a non-empty local account name (--by)".to_string(),
            ));
        }
        #[cfg(unix)]
        if securitai_enforcement::identity::uid_of(by).is_none() {
            return Err(EngineError::SignalExchange(format!(
                "'{by}' is not a local account on this host; use the account name"
            )));
        }
        let now = securitai_core::time::now_millis();
        let mut existing = load_revoked_items(self.storage())?;
        if !existing
            .iter()
            .any(|item| item.kind == kind && item.hash == hash)
        {
            existing.push(SignalRevocation {
                kind: kind.to_string(),
                hash: hash.clone(),
                revoked_at: now,
            });
            save_revoked_items(self.storage(), &existing)?;
        }
        if let Some(raw) = self.storage().get_setting(SIGNAL_SETTING_KEY)? {
            if let Ok(mut stored) = serde_json::from_str::<StoredSignalSet>(&raw) {
                stored
                    .items
                    .retain(|item| !(item.kind == kind && item.hash == hash));
                self.storage()
                    .set_setting(SIGNAL_SETTING_KEY, &serde_json::to_string(&stored)?)?;
            }
        }
        let registry = load_registry(self.storage())?;
        *self
            .signals
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = registry;
        self.storage().append_audit(
            "engine",
            "zeroday.signals.revoke",
            None,
            "success",
            Some(&format!("kind={kind}; by={by}")),
        )?;
        Ok(self.signal_status())
    }

    /// Publishes the signed local revocation list into a feed directory.
    pub fn publish_revocation_list(
        &self,
        dir: &Path,
        ttl_days: u32,
        key: Option<&[u8]>,
    ) -> Result<PathBuf, EngineError> {
        let key = key.ok_or_else(|| {
            EngineError::SignalExchange(
                "publishing revocations requires --key so receivers can verify the list"
                    .to_string(),
            )
        })?;
        let list = export_revocation_list(self.storage(), ttl_days, Some(key))?;
        std::fs::create_dir_all(dir)?;
        let path = dir.join("revocations.json");
        let temp = dir.join("revocations.json.tmp");
        std::fs::write(&temp, serde_json::to_string_pretty(&list)?)?;
        std::fs::rename(&temp, &path)?;
        self.storage().append_audit(
            "engine",
            "zeroday.signals.revocations_publish",
            Some(&path.display().to_string()),
            "success",
            Some(&format!(
                "revoked={}; signed=true; expires_at={}",
                list.revoked.len(),
                list.expires_at
            )),
        )?;
        Ok(path)
    }

    /// Summary of imported hashed signals active in this engine.
    pub fn signal_status(&self) -> SignalStatus {
        self.signals
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .status()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use securitai_core::{EventSource, EventType, SecurityEvent};

    fn sample_http() -> SecurityEvent {
        SecurityEvent::new(EventSource::Web, EventType::HttpRequest)
            .with_feature("method", "GET")
            .with_feature("path", "/search")
            .with_feature("query", "id=1' or 1=1")
    }

    #[test]
    fn bundle_digest_and_signature_detect_tampering() {
        let mut bundle = SignalBundle {
            schema: SIGNAL_BUNDLE_SCHEMA,
            generated_at: securitai_core::time::now_millis(),
            expires_at: securitai_core::time::now_millis() + 60_000,
            source: "local".to_string(),
            items: vec![SignalItem {
                kind: "http_payload".to_string(),
                hash: indicator_hash("http_payload", "get|/search|id=1' or 1=1|"),
                first_seen: 1,
            }],
            digest: String::new(),
            signature: None,
        };
        bundle.digest = bundle_digest(&bundle);
        let raw = serde_json::to_string(&bundle).unwrap();
        let (parsed, by_kind) = parse_and_validate(&raw, None).unwrap();
        assert_eq!(parsed.items.len(), 1);
        assert_eq!(by_kind.get("http_payload"), Some(&1));

        let mut tampered = parsed.clone();
        tampered.items[0].first_seen = 2;
        let raw = serde_json::to_string(&tampered).unwrap();
        assert!(parse_and_validate(&raw, None)
            .unwrap_err()
            .contains("digest"));

        let mut signed = bundle.clone();
        signed.signature = Some(hmac_sha256_hex(b"k1", signed.digest.as_bytes()));
        let raw = serde_json::to_string(&signed).unwrap();
        assert!(parse_and_validate(&raw, Some(b"k1")).is_ok());
        assert!(parse_and_validate(&raw, Some(b"k2"))
            .unwrap_err()
            .contains("signature"));
        assert!(parse_and_validate(&raw, None)
            .unwrap_err()
            .contains("provide --key"));
    }

    #[test]
    fn registry_matches_only_the_same_hashed_indicator() {
        let event = sample_http();
        let indicators = event_indicators(&event);
        let (kind, hash) = indicators.first().unwrap().clone();
        let registry = SignalRegistry::from_items(
            securitai_core::time::now_millis() + 60_000,
            &[SignalItem {
                kind,
                hash,
                first_seen: 1,
            }],
        );
        let matched = registry.match_event(&event).expect("same event matches");
        assert_eq!(matched.kind, "http_payload");
        let other = sample_http().with_feature("query", "q=hello+world");
        assert!(registry.match_event(&other).is_none());
    }

    #[test]
    fn expired_bundle_is_rejected() {
        let mut bundle = SignalBundle {
            schema: SIGNAL_BUNDLE_SCHEMA,
            generated_at: 1,
            expires_at: 2,
            source: "local".to_string(),
            items: Vec::new(),
            digest: String::new(),
            signature: None,
        };
        bundle.digest = bundle_digest(&bundle);
        let raw = serde_json::to_string(&bundle).unwrap();
        assert!(parse_and_validate(&raw, None)
            .unwrap_err()
            .contains("expired"));
    }
}

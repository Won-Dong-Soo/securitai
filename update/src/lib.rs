//! Securitai Security — signed updates (Phase 8).
//!
//! ## What this does
//!
//! * verifies an Ed25519-signed update manifest before trusting **any** field in
//!   it,
//! * checks the staged artefact against the SHA-256 recorded in the manifest,
//! * swaps the running binary atomically and keeps the previous one as
//!   `<binary>.previous`,
//! * can roll back to that previous binary.
//!
//! ## What it does not do
//!
//! * download. Fetching is deliberately outside this crate: no outbound
//!   connection is opened by the engine, and an operator decides where the
//!   manifest comes from. `securitai update check --manifest <path>` validates a
//!   local file.
//! * sign. The private signing key must never live on a user machine; the
//!   development authority below exists only so tests and the CLI can produce a
//!   manifest to verify.
//! * run as root. Replacing a binary inside a system location needs the
//!   installer's privileges; this crate only requires write access to the target
//!   path.

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use thiserror::Error;

pub const MANIFEST_VERSION: u32 = 1;

/// Development update-signing seed. A release build must set
/// `SECURITAI_UPDATE_PUBKEY` and keep this key out of the release.
const DEVELOPMENT_SEED: [u8; 32] = *b"Securitai-update-dev-key-0000000";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Artifact {
    /// Rust target triple, e.g. `aarch64-apple-darwin`.
    pub target: String,
    pub version: String,
    pub sha256: String,
    pub file_name: String,
    #[serde(default)]
    pub size_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateManifest {
    #[serde(default = "default_manifest_version")]
    pub manifest_version: u32,
    pub version: String,
    pub channel: String,
    pub published_at: i64,
    #[serde(default)]
    pub notes: String,
    pub artifacts: Vec<Artifact>,
}

fn default_manifest_version() -> u32 {
    MANIFEST_VERSION
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedManifest {
    pub manifest: UpdateManifest,
    pub signature: String,
}

#[derive(Debug, Error)]
pub enum UpdateError {
    #[error("manifest JSON is invalid: {0}")]
    Json(String),
    #[error("manifest signature is invalid")]
    BadSignature,
    #[error("manifest signature does not match the manifest")]
    SignatureMismatch,
    #[error("unsupported manifest version {0}")]
    UnsupportedVersion(u32),
    #[error("manifest has no artefact for target '{0}'")]
    NoArtifact(String),
    #[error("staged file is missing: {0}")]
    Missing(String),
    #[error("staged file hash mismatch (expected {expected}, found {found})")]
    HashMismatch { expected: String, found: String },
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
    #[error("no previous binary to roll back to: {0}")]
    NoRollback(String),
}

/// Signs manifests. Only used for tests and the CLI's `update sign-dev`, which
/// is explicitly labelled as a development key.
pub struct UpdateSigner {
    signing: SigningKey,
}

impl UpdateSigner {
    /// Development-key signer (documented as unsafe for production).
    pub fn development() -> Self {
        Self::from_seed(&DEVELOPMENT_SEED)
    }

    pub fn from_seed(seed: &[u8; 32]) -> Self {
        Self {
            signing: SigningKey::from_bytes(seed),
        }
    }

    pub fn public_key_hex(&self) -> String {
        hex(self.signing.verifying_key().as_bytes())
    }

    pub fn sign(&self, manifest: UpdateManifest) -> SignedManifest {
        let bytes = serde_json::to_vec(&manifest).unwrap_or_default();
        let signature = self.signing.sign(&bytes);
        SignedManifest {
            manifest,
            signature: hex(&signature.to_bytes()),
        }
    }
}

/// Public key this build trusts for updates.
pub fn active_update_public_key_hex() -> String {
    match option_env!("SECURITAI_UPDATE_PUBKEY") {
        Some(key) => key.to_string(),
        None => UpdateSigner::development().public_key_hex(),
    }
}

pub fn uses_development_key() -> bool {
    option_env!("SECURITAI_UPDATE_PUBKEY").is_none()
}

/// Verifies a signed manifest and returns the trusted manifest.
pub fn verify_manifest(
    signed: &SignedManifest,
    public_key_hex: &str,
) -> Result<UpdateManifest, UpdateError> {
    if signed.manifest.manifest_version != MANIFEST_VERSION {
        return Err(UpdateError::UnsupportedVersion(
            signed.manifest.manifest_version,
        ));
    }
    let key_bytes = unhex(public_key_hex).filter(|bytes| bytes.len() == 32);
    let key_bytes = key_bytes.ok_or(UpdateError::BadSignature)?;
    let key =
        VerifyingKey::from_bytes(&array32(&key_bytes)).map_err(|_| UpdateError::BadSignature)?;

    let signature_bytes = unhex(&signed.signature).ok_or(UpdateError::BadSignature)?;
    if signature_bytes.len() != 64 {
        return Err(UpdateError::BadSignature);
    }
    let signature = Signature::from_bytes(&array64(&signature_bytes));
    let bytes = serde_json::to_vec(&signed.manifest)
        .map_err(|error| UpdateError::Json(error.to_string()))?;
    key.verify(&bytes, &signature)
        .map_err(|_| UpdateError::SignatureMismatch)?;
    Ok(signed.manifest.clone())
}

/// Reads and verifies a manifest file.
pub fn verify_manifest_file(
    path: impl AsRef<Path>,
    public_key_hex: &str,
) -> Result<UpdateManifest, UpdateError> {
    let raw = std::fs::read_to_string(path)?;
    let signed: SignedManifest =
        serde_json::from_str(&raw).map_err(|error| UpdateError::Json(error.to_string()))?;
    verify_manifest(&signed, public_key_hex)
}

pub fn artifact_for<'a>(
    manifest: &'a UpdateManifest,
    target: &str,
) -> Result<&'a Artifact, UpdateError> {
    manifest
        .artifacts
        .iter()
        .find(|artifact| artifact.target == target)
        .ok_or_else(|| UpdateError::NoArtifact(target.to_string()))
}

/// Verifies a staged artefact against its manifest entry.
pub fn verify_staged_file(artifact: &Artifact, path: impl AsRef<Path>) -> Result<(), UpdateError> {
    let path = path.as_ref();
    if !path.is_file() {
        return Err(UpdateError::Missing(path.display().to_string()));
    }
    let size = std::fs::metadata(path)?.len();
    if artifact.size_bytes != 0 && artifact.size_bytes != size {
        return Err(UpdateError::HashMismatch {
            expected: format!("size {}", artifact.size_bytes),
            found: format!("size {size}"),
        });
    }
    let found = securitai_core::hash::sha256_file(path)?;
    if found != artifact.sha256.to_ascii_lowercase() {
        return Err(UpdateError::HashMismatch {
            expected: artifact.sha256.clone(),
            found,
        });
    }
    Ok(())
}

/// Result of a successful swap.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApplyOutcome {
    pub current: PathBuf,
    pub backup: PathBuf,
}

/// Where the previous binary is kept.
pub fn backup_path(current: &Path) -> PathBuf {
    let mut name = current
        .file_name()
        .map(|name| name.to_os_string())
        .unwrap_or_else(|| "securitai".into());
    name.push(".previous");
    current.with_file_name(name)
}

/// Atomically replaces `current` with `staged`.
///
/// The previous binary is kept at [`backup_path`] so [`rollback`] can undo the
/// swap. If any step fails the original is restored before returning.
pub fn apply(
    staged: impl AsRef<Path>,
    current: impl AsRef<Path>,
) -> Result<ApplyOutcome, UpdateError> {
    let staged = staged.as_ref();
    let current = current.as_ref();
    if !staged.is_file() {
        return Err(UpdateError::Missing(staged.display().to_string()));
    }
    let backup = backup_path(current);
    if backup.exists() {
        std::fs::remove_file(&backup)?;
    }
    let had_current = current.exists();
    if had_current {
        std::fs::rename(current, &backup)?;
    }
    match std::fs::rename(staged, current) {
        Ok(()) => Ok(ApplyOutcome {
            current: current.to_path_buf(),
            backup,
        }),
        Err(error) => {
            if had_current {
                let _ = std::fs::rename(&backup, current);
            }
            Err(UpdateError::Io(error))
        }
    }
}

/// Restores the previous binary.
pub fn rollback(current: impl AsRef<Path>) -> Result<PathBuf, UpdateError> {
    let current = current.as_ref();
    let backup = backup_path(current);
    if !backup.is_file() {
        return Err(UpdateError::NoRollback(backup.display().to_string()));
    }
    if current.exists() {
        std::fs::remove_file(current)?;
    }
    std::fs::rename(&backup, current)?;
    Ok(current.to_path_buf())
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

fn unhex(value: &str) -> Option<Vec<u8>> {
    let value = value.trim();
    if !value.len().is_multiple_of(2) {
        return None;
    }
    let chars: Vec<char> = value.chars().collect();
    let mut bytes = Vec::with_capacity(chars.len() / 2);
    for pair in chars.chunks(2) {
        bytes.push((pair[0].to_digit(16)? * 16 + pair[1].to_digit(16)?) as u8);
    }
    Some(bytes)
}

fn array32(bytes: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes[..32]);
    out
}

fn array64(bytes: &[u8]) -> [u8; 64] {
    let mut out = [0u8; 64];
    out.copy_from_slice(&bytes[..64]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir(label: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "securitai-update-{label}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&path).unwrap();
        path
    }

    fn manifest_for(path: &Path) -> UpdateManifest {
        UpdateManifest {
            manifest_version: MANIFEST_VERSION,
            version: "0.2.0".to_string(),
            channel: "stable".to_string(),
            published_at: securitai_core::time::now_millis(),
            notes: "test".to_string(),
            artifacts: vec![Artifact {
                target: "aarch64-apple-darwin".to_string(),
                version: "0.2.0".to_string(),
                sha256: securitai_core::hash::sha256_file(path).unwrap(),
                file_name: "securitai".to_string(),
                size_bytes: std::fs::metadata(path).unwrap().len(),
            }],
        }
    }

    #[test]
    fn signed_manifests_verify_and_tampering_is_detected() {
        let dir = dir("verify");
        let staged = dir.join("new-bin");
        std::fs::write(&staged, b"v2").unwrap();
        let signer = UpdateSigner::development();
        let mut signed = signer.sign(manifest_for(&staged));

        let verified = verify_manifest(&signed, &signer.public_key_hex()).unwrap();
        assert_eq!(verified.version, "0.2.0");

        signed.manifest.artifacts[0].sha256 = "0".repeat(64);
        assert!(matches!(
            verify_manifest(&signed, &signer.public_key_hex()),
            Err(UpdateError::SignatureMismatch)
        ));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn staged_hash_must_match_the_manifest() {
        let dir = dir("hash");
        let staged = dir.join("new-bin");
        std::fs::write(&staged, b"v2").unwrap();
        let manifest = manifest_for(&staged);
        let artifact = artifact_for(&manifest, "aarch64-apple-darwin").unwrap();
        verify_staged_file(artifact, &staged).unwrap();

        std::fs::write(&staged, b"tampered").unwrap();
        assert!(matches!(
            verify_staged_file(artifact, &staged),
            Err(UpdateError::HashMismatch { .. })
        ));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn apply_swaps_atomically_and_keeps_the_previous_binary() {
        let dir = dir("apply");
        let current = dir.join("securitai");
        let staged = dir.join("securitai.new");
        std::fs::write(&current, b"v1").unwrap();
        std::fs::write(&staged, b"v2").unwrap();

        let outcome = apply(&staged, &current).unwrap();
        assert_eq!(std::fs::read(&current).unwrap(), b"v2");
        assert_eq!(std::fs::read(&outcome.backup).unwrap(), b"v1");
        assert!(!staged.exists());

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn rollback_restores_the_previous_binary() {
        let dir = dir("rollback");
        let current = dir.join("securitai");
        let staged = dir.join("securitai.new");
        std::fs::write(&current, b"v1").unwrap();
        std::fs::write(&staged, b"v2").unwrap();
        apply(&staged, &current).unwrap();

        rollback(&current).unwrap();
        assert_eq!(std::fs::read(&current).unwrap(), b"v1");

        assert!(matches!(
            rollback(&current),
            Err(UpdateError::NoRollback(_))
        ));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn manifest_without_the_target_is_rejected() {
        let dir = dir("target");
        let staged = dir.join("new-bin");
        std::fs::write(&staged, b"v2").unwrap();
        let manifest = manifest_for(&staged);
        assert!(matches!(
            artifact_for(&manifest, "x86_64-unknown-linux-gnu"),
            Err(UpdateError::NoArtifact(_))
        ));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

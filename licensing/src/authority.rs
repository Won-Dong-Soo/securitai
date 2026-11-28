//! Signed licence payloads.

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Payload schema version understood by this build.
pub const LICENSE_VERSION: u32 = 1;

/// Seed of the **development** signing key.
///
/// It exists so the CLI can issue test licences and so the round-trip can be
/// covered by tests. Production builds must set `SECURITAI_LICENSE_PUBKEY`.
const DEVELOPMENT_SEED: [u8; 32] = *b"Seruritai-license-dev-key-000000";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Tier {
    Free,
    Premium,
}

impl Tier {
    pub fn as_str(&self) -> &'static str {
        match self {
            Tier::Free => "free",
            Tier::Premium => "premium",
        }
    }

    pub fn grants_premium(&self) -> bool {
        matches!(self, Tier::Premium)
    }
}

/// What the issuer asserts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LicensePayload {
    pub license_id: String,
    pub user_id: String,
    pub tier: Tier,
    /// When present, the licence is only valid on this device.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_id: Option<String>,
    pub issued_at: i64,
    /// `i64::MAX` means "no expiry".
    pub expires_at: i64,
    #[serde(default)]
    pub features: Vec<String>,
    pub issuer: String,
    #[serde(default = "default_version")]
    pub version: u32,
}

fn default_version() -> u32 {
    LICENSE_VERSION
}

impl LicensePayload {
    /// A licence that never expires and is not device bound (issuer/tests only).
    pub fn perpetual(license_id: &str, user_id: &str, tier: Tier) -> Self {
        Self {
            license_id: license_id.to_string(),
            user_id: user_id.to_string(),
            tier,
            device_id: None,
            issued_at: securitai_core::time::now_millis(),
            expires_at: i64::MAX,
            features: Vec::new(),
            issuer: "seruritai".to_string(),
            version: LICENSE_VERSION,
        }
    }

    pub fn is_expired(&self, now: i64) -> bool {
        self.expires_at != i64::MAX && now > self.expires_at
    }
}

/// Payload plus detached signature (hex encoded, 64 bytes).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedLicense {
    pub payload: LicensePayload,
    pub signature: String,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum LicenseError {
    #[error("licence JSON is invalid: {0}")]
    Json(String),
    #[error("licence public key is invalid: {0}")]
    BadPublicKey(String),
    #[error("licence signature is invalid (not hex or wrong length)")]
    BadSignatureEncoding,
    #[error("licence signature does not match the payload")]
    SignatureMismatch,
    #[error("unsupported licence version {0}")]
    UnsupportedVersion(u32),
    #[error("licence issuer is missing")]
    MissingIssuer,
}

/// Canonical bytes that are signed: the payload serialised with a stable field
/// order. `serde_json` preserves struct field order, so this is deterministic
/// for a given payload; verification re-serialises the received payload.
pub fn canonical_bytes(payload: &LicensePayload) -> Vec<u8> {
    serde_json::to_vec(payload).unwrap_or_default()
}

/// Signs and verifies licences.
pub struct LicenseAuthority {
    signing: SigningKey,
}

impl LicenseAuthority {
    /// Development authority. Its public key is embedded in this build.
    pub fn development() -> Self {
        Self {
            signing: SigningKey::from_bytes(&DEVELOPMENT_SEED),
        }
    }

    /// Builds an authority from a 32-byte seed (production key handling lives
    /// outside this crate).
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        Self {
            signing: SigningKey::from_bytes(seed),
        }
    }

    pub fn public_key_hex(&self) -> String {
        to_hex(self.signing.verifying_key().as_bytes())
    }

    pub fn issue(&self, payload: LicensePayload) -> SignedLicense {
        let signature = self.signing.sign(&canonical_bytes(&payload));
        SignedLicense {
            payload,
            signature: to_hex(&signature.to_bytes()),
        }
    }

    pub fn to_json(&self, signed: &SignedLicense) -> Result<String, LicenseError> {
        serde_json::to_string_pretty(signed).map_err(|error| LicenseError::Json(error.to_string()))
    }
}

/// Public key this build trusts.
pub fn active_public_key_hex() -> String {
    match option_env!("SECURITAI_LICENSE_PUBKEY") {
        Some(key) => key.to_string(),
        None => LicenseAuthority::development().public_key_hex(),
    }
}

/// True when the build trusts the development key, which can mint licences and
/// therefore must never be used for a paid release.
pub fn uses_development_key() -> bool {
    option_env!("SECURITAI_LICENSE_PUBKEY").is_none()
}

/// Verifies a signed licence against `public_key_hex`.
pub fn verify(
    signed: &SignedLicense,
    public_key_hex: &str,
) -> Result<LicensePayload, LicenseError> {
    if signed.payload.version != LICENSE_VERSION {
        return Err(LicenseError::UnsupportedVersion(signed.payload.version));
    }
    if signed.payload.issuer.trim().is_empty() {
        return Err(LicenseError::MissingIssuer);
    }
    let key_bytes = from_hex(public_key_hex)
        .filter(|bytes| bytes.len() == 32)
        .ok_or_else(|| LicenseError::BadPublicKey(public_key_hex.to_string()))?;
    let verifying_key = VerifyingKey::from_bytes(&to_array32(&key_bytes))
        .map_err(|error| LicenseError::BadPublicKey(error.to_string()))?;

    let signature_bytes =
        from_hex(&signed.signature).ok_or(LicenseError::BadSignatureEncoding)?;
    if signature_bytes.len() != 64 {
        return Err(LicenseError::BadSignatureEncoding);
    }
    let signature = Signature::from_bytes(&to_array64(&signature_bytes));
    verifying_key
        .verify(&canonical_bytes(&signed.payload), &signature)
        .map_err(|_| LicenseError::SignatureMismatch)?;
    Ok(signed.payload.clone())
}

/// Parses licence JSON, then verifies it.
pub fn verify_json(json: &str, public_key_hex: &str) -> Result<LicensePayload, LicenseError> {
    let signed: SignedLicense =
        serde_json::from_str(json).map_err(|error| LicenseError::Json(error.to_string()))?;
    verify(&signed, public_key_hex)
}

fn to_array32(bytes: &[u8]) -> [u8; 32] {
    let mut array = [0u8; 32];
    array.copy_from_slice(&bytes[..32]);
    array
}

fn to_array64(bytes: &[u8]) -> [u8; 64] {
    let mut array = [0u8; 64];
    array.copy_from_slice(&bytes[..64]);
    array
}

fn to_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

fn from_hex(value: &str) -> Option<Vec<u8>> {
    let value = value.trim();
    if !value.len().is_multiple_of(2) {
        return None;
    }
    let mut bytes = Vec::with_capacity(value.len() / 2);
    let chars: Vec<char> = value.chars().collect();
    for pair in chars.chunks(2) {
        let high = pair[0].to_digit(16)?;
        let low = pair[1].to_digit(16)?;
        bytes.push((high * 16 + low) as u8);
    }
    Some(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn premium() -> LicensePayload {
        let mut payload = LicensePayload::perpetual("lic-1", "user-1", Tier::Premium);
        payload.device_id = Some("device-abc".to_string());
        payload
    }

    #[test]
    fn round_trip_verifies() {
        let authority = LicenseAuthority::development();
        let signed = authority.issue(premium());
        let payload = verify(&signed, &authority.public_key_hex()).unwrap();
        assert_eq!(payload.license_id, "lic-1");
        assert_eq!(payload.tier, Tier::Premium);
    }

    #[test]
    fn tampering_is_detected() {
        let authority = LicenseAuthority::development();
        let mut signed = authority.issue(premium());
        signed.payload.tier = Tier::Premium;
        signed.payload.expires_at = i64::MAX;
        signed.payload.user_id = "attacker".to_string();
        assert_eq!(
            verify(&signed, &authority.public_key_hex()),
            Err(LicenseError::SignatureMismatch)
        );
    }

    #[test]
    fn a_different_key_does_not_verify() {
        let authority = LicenseAuthority::development();
        let other = LicenseAuthority::from_seed(&[7u8; 32]);
        let signed = authority.issue(premium());
        assert_eq!(
            verify(&signed, &other.public_key_hex()),
            Err(LicenseError::SignatureMismatch)
        );
    }

    #[test]
    fn malformed_keys_and_signatures_are_rejected() {
        let authority = LicenseAuthority::development();
        let signed = authority.issue(premium());
        assert!(matches!(
            verify(&signed, "not-hex"),
            Err(LicenseError::BadPublicKey(_)) | Err(LicenseError::BadSignatureEncoding)
        ));
        let mut short = signed.clone();
        short.signature = "00".to_string();
        assert_eq!(
            verify(&short, &authority.public_key_hex()),
            Err(LicenseError::BadSignatureEncoding)
        );
    }

    #[test]
    fn unknown_versions_are_refused() {
        let authority = LicenseAuthority::development();
        let mut payload = premium();
        payload.version = 99;
        let signed = authority.issue(payload);
        assert_eq!(
            verify(&signed, &authority.public_key_hex()),
            Err(LicenseError::UnsupportedVersion(99))
        );
    }

    #[test]
    fn the_build_reports_whether_it_uses_the_development_key() {
        // The test build has no SECURITAI_LICENSE_PUBKEY set.
        assert!(uses_development_key());
        assert_eq!(
            active_public_key_hex(),
            LicenseAuthority::development().public_key_hex()
        );
    }
}

//! Body-at-rest encryption.
//!
//! Captured request and response bodies are stored in full so a reviewer can
//! see exactly what crossed the wire. That makes the database the most
//! sensitive file on the machine, so bodies are sealed with AES-256-GCM before
//! they are written and only opened on demand.
//!
//! Key management:
//!
//! * the key lives in `body-key` next to the database, mode 0600, generated on
//!   first use;
//! * `SECURITAI_BODY_KEY` (64 hex characters) overrides it, for operators who
//!   keep keys in a secret manager instead of on disk;
//! * `SECURITAI_BODY_ENCRYPTION=off` disables sealing, which is only useful for
//!   debugging and is recorded in the audit trail by the caller.
//!
//! Each body is sealed with a fresh nonce and bound to its transaction and
//! direction as associated data, so a ciphertext cannot be moved to another
//! row without failing authentication.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use std::path::Path;

use crate::StorageError;

pub const KEY_ID: &str = "local-v1";
pub const KEY_FILE: &str = "body-key";
pub const KEY_ENV: &str = "SECURITAI_BODY_KEY";
pub const DISABLE_ENV: &str = "SECURITAI_BODY_ENCRYPTION";

pub struct BodyCipher {
    cipher: Aes256Gcm,
    key_id: String,
}

impl BodyCipher {
    /// Reads the key from the environment or `dir/body-key`, generating a new
    /// one when neither exists.
    pub fn load_or_create(dir: &Path) -> Result<Self, StorageError> {
        let key = match std::env::var(KEY_ENV) {
            Ok(value) if value.len() == 64 => decode_hex(&value)?,
            _ => {
                let path = dir.join(KEY_FILE);
                if path.exists() {
                    let text = std::fs::read_to_string(&path)?;
                    decode_hex(text.trim())?
                } else {
                    let key = random_bytes();
                    std::fs::create_dir_all(dir)?;
                    std::fs::write(&path, hex(&key))?;
                    restrict(&path)?;
                    key
                }
            }
        };
        if key.len() != 32 {
            return Err(StorageError::Decode(
                "body encryption key must be 32 bytes".to_string(),
            ));
        }
        let cipher = Aes256Gcm::new_from_slice(&key)
            .map_err(|error| StorageError::Decode(format!("body key: {error}")))?;
        Ok(Self {
            cipher,
            key_id: KEY_ID.to_string(),
        })
    }

    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    /// Seals `plaintext`, returning the ciphertext and its nonce.
    pub fn seal(&self, aad: &[u8], plaintext: &[u8]) -> Result<(Vec<u8>, Vec<u8>), StorageError> {
        let nonce = random_bytes()[..12].to_vec();
        let ciphertext = self
            .cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: plaintext,
                    aad,
                },
            )
            .map_err(|_| StorageError::Decode("body encryption failed".to_string()))?;
        Ok((ciphertext, nonce))
    }

    pub fn open(
        &self,
        aad: &[u8],
        nonce: &[u8],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, StorageError> {
        if nonce.len() != 12 {
            return Err(StorageError::Decode(
                "stored nonce is malformed".to_string(),
            ));
        }
        self.cipher
            .decrypt(
                Nonce::from_slice(nonce),
                Payload {
                    msg: ciphertext,
                    aad,
                },
            )
            .map_err(|_| {
                StorageError::Decode(
                    "stored body failed authentication (wrong key or modified row)".to_string(),
                )
            })
    }
}

/// Whether body encryption is enabled for this process.
pub fn enabled() -> bool {
    match std::env::var(DISABLE_ENV) {
        Ok(value) => !matches!(value.as_str(), "off" | "0" | "false" | "no"),
        Err(_) => true,
    }
}

pub(crate) fn aad(transaction_id: &str, direction: &str) -> Vec<u8> {
    format!("{transaction_id}|{direction}").into_bytes()
}

fn random_bytes() -> Vec<u8> {
    // UUIDv4 carries 122 random bits, more than enough for a nonce; two of them
    // give us a 32-byte key.
    let mut bytes = uuid::Uuid::new_v4().as_bytes().to_vec();
    bytes.extend_from_slice(uuid::Uuid::new_v4().as_bytes());
    bytes
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn decode_hex(text: &str) -> Result<Vec<u8>, StorageError> {
    if text.len() != 64 {
        return Err(StorageError::Decode(
            "body key must be 64 hex characters (32 bytes)".to_string(),
        ));
    }
    (0..text.len())
        .step_by(2)
        .map(|index| {
            u8::from_str_radix(&text[index..index + 2], 16)
                .map_err(|_| StorageError::Decode("body key is not valid hex".to_string()))
        })
        .collect()
}

fn restrict(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut permissions = std::fs::metadata(path)?.permissions();
        permissions.set_mode(0o600);
        std::fs::set_permissions(path, permissions)?;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

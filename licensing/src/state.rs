//! Resolving a stored licence into an entitlement.

use crate::authority::{
    active_public_key_hex, verify, LicenseAuthority, LicenseError, LicensePayload, SignedLicense,
    Tier, LICENSE_VERSION,
};
use crate::{Entitlement, DEFAULT_OFFLINE_GRACE_MS};
use serde::Serialize;

/// Outcome of evaluating the installed licence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum LicenseState {
    /// No licence installed: the fully functional Free tier.
    Free { reason: String },
    /// Valid Premium licence.
    Premium {
        license_id: String,
        expires_at: i64,
        in_grace: bool,
    },
    /// Premium licence past `expires_at` but inside the offline grace window.
    Grace {
        license_id: String,
        expires_at: i64,
        grace_ends_at: i64,
    },
    /// Signature or payload invalid.
    Invalid { reason: String },
    /// Licence is bound to another device.
    DeviceMismatch { expected: String, actual: String },
}

impl LicenseState {
    pub fn has_premium(&self) -> bool {
        matches!(
            self,
            LicenseState::Premium { .. } | LicenseState::Grace { .. }
        )
    }

    pub fn tier(&self) -> &'static str {
        match self {
            LicenseState::Premium {
                in_grace: false, ..
            } => "premium",
            LicenseState::Premium { in_grace: true, .. } | LicenseState::Grace { .. } => {
                "premium_grace"
            }
            LicenseState::Free { .. } => "free",
            LicenseState::Invalid { .. } => "free",
            LicenseState::DeviceMismatch { .. } => "free",
        }
    }

    pub fn summary(&self) -> String {
        match self {
            LicenseState::Free { reason } => format!("free tier ({reason})"),
            LicenseState::Premium {
                license_id,
                expires_at,
                in_grace,
            } => format!(
                "premium via {license_id} (expires {expires_at}{})",
                if *in_grace { ", offline grace" } else { "" }
            ),
            LicenseState::Grace {
                license_id,
                grace_ends_at,
                ..
            } => format!("premium offline grace until {grace_ends_at} ({license_id})"),
            LicenseState::Invalid { reason } => format!("invalid licence: {reason}"),
            LicenseState::DeviceMismatch { expected, actual } => {
                format!("licence is bound to device {expected}, this device is {actual}")
            }
        }
    }
}

/// Evaluates a licence payload, applying device binding and offline grace.
pub fn evaluate(
    verify_result: Result<LicensePayload, LicenseError>,
    device_id: &str,
    now: i64,
    grace_ms: i64,
) -> LicenseState {
    let payload = match verify_result {
        Ok(payload) => payload,
        Err(error) => {
            return LicenseState::Invalid {
                reason: error.to_string(),
            }
        }
    };
    if let Some(bound) = &payload.device_id {
        if bound != device_id {
            return LicenseState::DeviceMismatch {
                expected: bound.clone(),
                actual: device_id.to_string(),
            };
        }
    }
    if !payload.tier.grants_premium() {
        return LicenseState::Free {
            reason: format!("licence {} is Free tier", payload.license_id),
        };
    }
    if payload.is_expired(now) {
        let grace_ends_at = payload.expires_at.saturating_add(grace_ms);
        if now <= grace_ends_at {
            return LicenseState::Grace {
                license_id: payload.license_id,
                expires_at: payload.expires_at,
                grace_ends_at,
            };
        }
        return LicenseState::Free {
            reason: format!(
                "licence {} expired at {} and the offline grace window has passed",
                payload.license_id, payload.expires_at
            ),
        };
    }
    LicenseState::Premium {
        license_id: payload.license_id,
        expires_at: payload.expires_at,
        in_grace: false,
    }
}

/// Entitlement backed by a verified licence.
#[derive(Debug, Clone)]
pub struct LicensedEntitlement {
    state: LicenseState,
}

impl LicensedEntitlement {
    pub fn new(state: LicenseState) -> Self {
        Self { state }
    }

    pub fn state(&self) -> &LicenseState {
        &self.state
    }
}

impl Entitlement for LicensedEntitlement {
    fn tier(&self) -> &'static str {
        self.state.tier()
    }

    fn has_premium(&self) -> bool {
        self.state.has_premium()
    }
}

/// Builds an entitlement from cached licence material.
///
/// `payload`/`signature` are the cached JSON and hex signature; `None` means no
/// licence is installed, which is the Free tier.
pub fn entitlement_from_cache(
    payload: Option<&str>,
    signature: Option<&str>,
    device_id: &str,
    now: i64,
) -> LicensedEntitlement {
    entitlement_with_grace(payload, signature, device_id, now, DEFAULT_OFFLINE_GRACE_MS)
}

pub fn entitlement_with_grace(
    payload: Option<&str>,
    signature: Option<&str>,
    device_id: &str,
    now: i64,
    grace_ms: i64,
) -> LicensedEntitlement {
    let result = match (payload, signature) {
        (Some(payload), Some(signature)) => {
            let signed = SignedLicense {
                payload: match serde_json::from_str(payload) {
                    Ok(payload) => payload,
                    Err(error) => {
                        return LicensedEntitlement::new(LicenseState::Invalid {
                            reason: format!("cached licence JSON is invalid: {error}"),
                        })
                    }
                },
                signature: signature.to_string(),
            };
            verify(&signed, &active_public_key_hex())
        }
        _ => {
            return LicensedEntitlement::new(LicenseState::Free {
                reason: "no licence installed".to_string(),
            })
        }
    };
    LicensedEntitlement::new(evaluate(result, device_id, now, grace_ms))
}

/// Issues a licence with the development authority, for tests and `--dev-key`
/// only.
pub fn issue_development_license(
    license_id: &str,
    user_id: &str,
    device_id: Option<String>,
    expires_at: i64,
) -> SignedLicense {
    let mut payload = LicensePayload::perpetual(license_id, user_id, Tier::Premium);
    payload.device_id = device_id;
    payload.expires_at = expires_at;
    payload.version = LICENSE_VERSION;
    LicenseAuthority::development().issue(payload)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::authority::LicenseAuthority;

    fn now() -> i64 {
        securitai_core::time::now_millis()
    }

    fn signed(device: Option<&str>, expires_at: i64) -> (SignedLicense, String) {
        let authority = LicenseAuthority::development();
        let mut payload = LicensePayload::perpetual("lic-9", "user-9", Tier::Premium);
        payload.device_id = device.map(str::to_string);
        payload.expires_at = expires_at;
        let key = authority.public_key_hex();
        (authority.issue(payload), key)
    }

    #[test]
    fn no_licence_means_free_and_still_works() {
        let entitlement = entitlement_from_cache(None, None, "dev-1", now());
        assert_eq!(entitlement.tier(), "free");
        assert!(!entitlement.has_premium());
        assert!(!entitlement.allows_advanced_policy());
        // Local AI is available without a licence; `--no-ai` is the opt-out.
        assert!(entitlement.allows_ai_analysis());
    }

    #[test]
    fn valid_licence_grants_premium() {
        let (license, key) = signed(None, i64::MAX);
        let state = evaluate(
            verify(&license, &key),
            "dev-1",
            now(),
            DEFAULT_OFFLINE_GRACE_MS,
        );
        assert_eq!(state.tier(), "premium");
        assert!(state.has_premium());
        assert_eq!(LicensedEntitlement::new(state).tier(), "premium");
    }

    #[test]
    fn device_binding_is_enforced() {
        let (license, key) = signed(Some("other-device"), i64::MAX);
        let state = evaluate(verify(&license, &key), "dev-1", now(), 0);
        assert!(matches!(state, LicenseState::DeviceMismatch { .. }));
        assert!(!state.has_premium());
    }

    #[test]
    fn expiry_falls_back_to_free_after_grace() {
        let expired = now() - 10 * 24 * 60 * 60 * 1000;
        let (license, key) = signed(None, expired);
        let state = evaluate(
            verify(&license, &key),
            "dev-1",
            now(),
            DEFAULT_OFFLINE_GRACE_MS,
        );
        assert!(matches!(state, LicenseState::Free { .. }), "{state:?}");
        assert!(!state.has_premium());
    }

    #[test]
    fn offline_grace_keeps_premium_for_a_while() {
        let expired = now() - 60_000;
        let (license, key) = signed(None, expired);
        let state = evaluate(
            verify(&license, &key),
            "dev-1",
            now(),
            DEFAULT_OFFLINE_GRACE_MS,
        );
        assert!(matches!(state, LicenseState::Grace { .. }), "{state:?}");
        assert!(state.has_premium());
        assert_eq!(state.tier(), "premium_grace");
    }

    #[test]
    fn tampered_cache_is_invalid() {
        let (mut license, _key) = signed(None, i64::MAX);
        license.payload.user_id = "attacker".to_string();
        let entitlement = entitlement_from_cache(
            Some(&serde_json::to_string(&license.payload).unwrap()),
            Some(&license.signature),
            "dev-1",
            now(),
        );
        assert!(matches!(entitlement.state(), LicenseState::Invalid { .. }));
        assert!(!entitlement.has_premium());
    }
}

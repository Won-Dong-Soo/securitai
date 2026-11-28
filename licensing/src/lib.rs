//! Seruritai Security — licences and entitlements (Phase 7).
//!
//! ## Design
//!
//! * A licence is a JSON payload signed with Ed25519. The payload states the
//!   tier, the bound device, the validity window and the licence id.
//! * Verification is **offline**: no subscription server call is needed to keep
//!   the product working. Free is always fully functional, so a network failure
//!   can never leave the user unprotected.
//! * Device binding is enforced only when the payload carries a `device_id`.
//! * After expiry the Premium features stop, but a configurable offline grace
//!   window keeps them running so a travelling user is not cut off abruptly.
//!
//! ## Honest limits
//!
//! * The key that ships in this build is a **development** key: anyone with the
//!   source can mint a licence with it. A production build must embed its own
//!   public key with `SECURITAI_LICENSE_PUBKEY` at compile time and keep the
//!   private key off the build machine. [`active_public_key_hex`] reports which
//!   key is in use and [`uses_development_key`] exposes it for `diagnostics`.
//! * Nothing here talks to a payment provider, because billing is out of scope
//!   for this build.

pub mod authority;
pub mod state;

pub use authority::{
    active_public_key_hex, canonical_bytes, uses_development_key, LicenseAuthority, LicenseError,
    LicensePayload, SignedLicense, Tier, LICENSE_VERSION,
};
pub use state::{
    entitlement_from_cache, entitlement_with_grace, evaluate, issue_development_license, LicenseState,
    LicensedEntitlement,
};

pub use securitai_policy::Entitlement;

/// Default offline grace after `expires_at`.
pub const DEFAULT_OFFLINE_GRACE_MS: i64 = 7 * 24 * 60 * 60 * 1000;

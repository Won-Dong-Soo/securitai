//! Securitai Security — enforcement layer.
//!
//! ## What this crate can and cannot do
//!
//! On macOS, blocking execution before it happens requires the Apple-granted
//! `com.apple.developer.endpoint-security.client` entitlement, a notarised
//! system extension and root execution. None of that is present here, so this
//! crate deliberately implements **no** OS hook and reports
//! [`EnforcementCapabilities`] with every blocking capability set to `false`.
//!
//! What it does implement is the part that needs no entitlement and no kernel
//! support: a **quarantine store**. Quarantine is an explicit, user-initiated
//! action (`securitai quarantine add <path>`): the file is copied into the
//! protected quarantine directory with its SHA-256 recorded, so it can be
//! reviewed and restored later. The original is only removed when the caller
//! explicitly asks for it.
//!
//! Nothing in this crate pretends to stop a process from running.

pub mod capabilities;
pub mod containment;
pub mod quarantine;

pub use capabilities::{platform_capabilities, EnforcementCapabilities};
pub use containment::{
    apply as contain_file, execution_removed, restore as restore_file, ContainmentError,
    ContainmentOutcome,
};
pub use quarantine::{QuarantineError, QuarantineItem, QuarantineStore};

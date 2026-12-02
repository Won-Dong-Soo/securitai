//! Entitlement gate.
//!
//! The policy engine must not read licence state directly: it asks a small
//! trait so Phase 7 (signed licence verification) can be dropped in without
//! touching decision logic. Until then the runtime uses
//! [`StaticEntitlement`] with `premium = false`, which is exactly the Free tier.

/// What the current installation is entitled to.
pub trait Entitlement: Send + Sync {
    /// `"free"` or `"premium"`; recorded in logs.
    fn tier(&self) -> &'static str;

    fn has_premium(&self) -> bool;

    /// Advanced policy editing is a Premium capability.
    fn allows_advanced_policy(&self) -> bool {
        self.has_premium()
    }

    /// Local AI analysis is enabled on every tier by default.
    ///
    /// This gates the embedded semantic HTTP model, which always ships with
    /// the engine. The external static/NEXUS bundles remain Premium and are
    /// gated by [`Self::has_premium`]. Operators opt out of all local AI with
    /// `--no-ai`; a build with a metered AI entitlement may override this
    /// method to gate the embedded model again.
    fn allows_ai_analysis(&self) -> bool {
        true
    }
}

/// Free tier: rules, default policy, logging; no AI, no advanced policy.
#[derive(Debug, Default, Clone, Copy)]
pub struct FreeEntitlement;

impl Entitlement for FreeEntitlement {
    fn tier(&self) -> &'static str {
        "free"
    }

    fn has_premium(&self) -> bool {
        false
    }
}

/// Fixed entitlement used by tests and by the Phase 7 licence harness.
#[derive(Debug, Clone, Copy)]
pub struct StaticEntitlement {
    pub premium: bool,
}

impl StaticEntitlement {
    pub fn free() -> Self {
        Self { premium: false }
    }

    pub fn premium() -> Self {
        Self { premium: true }
    }
}

impl Entitlement for StaticEntitlement {
    fn tier(&self) -> &'static str {
        if self.premium {
            "premium"
        } else {
            "free"
        }
    }

    fn has_premium(&self) -> bool {
        self.premium
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn free_tier_gates_only_the_premium_policy_features() {
        let free = FreeEntitlement;
        assert_eq!(free.tier(), "free");
        assert!(!free.has_premium());
        assert!(!free.allows_advanced_policy());
        assert!(free.allows_ai_analysis());
    }

    #[test]
    fn static_entitlement_reflects_its_flag() {
        assert!(!StaticEntitlement::free().has_premium());
        assert!(StaticEntitlement::premium().has_premium());
        assert_eq!(StaticEntitlement::premium().tier(), "premium");
    }
}

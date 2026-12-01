//! Optional beta: time-decayed per-client hold escalation.
//!
//! Every request is still scored on its own. This tracker only changes what
//! happens *after* a client has repeatedly produced `hold` decisions: recent
//! restrictive decisions are accumulated with an exponential half-life, and
//! once the decayed score reaches [`AdaptiveHoldConfig::escalate_at`], the next
//! `hold` for that client is raised to `block`.
//!
//! It is deliberately opt-in (`--adaptive-hold`, config `adaptive_hold`) and
//! keyed by the client address string only. Shared/NAT addresses therefore
//! share a score, which is why the default is off and the half-life is short.
//! In observe mode the engine still records the escalated decision as `block`;
//! the proxy then forwards it because `block` is downgraded to `hold` there.

use securitai_policy::PolicyDecision;
use std::collections::HashMap;

/// Default half-life of the accumulated hold score.
pub const DEFAULT_HALF_LIFE_MS: i64 = 30_000;
/// Default decayed score at which the next hold becomes a block. Three holds
/// spaced even a few milliseconds apart land just under 3.0, so 2.5 makes the
/// documented "three recent holds, then escalate" behaviour deterministic.
pub const DEFAULT_ESCALATE_AT: f32 = 2.5;
/// Upper bound of one client's accumulated score.
pub const DEFAULT_MAX_SCORE: f32 = 8.0;
/// Upper bound of tracked client addresses.
pub const DEFAULT_MAX_CLIENTS: usize = 4_096;

/// Tuning for the beta adaptive-hold tracker.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct AdaptiveHoldConfig {
    pub enabled: bool,
    /// Time for the accumulated score to halve.
    pub half_life_ms: i64,
    /// Decayed score at which a subsequent hold is escalated to block.
    pub escalate_at: f32,
    /// Cap on one client's accumulated score, so a sustained flood cannot
    /// grow it without bound.
    pub max_score: f32,
    /// Cap on tracked client addresses (least recently seen are evicted).
    pub max_clients: usize,
}

impl Default for AdaptiveHoldConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            half_life_ms: DEFAULT_HALF_LIFE_MS,
            escalate_at: DEFAULT_ESCALATE_AT,
            max_score: DEFAULT_MAX_SCORE,
            max_clients: DEFAULT_MAX_CLIENTS,
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct ClientState {
    score: f32,
    updated_at: i64,
}

/// Tracks recent restrictive decisions per client address.
#[derive(Debug)]
pub struct AdaptiveHoldTracker {
    config: AdaptiveHoldConfig,
    clients: HashMap<String, ClientState>,
}

impl AdaptiveHoldTracker {
    pub fn new(enabled: bool) -> Self {
        Self::with_config(AdaptiveHoldConfig {
            enabled,
            ..AdaptiveHoldConfig::default()
        })
    }

    pub fn with_config(config: AdaptiveHoldConfig) -> Self {
        Self {
            config,
            clients: HashMap::new(),
        }
    }

    #[cfg(test)]
    pub fn tracked_clients(&self) -> usize {
        self.clients.len()
    }

    /// Decayed restrictive score for `client` at `now`. Reading does not
    /// mutate the entry, so a clean client's score naturally fades.
    pub fn score(&self, client: &str, now: i64) -> f32 {
        let Some(state) = self.clients.get(client) else {
            return 0.0;
        };
        decay(state.score, now, state.updated_at, self.config.half_life_ms)
    }

    /// Whether the next `hold` from this client should be raised to `block`.
    pub fn should_escalate(&self, client: &str, now: i64) -> bool {
        self.config.enabled
            && !client.is_empty()
            && self.score(client, now) >= self.config.escalate_at
    }

    /// Records the decision that was actually taken for this client. Allowed
    /// decisions are ignored; they only let the existing score decay.
    pub fn observe(&mut self, client: &str, decision: PolicyDecision, now: i64) {
        if !self.config.enabled || client.is_empty() {
            return;
        }
        let weight = match decision {
            PolicyDecision::Hold => 1.0,
            PolicyDecision::Block => 2.0,
            PolicyDecision::Allow | PolicyDecision::AllowAndLog => return,
        };
        if !self.clients.contains_key(client) && self.clients.len() >= self.config.max_clients {
            self.evict_oldest();
        }
        let half_life_ms = self.config.half_life_ms.max(1);
        let entry = self
            .clients
            .entry(client.to_string())
            .or_insert(ClientState {
                score: 0.0,
                updated_at: now,
            });
        let decayed = decay(entry.score, now, entry.updated_at, half_life_ms);
        entry.score = (decayed + weight).min(self.config.max_score);
        // A clock that moves backwards must not make the next decay negative.
        entry.updated_at = entry.updated_at.max(now);
    }

    fn evict_oldest(&mut self) {
        if let Some(oldest) = self
            .clients
            .iter()
            .min_by_key(|(_, state)| state.updated_at)
            .map(|(client, _)| client.clone())
        {
            self.clients.remove(&oldest);
        }
    }
}

fn decay(score: f32, now: i64, updated_at: i64, half_life_ms: i64) -> f32 {
    if score <= 0.0 {
        return 0.0;
    }
    let elapsed = now.saturating_sub(updated_at).max(0) as f64;
    let half_life = half_life_ms.max(1) as f64;
    let factor = 0.5_f64.powf(elapsed / half_life);
    (score as f64 * factor) as f32
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tracker() -> AdaptiveHoldTracker {
        AdaptiveHoldTracker::new(true)
    }

    #[test]
    fn disabled_tracker_never_escalates() {
        let mut tracker = AdaptiveHoldTracker::new(false);
        for _ in 0..10 {
            tracker.observe("203.0.113.9", PolicyDecision::Hold, 0);
        }
        assert!(!tracker.should_escalate("203.0.113.9", 0));
        assert_eq!(tracker.score("203.0.113.9", 0), 0.0);
    }

    #[test]
    fn repeated_holds_escalate_the_next_request() {
        let mut tracker = tracker();
        assert!(!tracker.should_escalate("203.0.113.9", 0));
        tracker.observe("203.0.113.9", PolicyDecision::Hold, 0);
        tracker.observe("203.0.113.9", PolicyDecision::Hold, 1);
        assert!(!tracker.should_escalate("203.0.113.9", 2));
        tracker.observe("203.0.113.9", PolicyDecision::Hold, 2);
        assert!(tracker.should_escalate("203.0.113.9", 3));
    }

    #[test]
    fn a_block_weighs_more_than_a_hold() {
        let mut tracker = tracker();
        tracker.observe("203.0.113.9", PolicyDecision::Block, 0);
        assert!(!tracker.should_escalate("203.0.113.9", 0));
        tracker.observe("203.0.113.9", PolicyDecision::Block, 0);
        assert!(tracker.should_escalate("203.0.113.9", 0));
    }

    #[test]
    fn score_decays_below_the_threshold() {
        let mut tracker = tracker();
        for now in 0..3 {
            tracker.observe("203.0.113.9", PolicyDecision::Hold, now);
        }
        assert!(tracker.should_escalate("203.0.113.9", 2));
        assert!(!tracker.should_escalate("203.0.113.9", 2 + DEFAULT_HALF_LIFE_MS));
        assert!(!tracker.should_escalate("203.0.113.9", 2 + 2 * DEFAULT_HALF_LIFE_MS));
    }

    #[test]
    fn clients_are_isolated() {
        let mut tracker = tracker();
        for now in 0..3 {
            tracker.observe("203.0.113.9", PolicyDecision::Hold, now);
        }
        assert!(tracker.should_escalate("203.0.113.9", 2));
        assert!(!tracker.should_escalate("198.51.100.4", 2));
    }

    #[test]
    fn allowed_requests_do_not_add_score() {
        let mut tracker = tracker();
        for now in 0..10 {
            tracker.observe("203.0.113.9", PolicyDecision::Allow, now);
        }
        assert_eq!(tracker.score("203.0.113.9", 9), 0.0);
    }

    #[test]
    fn tracked_clients_are_bounded() {
        let mut tracker = AdaptiveHoldTracker::with_config(AdaptiveHoldConfig {
            enabled: true,
            max_clients: 2,
            ..AdaptiveHoldConfig::default()
        });
        tracker.observe("a", PolicyDecision::Hold, 0);
        tracker.observe("b", PolicyDecision::Hold, 1);
        tracker.observe("c", PolicyDecision::Hold, 2);
        assert_eq!(tracker.tracked_clients(), 2);
    }
}

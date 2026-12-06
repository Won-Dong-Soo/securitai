//! Request-reputation gate for the HTTP and TCP gateways.
//!
//! The gate counts *grey* decisions (`allow_and_log`) per client inside a
//! sliding window. Crossing the limit starts a temporary ban, so the next
//! requests are refused before the engine runs. It is deliberately separate
//! from [`securitai_runtime`]'s adaptive hold: that escalates a single `hold`
//! to a block, while this gate denies admission after a **volume** of logged
//! decisions without touching the per-request decision.
//!
//! The state machine is pure: callers pass the wall clock, so the boundary
//! behaviour is unit-tested on a virtual timeline. Persistence and gateway
//! wiring live above this crate.
//!
//! Design decisions worth keeping:
//!
//! * only `allow_and_log` is counted; `block` is already refused and `hold` is
//!   forwarded, so counting them would punish the same traffic twice,
//! * a rejected request never adds a strike, which prevents the
//!   reject → retry → reject self-amplification loop,
//! * the client key is a SHA-256 digest of the (optionally subnet-masked)
//!   address, so the persisted ban table carries no plaintext address,
//! * an exempt address (loopback, RFC1918, a health checker) is never counted
//!   and never banned.

use sha2::{Digest, Sha256};
use std::collections::{HashMap, VecDeque};
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

/// Which gateway a ban applies to.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Scope {
    Http,
    Tcp,
    #[default]
    Both,
}

impl Scope {
    pub fn parse(value: &str) -> Result<Self, String> {
        match value.trim().to_ascii_lowercase().as_str() {
            "http" => Ok(Self::Http),
            "tcp" => Ok(Self::Tcp),
            "both" => Ok(Self::Both),
            other => Err(format!(
                "unknown throttle scope '{other}'; use http, tcp or both"
            )),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Tcp => "tcp",
            Self::Both => "both",
        }
    }

    pub fn covers_http(self) -> bool {
        matches!(self, Self::Http | Self::Both)
    }

    pub fn covers_tcp(self) -> bool {
        matches!(self, Self::Tcp | Self::Both)
    }

    /// The narrowest scope that covers both inputs, for merged fleet bans.
    pub fn union(self, other: Self) -> Self {
        match (self, other) {
            (Self::Both, _) | (_, Self::Both) => Self::Both,
            (Self::Http, Self::Tcp) | (Self::Tcp, Self::Http) => Self::Both,
            (Self::Http, Self::Http) => Self::Http,
            (Self::Tcp, Self::Tcp) => Self::Tcp,
        }
    }
}

/// The unit a TCP connection contributes to the window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TcpUnit {
    /// One decision per connection: a long-lived database/Redis session must
    /// not look like a flood.
    Connection,
    /// One decision per inspected chunk, for stricter deployments.
    Chunk,
}

impl TcpUnit {
    pub fn parse(value: &str) -> Result<Self, String> {
        match value.trim().to_ascii_lowercase().as_str() {
            "connection" => Ok(Self::Connection),
            "chunk" => Ok(Self::Chunk),
            other => Err(format!(
                "unknown TCP throttle unit '{other}'; use connection or chunk"
            )),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Connection => "connection",
            Self::Chunk => "chunk",
        }
    }
}

/// How the gate decides that a client crossed the limit.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Mode {
    /// A hard count of `allow_and_log` decisions inside a sliding window.
    #[default]
    Window,
    /// A time-decayed score: every decision adds weight, and the score
    /// halves every `score_half_life_ms` without traffic.
    Score,
}

impl Mode {
    pub fn parse(value: &str) -> Result<Self, String> {
        match value.trim().to_ascii_lowercase().as_str() {
            "window" => Ok(Self::Window),
            "score" => Ok(Self::Score),
            other => Err(format!(
                "unknown throttle mode '{other}'; use window or score"
            )),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Window => "window",
            Self::Score => "score",
        }
    }
}

/// One CIDR block that is exempt from the gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cidr {
    network: IpAddr,
    prefix: u8,
}

impl Cidr {
    /// Parses `10.0.0.0/8`, `127.0.0.1/32` or `::1/128`. A bare address is a
    /// host route (`/32` or `/128`).
    pub fn parse(text: &str) -> Result<Self, String> {
        let text = text.trim();
        let (address, prefix) = match text.split_once('/') {
            Some((address, prefix)) => {
                let prefix: u8 = prefix
                    .parse()
                    .map_err(|_| format!("invalid CIDR prefix in '{text}'"))?;
                (address, Some(prefix))
            }
            None => (text, None),
        };
        let address =
            IpAddr::from_str(address).map_err(|_| format!("invalid IP address in '{text}'"))?;
        let max = if address.is_ipv4() { 32 } else { 128 };
        let prefix = prefix.unwrap_or(max);
        if prefix > max {
            return Err(format!("CIDR prefix /{prefix} is too large for {text}"));
        }
        Ok(Self {
            network: address,
            prefix,
        })
    }

    pub fn contains(&self, address: IpAddr) -> bool {
        let address = canonical(address);
        let network = canonical(self.network);
        match (network, address) {
            (IpAddr::V4(network), IpAddr::V4(address)) => {
                let mask = v4_mask(self.prefix);
                (u32::from(network) & mask) == (u32::from(address) & mask)
            }
            (IpAddr::V6(network), IpAddr::V6(address)) => {
                let mask = v6_mask(self.prefix);
                (u128::from(network) & mask) == (u128::from(address) & mask)
            }
            _ => false,
        }
    }
}

fn v4_mask(prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix.min(32))
    }
}

fn v6_mask(prefix: u8) -> u128 {
    if prefix == 0 {
        0
    } else {
        u128::MAX << (128 - prefix.min(128))
    }
}

/// IPv4-mapped IPv6 addresses are treated as the IPv4 address they carry.
fn canonical(address: IpAddr) -> IpAddr {
    match address {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        other => other,
    }
}

fn masked(address: IpAddr, prefix: Option<u8>) -> IpAddr {
    let address = canonical(address);
    let Some(prefix) = prefix else {
        return address;
    };
    match address {
        IpAddr::V4(v4) => IpAddr::V4(Ipv4Addr::from(u32::from(v4) & v4_mask(prefix))),
        IpAddr::V6(v6) => IpAddr::V6(Ipv6Addr::from(u128::from(v6) & v6_mask(prefix))),
    }
}

/// A pseudonymous client key: SHA-256 of the (masked) address.
pub fn client_key(address: IpAddr, subnet_prefix: Option<u8>) -> String {
    hash_hex(&masked(address, subnet_prefix).to_string())
}

/// Resolves an operator-supplied client (`10.0.0.4` or a 64-character key).
pub fn client_key_from_text(text: &str) -> Result<String, String> {
    let text = text.trim();
    if let Ok(address) = IpAddr::from_str(text) {
        return Ok(client_key(address, None));
    }
    if text.len() == 64 && text.chars().all(|ch| ch.is_ascii_hexdigit()) {
        return Ok(text.to_ascii_lowercase());
    }
    Err(format!(
        "'{text}' is neither an IP address nor a 64-character client key"
    ))
}

fn scope_covers(ban: Scope, gateway: Scope) -> bool {
    match gateway {
        Scope::Http => ban.covers_http(),
        Scope::Tcp => ban.covers_tcp(),
        Scope::Both => true,
    }
}

fn hash_hex(value: &str) -> String {
    let digest = Sha256::digest(value.as_bytes());
    let mut out = String::with_capacity(64);
    for byte in digest {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// Tuning for the gate.
#[derive(Debug, Clone, PartialEq)]
pub struct ThrottleConfig {
    /// How the limit is measured.
    pub mode: Mode,
    /// Sliding window in milliseconds (window mode).
    pub window_ms: i64,
    /// `allow_and_log` decisions allowed per client inside the window. The
    /// next one starts the ban.
    pub allow_and_log_limit: usize,
    /// First ban duration.
    pub base_ban_ms: i64,
    /// Ceiling for the exponential ban.
    pub max_ban_ms: i64,
    /// Quiet period after which the strike count resets.
    pub strike_decay_ms: i64,
    /// Weight one `allow_and_log` decision adds (score mode).
    pub score_per_request: f32,
    /// Score at which a ban starts (score mode).
    pub score_threshold: f32,
    /// Time for the score to halve without traffic (score mode).
    pub score_half_life_ms: i64,
    /// Delay a refused client by this long before the 429/close.
    pub tarpit_ms: i64,
    /// What a TCP connection contributes.
    pub tcp_unit: TcpUnit,
    /// Which gateways the ban covers.
    pub scope: Scope,
    /// Group clients by this prefix (24/64) instead of the exact address.
    pub subnet_prefix: Option<u8>,
    /// Addresses that are never counted or banned.
    pub exempt: Vec<Cidr>,
    /// Proxies whose `X-Forwarded-For` header is trusted to name the client.
    pub trusted_proxies: Vec<Cidr>,
    /// Record bans without enforcing them.
    pub dry_run: bool,
    /// Upper bound on tracked clients (least recently seen are evicted).
    pub max_clients: usize,
}

impl Default for ThrottleConfig {
    fn default() -> Self {
        Self {
            mode: Mode::Window,
            window_ms: 60_000,
            allow_and_log_limit: 60,
            base_ban_ms: 300_000,
            max_ban_ms: 3_600_000,
            strike_decay_ms: 86_400_000,
            score_per_request: 1.0,
            score_threshold: 60.0,
            score_half_life_ms: 60_000,
            tarpit_ms: 0,
            tcp_unit: TcpUnit::Connection,
            scope: Scope::Both,
            subnet_prefix: None,
            exempt: Vec::new(),
            trusted_proxies: Vec::new(),
            dry_run: false,
            max_clients: 4_096,
        }
    }
}

impl ThrottleConfig {
    /// Rejects settings that would make the gate nonsensical.
    pub fn validate(&self) -> Result<(), String> {
        if self.window_ms < 1 {
            return Err("throttle window must be at least 1 ms".to_string());
        }
        if self.base_ban_ms < 1 {
            return Err("throttle ban must be at least 1 ms".to_string());
        }
        if self.max_ban_ms < self.base_ban_ms {
            return Err("throttle max ban must be at least the base ban".to_string());
        }
        if self.strike_decay_ms < 1 {
            return Err("throttle strike decay must be at least 1 ms".to_string());
        }
        if !self.score_per_request.is_finite() || self.score_per_request <= 0.0 {
            return Err("throttle score per request must be positive".to_string());
        }
        if !self.score_threshold.is_finite() || self.score_threshold <= 0.0 {
            return Err("throttle score threshold must be positive".to_string());
        }
        if self.score_half_life_ms < 1 {
            return Err("throttle score half-life must be at least 1 ms".to_string());
        }
        if !(0..=60_000).contains(&self.tarpit_ms) {
            return Err("throttle tarpit must be between 0 and 60000 ms".to_string());
        }
        if self.subnet_prefix.is_some_and(|prefix| prefix > 128) {
            return Err("throttle subnet prefix must be at most 128".to_string());
        }
        if self.max_clients < 1 {
            return Err("throttle max clients must be at least 1".to_string());
        }
        Ok(())
    }
}

/// What the gateway should do for one request/connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Admission {
    Admit,
    Reject {
        retry_after_ms: i64,
        /// Delay before the refusal response (0 = immediate).
        tarpit_ms: i64,
        reason: String,
    },
}

/// A persisted ban read back at start-up.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredThrottle {
    pub client_key: String,
    pub banned_until: i64,
    pub strikes: u32,
    pub last_seen: i64,
    pub reason: String,
    pub scope: Scope,
}

/// A ban that was just started (or would be, in dry-run mode).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BanEvent {
    pub client_key: String,
    pub banned_until: i64,
    pub duration_ms: i64,
    pub strikes: u32,
    pub reason: String,
    pub scope: Scope,
    pub dry_run: bool,
}

#[derive(Debug, Default, Clone)]
struct ClientState {
    window: VecDeque<i64>,
    strikes: u32,
    last_violation: Option<i64>,
    banned_until: Option<i64>,
    reason: Option<String>,
    last_seen: i64,
    /// Which gateways this ban covers.
    scope: Scope,
    /// Decayed reputation score (score mode).
    score: f32,
    score_updated_at: i64,
}

/// Sliding-window reputation gate.
#[derive(Debug)]
pub struct ThrottleGate {
    config: ThrottleConfig,
    clients: HashMap<String, ClientState>,
}

impl ThrottleGate {
    pub fn new(config: ThrottleConfig) -> Self {
        Self {
            config,
            clients: HashMap::new(),
        }
    }

    pub fn config(&self) -> &ThrottleConfig {
        &self.config
    }

    /// Restores bans saved by an earlier process.
    pub fn restore(&mut self, records: impl IntoIterator<Item = StoredThrottle>) {
        for record in records {
            self.clients.insert(
                record.client_key,
                ClientState {
                    window: VecDeque::new(),
                    strikes: record.strikes,
                    last_violation: Some(record.last_seen),
                    banned_until: Some(record.banned_until),
                    reason: Some(record.reason),
                    last_seen: record.last_seen,
                    scope: record.scope,
                    score: 0.0,
                    score_updated_at: 0,
                },
            );
        }
    }

    /// Whether an address is exempt from counting and banning.
    pub fn is_exempt(&self, address: IpAddr) -> bool {
        self.config
            .exempt
            .iter()
            .any(|network| network.contains(address))
    }

    /// Checks admission. Expired bans are cleared here, so a client that has
    /// waited out its ban is admitted and observed from a clean window.
    pub fn admit(&mut self, address: IpAddr, now: i64) -> Admission {
        self.admit_at(address, now, Scope::Both)
    }

    /// Checks admission for one gateway: a ban recorded with `scope=http` does
    /// not refuse TCP traffic, and vice versa.
    pub fn admit_at(&mut self, address: IpAddr, now: i64, gateway: Scope) -> Admission {
        if self.is_exempt(address) {
            return Admission::Admit;
        }
        let key = client_key(address, self.config.subnet_prefix);
        let Some(state) = self.clients.get_mut(&key) else {
            return Admission::Admit;
        };
        state.last_seen = now;
        match state.banned_until {
            Some(until) if until > now && scope_covers(state.scope, gateway) => Admission::Reject {
                retry_after_ms: until.saturating_sub(now),
                tarpit_ms: self.config.tarpit_ms,
                reason: state
                    .reason
                    .clone()
                    .unwrap_or_else(|| "temporary throttle".to_string()),
            },
            Some(until) if until > now => Admission::Admit,
            Some(_) => {
                state.banned_until = None;
                state.reason = None;
                state.window.clear();
                state.score = 0.0;
                state.score_updated_at = 0;
                Admission::Admit
            }
            None => Admission::Admit,
        }
    }

    /// Records one `allow_and_log` decision. Returns a ban event when the
    /// window crossed the limit.
    pub fn observe(&mut self, address: IpAddr, now: i64) -> Option<BanEvent> {
        if self.is_exempt(address) {
            return None;
        }
        let key = client_key(address, self.config.subnet_prefix);
        if self.clients.len() >= self.config.max_clients && !self.clients.contains_key(&key) {
            self.evict_oldest();
        }
        let state = self.clients.entry(key.clone()).or_default();
        state.last_seen = now;
        let active_ban = state.banned_until.is_some_and(|until| until > now);
        // A gateway with a wider scope must not widen a ban another gateway
        // already created: an HTTP-only ban stays HTTP-only when TCP merely
        // observes traffic from the same client.
        if !active_ban {
            state.scope = self.config.scope;
        }
        if active_ban {
            return None;
        }

        let reason = match self.config.mode {
            Mode::Score => {
                if state.score > 0.0 && now > state.score_updated_at {
                    let elapsed = now.saturating_sub(state.score_updated_at) as f32;
                    let half_life = self.config.score_half_life_ms as f32;
                    state.score *= 0.5_f32.powf(elapsed / half_life);
                }
                state.score += self.config.score_per_request;
                state.score_updated_at = now;
                if state.score <= self.config.score_threshold {
                    return None;
                }
                let reason = format!(
                    "decayed score {:.1} exceeded the threshold of {:.1}",
                    state.score, self.config.score_threshold
                );
                state.score = 0.0;
                reason
            }
            Mode::Window => {
                state.window.push_back(now);
                let window_ms = self.config.window_ms;
                state
                    .window
                    .retain(|timestamp| now.saturating_sub(*timestamp) <= window_ms);
                let cap = self
                    .config
                    .allow_and_log_limit
                    .saturating_mul(4)
                    .clamp(16, 4_096);
                while state.window.len() > cap {
                    state.window.pop_front();
                }
                let count = state.window.len();
                if count <= self.config.allow_and_log_limit {
                    return None;
                }
                let reason = format!(
                    "{count} allow_and_log decisions in {:.0}s exceeded the limit of {}",
                    self.config.window_ms as f64 / 1000.0,
                    self.config.allow_and_log_limit
                );
                state.window.clear();
                reason
            }
        };

        if let Some(last) = state.last_violation {
            if now.saturating_sub(last) > self.config.strike_decay_ms {
                state.strikes = 0;
            }
        }
        let next_strikes = state.strikes.saturating_add(1);
        let shift = (next_strikes - 1).min(20);
        let duration = self
            .config
            .base_ban_ms
            .saturating_mul(1_i64 << shift)
            .min(self.config.max_ban_ms);
        state.last_violation = Some(now);

        if self.config.dry_run {
            return Some(BanEvent {
                client_key: key,
                banned_until: now.saturating_add(duration),
                duration_ms: duration,
                strikes: next_strikes,
                reason,
                scope: self.config.scope,
                dry_run: true,
            });
        }

        state.strikes = next_strikes;
        state.banned_until = Some(now.saturating_add(duration));
        state.reason = Some(reason.clone());
        Some(BanEvent {
            client_key: key,
            banned_until: now.saturating_add(duration),
            duration_ms: duration,
            strikes: next_strikes,
            reason,
            scope: self.config.scope,
            dry_run: false,
        })
    }

    /// Remaining ban for a client key, when one is active.
    pub fn active_ban(&self, key: &str, now: i64) -> Option<i64> {
        self.clients
            .get(key)
            .and_then(|state| state.banned_until)
            .filter(|until| *until > now)
            .map(|until| until.saturating_sub(now))
    }

    /// The scope of an active ban, for fleet export and tests.
    pub fn active_ban_scope(&self, key: &str, now: i64) -> Option<Scope> {
        self.clients
            .get(key)
            .filter(|state| state.banned_until.is_some_and(|until| until > now))
            .map(|state| state.scope)
    }

    /// Clears a ban but keeps the strike history.
    pub fn unban(&mut self, key: &str) {
        if let Some(state) = self.clients.get_mut(key) {
            state.banned_until = None;
            state.reason = None;
            state.window.clear();
            state.score = 0.0;
            state.score_updated_at = 0;
        }
    }

    /// Forgets a client completely (ban, strikes and window).
    pub fn reset(&mut self, key: &str) {
        self.clients.remove(key);
    }

    pub fn tracked_clients(&self) -> usize {
        self.clients.len()
    }

    /// Whether `address` is an operator-trusted proxy for `X-Forwarded-For`.
    pub fn is_trusted_proxy(&self, address: IpAddr) -> bool {
        self.config
            .trusted_proxies
            .iter()
            .any(|network| network.contains(address))
    }

    /// The client a request comes from. The forwarded header is honoured only
    /// when the direct peer is trusted; the rightmost untrusted address wins.
    pub fn client_address(&self, peer: IpAddr, forwarded_for: Option<&str>) -> IpAddr {
        let peer = canonical(peer);
        if !self.is_trusted_proxy(peer) {
            return peer;
        }
        let Some(forwarded_for) = forwarded_for else {
            return peer;
        };
        let mut leftmost = None;
        for part in forwarded_for.split(',').rev() {
            let part = part.trim().trim_matches('"');
            if part.is_empty() {
                continue;
            }
            let Ok(address) = IpAddr::from_str(part) else {
                continue;
            };
            let address = canonical(address);
            leftmost.get_or_insert(address);
            if !self.is_trusted_proxy(address) {
                return address;
            }
        }
        leftmost.unwrap_or(peer)
    }

    fn evict_oldest(&mut self) {
        if let Some(oldest) = self
            .clients
            .iter()
            .min_by_key(|(_, state)| state.last_seen)
            .map(|(key, _)| key.clone())
        {
            self.clients.remove(&oldest);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn address(text: &str) -> IpAddr {
        IpAddr::from_str(text).unwrap()
    }

    fn gate(limit: usize) -> ThrottleGate {
        ThrottleGate::new(ThrottleConfig {
            window_ms: 60_000,
            allow_and_log_limit: limit,
            base_ban_ms: 5_000,
            max_ban_ms: 20_000,
            strike_decay_ms: 100_000,
            ..ThrottleConfig::default()
        })
    }

    #[test]
    fn exactly_the_limit_is_admitted_and_the_next_starts_a_ban() {
        let mut gate = gate(3);
        let client = address("203.0.113.9");
        for now in 0..3 {
            assert_eq!(gate.admit(client, now), Admission::Admit);
            assert!(gate.observe(client, now).is_none());
        }
        let ban = gate.observe(client, 3).expect("fourth decision bans");
        assert_eq!(ban.strikes, 1);
        assert_eq!(ban.duration_ms, 5_000);
        assert_eq!(ban.banned_until, 5_003);
        assert_eq!(
            gate.admit(client, 4),
            Admission::Reject {
                retry_after_ms: 4_999,
                tarpit_ms: 0,
                reason: ban.reason,
            }
        );
    }

    #[test]
    fn the_window_slides_and_old_decisions_leave_it() {
        let mut gate = gate(2);
        let client = address("203.0.113.9");
        gate.observe(client, 0);
        gate.observe(client, 1);
        assert!(gate.observe(client, 2).is_some());
        // After the ban expires, the window is empty, so one new decision is
        // not a violation.
        assert_eq!(gate.admit(client, 20_000), Admission::Admit);
        assert!(gate.observe(client, 20_000).is_none());
    }

    #[test]
    fn a_violation_inside_the_window_counts() {
        let mut gate = gate(2);
        let client = address("203.0.113.9");
        gate.observe(client, 0);
        gate.observe(client, 59_000);
        assert!(gate.observe(client, 59_500).is_some());
    }

    #[test]
    fn bans_escalate_and_are_capped() {
        let mut gate = gate(0);
        let client = address("203.0.113.9");
        let first = gate.observe(client, 0).unwrap();
        assert_eq!(first.duration_ms, 5_000);
        let second = gate.observe(client, 10_000).unwrap();
        assert_eq!(second.duration_ms, 10_000);
        let third = gate.observe(client, 30_000).unwrap();
        assert_eq!(third.duration_ms, 20_000, "capped at max_ban_ms");
        let fourth = gate.observe(client, 50_000).unwrap();
        assert_eq!(fourth.duration_ms, 20_000);
    }

    #[test]
    fn rejected_requests_do_not_add_strikes() {
        let mut gate = gate(0);
        let client = address("203.0.113.9");
        gate.observe(client, 0);
        for now in 1..10 {
            assert!(matches!(gate.admit(client, now), Admission::Reject { .. }));
        }
        assert_eq!(gate.observe(client, 10_000).unwrap().strikes, 2);
    }

    #[test]
    fn dry_run_never_bans() {
        let config = ThrottleConfig {
            dry_run: true,
            allow_and_log_limit: 1,
            base_ban_ms: 1_000,
            ..ThrottleConfig::default()
        };
        let mut gate = ThrottleGate::new(config);
        let client = address("203.0.113.9");
        gate.observe(client, 0);
        let event = gate.observe(client, 0).expect("would ban");
        assert!(event.dry_run);
        assert_eq!(gate.admit(client, 0), Admission::Admit);
        assert_eq!(gate.tracked_clients(), 1);
    }

    #[test]
    fn strikes_decay_after_the_quiet_period() {
        let mut gate = gate(0);
        let client = address("203.0.113.9");
        gate.observe(client, 0).unwrap();
        let later = gate.observe(client, 100_001).unwrap();
        assert_eq!(later.strikes, 1);
        assert_eq!(later.duration_ms, 5_000);
    }

    #[test]
    fn exempt_addresses_are_never_counted_or_banned() {
        let config = ThrottleConfig {
            allow_and_log_limit: 0,
            exempt: vec![Cidr::parse("127.0.0.0/8").unwrap()],
            ..ThrottleConfig::default()
        };
        let mut gate = ThrottleGate::new(config);
        let local = address("127.0.0.1");
        assert_eq!(gate.admit(local, 0), Admission::Admit);
        assert!(gate.observe(local, 0).is_none());
        assert_eq!(gate.tracked_clients(), 0);
    }

    #[test]
    fn subnet_grouping_counts_clients_together() {
        let config = ThrottleConfig {
            allow_and_log_limit: 1,
            subnet_prefix: Some(24),
            ..ThrottleConfig::default()
        };
        let mut gate = ThrottleGate::new(config);
        assert!(gate.observe(address("198.51.100.4"), 0).is_none());
        assert!(gate.observe(address("198.51.100.9"), 0).is_some());
        assert!(matches!(
            gate.admit(address("198.51.100.200"), 1),
            Admission::Reject { .. }
        ));
    }

    #[test]
    fn ipv4_mapped_ipv6_uses_the_ipv4_identity() {
        assert_eq!(
            client_key(address("203.0.113.9"), None),
            client_key(address("::ffff:203.0.113.9"), None)
        );
    }

    #[test]
    fn scope_decides_which_gateway_is_covered() {
        assert!(Scope::Both.covers_http() && Scope::Both.covers_tcp());
        assert!(Scope::Http.covers_http() && !Scope::Http.covers_tcp());
        assert!(!Scope::Tcp.covers_http() && Scope::Tcp.covers_tcp());
        assert_eq!(Scope::Http.union(Scope::Tcp), Scope::Both);
        assert_eq!(Scope::Tcp.union(Scope::Tcp), Scope::Tcp);
    }

    #[test]
    fn a_tcp_observation_does_not_widen_an_http_only_ban() {
        let http_config = ThrottleConfig {
            allow_and_log_limit: 0,
            scope: Scope::Http,
            ..ThrottleConfig::default()
        };
        let client = address("203.0.113.9");
        let key = client_key(client, None);
        let mut http = ThrottleGate::new(http_config);
        let ban = http.observe(client, 0).unwrap();
        let mut tcp = ThrottleGate::new(ThrottleConfig::default());
        tcp.restore([StoredThrottle {
            client_key: key.clone(),
            banned_until: ban.banned_until,
            strikes: ban.strikes,
            last_seen: 0,
            reason: ban.reason,
            scope: Scope::Http,
        }]);
        assert_eq!(tcp.admit_at(client, 1, Scope::Tcp), Admission::Admit);
        assert!(tcp.observe(client, 1).is_none());
        assert_eq!(
            tcp.active_ban_scope(&key, 1),
            Some(Scope::Http),
            "a TCP observation must not widen the HTTP-only ban to both"
        );
    }

    #[test]
    fn an_http_only_ban_does_not_refuse_tcp() {
        let config = ThrottleConfig {
            allow_and_log_limit: 0,
            scope: Scope::Http,
            ..ThrottleConfig::default()
        };
        let mut gate = ThrottleGate::new(config);
        let client = address("203.0.113.9");
        gate.observe(client, 0).unwrap();
        assert!(matches!(
            gate.admit_at(client, 1, Scope::Http),
            Admission::Reject { .. }
        ));
        assert_eq!(gate.admit_at(client, 1, Scope::Tcp), Admission::Admit);
    }

    #[test]
    fn restoration_keeps_the_ban_and_strikes() {
        let mut gate = gate(1);
        let key = client_key(address("203.0.113.9"), None);
        gate.restore([StoredThrottle {
            client_key: key.clone(),
            banned_until: 50_000,
            strikes: 3,
            last_seen: 1_000,
            reason: "test".into(),
            scope: Scope::Both,
        }]);
        assert!(matches!(
            gate.admit(address("203.0.113.9"), 49_000),
            Admission::Reject {
                retry_after_ms: 1_000,
                ..
            }
        ));
        assert_eq!(gate.active_ban(&key, 49_000), Some(1_000));
        gate.unban(&key);
        assert_eq!(gate.admit(address("203.0.113.9"), 49_100), Admission::Admit);
    }

    #[test]
    fn tarpit_delays_only_a_refused_client() {
        let config = ThrottleConfig {
            allow_and_log_limit: 0,
            base_ban_ms: 5_000,
            tarpit_ms: 250,
            ..ThrottleConfig::default()
        };
        let mut gate = ThrottleGate::new(config);
        let client = address("203.0.113.9");
        gate.observe(client, 0).unwrap();
        assert_eq!(
            gate.admit(client, 1),
            Admission::Reject {
                retry_after_ms: 4_999,
                tarpit_ms: 250,
                reason: "1 allow_and_log decisions in 60s exceeded the limit of 0".to_string(),
            }
        );
    }

    #[test]
    fn score_mode_decays_instead_of_counting_a_hard_window() {
        let config = ThrottleConfig {
            mode: Mode::Score,
            allow_and_log_limit: 0,
            score_per_request: 1.0,
            score_threshold: 2.0,
            score_half_life_ms: 1_000,
            base_ban_ms: 5_000,
            max_ban_ms: 20_000,
            ..ThrottleConfig::default()
        };
        let mut gate = ThrottleGate::new(config);
        let client = address("203.0.113.9");
        assert!(gate.observe(client, 0).is_none());
        assert!(
            gate.observe(client, 10_000).is_none(),
            "the score decayed instead of counting the stale request"
        );
        assert!(gate.observe(client, 10_500).is_none());
        let ban = gate.observe(client, 10_600).expect("the score crossed 2.0");
        assert!(ban.reason.contains("decayed score"));
    }

    #[test]
    fn trusted_proxy_forwarded_for_names_the_client() {
        let config = ThrottleConfig {
            trusted_proxies: vec![Cidr::parse("10.0.0.0/8").unwrap()],
            ..ThrottleConfig::default()
        };
        let gate = ThrottleGate::new(config);
        assert_eq!(
            gate.client_address(address("10.0.0.2"), Some("203.0.113.9, 10.0.0.3")),
            address("203.0.113.9")
        );
        assert_eq!(
            gate.client_address(address("198.51.100.4"), Some("203.0.113.9")),
            address("198.51.100.4"),
            "an X-Forwarded-For header from an untrusted peer is ignored"
        );
    }

    #[test]
    fn cidr_parsing_and_matching() {
        assert!(Cidr::parse("10.0.0.0/8")
            .unwrap()
            .contains(address("10.4.5.6")));
        assert!(!Cidr::parse("10.0.0.0/8")
            .unwrap()
            .contains(address("11.4.5.6")));
        assert!(Cidr::parse("2001:db8::/32")
            .unwrap()
            .contains(address("2001:db8::1")));
        assert!(Cidr::parse("::1").unwrap().contains(address("::1")));
        assert!(Cidr::parse("10.0.0.0/33").is_err());
    }

    #[test]
    fn client_keys_are_opaque_and_stable() {
        let key = client_key(address("203.0.113.9"), None);
        assert_eq!(key.len(), 64);
        assert_eq!(key, client_key_from_text("203.0.113.9").unwrap());
        assert_eq!(key, client_key_from_text(&key).unwrap());
        assert!(client_key_from_text("not-a-client").is_err());
    }

    #[test]
    fn tracked_clients_are_bounded() {
        let config = ThrottleConfig {
            max_clients: 2,
            ..ThrottleConfig::default()
        };
        let mut gate = ThrottleGate::new(config);
        gate.observe(address("203.0.113.1"), 0);
        gate.observe(address("203.0.113.2"), 1);
        gate.observe(address("203.0.113.3"), 2);
        assert_eq!(gate.tracked_clients(), 2);
    }
}

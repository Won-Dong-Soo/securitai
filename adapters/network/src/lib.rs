//! Securitai Security — network adapter (Network Protection, Phase 4).
//!
//! Two observation points that need no entitlement:
//!
//! * [`DnsProxy`] — a local UDP DNS forwarder. It parses the question name,
//!   evaluates it through the engine, forwards it upstream, and answers
//!   `NXDOMAIN` when the policy says block. Only clients configured to use this
//!   resolver are protected; system-wide filtering needs a Network Extension
//!   content filter, which is not implemented.
//! * [`connections`] — periodic `netstat` sampling of established TCP
//!   connections, normalised into `network_connection` events.
//!
//! Neither can intercept arbitrary traffic. This is stated in
//! `docs/ARCHITECTURE.md` and reported by `securitai diagnostics`.

pub mod connections;
pub mod dns;

pub use connections::{
    collect_connections, parse_netstat_tcp, ConnectionCollector, ConnectionInfo, NetError,
};
pub use dns::{
    nxdomain_response, parse_question_name, DnsProxy, DnsProxyConfig, DnsProxyHandle, DnsStats,
    DnsStatsSnapshot,
};

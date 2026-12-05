//! Securitai Security — platform agent foundation.
//!
//! Every OS agent (macOS today, Windows/Linux later) implements
//! [`PlatformAgent`] and reuses [`run_agent`], so the collection loop, event
//! normalisation and engine wiring exist once. Platform crates only provide:
//!
//! * capability descriptors (what this OS/build can really do),
//! * default watch roots,
//! * a process enumerator.
//!
//! Observation is all this build does. See
//! `securitai_enforcement::platform_capabilities()` for the enforcement gaps.

pub mod capabilities;
pub mod lineage;
pub mod process;
pub mod runner;

pub use capabilities::PlatformCapabilities;
pub use lineage::signature as lineage_signature;
pub use process::{
    parse_ps_output, unix_processes, PlatformAgent, PlatformError, ProcessDiff, ProcessInfo,
};
pub use runner::{run_agent, AgentOptions, AgentSummary};

//! Engine configuration.

use crate::RedactionPolicy;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// Operator opt-out used by the global `--no-ai` flag.
pub const NO_AI_ENV: &str = "SECURITAI_NO_AI";

/// Operator opt-in used by the global `--ai-only` flag.
pub const AI_ONLY_ENV: &str = "SECURITAI_AI_ONLY";

/// Enforcement capability of the engine.
///
/// Phase 1 only implements [`EnforcementMode::Observe`]: decisions and
/// evidence are recorded, but no OS call is blocked. `Enforce` exists so that
/// a platform agent can be validated against the same config type, but
/// `SecurityEngine::bootstrap` refuses to start in that mode until the
/// platform enforcement layer is implemented and verified.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EnforcementMode {
    Observe,
    Enforce,
}

impl EnforcementMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            EnforcementMode::Observe => "observe",
            EnforcementMode::Enforce => "enforce",
        }
    }
}

/// Runtime configuration for the local engine.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EngineConfig {
    pub data_dir: PathBuf,
    pub database_path: PathBuf,
    /// Maximum number of events held in memory. When the queue is full the
    /// lowest priority event is dropped and counted, never the highest.
    pub event_queue_capacity: usize,
    /// Window in which an identical observation is treated as a duplicate.
    pub dedup_window_secs: u64,
    /// Days an event/detection row is kept before retention prunes it.
    pub retention_days: u32,
    /// Upper bound of events kept in memory as behaviour context (Phase 5).
    pub max_context_events: usize,
    pub enforcement: EnforcementMode,
    pub redaction: RedactionPolicy,
    /// Directory of an exported local model bundle (see
    /// `scripts/export_models.py`). A Premium engine fills this in from the
    /// conventional location when it is left `None`; `--no-ai` is the explicit
    /// way to keep the engine rule-only.
    #[serde(default)]
    pub models_dir: Option<PathBuf>,
    /// Directory of the NEXUS bundle (models A–F). Read-only input from the
    /// training project; never copied or modified. Premium fills this in from
    /// the conventional location when it is left `None`.
    #[serde(default)]
    pub nexus_bundle: Option<PathBuf>,
    /// Explicit operator opt-out. When true no local model is loaded, even for
    /// a Premium licence. `--no-ai` maps to this through `SECURITAI_NO_AI`.
    #[serde(default)]
    pub no_ai: bool,
    /// Require HTTP decisions to come from the AI analyzers. Built-in rules
    /// remain available for non-HTTP events and for rule-only installs, but
    /// they are not evaluated for HTTP transactions in this mode.
    #[serde(default)]
    pub ai_only: bool,
    /// Beta: accumulate recent holds per client address with an exponential
    /// half-life, and raise the next hold from that client to block once the
    /// decayed score crosses the threshold. Off by default because a shared
    /// NAT address would share the score; enable per gateway with
    /// `--adaptive-hold`.
    #[serde(default)]
    pub adaptive_hold: bool,
    /// Whether request/response bodies are written to the database. The
    /// operator chose full capture; `encrypt_bodies` protects them at rest.
    #[serde(default = "default_capture_bodies")]
    pub capture_bodies: bool,
}

fn default_capture_bodies() -> bool {
    true
}

impl Default for EngineConfig {
    fn default() -> Self {
        Self::resolve_default()
    }
}

impl EngineConfig {
    /// Builds a configuration rooted at `data_dir`.
    pub fn with_data_dir(dir: impl Into<PathBuf>) -> Self {
        let data_dir = dir.into();
        let database_path = data_dir.join("securitai.db");
        Self {
            data_dir,
            database_path,
            event_queue_capacity: 4_096,
            dedup_window_secs: 5,
            retention_days: 30,
            max_context_events: 5_000,
            enforcement: EnforcementMode::Observe,
            redaction: RedactionPolicy::default(),
            models_dir: None,
            nexus_bundle: None,
            no_ai: false,
            ai_only: false,
            adaptive_hold: false,
            capture_bodies: default_capture_bodies(),
        }
    }

    /// Default location:
    /// 1. `$SECURITAI_HOME`
    /// 2. `~/Library/Application Support/Securitai Security` on macOS
    /// 3. `$XDG_DATA_HOME/securitai` or `~/.local/share/securitai` elsewhere
    /// 4. `./.securitai` when no home directory is known
    pub fn resolve_default() -> Self {
        let mut config = Self::resolve_data_dir();
        // Explicit bundle paths still win. When neither is set, a Premium
        // engine loads the conventional bundles automatically.
        config.models_dir = std::env::var_os("SECURITAI_MODELS_DIR")
            .map(PathBuf::from)
            .filter(|path| !path.as_os_str().is_empty());
        config.nexus_bundle = std::env::var_os("SECURITAI_NEXUS_BUNDLE")
            .map(PathBuf::from)
            .filter(|path| !path.as_os_str().is_empty());
        config.no_ai = std::env::var_os(NO_AI_ENV)
            .map(|value| env_flag(&value))
            .unwrap_or(false);
        config.ai_only = std::env::var_os(AI_ONLY_ENV)
            .map(|value| env_flag(&value))
            .unwrap_or(false);
        config
    }

    fn resolve_data_dir() -> Self {
        if let Some(dir) = std::env::var_os("SECURITAI_HOME") {
            let dir = PathBuf::from(dir);
            if !dir.as_os_str().is_empty() {
                return Self::with_data_dir(dir);
            }
        }
        let home = std::env::var_os("HOME").map(PathBuf::from);
        let dir = Self::default_data_dir(home);
        Self::with_data_dir(dir)
    }

    fn default_data_dir(home: Option<PathBuf>) -> PathBuf {
        #[cfg(target_os = "macos")]
        {
            if let Some(home) = home {
                return home
                    .join("Library")
                    .join("Application Support")
                    .join("Securitai Security");
            }
            return PathBuf::from(".securitai");
        }
        #[cfg(not(target_os = "macos"))]
        {
            if let Some(xdg) = std::env::var_os("XDG_DATA_HOME").map(PathBuf::from) {
                if !xdg.as_os_str().is_empty() {
                    return xdg.join("securitai");
                }
            }
            if let Some(home) = home {
                return home.join(".local").join("share").join("securitai");
            }
            PathBuf::from(".securitai")
        }
    }
}

/// Environment form of the operator opt-out. A value of `0`, `false`, `no` or
/// `off` leaves AI enabled; every other non-empty value disables it.
fn env_flag(value: &std::ffi::OsStr) -> bool {
    let text = value.to_string_lossy();
    !matches!(
        text.trim().to_ascii_lowercase().as_str(),
        "0" | "false" | "no" | "off" | ""
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn with_data_dir_places_the_database_inside() {
        let config = EngineConfig::with_data_dir("/tmp/securitai-test");
        assert_eq!(
            config.database_path,
            PathBuf::from("/tmp/securitai-test/securitai.db")
        );
        assert_eq!(config.enforcement, EnforcementMode::Observe);
        assert_eq!(config.retention_days, 30);
        assert!(!config.ai_only);
    }
}

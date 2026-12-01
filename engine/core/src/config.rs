//! Engine configuration.

use crate::RedactionPolicy;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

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
    /// `scripts/export_models.py`). `None` skips this static HTTP bundle; a
    /// configured bundle is loaded only when the licence allows AI analysis.
    #[serde(default)]
    pub models_dir: Option<PathBuf>,
    /// Directory of the NEXUS bundle. Read-only input; defaults to Securitai's
    /// packaged HTTP model for AI-enabled entitlements.
    #[serde(default)]
    pub nexus_bundle: Option<PathBuf>,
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
            capture_bodies: default_capture_bodies(),
        }
    }

    /// Default location:
    /// 1. `$SECURITAI_HOME`
    /// 2. `~/Library/Application Support/Seruritai Security` on macOS
    /// 3. `$XDG_DATA_HOME/securitai` or `~/.local/share/securitai` elsewhere
    /// 4. `./.securitai` when no home directory is known
    pub fn resolve_default() -> Self {
        let mut config = Self::resolve_data_dir();
        // Opt-in: a bundle is used only when it has been placed explicitly.
        config.models_dir = std::env::var_os("SECURITAI_MODELS_DIR")
            .map(PathBuf::from)
            .filter(|path| !path.as_os_str().is_empty());
        config.nexus_bundle = std::env::var_os("SECURITAI_NEXUS_BUNDLE")
            .map(PathBuf::from)
            .filter(|path| !path.as_os_str().is_empty());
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
                return home.join("Library").join("Application Support").join("Seruritai Security");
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn with_data_dir_places_the_database_inside() {
        let config = EngineConfig::with_data_dir("/tmp/seruritai-test");
        assert_eq!(
            config.database_path,
            PathBuf::from("/tmp/seruritai-test/securitai.db")
        );
        assert_eq!(config.enforcement, EnforcementMode::Observe);
        assert_eq!(config.retention_days, 30);
    }
}

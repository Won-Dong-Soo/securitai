//! Securitai Security — file system adapter (Endpoint Protection, observe mode).
//!
//! Uses the operating system's file-watching API (FSEvents on macOS, inotify on
//! Linux, via the `notify` crate) to observe file creation, modification and
//! deletion. **Observation only**: nothing here can prevent a write or an
//! execution. Pre-execution blocking needs Endpoint Security, which requires an
//! Apple-granted entitlement this build does not have.

pub mod filter;
pub mod mapping;
pub mod watcher;

pub use filter::WatchFilter;
pub use mapping::{event_types_for_kind, events_for_paths};
pub use watcher::{FileEventSource, FileSourceError};

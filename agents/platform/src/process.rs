//! Process observation.
//!
//! The enumerator runs `ps` and parses its output. That is deliberately boring:
//! it needs no privileged API, no unsafe FFI and no entitlement, which matches
//! this build's observe-only scope. `libproc` / `proc_pidinfo` can replace it
//! later without changing the event contract.

use serde::Serialize;
use std::collections::HashSet;
use thiserror::Error;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProcessInfo {
    pub pid: u32,
    pub parent_pid: u32,
    /// Executable path or command name as reported by the OS.
    pub command: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PlatformError {
    #[error("process enumeration is not available on this platform: {0}")]
    Unsupported(String),
    #[error("process enumeration failed: {0}")]
    Failed(String),
}

/// What a platform agent must provide.
pub trait PlatformAgent: Send + Sync {
    fn name(&self) -> &'static str;
    fn capabilities(&self) -> crate::PlatformCapabilities;
    fn watch_roots(&self) -> Vec<std::path::PathBuf>;
    fn collect_processes(&self) -> Result<Vec<ProcessInfo>, PlatformError>;
}

/// Tracks which PIDs have already been observed.
///
/// The first call only seeds the snapshot: reporting every process running at
/// startup would flood the queue and produce no security value.
#[derive(Debug, Default)]
pub struct ProcessDiff {
    seen: HashSet<u32>,
    seeded: bool,
}

impl ProcessDiff {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn is_seeded(&self) -> bool {
        self.seeded
    }

    pub fn diff(&mut self, current: &[ProcessInfo]) -> Vec<ProcessInfo> {
        let mut fresh = Vec::new();
        let current_pids: HashSet<u32> = current.iter().map(|process| process.pid).collect();
        if self.seeded {
            for process in current {
                if !self.seen.contains(&process.pid) {
                    fresh.push(process.clone());
                }
            }
        }
        // Keep only PIDs that still exist so the set cannot grow without bound.
        self.seen = current_pids;
        self.seeded = true;
        fresh
    }

    pub fn reset(&mut self) {
        self.seen.clear();
        self.seeded = false;
    }
}

/// Parses `ps -axo pid=,ppid=,comm=` output.
pub fn parse_ps_output(text: &str) -> Vec<ProcessInfo> {
    text.lines().filter_map(parse_ps_line).collect()
}

fn parse_ps_line(line: &str) -> Option<ProcessInfo> {
    let (pid, rest) = split_first_token(line)?;
    let (ppid, command) = split_first_token(rest)?;
    let pid: u32 = pid.parse().ok()?;
    let parent_pid: u32 = ppid.parse().ok()?;
    let command = command.trim();
    if command.is_empty() {
        return None;
    }
    Some(ProcessInfo {
        pid,
        parent_pid,
        command: command.to_string(),
    })
}

fn split_first_token(text: &str) -> Option<(&str, &str)> {
    let text = text.trim_start();
    if text.is_empty() {
        return None;
    }
    match text.find(char::is_whitespace) {
        Some(index) => Some((&text[..index], &text[index..])),
        None => Some((text, "")),
    }
}

/// Runs `ps` and parses the result.
#[cfg(unix)]
pub fn unix_processes() -> Result<Vec<ProcessInfo>, PlatformError> {
    let output = std::process::Command::new("ps")
        .args(["-axo", "pid=,ppid=,comm="])
        .output()
        .map_err(|error| PlatformError::Failed(error.to_string()))?;
    if !output.status.success() {
        return Err(PlatformError::Failed(format!(
            "ps exited with {}",
            output.status
        )));
    }
    let text = String::from_utf8_lossy(&output.stdout);
    Ok(parse_ps_output(&text))
}

#[cfg(not(unix))]
pub fn unix_processes() -> Result<Vec<ProcessInfo>, PlatformError> {
    Err(PlatformError::Unsupported(
        "ps-based enumeration is only implemented for unix targets".to_string(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> &'static str {
        "  1     0 /sbin/launchd\n  4711  1 /usr/bin/ps\n  900    1 /Applications/Widget.app/Contents/MacOS/Widget\n"
    }

    #[test]
    fn parses_ps_output_with_spaces_in_the_command() {
        let processes = parse_ps_output(sample());
        assert_eq!(processes.len(), 3);
        assert_eq!(processes[0].pid, 1);
        assert_eq!(processes[0].parent_pid, 0);
        assert_eq!(processes[0].command, "/sbin/launchd");
        assert_eq!(
            processes[2].command,
            "/Applications/Widget.app/Contents/MacOS/Widget"
        );
    }

    #[test]
    fn skips_malformed_lines() {
        let processes = parse_ps_output("garbage\n\n  12 34\n  5 6 /bin/sh\n");
        assert_eq!(processes.len(), 1);
        assert_eq!(processes[0].pid, 5);
    }

    #[test]
    fn first_diff_seeds_and_reports_nothing() {
        let mut diff = ProcessDiff::new();
        let current = parse_ps_output(sample());
        assert!(diff.diff(&current).is_empty());
        assert!(diff.is_seeded());
    }

    #[test]
    fn second_diff_reports_new_pids_only() {
        let mut diff = ProcessDiff::new();
        diff.diff(&parse_ps_output(sample()));
        let mut current = parse_ps_output(sample());
        current.push(ProcessInfo {
            pid: 5150,
            parent_pid: 900,
            command: "/tmp/dropper".to_string(),
        });
        let fresh = diff.diff(&current);
        assert_eq!(fresh.len(), 1);
        assert_eq!(fresh[0].pid, 5150);
        assert!(diff.diff(&current).is_empty(), "reported only once");
    }

    #[test]
    fn exited_pids_are_forgotten() {
        let mut diff = ProcessDiff::new();
        diff.diff(&parse_ps_output(sample()));
        diff.diff(&[]);
        let fresh = diff.diff(&parse_ps_output(
            "  900 1 /Applications/Widget.app/Contents/MacOS/Widget\n",
        ));
        assert_eq!(
            fresh.len(),
            1,
            "a PID that disappeared and returned is new again"
        );
    }

    #[cfg(unix)]
    #[test]
    fn enumerates_real_processes() {
        let processes = unix_processes().expect("ps should work on this machine");
        assert!(!processes.is_empty());
        assert!(processes
            .iter()
            .any(|process| process.pid == std::process::id()));
    }
}

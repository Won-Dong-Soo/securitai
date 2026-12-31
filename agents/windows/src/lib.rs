//! Securitai Security — Windows agent (Phase 9).
//!
//! ## What is implemented
//!
//! Observation only, with no privileged API:
//!
//! * file events through the same `notify` watcher the other platforms use
//!   (`adapters/file` is cross-platform),
//! * process events from `tasklist /fo csv /nh`, including a startup scan of
//!   processes that were already running when the agent started and the
//!   `securitai` agent process itself.
//!
//! ## Honest limits
//!
//! * **Unverified on Windows**: this build was produced and tested on macOS. The
//!   CSV parser is unit-tested against `tasklist` output, but no Windows machine
//!   ran the agent. [`WindowsAgent::capabilities`] therefore only claims
//!   observation when the binary is *built for* Windows.
//! * `tasklist` does not report the parent PID, so `parent_process_id` is
//!   `0` and process-tree context degrades to a single bucket. Replacing it with
//!   `Get-CimInstance Win32_Process` would restore the tree and is a follow-up.
//! * No execution blocking, no automatic quarantine and no WFP network filter:
//!   those need a signed minifilter/callout driver and are not implemented.

use securitai_adapter_file::WatchFilter;
use securitai_agent_platform::{
    AgentOptions, AgentSummary, PlatformAgent, PlatformCapabilities, PlatformError, ProcessInfo,
};
use securitai_runtime::{EvaluatedEvent, SecurityEngine};
use std::path::PathBuf;
use std::sync::Arc;

/// Upper bound for one `tasklist` row, so a malformed stream cannot grow the
/// parser's memory use.
const MAX_ROW_BYTES: usize = 4096;

#[derive(Debug, Default, Clone, Copy)]
pub struct WindowsAgent;

impl WindowsAgent {
    pub fn new() -> Self {
        Self
    }
}

/// Parses `tasklist /fo csv /nh` rows:
/// `"Image Name","PID","Session Name","Session#","Mem Usage"`.
///
/// Rows that do not contain a numeric PID are skipped. Image names are kept as
/// reported (they are file names, not full paths).
pub fn parse_tasklist_csv(text: &str) -> Vec<ProcessInfo> {
    text.lines()
        .filter(|line| line.len() <= MAX_ROW_BYTES)
        .filter_map(parse_tasklist_row)
        .collect()
}

fn parse_tasklist_row(line: &str) -> Option<ProcessInfo> {
    let mut fields: Vec<String> = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    for character in line.chars() {
        match character {
            '"' => in_quotes = !in_quotes,
            ',' if !in_quotes => fields.push(std::mem::take(&mut current)),
            other => current.push(other),
        }
    }
    fields.push(current);
    if fields.len() < 2 {
        return None;
    }
    let pid: u32 = fields[1].trim().parse().ok()?;
    let image = fields[0].trim();
    if image.is_empty() || image.eq_ignore_ascii_case("image name") {
        return None;
    }
    Some(ProcessInfo {
        pid,
        // `tasklist` has no parent column; see the module documentation.
        parent_pid: 0,
        command: image.to_string(),
    })
}

/// Runs `tasklist` and parses the result.
#[cfg(target_os = "windows")]
pub fn windows_processes() -> Result<Vec<ProcessInfo>, PlatformError> {
    let output = std::process::Command::new("tasklist")
        .args(["/fo", "csv", "/nh"])
        .output()
        .map_err(|error| PlatformError::Failed(format!("tasklist failed to start: {error}")))?;
    if !output.status.success() {
        return Err(PlatformError::Failed(format!(
            "tasklist exited with {}",
            output.status
        )));
    }
    Ok(parse_tasklist_csv(&String::from_utf8_lossy(&output.stdout)))
}

#[cfg(not(target_os = "windows"))]
pub fn windows_processes() -> Result<Vec<ProcessInfo>, PlatformError> {
    Err(PlatformError::Unsupported(
        "the Windows process collector is only available in a windows build".to_string(),
    ))
}

impl PlatformAgent for WindowsAgent {
    fn name(&self) -> &'static str {
        "windows"
    }

    fn capabilities(&self) -> PlatformCapabilities {
        let on_windows = cfg!(target_os = "windows");
        PlatformCapabilities {
            os: "windows",
            file_observation: on_windows,
            process_observation: on_windows,
            execution_blocking: false,
            system_network_filtering: false,
            manual_quarantine: true,
            notes: vec![
                "file events use the cross-platform notify watcher; process events use `tasklist /fo csv`, with a startup scan of processes already running and the securitai process itself"
                    .to_string(),
                "tasklist does not expose the parent PID, so process-tree context degrades to one bucket"
                    .to_string(),
                "observation is unverified on real Windows hardware in this build; only the CSV parser is unit-tested"
                    .to_string(),
                "execution blocking needs a signed minifilter driver, and system-wide network filtering needs a WFP callout; neither is implemented"
                    .to_string(),
                "manual quarantine works because it is a plain file copy under the user's own permissions"
                    .to_string(),
            ],
        }
    }

    fn watch_roots(&self) -> Vec<PathBuf> {
        WatchFilter::default_watch_roots()
    }

    fn collect_processes(&self) -> Result<Vec<ProcessInfo>, PlatformError> {
        windows_processes()
    }
}

/// Runs the Windows agent.
///
/// On a Windows build this is the normal observe-only loop; on any other target
/// it returns immediately and says why, instead of pretending to observe.
pub async fn run<F>(
    engine: Arc<SecurityEngine>,
    options: AgentOptions,
    on_result: F,
) -> AgentSummary
where
    F: FnMut(&EvaluatedEvent),
{
    #[cfg(target_os = "windows")]
    {
        return securitai_agent_platform::run_agent(
            engine,
            WindowsAgent::new(),
            options,
            on_result,
        )
        .await;
    }

    #[cfg(not(target_os = "windows"))]
    {
        let _ = (engine, options, on_result);
        let mut summary = AgentSummary::default();
        summary.stopped_by = "unsupported".to_string();
        summary.process_error = Some(
            "this binary was not built for Windows, so the Windows agent cannot observe"
                .to_string(),
        );
        summary
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "\
\"System Idle Process\",\"0\",\"Services\",\"0\",\"8 K\"
\"System\",\"4\",\"Services\",\"0\",\"144 K\"
\"explorer.exe\",\"4711\",\"Console\",\"1\",\"102,400 K\"
\"malware, sample.exe\",\"5150\",\"Console\",\"1\",\"12,288 K\"
";

    #[test]
    fn parses_tasklist_rows_and_keeps_quoted_commas() {
        let processes = parse_tasklist_csv(SAMPLE);
        assert_eq!(processes.len(), 4);
        assert_eq!(processes[2].pid, 4711);
        assert_eq!(processes[2].command, "explorer.exe");
        assert_eq!(processes[3].command, "malware, sample.exe");
        assert_eq!(
            processes[3].parent_pid, 0,
            "tasklist has no parent PID; the field stays 0 by design"
        );
    }

    #[test]
    fn skips_headers_and_malformed_rows() {
        let text = "\"Image Name\",\"PID\",\"Session Name\",\"Session#\",\"Mem Usage\"\n\
                    \"broken.exe\",\"not-a-pid\"\n\
                    \"\",\"12\"\n\
                    \"ok.exe\",\"77\"\n";
        let processes = parse_tasklist_csv(text);
        assert_eq!(processes.len(), 1);
        assert_eq!(processes[0].pid, 77);
    }

    #[test]
    fn huge_rows_are_ignored() {
        let text = format!("\"{}\",\"1\"\n", "x".repeat(MAX_ROW_BYTES));
        assert!(parse_tasklist_csv(&text).is_empty());
    }

    #[test]
    fn capabilities_follow_the_build_target() {
        let capabilities = WindowsAgent.capabilities();
        assert_eq!(capabilities.os, "windows");
        assert_eq!(capabilities.file_observation, cfg!(target_os = "windows"));
        assert_eq!(
            capabilities.process_observation,
            cfg!(target_os = "windows")
        );
        assert!(!capabilities.execution_blocking);
        assert!(!capabilities.system_network_filtering);
        assert!(capabilities.manual_quarantine);
        assert!(capabilities
            .notes
            .iter()
            .any(|note| note.contains("unverified")));
    }

    #[test]
    fn collection_is_unsupported_off_windows() {
        if cfg!(target_os = "windows") {
            return;
        }
        assert!(matches!(
            WindowsAgent.collect_processes(),
            Err(PlatformError::Unsupported(_))
        ));
    }
}

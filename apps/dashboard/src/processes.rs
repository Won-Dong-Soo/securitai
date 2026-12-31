//! Read-only discovery of Securitai processes started outside the dashboard.
//!
//! The desktop and web dashboards show supervised child processes from
//! [`crate::actions::ActionRunner`]. Long-running Securitai processes can also
//! be started by the CLI (`securitai agent run`, `securitai proxy run`, ...) or by
//! the macOS LaunchAgent. This module lists those OS processes so the same
//! "running processes" table can show them without adopting or stopping them.

use serde_json::{json, Value};
use std::collections::HashSet;
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_EXTERNAL_PROCESSES: usize = 64;
const LAUNCHD_PID: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DiscoveredProcess {
    pub pid: u32,
    pub parent_pid: u32,
    pub elapsed_seconds: u64,
    pub executable: String,
    pub arguments: String,
}

impl DiscoveredProcess {
    fn is_securitai(&self) -> bool {
        is_securitai_executable(&self.executable)
    }

    fn summary(&self, now: i64) -> Value {
        let action = process_action(&self.executable, &self.arguments);
        let source = process_source(&action, self.parent_pid);
        let elapsed_ms = self
            .elapsed_seconds
            .min(i64::MAX as u64 / 1000)
            .saturating_mul(1000) as i64;
        json!({
            "id": format!("os-{}", self.pid),
            "action": action,
            "command": self.arguments,
            "executable": self.executable,
            "pid": self.pid,
            "started_at": now.saturating_sub(elapsed_ms),
            "status": format!("running · {}", source_label(source)),
            "source": source,
            "managed": false,
            "output_lines": 0,
        })
    }
}

fn now_millis() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as i64)
        .unwrap_or(0)
}

/// Lists running Securitai processes outside the dashboard. Processes already
/// supervised by the dashboard and the dashboard's own process are excluded.
pub(crate) fn external_processes(managed_pids: &HashSet<u32>) -> Vec<Value> {
    let now = now_millis();
    select_external(discover(), managed_pids, std::process::id(), now)
}

/// Resolves a summary for an external process id such as `os-816`.
pub(crate) fn describe(id: &str, managed_pids: &HashSet<u32>) -> Option<Value> {
    let pid = id.strip_prefix("os-")?.parse::<u32>().ok()?;
    let now = now_millis();
    discover()
        .into_iter()
        .find(|process| {
            process.is_securitai()
                && process.pid == pid
                && process.pid != std::process::id()
                && !managed_pids.contains(&process.pid)
        })
        .map(|process| process.summary(now))
}

fn select_external(
    discovered: Vec<DiscoveredProcess>,
    managed_pids: &HashSet<u32>,
    current_pid: u32,
    now: i64,
) -> Vec<Value> {
    let mut seen = HashSet::new();
    let mut selected: Vec<DiscoveredProcess> = discovered
        .into_iter()
        .filter(|process| process.is_securitai())
        .filter(|process| {
            process.pid != current_pid
                && !managed_pids.contains(&process.pid)
                && seen.insert(process.pid)
        })
        .collect();
    selected.sort_by(|left, right| right.elapsed_seconds.cmp(&left.elapsed_seconds));
    selected.truncate(MAX_EXTERNAL_PROCESSES);
    selected
        .into_iter()
        .map(|process| process.summary(now))
        .collect()
}

fn basename(path: &str) -> &str {
    path.rsplit(['/', '\\']).next().unwrap_or(path)
}

fn is_securitai_executable(executable: &str) -> bool {
    let name = basename(executable).to_ascii_lowercase();
    let name = name.strip_suffix(".exe").unwrap_or(&name);
    matches!(name, "securitai" | "securitai-cli" | "securitai-desktop")
}

fn process_action(executable: &str, arguments: &str) -> String {
    let tokens: Vec<&str> = arguments.split_whitespace().collect();
    for pair in tokens.windows(2) {
        let label = match (pair[0], pair[1]) {
            ("agent", "run") => "agent run",
            ("agent", "service") => {
                if tokens.windows(3).any(|triple| {
                    triple[0] == "agent"
                        && triple[1] == "service"
                        && matches!(triple[2], "install" | "status" | "uninstall")
                }) {
                    return "agent service".to_string();
                }
                continue;
            }
            ("proxy", "run") => "proxy run",
            ("tcp", "run") => "tcp run",
            ("dashboard", "run") => "dashboard run",
            ("dashboard", "tail") => "dashboard tail",
            ("net", "dns") => "net dns",
            ("net", "connections") => "net connections",
            _ => continue,
        };
        return label.to_string();
    }
    let lower = basename(executable).to_ascii_lowercase();
    if lower.contains("desktop") {
        return "desktop".to_string();
    }
    if let Some(first) = tokens.first() {
        if !first.starts_with('-') && first.parse::<i64>().is_err() {
            return (*first).to_string();
        }
    }
    "securitai".to_string()
}

fn process_source(action: &str, parent_pid: u32) -> &'static str {
    if action == "desktop" {
        "desktop"
    } else if action == "agent run" && parent_pid == LAUNCHD_PID {
        "launch_agent"
    } else {
        "cli"
    }
}

fn source_label(source: &str) -> &'static str {
    match source {
        "launch_agent" => "LaunchAgent",
        "desktop" => "desktop app",
        _ => "CLI",
    }
}

/// Parses `ps -axo pid=,ppid=,etime=,command=` rows.
pub(crate) fn parse_unix_processes(text: &str) -> Vec<DiscoveredProcess> {
    text.lines().filter_map(parse_unix_line).collect()
}

fn parse_unix_line(line: &str) -> Option<DiscoveredProcess> {
    let (pid, rest) = split_first_token(line)?;
    let (parent_pid, rest) = split_first_token(rest)?;
    let (elapsed, rest) = split_first_token(rest)?;
    let command_line = rest.trim();
    if command_line.is_empty() {
        return None;
    }
    let (executable, arguments) = split_command_line(command_line);
    if executable.is_empty() {
        return None;
    }
    Some(DiscoveredProcess {
        pid: pid.parse().ok()?,
        parent_pid: parent_pid.parse().ok()?,
        elapsed_seconds: parse_elapsed_seconds(elapsed).unwrap_or(0),
        executable: executable.to_string(),
        arguments: arguments.to_string(),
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

fn split_command_line(text: &str) -> (&str, &str) {
    let text = text.trim();
    if text.is_empty() {
        return ("", "");
    }
    if let Some(rest) = text.strip_prefix('"') {
        if let Some(end) = rest.find('"') {
            return (&rest[..end], rest[end + 1..].trim());
        }
    }
    match text.find(char::is_whitespace) {
        Some(index) => (&text[..index], text[index..].trim()),
        None => (text, ""),
    }
}

fn parse_elapsed_seconds(text: &str) -> Option<u64> {
    let text = text.trim();
    if text.is_empty() {
        return None;
    }
    let (days, rest) = match text.split_once('-') {
        Some((days, rest)) => (days.trim().parse::<u64>().ok()?, rest),
        None => (0, text),
    };
    let parts: Vec<u64> = rest
        .split(':')
        .map(|part| part.trim().parse::<u64>().ok())
        .collect::<Option<Vec<_>>>()?;
    let (hours, minutes, seconds) = match parts.as_slice() {
        [minutes, seconds] => (0, *minutes, *seconds),
        [hours, minutes, seconds] => (*hours, *minutes, *seconds),
        _ => return None,
    };
    Some(
        days.saturating_mul(86_400)
            .saturating_add(hours.saturating_mul(3_600))
            .saturating_add(minutes.saturating_mul(60))
            .saturating_add(seconds),
    )
}

/// Parses the JSON emitted by the Windows CIM collector.
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
pub(crate) fn parse_windows_process_json(text: &str) -> Vec<DiscoveredProcess> {
    let Ok(value) = serde_json::from_str::<Value>(text.trim()) else {
        return Vec::new();
    };
    let items: Vec<&Value> = match &value {
        Value::Array(items) => items.iter().collect(),
        Value::Object(_) => vec![&value],
        _ => Vec::new(),
    };
    items.into_iter().filter_map(windows_process).collect()
}

#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
fn windows_process(value: &Value) -> Option<DiscoveredProcess> {
    let pid = u32::try_from(value.get("pid")?.as_u64()?).ok()?;
    let parent_pid = value
        .get("ppid")
        .and_then(Value::as_u64)
        .and_then(|value| u32::try_from(value).ok())
        .unwrap_or(0);
    let elapsed_seconds = value
        .get("elapsed")
        .and_then(Value::as_i64)
        .unwrap_or(0)
        .max(0) as u64;
    let raw_executable = value
        .get("executable")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    let command_line = value
        .get("command_line")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    let (parsed_executable, arguments) = split_command_line(command_line);
    let executable = if raw_executable.is_empty() {
        parsed_executable
    } else {
        raw_executable
    };
    if executable.is_empty() {
        return None;
    }
    Some(DiscoveredProcess {
        pid,
        parent_pid,
        elapsed_seconds,
        executable: executable.to_string(),
        arguments: arguments.to_string(),
    })
}

#[cfg(unix)]
fn discover() -> Vec<DiscoveredProcess> {
    let output = match std::process::Command::new("ps")
        .args(["-axo", "pid=,ppid=,etime=,command="])
        .output()
    {
        Ok(output) if output.status.success() => output,
        _ => return Vec::new(),
    };
    parse_unix_processes(&String::from_utf8_lossy(&output.stdout))
}

#[cfg(target_os = "windows")]
fn discover() -> Vec<DiscoveredProcess> {
    let script = r#"
$ErrorActionPreference = 'SilentlyContinue'
Get-CimInstance Win32_Process |
  Where-Object { $_.Name -like 'securitai*' } |
  ForEach-Object {
    [pscustomobject]@{
      pid = [int]$_.ProcessId
      ppid = [int]$_.ParentProcessId
      elapsed = [int]((Get-Date) - $_.CreationDate).TotalSeconds
      executable = [string]$_.ExecutablePath
      command_line = [string]$_.CommandLine
    }
  } | ConvertTo-Json -Compress
"#;
    let output = match std::process::Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", script])
        .output()
    {
        Ok(output) if output.status.success() => output,
        _ => return Vec::new(),
    };
    parse_windows_process_json(&String::from_utf8_lossy(&output.stdout))
}

#[cfg(not(any(unix, target_os = "windows")))]
fn discover() -> Vec<DiscoveredProcess> {
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_unix() -> &'static str {
        "  816     1 05:48:04 /Applications/Securitai.app/Contents/MacOS/securitai --db /Users/me/Library/Application Support/Securitai Security/securitai.db agent run\n  819     1    04:09 /usr/local/bin/securitai proxy run --listen 127.0.0.1:8516 --mode forward\n  900     1 00:05 /usr/bin/python3 script.py\n  901     1 00:01 /Applications/Securitai.app/Contents/MacOS/securitai-desktop\n"
    }

    #[test]
    fn parses_ps_rows_and_elapsed_times() {
        assert_eq!(parse_elapsed_seconds("04:09"), Some(249));
        assert_eq!(parse_elapsed_seconds("05:48:04"), Some(20_884));
        assert_eq!(parse_elapsed_seconds("2-03:04:05"), Some(183_845));
        assert_eq!(parse_elapsed_seconds("bad"), None);
        let rows = parse_unix_processes(sample_unix());
        assert_eq!(rows.len(), 4);
        assert_eq!(rows[0].pid, 816);
        assert_eq!(rows[0].elapsed_seconds, 20_884);
        assert_eq!(
            rows[0].arguments,
            "--db /Users/me/Library/Application Support/Securitai Security/securitai.db agent run"
        );
        assert_eq!(
            rows[3].executable,
            "/Applications/Securitai.app/Contents/MacOS/securitai-desktop"
        );
    }

    #[test]
    fn selects_only_external_securitai_processes_with_labels() {
        let discovered = parse_unix_processes(sample_unix());
        let managed = HashSet::from([819]);
        let summaries = select_external(discovered, &managed, 27340, 1_000_000_000);
        assert_eq!(
            summaries.len(),
            2,
            "python, managed proxy, and current pid are excluded"
        );
        assert_eq!(summaries[0]["pid"], 816);
        assert_eq!(summaries[0]["action"], "agent run");
        assert_eq!(summaries[0]["source"], "launch_agent");
        assert_eq!(summaries[0]["managed"], false);
        assert_eq!(summaries[0]["status"], "running · LaunchAgent");
        assert_eq!(summaries[0]["started_at"], 1_000_000_000 - 20_884_000);
        assert_eq!(
            summaries[0]["executable"],
            "/Applications/Securitai.app/Contents/MacOS/securitai"
        );
        assert_eq!(summaries[1]["pid"], 901);
        assert_eq!(summaries[1]["action"], "desktop");
        assert_eq!(summaries[1]["source"], "desktop");
        assert_eq!(summaries[1]["status"], "running · desktop app");
    }

    #[test]
    fn cli_agent_run_and_proxy_run_get_distinct_actions() {
        let rows = parse_unix_processes(sample_unix());
        let summary = rows[1].summary(10_000);
        assert_eq!(summary["action"], "proxy run");
        assert_eq!(summary["source"], "cli");
        assert_eq!(summary["status"], "running · CLI");
        let cli_agent = DiscoveredProcess {
            pid: 500,
            parent_pid: 123,
            elapsed_seconds: 1,
            executable: "/usr/local/bin/securitai".to_string(),
            arguments: "--db /tmp/a.db agent run".to_string(),
        };
        assert_eq!(cli_agent.summary(10_000)["source"], "cli");
    }

    #[test]
    fn parses_windows_json_array_and_single_object() {
        let text = r#"[{"pid":816,"ppid":1,"elapsed":3600,"executable":"C:\\Program Files\\Securitai\\securitai.exe","command_line":"\"C:\\Program Files\\Securitai\\securitai.exe\" --db C:\\data\\securitai.db agent run"},{"pid":12,"ppid":4,"elapsed":10,"executable":"C:\\Windows\\System32\\notepad.exe","command_line":"notepad.exe"}]"#;
        let processes = parse_windows_process_json(text);
        assert_eq!(processes.len(), 2);
        assert_eq!(processes[0].pid, 816);
        assert_eq!(
            processes[0].arguments,
            "--db C:\\data\\securitai.db agent run"
        );
        let summaries = select_external(processes, &HashSet::new(), 99, 10_000_000);
        assert_eq!(summaries.len(), 1);
        assert_eq!(summaries[0]["action"], "agent run");
        assert_eq!(summaries[0]["source"], "launch_agent");

        let single = r#"{"pid":77,"ppid":0,"elapsed":5,"executable":"","command_line":"\"C:\\Apps\\securitai.exe\" status"}"#;
        let processes = parse_windows_process_json(single);
        assert_eq!(processes.len(), 1);
        assert_eq!(processes[0].executable, "C:\\Apps\\securitai.exe");
        assert_eq!(processes[0].arguments, "status");
    }
}

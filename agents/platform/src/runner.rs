//! The shared observe-only agent loop.

use crate::process::{PlatformAgent, ProcessDiff, ProcessInfo};
use securitai_adapter_file::{FileEventSource, WatchFilter};
use securitai_core::{EventSource, EventType, SecurityEvent, Subject};
use securitai_enforcement::ContainmentPolicy;
use securitai_runtime::{EvaluatedEvent, PolicyDecision, SecurityEngine};
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

#[derive(Debug, Clone)]
pub struct AgentOptions {
    /// Directories to watch. Empty means the platform default roots.
    pub watch_paths: Vec<PathBuf>,
    pub process_poll: Duration,
    pub duration: Option<Duration>,
    /// 0 means unlimited.
    pub max_events: usize,
    pub observe_processes: bool,
    /// Opt-in automatic quarantine for flagged files. `None` leaves decisions
    /// recorded only.
    pub containment: Option<ContainmentPolicy>,
}

impl Default for AgentOptions {
    fn default() -> Self {
        Self {
            watch_paths: Vec::new(),
            process_poll: Duration::from_secs(2),
            duration: None,
            max_events: 0,
            observe_processes: true,
            containment: None,
        }
    }
}

#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct AgentSummary {
    pub file_events: u64,
    pub process_events: u64,
    pub blocked: u64,
    pub held: u64,
    pub allowed: u64,
    pub duplicates: u64,
    pub rejected: u64,
    /// Files copied into the quarantine store by the policy.
    pub contained: u64,
    /// Files the policy would have contained.
    pub contained_dry_run: u64,
    /// Executables contained by the repeat watch.
    pub repeat_contained: u64,
    /// Containment actions released because their TTL passed.
    pub expired: u64,
    pub containment_errors: u64,
    pub watcher_error: Option<String>,
    pub process_error: Option<String>,
    pub stopped_by: String,
}

/// Runs the agent until the duration/max-event limit is reached.
///
/// Every observation goes through the real pipeline (validation, de-duplication,
/// priority queue, rules, risk, policy, SQLite). No OS action is taken for any
/// decision.
pub async fn run_agent<A, F>(
    engine: Arc<SecurityEngine>,
    agent: A,
    options: AgentOptions,
    mut on_result: F,
) -> AgentSummary
where
    A: PlatformAgent,
    F: FnMut(&EvaluatedEvent),
{
    let mut summary = AgentSummary::default();
    let started = Instant::now();
    let containment = options.containment.clone();
    let hook_engine = Arc::clone(&engine);
    let mut execution_seen: HashMap<String, Vec<i64>> = HashMap::new();
    let mut repeat_contained: HashSet<String> = HashSet::new();

    let watch_paths = if options.watch_paths.is_empty() {
        agent.watch_roots()
    } else {
        options.watch_paths.clone()
    };
    let filter = WatchFilter::default_for(&engine.config().data_dir);
    let mut source = match FileEventSource::start(&watch_paths, filter) {
        Ok(source) => Some(source),
        Err(error) => {
            summary.watcher_error = Some(error.to_string());
            None
        }
    };

    let mut diff = ProcessDiff::new();
    let mut next_poll = Instant::now();
    let mut next_expiry = Instant::now();
    let mut processed_total = 0u64;

    loop {
        // TTL release must not depend on a separate cron job. The agent owns
        // the journal while it runs, so it expires due actions itself.
        if Instant::now() >= next_expiry {
            next_expiry = Instant::now() + Duration::from_secs(30);
            match hook_engine.expire_due_containments(100) {
                Ok(expiry) => summary.expired += expiry.released.len() as u64,
                Err(_) => summary.containment_errors += 1,
            }
            // Virtual patches share the same clock: a TTL must not depend on
            // a human running `patch expire`.
            let _ = hook_engine.expire_virtual_patches();
        }

        if let Some(duration) = options.duration {
            if started.elapsed() >= duration {
                summary.stopped_by = "duration".to_string();
                break;
            }
        }
        if options.max_events > 0 && processed_total >= options.max_events as u64 {
            summary.stopped_by = "max_events".to_string();
            break;
        }
        if source.is_none() && !options.observe_processes {
            summary.stopped_by = "nothing_to_observe".to_string();
            break;
        }

        let mut batch: Vec<SecurityEvent> = Vec::new();
        if let Some(source) = source.as_mut() {
            while let Some(event) = source.try_recv() {
                batch.push(event);
            }
        }

        if batch.is_empty() {
            let poll_wait = next_poll.saturating_duration_since(Instant::now());
            match source.as_mut() {
                Some(source) => {
                    tokio::select! {
                        maybe = source.recv() => {
                            if let Some(event) = maybe {
                                batch.push(event);
                            }
                        }
                        _ = tokio::time::sleep(poll_wait) => {}
                    }
                }
                None => tokio::time::sleep(poll_wait).await,
            }
        }

        if options.observe_processes && Instant::now() >= next_poll {
            next_poll = Instant::now() + options.process_poll;
            match agent.collect_processes() {
                Ok(current) => {
                    // Ignore only the snapshot helper itself (`ps`/`tasklist`).
                    // The agent's own process is tracked too, whether it was
                    // started by `securitai agent run` or the LaunchAgent.
                    let current: Vec<ProcessInfo> = current
                        .into_iter()
                        .filter(|process| !is_snapshot_tool(&process.command))
                        .collect();
                    let initial_scan = !diff.is_seeded();
                    let now = securitai_core::time::now_millis();
                    for (process, parent_started_at) in diff.diff_with_lineage(&current, now) {
                        batch.push(process_event(&process, parent_started_at, initial_scan));
                    }
                }
                Err(error) => summary.process_error = Some(error.to_string()),
            }
        }

        for event in batch {
            match event.event_type {
                EventType::ProcessCreated | EventType::ProcessExecution => {
                    summary.process_events += 1
                }
                _ => summary.file_events += 1,
            }

            // Repeat watch: an executable that runs again and again inside the
            // window is copied out, even when each event was allowed. It is a
            // friction measure, not a block.
            if let Some(policy) = containment.as_ref() {
                if policy.enabled && policy.repeat_executions > 0 {
                    if let Some(path) = event.feature_str("path") {
                        let now = securitai_core::time::now_millis();
                        let window = (policy.repeat_window_secs.max(1) as i64) * 1000;
                        let seen = execution_seen.entry(path.to_string()).or_default();
                        seen.retain(|at| now - *at <= window);
                        seen.push(now);
                        let count = seen.len();
                        if count >= policy.repeat_executions as usize
                            && !repeat_contained.contains(path)
                        {
                            match hook_engine.force_contain(
                                std::path::Path::new(path),
                                policy,
                                &format!(
                                    "repeated execution: {count} times in {}s",
                                    policy.repeat_window_secs
                                ),
                                "repeat",
                            ) {
                                Ok(Some(record)) => {
                                    repeat_contained.insert(path.to_string());
                                    if record.dry_run {
                                        summary.contained_dry_run += 1;
                                    } else {
                                        summary.repeat_contained += 1;
                                    }
                                }
                                Ok(None) => {}
                                Err(_) => summary.containment_errors += 1,
                            }
                        }
                    }
                }
            }

            let outcome = engine.ingest(event).await;
            if !outcome.accepted() {
                if matches!(outcome, securitai_event::IngestOutcome::Duplicate { .. }) {
                    summary.duplicates += 1;
                } else {
                    summary.rejected += 1;
                }
                continue;
            }

            let mut blocked = 0u64;
            let mut held = 0u64;
            let mut allowed = 0u64;
            let mut contained = 0u64;
            let mut contained_dry_run = 0u64;
            let mut containment_errors = 0u64;
            let processed = engine
                .process_pending_with(1, |result| {
                    match result.decision() {
                        PolicyDecision::Block => blocked += 1,
                        PolicyDecision::Hold => held += 1,
                        PolicyDecision::Allow | PolicyDecision::AllowAndLog => allowed += 1,
                    }
                    if let Some(policy) = containment.as_ref() {
                        match hook_engine.auto_contain(result, policy) {
                            Ok(Some(record)) if record.dry_run => contained_dry_run += 1,
                            Ok(Some(_)) => contained += 1,
                            Ok(None) => {}
                            Err(_) => containment_errors += 1,
                        }
                    }
                    on_result(result);
                })
                .await;
            summary.blocked += blocked;
            summary.held += held;
            summary.allowed += allowed;
            summary.contained += contained;
            summary.contained_dry_run += contained_dry_run;
            summary.containment_errors += containment_errors;
            processed_total += processed.processed;
        }
    }

    if summary.stopped_by.is_empty() {
        summary.stopped_by = "stopped".to_string();
    }
    summary
}

/// True when the command is the process-table snapshot tool (`ps` or
/// `tasklist`). These tools are spawned by the agent itself, so they must not
/// become events.
fn is_snapshot_tool(command: &str) -> bool {
    let name = command.rsplit(['/', '\\']).next().unwrap_or(command);
    name.eq_ignore_ascii_case("ps")
        || name.eq_ignore_ascii_case("tasklist")
        || name.eq_ignore_ascii_case("tasklist.exe")
}

fn process_event(
    process: &ProcessInfo,
    parent_started_at: Option<i64>,
    initial_scan: bool,
) -> SecurityEvent {
    let mut event = SecurityEvent::new(EventSource::Endpoint, EventType::ProcessCreated)
        .with_subject(Subject {
            process_id: Some(process.pid),
            parent_process_id: Some(process.parent_pid),
            user: None,
            executable: Some(process.command.clone()),
        })
        .with_feature(
            "mode",
            if initial_scan {
                "startup_scan"
            } else {
                "process_poll"
            },
        );
    if process.command.starts_with('/') {
        event = event.with_feature("path", process.command.clone());
    }
    // PID reuse makes the parent PID alone ambiguous; the lineage signature
    // adds the parent's observed start time.
    event = event.with_feature(
        "lineage",
        crate::lineage::signature(&process.command, parent_started_at, &[]),
    );
    event
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{PlatformCapabilities, PlatformError};
    use std::sync::Mutex;

    struct FakeAgent {
        processes: Vec<ProcessInfo>,
    }

    impl PlatformAgent for FakeAgent {
        fn name(&self) -> &'static str {
            "fake"
        }

        fn capabilities(&self) -> PlatformCapabilities {
            PlatformCapabilities::observe_only("fake")
        }

        fn watch_roots(&self) -> Vec<PathBuf> {
            Vec::new()
        }

        fn collect_processes(&self) -> Result<Vec<ProcessInfo>, PlatformError> {
            Ok(self.processes.clone())
        }
    }

    #[test]
    fn snapshot_tools_are_filtered_on_unix_and_windows_paths() {
        assert!(is_snapshot_tool("ps"));
        assert!(is_snapshot_tool("/bin/ps"));
        assert!(is_snapshot_tool("C:\\Windows\\System32\\tasklist.exe"));
        assert!(is_snapshot_tool("TASKLIST.EXE"));
        assert!(!is_snapshot_tool("tasklist-helper.exe"));
        assert!(!is_snapshot_tool("/usr/bin/true"));
    }

    #[tokio::test]
    async fn startup_scan_reports_processes_already_running() {
        let base = std::env::temp_dir().join(format!(
            "securitai-agent-startup-scan-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        // Point the watcher at a missing path so startup is immediate; this
        // test only exercises the process-table scan.
        let watch = base.join("missing-watch-path");
        std::fs::create_dir_all(&base).unwrap();
        let config = securitai_core::EngineConfig::with_data_dir(&base);
        let engine = Arc::new(SecurityEngine::bootstrap(config).unwrap());
        let agent = FakeAgent {
            processes: vec![
                ProcessInfo {
                    pid: 4242,
                    parent_pid: 1,
                    command: "/tmp/pre-existing-payload".to_string(),
                },
                ProcessInfo {
                    pid: 4243,
                    parent_pid: 1,
                    command: "/usr/bin/true".to_string(),
                },
                ProcessInfo {
                    pid: std::process::id(),
                    parent_pid: 1,
                    command: "/Applications/Securitai.app/Contents/MacOS/securitai".to_string(),
                },
            ],
        };
        let options = AgentOptions {
            watch_paths: vec![watch],
            process_poll: Duration::from_millis(10),
            duration: Some(Duration::from_millis(60)),
            max_events: 0,
            observe_processes: true,
            containment: None,
        };
        let seen: Arc<Mutex<Vec<(u32, String, String)>>> = Arc::new(Mutex::new(Vec::new()));
        let captured = Arc::clone(&seen);
        let summary = run_agent(engine, agent, options, move |result| {
            if result.event.event_type == EventType::ProcessCreated {
                if let Some(pid) = result.event.subject.process_id {
                    captured.lock().unwrap().push((
                        pid,
                        result.event.feature_str("mode").unwrap_or("").to_string(),
                        result.decision().as_str().to_string(),
                    ));
                }
            }
        })
        .await;
        let _ = std::fs::remove_dir_all(&base);
        let seen = seen.lock().unwrap();
        assert_eq!(summary.process_events, 3, "summary: {summary:?}");
        assert_eq!(summary.stopped_by, "duration");
        assert!(
            seen.iter().any(|(pid, mode, decision)| *pid == 4242
                && mode == "startup_scan"
                && decision == "hold"),
            "pre-existing risky process was not evaluated: {seen:?}"
        );
        assert!(
            seen.iter()
                .any(|(pid, mode, _)| *pid == 4243 && mode == "startup_scan"),
            "pre-existing benign process was not scanned: {seen:?}"
        );
        let self_pid = std::process::id();
        assert!(
            seen.iter()
                .any(|(pid, mode, _)| *pid == self_pid && mode == "startup_scan"),
            "the agent process itself was not scanned: {seen:?}"
        );
    }
}

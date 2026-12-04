//! clap definition shared by the CLI and the dashboard control plane.
//!
//! The dashboard renders its control forms from this definition and executes
//! the same binary, so a new subcommand, argument or possible value appears in
//! the GUI without a second implementation.

use clap::{Parser, Subcommand, ValueEnum};
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum TailFormat {
    /// Pick card or compact from the terminal and its width.
    Auto,
    /// One decision per line.
    Compact,
    /// Four-line compact card for narrow terminals.
    Narrow,
    /// Decision-first two-to-four-line card.
    Card,
    /// Card plus analysis, full id and cursor.
    Full,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ColorMode {
    /// Colour only on a terminal and when NO_COLOR is absent.
    Auto,
    Always,
    Never,
}

#[derive(Debug, Parser)]
#[command(
    name = "securitai",
    version,
    about = "securitai — local security engine with optional on-device AI",
    long_about = "securitai runs a local detection engine over endpoint, web, network and \
behaviour events. The on-device AI bundles load by default on every tier; pass --no-ai to \
run rule-only, or --ai-only to require the AI analyzers for HTTP. Premium adds advanced \
policy controls. Phase 1 is observe-only: decisions are recorded and shown, never enforced \
against the operating system."
)]
pub struct Cli {
    /// Override the database path (default: macOS Application Support).
    #[arg(long, global = true, env = "SECURITAI_DB", value_name = "PATH")]
    pub db: Option<PathBuf>,

    /// Machine-readable JSON output.
    #[arg(long, global = true)]
    pub json: bool,

    /// Exported model bundle directory (default: $SECURITAI_MODELS_DIR).
    #[arg(long, global = true, env = "SECURITAI_MODELS_DIR", value_name = "DIR")]
    pub models: Option<PathBuf>,

    /// Run without local AI, even on Premium. Without this flag Premium uses
    /// the configured model bundles (or the conventional bundle locations).
    #[arg(long, global = true, conflicts_with = "ai_only")]
    pub no_ai: bool,

    /// Make HTTP decisions with the AI analyzers only. Rules are not used for
    /// HTTP transactions, and the engine refuses to start if no AI model is
    /// available. This is for validating the AI decision path, not a fallback.
    #[arg(long, global = true, conflicts_with = "no_ai")]
    pub ai_only: bool,

    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Overall security state of this installation.
    Status,
    /// Hash a file and run it through the detection pipeline.
    Scan { path: PathBuf },
    /// Stored events.
    Events {
        #[command(subcommand)]
        command: EventsCommand,
    },
    /// Detection rules.
    Rules {
        #[command(subcommand)]
        command: RulesCommand,
    },
    /// Active policy.
    Policy {
        #[command(subcommand)]
        command: PolicyCommand,
    },
    /// Integrity, audit chain, queue and platform report.
    Diagnostics,
    /// Long-running observe-only agent (file + process monitoring).
    Agent {
        #[command(subcommand)]
        command: AgentCommand,
    },
    /// Grouped incidents (Phase 5).
    Incidents {
        #[arg(long, default_value_t = 20)]
        limit: usize,
    },
    /// Quarantined files (Phase 2).
    Quarantine {
        #[command(subcommand)]
        command: QuarantineCommand,
    },
    /// Local AI model state (Phase 6).
    Model {
        #[command(subcommand)]
        command: ModelCommand,
    },
    /// Licence state (Phase 7).
    License {
        #[command(subcommand)]
        command: LicenseCommand,
    },
    /// Inspected HTTP transactions recorded by the gateway.
    Transactions {
        #[command(subcommand)]
        command: TransactionsCommand,
    },
    /// The A–F ONNX bundle used by the gateway (NEXUS).
    Nexus {
        #[command(subcommand)]
        command: NexusCommand,
    },
    /// HTTP gateway with inline WAF, forward or reverse (Phase 3).
    Proxy {
        #[command(subcommand)]
        command: ProxyCommand,
    },
    /// Inline TCP gateway: inspect plaintext payloads and close blocked flows.
    Tcp {
        #[command(subcommand)]
        command: TcpCommand,
    },
    /// Network observation: local DNS proxy and TCP table sampling (Phase 4).
    Net {
        #[command(subcommand)]
        command: NetCommand,
    },
    /// Signed update verification, apply and rollback (Phase 8).
    Update {
        #[command(subcommand)]
        command: UpdateCommand,
    },
    /// Local web dashboard and CLI control plane (Phase 8).
    Dashboard {
        #[command(subcommand)]
        command: DashboardCommand,
    },
}

#[derive(Debug, Subcommand)]
pub enum EventsCommand {
    /// Most recent events first.
    List {
        #[arg(long, default_value_t = 20)]
        limit: usize,
    },
    /// Ingest event JSON (one object, an array, or {"events": [...]}).
    Ingest { file: PathBuf },
    /// Export the database as JSON.
    Export {
        #[arg(long, value_name = "PATH")]
        output: PathBuf,
    },
    /// Apply the retention window.
    Prune {
        #[arg(long, default_value_t = 30)]
        days: u32,
    },
}

#[derive(Debug, Subcommand)]
pub enum RulesCommand {
    /// List installed rules.
    List,
    /// Evaluate one event JSON file against the rule set.
    Test { event: PathBuf },
    /// Report contradictory rules at equal priority.
    Conflicts,
    /// Install or replace rules from a JSON document.
    Install { file: PathBuf },
    /// Enable a rule.
    Enable { id: String },
    /// Disable a rule.
    Disable { id: String },
}

#[derive(Debug, Subcommand)]
pub enum PolicyCommand {
    /// Show the active policy.
    Show,
}

#[derive(Debug, Subcommand)]
pub enum QuarantineCommand {
    /// List quarantined files.
    List {
        #[arg(long, default_value_t = 20)]
        limit: usize,
    },
    /// Copy a file into the quarantine store (never deletes unless asked).
    Add {
        path: PathBuf,
        /// Delete the original after the copy has been hash-verified.
        #[arg(long)]
        remove_original: bool,
        #[arg(long)]
        reason: Option<String>,
    },
    /// Restore a quarantined file (verifies its hash first).
    Restore {
        id: String,
        /// Restore somewhere else instead of the original path.
        #[arg(long)]
        target: Option<PathBuf>,
    },
    /// Discard the stored copy of a quarantined file.
    Delete { id: String },
}

#[derive(Debug, Subcommand)]
pub enum AgentCommand {
    /// Watch files and the process table, evaluating every observation.
    Run {
        /// Directory to watch (repeatable). Defaults to Desktop/Documents/Downloads.
        #[arg(long = "watch", value_name = "PATH")]
        watch: Vec<PathBuf>,
        #[arg(long, default_value_t = 2000)]
        process_poll_ms: u64,
        /// Stop after N seconds (0 = run until interrupted).
        #[arg(long, default_value_t = 0)]
        duration: u64,
        /// Stop after N processed events (0 = unlimited).
        #[arg(long, default_value_t = 0)]
        max_events: usize,
        /// Do not poll the process table.
        #[arg(long, default_value_t = false)]
        no_processes: bool,
    },
    /// Install, remove or inspect the macOS LaunchAgent (user scope).
    Service {
        #[command(subcommand)]
        command: AgentServiceCommand,
    },
}

#[derive(Debug, Subcommand)]
pub enum AgentServiceCommand {
    /// Write ~/Library/LaunchAgents/com.securitai.agent.plist (does not load it).
    Install {
        /// Directory to watch (repeatable). Empty uses the default user folders.
        #[arg(long = "watch", value_name = "PATH")]
        watch: Vec<PathBuf>,
    },
    /// Remove the LaunchAgent plist.
    Uninstall,
    /// Show whether the LaunchAgent is installed.
    Status,
}

#[derive(Debug, Subcommand)]
pub enum ModelCommand {
    /// Show the local model bundle and the AI gate state.
    Status,
    /// Score one HTTP event JSON file with the bundled model.
    Score { event: PathBuf },
    /// Replay the recorded sklearn reference rows against the Rust model.
    Verify,
}

#[derive(Debug, Subcommand)]
pub enum LicenseCommand {
    /// Show licence/tier state.
    Status,
    /// Verify a signed licence file and store it.
    Activate { file: PathBuf },
    /// Remove the stored licence (back to the Free tier).
    Deactivate,
    /// Issue a licence with the development key (testing only).
    Issue {
        #[arg(long)]
        user: String,
        /// Validity in days; 0 means no expiry.
        #[arg(long, default_value_t = 30)]
        days: i64,
        /// Bind the licence to this device id.
        #[arg(long)]
        device: Option<String>,
        #[arg(long, value_name = "PATH")]
        out: PathBuf,
        /// Required acknowledgement that the development key is being used.
        #[arg(long = "dev-key", default_value_t = false)]
        dev_key: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum ProxyCommand {
    /// Run the gateway: forward proxy (client-configured) or reverse proxy.
    Run {
        #[arg(long, default_value = "127.0.0.1:8787")]
        listen: std::net::SocketAddr,
        /// forward: destinations come from the request; reverse: one upstream.
        #[arg(long, default_value = "forward")]
        mode: String,
        /// Upstream for reverse mode.
        #[arg(long)]
        upstream: Option<std::net::SocketAddr>,
        /// Record decisions without blocking (blocks become holds).
        #[arg(long, default_value_t = false)]
        observe: bool,
        /// Beta: escalate repeated holds from the same client address to blocks.
        #[arg(long, default_value_t = false)]
        adaptive_hold: bool,
        /// Hosts whose HTTPS is decrypted for inspection (repeatable).
        #[arg(long = "mitm-host")]
        mitm_hosts: Vec<String>,
        /// Directory holding the inspection CA (defaults to the data dir).
        #[arg(long)]
        ca_dir: Option<PathBuf>,
        /// Development only: grant a tier without a licence. The bundled A–F
        /// models need the premium AI gate, so evaluations pass "premium".
        #[arg(long, value_name = "free|premium")]
        dev_tier: Option<String>,
        /// Stop after N seconds (0 = run until interrupted).
        #[arg(long, default_value_t = 0)]
        duration: u64,
    },
    /// Show the inspection CA certificate path (never installed automatically).
    Ca {
        #[arg(long)]
        ca_dir: Option<PathBuf>,
    },
}

#[derive(Debug, Subcommand)]
pub enum TcpCommand {
    /// Forward one upstream TCP service and inspect both directions.
    Run {
        #[arg(long, default_value = "127.0.0.1:9000")]
        listen: std::net::SocketAddr,
        /// Plain TCP upstream, for example `127.0.0.1:6379`.
        #[arg(long)]
        upstream: std::net::SocketAddr,
        /// Record blocking decisions but forward the flow.
        #[arg(long, default_value_t = false)]
        observe: bool,
        /// Parse SMB1/SMB2 framing and inspect SMB metadata (opt-in).
        #[arg(long, default_value_t = false)]
        smb: bool,
        /// Stop after N seconds (0 = run until interrupted).
        #[arg(long, default_value_t = 0)]
        duration: u64,
    },
}

#[derive(Debug, Subcommand)]
pub enum TransactionsCommand {
    /// Recent transactions with both directions' decisions.
    List {
        #[arg(long, default_value_t = 20)]
        limit: usize,
        #[arg(long)]
        host: Option<String>,
        #[arg(long)]
        status: Option<String>,
        #[arg(long)]
        decision: Option<String>,
    },
    /// One transaction: messages, bodies and every model's contribution.
    Show { id: String },
}

#[derive(Debug, Subcommand)]
pub enum NexusCommand {
    /// Which models load, their applicability and their limits.
    Status {
        #[arg(long)]
        bundle: Option<PathBuf>,
    },
    /// Verify hashes and run every executable model once, reporting latency.
    Verify {
        #[arg(long)]
        bundle: Option<PathBuf>,
    },
}

#[derive(Debug, Subcommand)]
pub enum NetCommand {
    /// Run the local DNS forwarder with policy checks.
    Dns {
        #[arg(long, default_value = "127.0.0.1:5353")]
        listen: std::net::SocketAddr,
        #[arg(long, default_value = "1.1.1.1:53")]
        upstream: std::net::SocketAddr,
        #[arg(long, default_value_t = 0)]
        duration: u64,
    },
    /// Sample established TCP connections.
    Connections {
        #[arg(long, default_value_t = 40)]
        limit: usize,
        /// Evaluate each connection through the engine.
        #[arg(long, default_value_t = false)]
        scan: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum UpdateCommand {
    /// Verify a signed update manifest.
    Check { manifest: PathBuf },
    /// Verify a staged artefact and swap it in.
    Apply {
        manifest: PathBuf,
        #[arg(long, value_name = "PATH")]
        artifact: PathBuf,
        #[arg(long, default_value = "aarch64-apple-darwin")]
        target: String,
        #[arg(long, value_name = "PATH")]
        current: PathBuf,
    },
    /// Restore the previous binary.
    Rollback {
        #[arg(long, value_name = "PATH")]
        current: PathBuf,
    },
    /// Produce a manifest with the development key (testing only).
    SignDev {
        artifact: PathBuf,
        #[arg(long)]
        version: String,
        #[arg(long, default_value = "aarch64-apple-darwin")]
        target: String,
        #[arg(long, value_name = "PATH")]
        out: PathBuf,
        #[arg(long = "dev-key", default_value_t = false)]
        dev_key: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum DashboardCommand {
    /// Serve the dashboard and CLI control plane on loopback.
    Run {
        #[arg(long, default_value = "127.0.0.1:8788")]
        listen: std::net::SocketAddr,
        #[arg(long, default_value_t = 0)]
        duration: u64,
    },
    /// Explain one stored decision, its reasons and its audit entries.
    Explain { detection_id: String },
    /// Check DB, audit, checkpoint and observation health.
    Doctor {
        /// Inspect this tail checkpoint without taking its writer lock.
        #[arg(long, value_name = "PATH")]
        checkpoint: Option<PathBuf>,
    },
    /// One-shot read-only traffic summary for terminals without a browser.
    Snapshot {
        /// Number of recent transactions to show.
        #[arg(long, default_value_t = 20)]
        limit: usize,
    },
    /// Follow new event decisions until Ctrl-C (polling, not streaming).
    Tail {
        /// Number of recent decisions to read on each poll.
        #[arg(long, default_value_t = 50)]
        limit: usize,
        /// Poll interval in milliseconds (minimum 200).
        #[arg(long, default_value_t = 1000)]
        interval_ms: u64,
        /// Stop after this many seconds; 0 runs until Ctrl-C.
        #[arg(long, default_value_t = 0)]
        duration: u64,
        /// Only show these protocols (HTTP,TCP,DNS,SMB,OTHER).
        #[arg(long = "protocol", value_delimiter = ',', value_name = "PROTOCOL")]
        protocols: Vec<String>,
        /// Only show these decisions (allow,allow_and_log,hold,block); allow includes allow_and_log.
        #[arg(long = "decision", value_delimiter = ',', value_name = "DECISION")]
        decisions: Vec<String>,
        /// Start strictly after this DECIDED_AT:ROWID cursor.
        #[arg(long, value_name = "DECIDED_AT:ROWID")]
        after: Option<String>,
        /// Read and atomically update this cursor checkpoint file.
        #[arg(long, value_name = "PATH")]
        checkpoint: Option<PathBuf>,
        /// Write one JSON tail-health line to stderr on every poll.
        #[arg(long, alias = "stats")]
        health: bool,
        /// Human-readable Tail layout.
        #[arg(long, value_enum, default_value_t = TailFormat::Auto)]
        format: TailFormat,
        /// ANSI colour policy for human-readable Tail output.
        #[arg(long, value_enum, default_value_t = ColorMode::Auto)]
        color: ColorMode,
        /// Collapse consecutive equivalent decisions within this window; 0 disables grouping.
        #[arg(long, default_value_t = 5000)]
        group_window_ms: u64,
        /// Print a session status band at this interval; 0 disables it.
        #[arg(long, default_value_t = 5000)]
        status_every_ms: u64,
        /// Insert a timeline divider when decisions are farther apart than this; 0 disables it.
        #[arg(long, default_value_t = 60000)]
        timeline_gap_ms: u64,
        /// Suppress ALLOW cards; show BLOCK and HOLD only.
        #[arg(long, conflicts_with = "alerts_only")]
        quiet: bool,
        /// Suppress everything except BLOCK cards.
        #[arg(long, conflicts_with = "quiet")]
        alerts_only: bool,
        /// Do not print the final session summary.
        #[arg(long)]
        no_summary: bool,
    },
}

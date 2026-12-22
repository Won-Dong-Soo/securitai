//! clap definition shared by the CLI and the dashboard control plane.
//!
//! The dashboard renders its control forms from this definition and executes
//! the same binary, so a new subcommand, argument or possible value appears in
//! the GUI without a second implementation.

use clap::{Args, Parser, Subcommand, ValueEnum};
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
    /// Replay a stored decision, or find the rule that would flip it.
    Decision {
        #[command(subcommand)]
        command: DecisionCommand,
    },
    /// Reproducible labelled-corpus evaluation.
    Bench {
        #[command(subcommand)]
        command: BenchCommand,
    },
    /// Opt-in, reversible execution containment.
    ///
    /// This removes execute permission (and adds the macOS quarantine
    /// attribute). It is a time-buying measure, not a kernel block, and a
    /// user can restore the file.
    Contain {
        #[command(subcommand)]
        command: ContainCommand,
    },
    /// Fleet rollups: export counters here, merge them elsewhere.
    Fleet {
        #[command(subcommand)]
        command: FleetCommand,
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
    /// Zero-day invariant posture and read-only self-check.
    Zeroday {
        #[command(subcommand)]
        command: Option<ZeroDayCommand>,
    },
    /// Read-only attack surface inventory of local folders.
    Surface {
        #[command(subcommand)]
        command: Option<SurfaceCommand>,
    },
    /// Time-limited virtual patch rules.
    Patch {
        #[command(subcommand)]
        command: PatchCommand,
    },
    /// Software bill of materials (CycloneDX JSON from the embedded Cargo.lock).
    Sbom {
        /// Write the document here instead of stdout.
        #[arg(long, value_name = "PATH")]
        out: Option<PathBuf>,
    },
    /// Guarded system-level controls that need administrator rights.
    Privileged {
        #[command(subcommand)]
        command: PrivilegedCommand,
    },
    /// Long-running observe-only agent (file + process monitoring).
    Agent {
        #[command(subcommand)]
        command: AgentCommand,
    },
    /// Grouped incidents (Phase 5).
    Incidents {
        /// How many incidents to list when no subcommand is given.
        #[arg(long, default_value_t = 20)]
        limit: usize,
        #[command(subcommand)]
        command: Option<IncidentsCommand>,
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
    /// Temporary client denial after repeated allow_and_log decisions.
    Throttle {
        #[command(subcommand)]
        command: ThrottleCommand,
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
pub enum IncidentsCommand {
    /// List incidents.
    List {
        #[arg(long, default_value_t = 20)]
        limit: usize,
    },
    /// One incident's correlated events, file to process to network.
    Timeline {
        id: String,
        #[arg(long, default_value_t = 200)]
        limit: usize,
    },
}

#[derive(Debug, Subcommand)]
pub enum ZeroDayCommand {
    /// Six exploit-chain invariants checked against the current engine state.
    Posture,
    /// Replay fixed invariant probes through the current rules and policy (no writes).
    SelfCheck,
}

#[derive(Debug, Subcommand)]
pub enum SurfaceCommand {
    /// Classify high-risk files in the given folders (default: user folders).
    Scan {
        /// Folder to scan (repeatable).
        #[arg(long = "path", value_name = "DIR")]
        paths: Vec<PathBuf>,
        /// Maximum findings before the scan stops.
        #[arg(long, default_value_t = 500)]
        limit: usize,
    },
}

#[derive(Debug, Subcommand)]
pub enum PatchCommand {
    /// Install a rule from a JSON file as a virtual patch with a TTL.
    Add {
        /// Rule JSON: one rule object, an array, or {"rules": [...]}.
        rule: PathBuf,
        /// Hours until the rule is removed (1..=8760).
        #[arg(long, default_value_t = 24)]
        ttl_hours: u64,
    },
    /// List virtual patches, soonest expiry first.
    List,
    /// Remove a virtual patch now.
    Remove { id: String },
    /// Remove virtual patches whose TTL has passed.
    Expire,
}

#[derive(Debug, Subcommand)]
pub enum PrivilegedCommand {
    /// Report elevation and privileged control availability.
    Status,
    /// Block domains through the system hosts file (needs administrator).
    HostsBlock {
        domains: Vec<String>,
        /// Hosts file to edit (default: /etc/hosts).
        #[arg(long, value_name = "PATH")]
        hosts_file: Option<PathBuf>,
        /// Show the resulting file without writing it.
        #[arg(long)]
        dry_run: bool,
    },
    /// Remove the securitai block from the system hosts file.
    HostsUnblock {
        #[arg(long, value_name = "PATH")]
        hosts_file: Option<PathBuf>,
        /// Show the resulting file without writing it.
        #[arg(long)]
        dry_run: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum DecisionCommand {
    /// Re-evaluate a stored detection and compare both fingerprints.
    Replay { detection_id: String },
    /// The smallest matched-rule removal that lifts the decision.
    Counterfactual { detection_id: String },
}

#[derive(Debug, Subcommand)]
pub enum BenchCommand {
    /// Evaluate a labelled corpus and write a reproducible report.
    Reproduce {
        corpus: PathBuf,
        /// Write the report here instead of stdout.
        #[arg(long, value_name = "PATH")]
        out: Option<PathBuf>,
    },
    /// Fail when the false-positive budget or the minimum recall is missed.
    Gate {
        corpus: PathBuf,
        /// Maximum tolerated false-positive rate (0..=1).
        #[arg(long, default_value_t = 0.01)]
        fp_budget: f64,
        /// Minimum required attack recall (0..=1).
        #[arg(long, default_value_t = 0.95)]
        min_tpr: f64,
    },
}

#[derive(Debug, Subcommand)]
pub enum ContainCommand {
    /// Remove execute permission (and add the macOS quarantine attribute).
    File {
        path: PathBuf,
        /// Report what would change without touching the file.
        #[arg(long)]
        dry_run: bool,
    },
    /// Restore permission bits saved by `contain file`.
    Restore {
        path: PathBuf,
        /// Octal mode to restore when no saved mode exists (default 755).
        #[arg(long)]
        mode: Option<String>,
    },
    /// Containment journal: automatic and manual actions.
    List {
        #[arg(long, default_value_t = 20)]
        limit: usize,
    },
    /// Release a containment action and restore the original file.
    Release {
        id: String,
        /// First operator who approved the release (a local account name).
        #[arg(long)]
        by: String,
        /// Second, different operator who approved the release (a local account name).
        #[arg(long)]
        second: String,
        /// Why the release is safe.
        #[arg(long)]
        reason: String,
    },
    /// Release every action whose TTL has passed.
    Expire {
        #[arg(long, default_value_t = 100)]
        limit: usize,
    },
}

#[derive(Debug, Subcommand)]
pub enum FleetCommand {
    /// Write this host's signed counters to a rollup file.
    Export {
        #[arg(long, value_name = "PATH")]
        out: PathBuf,
        /// HMAC key file; the payload is signed when given.
        #[arg(long, value_name = "PATH")]
        key: Option<PathBuf>,
    },
    /// Merge rollup files, verifying each digest and signature.
    Merge {
        inputs: Vec<PathBuf>,
        #[arg(long, value_name = "PATH")]
        out: PathBuf,
        #[arg(long, value_name = "PATH")]
        key: Option<PathBuf>,
    },
    /// Apply another host's contained-hash list to this database.
    Import {
        input: PathBuf,
        #[arg(long, value_name = "PATH")]
        key: Option<PathBuf>,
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
    /// Compile enabled HTTP rules to an external WAF ruleset.
    Export {
        /// coraza, modsecurity or cloudflare.
        #[arg(long, default_value = "coraza")]
        target: String,
        /// Write the ruleset here instead of stdout.
        #[arg(long, value_name = "PATH")]
        out: Option<PathBuf>,
    },
    /// Compare stored decisions with a candidate policy or rule pack.
    ///
    /// The candidate is evaluated only: it is not installed, and stale rule
    /// integrity digests are ignored for the comparison.
    Diff {
        #[arg(long, value_name = "PATH")]
        policy: Option<PathBuf>,
        #[arg(long, value_name = "PATH")]
        rules: Option<PathBuf>,
        #[arg(long, default_value_t = 200)]
        limit: usize,
    },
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
        /// Copy flagged files into quarantine. Time-buying, not a kernel block.
        #[arg(long = "contain", default_value_t = false)]
        contain: bool,
        /// JSON containment policy (see examples/containment-policy.json).
        #[arg(long = "contain-policy", value_name = "PATH")]
        contain_policy: Option<PathBuf>,
        /// Record what would be contained without moving a file.
        #[arg(long = "contain-dry-run", default_value_t = false)]
        contain_dry_run: bool,
        /// Delete the original after the copy is verified. Default keeps it.
        #[arg(long = "contain-remove-original", default_value_t = false)]
        contain_remove_original: bool,
        /// Only contain files under this prefix (repeatable).
        #[arg(long = "contain-path", value_name = "PATH")]
        contain_paths: Vec<PathBuf>,
        /// Only contain these extensions (repeatable).
        #[arg(long = "contain-extension", value_name = "EXT")]
        contain_extensions: Vec<String>,
        /// Skip files larger than this many MiB.
        #[arg(long = "contain-max-size-mb", default_value_t = 64)]
        contain_max_size_mb: u64,
        /// Also contain `hold` decisions, not only `block`.
        #[arg(long = "contain-on-hold", default_value_t = false)]
        contain_on_hold: bool,
        /// Record an expiry after this many hours (0 = never).
        #[arg(long = "contain-ttl-hours", default_value_t = 0)]
        contain_ttl_hours: u64,
        /// Contain an executable after it runs this many times (0 = off).
        #[arg(long = "contain-repeats", default_value_t = 0)]
        contain_repeats: u32,
        /// Sliding window for the repeat watch, in seconds.
        #[arg(long = "contain-repeat-window", default_value_t = 600)]
        contain_repeat_window: u64,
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
    /// Verify a bundle and activate it in slot a or b.
    Activate {
        bundle: PathBuf,
        /// Slot to write: a or b.
        #[arg(long, default_value = "a")]
        slot: String,
        /// Verify without activating.
        #[arg(long)]
        dry_run: bool,
    },
    /// Switch back to the other slot.
    Rollback,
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

/// Shared reputation-gate options for the HTTP and TCP gateways.
#[derive(Debug, Clone, Args)]
pub struct ThrottleArgs {
    /// Disable the gate entirely (kept for an emergency rollback).
    #[arg(long = "no-throttle", default_value_t = false)]
    pub no_throttle: bool,
    /// allow_and_log decisions allowed per client inside the window.
    #[arg(long = "throttle-allow-and-log", default_value_t = 60)]
    pub allow_and_log: usize,
    /// Sliding window in seconds.
    #[arg(long = "throttle-window", default_value_t = 60)]
    pub window_seconds: u64,
    /// First ban duration in seconds.
    #[arg(long = "throttle-ban", default_value_t = 300)]
    pub ban_seconds: u64,
    /// Longest exponential ban in seconds.
    #[arg(long = "throttle-max-ban", default_value_t = 3600)]
    pub max_ban_seconds: u64,
    /// Which gateway the ban covers: http, tcp or both.
    #[arg(long = "throttle-scope", default_value = "both")]
    pub scope: String,
    /// Count the whole subnet (24 for IPv4, 64 for IPv6) instead of one host.
    #[arg(long = "throttle-subnet-prefix")]
    pub subnet_prefix: Option<u8>,
    /// CIDR never counted or banned (repeatable).
    #[arg(long = "throttle-exempt")]
    pub exempt: Vec<String>,
    /// What a TCP connection contributes: connection or chunk.
    #[arg(long = "throttle-tcp-unit", default_value = "connection")]
    pub tcp_unit: String,
    /// Record would-be bans without refusing traffic.
    #[arg(long = "throttle-dry-run", default_value_t = false)]
    pub dry_run: bool,
    /// Measure the limit as a hard window count or a decayed score.
    #[arg(long = "throttle-mode", default_value = "window")]
    pub throttle_mode: String,
    /// Weight one allow_and_log decision adds in score mode.
    #[arg(long = "throttle-score-per-request", default_value_t = 1.0)]
    pub score_per_request: f32,
    /// Score at which a ban starts in score mode.
    #[arg(long = "throttle-score-threshold", default_value_t = 60.0)]
    pub score_threshold: f32,
    /// Seconds for the score to halve without traffic in score mode.
    #[arg(long = "throttle-score-half-life", default_value_t = 60)]
    pub score_half_life_seconds: u64,
    /// Delay a refused client before the 429/close (0 = immediate).
    #[arg(long = "throttle-tarpit", default_value_t = 0)]
    pub tarpit_ms: u64,
    /// Proxy CIDR whose X-Forwarded-For names the real client (repeatable).
    #[arg(long = "throttle-trusted-proxy")]
    pub trusted_proxies: Vec<String>,
}

#[derive(Debug, Subcommand)]
pub enum ThrottleCommand {
    /// Active client bans in this database.
    List {
        /// Only bans that are still in force.
        #[arg(long, default_value_t = false)]
        active: bool,
        #[arg(long, default_value_t = 50)]
        limit: usize,
    },
    /// Lift a ban now; strikes and the window are kept.
    Unban { client: String },
    /// Forget a client completely (ban, strikes and window).
    Reset { client: String },
    /// Export active bans for another host (optionally HMAC-signed).
    Export {
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        key: Option<PathBuf>,
    },
    /// Merge exported ban files into one fleet file.
    Merge {
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        key: Option<PathBuf>,
        #[arg(required = true)]
        inputs: Vec<PathBuf>,
    },
    /// Apply a fleet ban file to this database.
    Import {
        input: PathBuf,
        #[arg(long)]
        key: Option<PathBuf>,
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
        /// Hold complete downloads whose body hash is on the fleet blocklist.
        #[arg(long = "hold-downloads", default_value_t = false)]
        hold_downloads: bool,
        /// Largest download buffered for the hold check, in MiB.
        #[arg(long = "hold-max-mb", default_value_t = 64)]
        hold_max_mb: u64,
        /// Beta: escalate repeated holds from the same client address to blocks.
        #[arg(long, default_value_t = false)]
        adaptive_hold: bool,
        #[command(flatten)]
        throttle: ThrottleArgs,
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
        /// Local application source file or directory for source-grounded zero-day analysis.
        #[arg(long = "app-source")]
        app_source: Option<PathBuf>,
        /// Local port whose listener process supplies the source root (defaults to --upstream in reverse mode).
        #[arg(long = "app-source-port")]
        app_source_port: Option<u16>,
        /// Do not auto-discover the upstream listener's source root.
        #[arg(long = "no-app-source", default_value_t = false)]
        no_app_source: bool,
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
        #[command(flatten)]
        throttle: ThrottleArgs,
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
    Explain {
        detection_id: String,
        /// Show which matched rule change would lift a restrictive decision.
        #[arg(long)]
        counterfactual: bool,
    },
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

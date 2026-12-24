//! Local application-source grounding for the zero-day judgment layer.
//!
//! When the gateway starts, an operator can point it at the source tree of the
//! service behind the proxy (or let it discover the listener on the upstream
//! port). The source is read locally and bounded: no file is modified and no
//! source text leaves the machine. The scan extracts route patterns, the file
//! that defines each route, and risky sink categories in that file (`sql`,
//! `command`, `file`, `template`, `deserialize`).
//!
//! [`SourceContextAnalyzer`] is then attached to the risk engine. A request
//! that matches a source route whose file contains a risky sink, and whose
//! payload carries the matching injection marker, gets a source-grounded
//! contribution. Its reliability is capped at 0.50, so it can only reach the
//! hold band (risk 50); deterministic rules still decide blocks. This is a
//! heuristic layer over local code, not a proof of exploitability.

use securitai_core::{EventType, Evidence, Recommendation, SecurityEvent};
use securitai_risk::{AnalysisInput, AnalyzerError, AnalyzerOutput, RiskAnalyzer};
use serde::Serialize;
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command as ProcessCommand;
use std::sync::Arc;

pub const SOURCE_CONTEXT_ANALYZER_ID: &str = "source-context";
pub const SOURCE_CONTEXT_RELIABILITY: f32 = 0.50;
const MODEL_VERSION: &str = "source-context-1";
const MAX_FILES: usize = 400;
const MAX_FILE_BYTES: u64 = 256 * 1024;
const MAX_TOTAL_BYTES: u64 = 8 * 1024 * 1024;
const MAX_DEPTH: usize = 12;
const MAX_ROUTES: usize = 200;
const MAX_SINKS: usize = 300;
const MAX_FLOWS: usize = 600;

const SOURCE_EXTENSIONS: &[&str] = &[
    "rs", "py", "js", "jsx", "ts", "tsx", "mjs", "cjs", "go", "java", "kt", "kts", "rb", "php",
    "c", "h", "cc", "cpp", "hpp", "cs", "swift", "scala", "ex", "exs", "lua", "pl",
];
const SKIP_DIRS: &[&str] = &[
    ".git",
    "node_modules",
    "target",
    ".venv",
    "venv",
    "dist",
    "build",
    ".next",
    "vendor",
    "Pods",
    "__pycache__",
    ".idea",
    ".freebuff",
    ".cache",
];
const STATIC_EXTENSIONS: &[&str] = &[
    "js", "css", "png", "jpg", "jpeg", "gif", "svg", "ico", "html", "htm", "json", "md", "txt",
    "map", "woff", "woff2", "ttf", "pdf", "xml", "yaml", "yml",
];
const NON_SOURCE_EXTENSIONS: &[&str] = &[
    "toml", "lock", "cfg", "ini", "sh", "bash", "zsh", "ps1", "bat", "cmd", "env", "log", "csv",
    "tsv", "proto", "graphql", "gql", "sql",
];
const ROUTE_KEYWORDS: &[&str] = &[
    "route",
    "get(",
    "post(",
    "put(",
    "delete(",
    "patch(",
    ".get(",
    ".post(",
    ".put(",
    ".delete(",
    ".patch(",
    "handlefunc",
    "handle(",
    "add_url_rule",
    "endpoint",
    "router",
    "app.get",
    "app.post",
    "apirouter",
    "requestmapping",
    "getmapping",
    "postmapping",
    "putmapping",
    "deletemapping",
];
const SINK_PATTERNS: &[(&str, &[&str])] = &[
    (
        "sql",
        &[
            "select ",
            "insert into",
            "update ",
            "delete from",
            "sqlx::query",
            "diesel::sql_query",
            "execute(",
            "cursor.execute",
            "db.query",
            "pool.query",
            "raw_sql",
            "create_query",
        ],
    ),
    (
        "command",
        &[
            "command::new",
            "process::command",
            "os.system",
            "subprocess.",
            "subprocess(",
            "child_process",
            "exec(",
            "shell_exec",
            "popen(",
            "system(",
            "spawn(",
            "os.popen",
        ],
    ),
    (
        "file",
        &[
            "fs::read",
            "fs::write",
            "fs::remove",
            "file::open",
            "send_file",
            "readfile",
            "writefile",
            "open(",
            "path.join",
            "path::new",
            "canonicalize",
            "os.path.join",
            "shutil.",
        ],
    ),
    (
        "template",
        &[
            "render(",
            "render_template",
            "jinja",
            "template(",
            "innerhtml",
            "dangerouslysetinnerhtml",
            "eval(",
            "function(",
        ],
    ),
    (
        "deserialize",
        &[
            "from_str",
            "serde_json",
            "pickle.load",
            "yaml.load",
            "deserialize",
            "unserialize",
            "json.parse",
            "marshal.load",
        ],
    ),
];
const MARKER_PATTERNS: &[(&str, &[&str])] = &[
    (
        "sql",
        &[
            "' or",
            "\" or",
            "' and",
            "\" and",
            "or 1=1",
            "and 1=1",
            "union select",
            "union all select",
            "select * from",
            "select password",
            "drop table",
            "insert into",
            "delete from",
            "sleep(",
            "pg_sleep",
            "benchmark(",
            "information_schema",
            "waitfor delay",
            "'--",
            "\"--",
            ";--",
        ],
    ),
    (
        "command",
        &[
            "; ",
            "&&",
            "||",
            "$(",
            "`",
            "| sh",
            "| bash",
            "|sh",
            "|bash",
            "curl ",
            "wget ",
            "/bin/sh",
            "/bin/bash",
            "cmd.exe",
            "powershell",
            "base64 -d",
            "nc -e",
            "chmod +x",
        ],
    ),
    (
        "file",
        &[
            "../",
            "..\\",
            "%2e%2e",
            "..%2f",
            "%2fetc",
            "/etc/passwd",
            "/etc/shadow",
            "file://",
            "..%5c",
        ],
    ),
    (
        "template",
        &["{{", "}}", "${", "<%", "<script", "javascript:", "onerror="],
    ),
    (
        "deserialize",
        &[
            "__proto__",
            "o:4:",
            "ro0ab",
            "pickle",
            "yaml.load",
            "eval(",
            "function(",
            "construct(",
            "gadget",
        ],
    ),
];

#[derive(Debug, thiserror::Error)]
pub enum SourceContextError {
    #[error("source path does not exist: {0}")]
    Missing(String),
    #[error("source path is not a file or directory: {0}")]
    NotFileOrDirectory(String),
    #[error("no supported source files found under {0}")]
    NoSources(String),
    #[error("cannot inspect local listener on port {port}: {reason}")]
    Discovery { port: u16, reason: String },
    #[error("source discovery failed: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SourceOrigin {
    Explicit,
    Listener {
        port: u16,
        pid: u32,
        command: String,
        executable: Option<String>,
    },
}

#[derive(Debug, Clone, Serialize)]
pub struct SourceContextReport {
    pub root: String,
    pub origin: SourceOrigin,
    pub files_scanned: usize,
    pub bytes_scanned: u64,
    pub truncated: bool,
    pub languages: BTreeMap<String, usize>,
    pub routes: usize,
    pub sinks: usize,
    pub flows: usize,
    pub sink_categories: BTreeMap<String, usize>,
    /// Files whose extension is not a supported source language, grouped by
    /// extension. These are reported as unsupported and never guessed at.
    pub unsupported_files: usize,
    pub unsupported_languages: BTreeMap<String, usize>,
}

#[derive(Debug, Clone)]
struct RouteDef {
    pattern: String,
    file: String,
}

#[derive(Debug, Clone)]
struct SinkDef {
    category: &'static str,
}

pub const SOURCE_CANARY_PREFIX: &str = "/__securitai_canary__/";

/// A lightweight data-flow observation inside one route handler: a value
/// derived from a route parameter or request input reaches a risky sink on the
/// same line. This is a lexical approximation, not a full AST/CFG proof.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SourceDataFlow {
    pub route: String,
    pub file: String,
    pub sink: String,
    /// 1-based source line number.
    pub line: usize,
    pub variable: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SourceGrounding {
    pub route: String,
    pub file: String,
    pub sinks: Vec<String>,
    pub markers: Vec<String>,
    /// First matching tainted flow for this route, when one was found.
    pub flow: Option<SourceDataFlow>,
}

/// One source route with the risky sink categories found in its file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SourceApiRoute {
    pub route: String,
    pub file: String,
    pub sinks: Vec<String>,
    pub sink_weight: u32,
    /// `high`, `medium`, `low` or `none`, from the sink weight.
    pub priority: String,
    pub canary_path: String,
    /// Number of route-local tainted flows that reach a sink.
    pub tainted_flows: usize,
    /// True when at least one sink is reached from route/request input.
    pub reachable: bool,
    /// Sink categories reached by a tainted flow.
    pub flow_sinks: Vec<String>,
}

/// A deterministic decoy route derived from a real source route.
///
/// The canary is not written to the application. It is only a local path that
/// a scanner or attacker might probe; an access is a high-signal hold event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SourceCanary {
    pub path: String,
    pub route: String,
    pub file: String,
}

/// Local source model of the application behind the proxy.
#[derive(Debug, Clone)]
pub struct SourceContext {
    report: SourceContextReport,
    routes: Vec<RouteDef>,
    sinks_by_file: HashMap<String, Vec<SinkDef>>,
    flows: Vec<SourceDataFlow>,
    canary_salt: String,
}

impl SourceContext {
    /// Reads one source file or a bounded source tree. Read-only.
    pub fn analyze(path: &Path) -> Result<Self, SourceContextError> {
        Self::analyze_with_origin(path, SourceOrigin::Explicit)
    }

    /// Discovers the process listening on `port` on this machine and reads its
    /// source tree (cwd if it looks like a source root, else the executable
    /// directory). Only local listener information is used.
    pub fn from_listener_port(port: u16) -> Result<Self, SourceContextError> {
        let listener = discover_listener(port)?;
        let root =
            listener_source_root(&listener, port).ok_or_else(|| SourceContextError::Discovery {
                port,
                reason: format!(
                    "listener pid {} ({}) has no readable source root (cwd: {})",
                    listener.pid,
                    listener.command,
                    listener
                        .cwd
                        .as_ref()
                        .map(|path| path.display().to_string())
                        .unwrap_or_else(|| "unknown".to_string())
                ),
            })?;
        let origin = SourceOrigin::Listener {
            port,
            pid: listener.pid,
            command: listener.command,
            executable: listener
                .executable
                .as_ref()
                .map(|path| path.display().to_string()),
        };
        Self::analyze_with_origin(&root, origin)
    }

    pub fn analyze_with_origin(
        path: &Path,
        origin: SourceOrigin,
    ) -> Result<Self, SourceContextError> {
        if !path.exists() {
            return Err(SourceContextError::Missing(path.display().to_string()));
        }
        let mut files = Vec::new();
        let mut unsupported: BTreeMap<String, usize> = BTreeMap::new();
        let mut truncated = false;
        if path.is_file() {
            if !is_source(path) {
                return Err(SourceContextError::NoSources(path.display().to_string()));
            }
            files.push(path.to_path_buf());
        } else if path.is_dir() {
            collect_files(path, path, &mut files, 0, &mut truncated, &mut unsupported)?;
        } else {
            return Err(SourceContextError::NotFileOrDirectory(
                path.display().to_string(),
            ));
        }
        if files.is_empty() {
            return Err(SourceContextError::NoSources(path.display().to_string()));
        }

        let mut languages: BTreeMap<String, usize> = BTreeMap::new();
        let mut routes: Vec<RouteDef> = Vec::new();
        let mut route_keys: HashSet<(String, String)> = HashSet::new();
        let mut sinks: Vec<SinkDef> = Vec::new();
        let mut sinks_by_file: HashMap<String, Vec<SinkDef>> = HashMap::new();
        let mut flows: Vec<SourceDataFlow> = Vec::new();
        let mut flow_keys: HashSet<(String, String, String, usize)> = HashSet::new();
        let mut bytes_scanned = 0u64;

        for file in &files {
            if bytes_scanned >= MAX_TOTAL_BYTES {
                truncated = true;
                break;
            }
            let metadata = fs::metadata(file)?;
            let take = metadata
                .len()
                .min(MAX_FILE_BYTES)
                .min(MAX_TOTAL_BYTES - bytes_scanned) as usize;
            if metadata.len() > take as u64 {
                truncated = true;
            }
            let raw = fs::read(file)?;
            bytes_scanned += take.min(raw.len()) as u64;
            let content = String::from_utf8_lossy(&raw[..take.min(raw.len())]).into_owned();
            let extension = file
                .extension()
                .and_then(|value| value.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            *languages.entry(extension.clone()).or_insert(0) += 1;
            let relative = file
                .strip_prefix(path)
                .unwrap_or(file)
                .to_string_lossy()
                .replace('\\', "/");

            for (index, line) in content.lines().enumerate() {
                let line_number = index + 1;
                let trimmed = line.trim_start();
                if trimmed.starts_with("//")
                    || trimmed.starts_with('#')
                    || trimmed.starts_with("/*")
                    || trimmed.starts_with('*')
                {
                    continue;
                }
                let lower = line.to_ascii_lowercase();
                if looks_like_route_line(&lower) {
                    for literal in quoted_strings(line) {
                        if !is_route_candidate(&literal, &lower) {
                            continue;
                        }
                        let pattern = normalize_route(&literal);
                        let key = (pattern.clone(), relative.clone());
                        if route_keys.insert(key) && routes.len() < MAX_ROUTES {
                            if flows.len() < MAX_FLOWS {
                                for flow in extract_data_flows(&pattern, &relative, &content, index)
                                {
                                    let flow_key = (
                                        flow.route.clone(),
                                        flow.file.clone(),
                                        flow.sink.clone(),
                                        flow.line,
                                    );
                                    if flow_keys.insert(flow_key) && flows.len() < MAX_FLOWS {
                                        flows.push(flow);
                                    }
                                }
                            }
                            routes.push(RouteDef {
                                pattern,
                                file: relative.clone(),
                            });
                        }
                    }
                }
                if sinks.len() < MAX_SINKS {
                    for (category, needles) in SINK_PATTERNS {
                        if needles.iter().any(|needle| lower.contains(needle)) {
                            let _ = line_number;
                            let sink = SinkDef { category };
                            sinks_by_file
                                .entry(relative.clone())
                                .or_default()
                                .push(sink.clone());
                            sinks.push(sink);
                        }
                    }
                }
            }
        }

        let mut sink_categories: BTreeMap<String, usize> = BTreeMap::new();
        for sink in &sinks {
            *sink_categories
                .entry(sink.category.to_string())
                .or_insert(0) += 1;
        }
        let unsupported_files: usize = unsupported.values().sum();
        let report = SourceContextReport {
            root: path.display().to_string(),
            origin,
            files_scanned: files.len(),
            bytes_scanned,
            truncated,
            languages,
            routes: routes.len(),
            sinks: sinks.len(),
            flows: flows.len(),
            sink_categories,
            unsupported_files,
            unsupported_languages: unsupported,
        };
        Ok(Self {
            report,
            routes,
            sinks_by_file,
            flows,
            canary_salt: String::new(),
        })
    }

    pub fn report(&self) -> &SourceContextReport {
        &self.report
    }

    pub fn summary(&self) -> String {
        let origin = match &self.report.origin {
            SourceOrigin::Explicit => "explicit".to_string(),
            SourceOrigin::Listener {
                port, pid, command, ..
            } => {
                format!("listener {port} pid {pid} {command}")
            }
        };
        format!(
            "{} ({origin}); {} file(s), {} route(s), {} sink(s), {} data flow(s), {} unsupported file(s){}",
            self.report.root,
            self.report.files_scanned,
            self.report.routes,
            self.report.sinks,
            self.report.flows,
            self.report.unsupported_files,
            if self.report.truncated {
                " [truncated]"
            } else {
                ""
            }
        )
    }

    /// Routes, sink categories and deterministic canary paths for the local
    /// application. Routes with stronger sink categories sort first. Read-only.
    pub fn api_map(&self) -> Vec<SourceApiRoute> {
        let mut mapped: Vec<SourceApiRoute> = self
            .routes
            .iter()
            .map(|route| {
                let mut sinks: Vec<String> = self
                    .sinks_by_file
                    .get(&route.file)
                    .map(|sinks| {
                        sinks
                            .iter()
                            .map(|sink| sink.category.to_string())
                            .collect::<HashSet<_>>()
                            .into_iter()
                            .collect()
                    })
                    .unwrap_or_default();
                sinks.sort();
                let base_weight: u32 = sinks.iter().map(|sink| sink_weight(sink)).sum();
                let mut flow_sinks: Vec<String> = self
                    .flows
                    .iter()
                    .filter(|flow| {
                        flow.route == route.pattern
                            && flow.file == route.file
                            && sinks.contains(&flow.sink)
                    })
                    .map(|flow| flow.sink.clone())
                    .collect::<HashSet<_>>()
                    .into_iter()
                    .collect();
                flow_sinks.sort();
                let tainted_flows = self
                    .flows
                    .iter()
                    .filter(|flow| {
                        flow.route == route.pattern
                            && flow.file == route.file
                            && sinks.contains(&flow.sink)
                    })
                    .count();
                let reachable = !flow_sinks.is_empty();
                // A reachable tainted flow ranks a route above the same
                // file-level sink without a flow. File-level sinks still count
                // as a weaker fallback and are labelled by `reachable`.
                let sink_weight = base_weight + if reachable { 1 } else { 0 };
                let priority = match sink_weight {
                    5.. => "high",
                    3..=4 => "medium",
                    1..=2 => "low",
                    _ => "none",
                };
                SourceApiRoute {
                    route: route.pattern.clone(),
                    file: route.file.clone(),
                    canary_path: canary_path(&route.pattern, &route.file, &self.canary_salt),
                    sinks,
                    sink_weight,
                    priority: priority.to_string(),
                    tainted_flows,
                    reachable,
                    flow_sinks,
                }
            })
            .collect();
        mapped.sort_by(|left, right| {
            right
                .sink_weight
                .cmp(&left.sink_weight)
                .then_with(|| left.route.cmp(&right.route))
                .then_with(|| left.file.cmp(&right.file))
        });
        mapped
    }

    /// Sets an explicit canary salt. A deployment can rotate the salt so the
    /// canary paths are not stable across deployments. Empty keeps the
    /// deterministic route/file derivation.
    pub fn with_canary_salt(mut self, salt: impl Into<String>) -> Self {
        self.canary_salt = sanitize_canary_salt(&salt.into());
        self
    }

    /// Generates and installs a random salt for this context. Call before the
    /// context is attached to an engine.
    pub fn rotate_canary_salt(&mut self) -> String {
        self.canary_salt = uuid::Uuid::new_v4().simple().to_string();
        self.canary_salt.clone()
    }

    pub fn canary_salt(&self) -> &str {
        &self.canary_salt
    }

    /// Lightweight tainted flows found across all routes. Read-only.
    pub fn data_flows(&self) -> &[SourceDataFlow] {
        &self.flows
    }

    pub fn flows_for(&self, route: &str, file: &str) -> Vec<SourceDataFlow> {
        self.flows
            .iter()
            .filter(|flow| flow.route == route && flow.file == file)
            .cloned()
            .collect()
    }

    /// Deterministic canary routes for this source context, one per route.
    pub fn canaries(&self) -> Vec<SourceCanary> {
        self.api_map()
            .into_iter()
            .map(|route| SourceCanary {
                path: route.canary_path,
                route: route.route,
                file: route.file,
            })
            .collect()
    }

    /// Returns the canary that matches a raw request path, when one does.
    pub fn canary_by_path(&self, path: &str) -> Option<SourceCanary> {
        let path = path.split('?').next().unwrap_or("").trim();
        if !path.starts_with(SOURCE_CANARY_PREFIX) {
            return None;
        }
        self.canaries()
            .into_iter()
            .find(|canary| canary.path == path)
    }

    /// Returns the canary that matches an HTTP request path, when one does.
    pub fn canary_hit(&self, event: &SecurityEvent) -> Option<SourceCanary> {
        if !matches!(
            event.event_type,
            EventType::HttpRequest | EventType::ApiRequest
        ) {
            return None;
        }
        let path = request_path(event)?;
        if !path.starts_with(SOURCE_CANARY_PREFIX) {
            return None;
        }
        self.canary_by_path(&path)
    }

    /// Grounds an HTTP request against source routes, risky sinks in the same
    /// file, and matching injection markers in the request payload.
    pub fn ground_request(&self, event: &SecurityEvent) -> Option<SourceGrounding> {
        if !matches!(
            event.event_type,
            EventType::HttpRequest | EventType::ApiRequest
        ) {
            return None;
        }
        let path = request_path(event)?;
        let mut candidates: Vec<&RouteDef> = self
            .routes
            .iter()
            .filter(|route| route_matches(&route.pattern, &path))
            .collect();
        if candidates.is_empty() {
            return None;
        }
        // Prefer the most specific route: more segments, then exact over
        // parameterised patterns.
        candidates.sort_by_key(|route| {
            let segments = route
                .pattern
                .split('/')
                .filter(|part| !part.is_empty())
                .count();
            let parameterised = has_parameter_segment(&route.pattern);
            (segments, !parameterised)
        });
        candidates.reverse();
        let payload = request_payload(event);
        for route in candidates {
            let Some(sinks) = self.sinks_by_file.get(&route.file) else {
                continue;
            };
            let sink_categories: HashSet<&str> = sinks.iter().map(|sink| sink.category).collect();
            let mut matched_sinks: Vec<String> = Vec::new();
            let mut matched_markers: Vec<String> = Vec::new();
            for (category, needles) in MARKER_PATTERNS {
                if !sink_categories.contains(category) {
                    continue;
                }
                let hits: Vec<&str> = needles
                    .iter()
                    .copied()
                    .filter(|needle| payload.contains(needle))
                    .collect();
                if !hits.is_empty() {
                    matched_sinks.push((*category).to_string());
                    for hit in hits {
                        if matched_markers.len() < 8 && !matched_markers.iter().any(|m| m == hit) {
                            matched_markers.push(hit.to_string());
                        }
                    }
                }
            }
            if !matched_sinks.is_empty() {
                matched_sinks.sort();
                matched_sinks.dedup();
                let flow = self
                    .flows
                    .iter()
                    .find(|flow| {
                        flow.route == route.pattern
                            && flow.file == route.file
                            && matched_sinks.contains(&flow.sink)
                    })
                    .cloned();
                return Some(SourceGrounding {
                    route: route.pattern.clone(),
                    file: route.file.clone(),
                    sinks: matched_sinks,
                    markers: matched_markers,
                    flow,
                });
            }
        }
        None
    }
}

/// Analyzer that contributes source-grounded risk to the zero-day layer.
#[derive(Debug, Clone)]
pub struct SourceContextAnalyzer {
    context: Arc<SourceContext>,
}

impl SourceContextAnalyzer {
    pub fn new(context: Arc<SourceContext>) -> Self {
        Self { context }
    }

    pub fn model_version(&self) -> &'static str {
        MODEL_VERSION
    }

    pub fn context(&self) -> &SourceContext {
        &self.context
    }
}

impl RiskAnalyzer for SourceContextAnalyzer {
    fn id(&self) -> &'static str {
        SOURCE_CONTEXT_ANALYZER_ID
    }

    fn reliability(&self) -> f32 {
        SOURCE_CONTEXT_RELIABILITY
    }

    fn analyze(&self, input: &AnalysisInput<'_>) -> Result<AnalyzerOutput, AnalyzerError> {
        let Some(grounding) = self.context.ground_request(input.event) else {
            return Ok(AnalyzerOutput::new(0.0, 0.0, 1.0));
        };
        let confidence = 0.85f32;
        let mut evidence = vec![
            Evidence::new(
                format!("{SOURCE_CONTEXT_ANALYZER_ID}:route"),
                format!(
                    "request matches source route '{}' in {}",
                    grounding.route, grounding.file
                ),
                0.9,
            ),
            Evidence::new(
                format!("{SOURCE_CONTEXT_ANALYZER_ID}:sink"),
                format!(
                    "source file has {} sink(s); payload carries matching marker(s): {}",
                    grounding.sinks.join(","),
                    grounding.markers.join(",")
                ),
                confidence,
            ),
        ];
        if let Some(flow) = &grounding.flow {
            evidence.push(Evidence::new(
                format!("{SOURCE_CONTEXT_ANALYZER_ID}:flow"),
                format!(
                    "route '{}' input '{}' reaches '{}' sink in {} at line {}",
                    flow.route, flow.variable, flow.sink, flow.file, flow.line
                ),
                confidence,
            ));
        }
        Ok(AnalyzerOutput::new(100.0, confidence, 1.0 - confidence)
            .with_evidence(evidence)
            .with_detail(json!({
                "engine": "source-context",
                "model_id": SOURCE_CONTEXT_ANALYZER_ID,
                "model_version": MODEL_VERSION,
                "route": grounding.route,
                "file": grounding.file,
                "sinks": grounding.sinks,
                "markers": grounding.markers,
                "flow": grounding.flow,
                "application_root": self.context.report.root,
                "reliability_cap": SOURCE_CONTEXT_RELIABILITY,
            }))
            .with_recommendation(Recommendation::Review))
    }
}

/// One process listening on a local TCP port.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListenerProcess {
    pub pid: u32,
    pub command: String,
    pub cwd: Option<PathBuf>,
    pub executable: Option<PathBuf>,
}

/// Finds the process listening on `port` using local `lsof` output. macOS and
/// Linux both provide `lsof`; a missing tool is reported, never guessed.
pub fn discover_listener(port: u16) -> Result<ListenerProcess, SourceContextError> {
    let output = ProcessCommand::new("lsof")
        .args(["-nP", &format!("-iTCP:{port}"), "-sTCP:LISTEN", "-Fpc"])
        .output()
        .map_err(|error| SourceContextError::Discovery {
            port,
            reason: format!("cannot run lsof: {error}"),
        })?;
    if !output.status.success() {
        return Err(SourceContextError::Discovery {
            port,
            reason: "no local listener found".to_string(),
        });
    }
    let text = String::from_utf8_lossy(&output.stdout);
    let listeners = parse_lsof_listeners(&text);
    let (pid, command) = listeners
        .iter()
        .find(|(pid, _)| *pid != std::process::id())
        .or_else(|| listeners.first())
        .cloned()
        .ok_or_else(|| SourceContextError::Discovery {
            port,
            reason: "lsof returned no listening pid".to_string(),
        })?;
    let cwd = lsof_field(pid, "cwd", 'n')
        .map(PathBuf::from)
        .filter(|path| path.is_dir());
    let executable = lsof_field(pid, "txt", 'n')
        .map(PathBuf::from)
        .filter(|path| path.is_file());
    Ok(ListenerProcess {
        pid,
        command,
        cwd,
        executable,
    })
}

fn lsof_field(pid: u32, descriptor: &str, field: char) -> Option<String> {
    let output = ProcessCommand::new("lsof")
        .args(["-a", "-p", &pid.to_string(), "-d", descriptor, "-Fn"])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    parse_lsof_field(&String::from_utf8_lossy(&output.stdout), field)
}

fn parse_lsof_listeners(output: &str) -> Vec<(u32, String)> {
    let mut result: Vec<(u32, String)> = Vec::new();
    let mut current_pid: Option<u32> = None;
    for line in output.lines() {
        if let Some(value) = line.strip_prefix('p') {
            current_pid = value.trim().parse().ok();
        } else if let Some(value) = line.strip_prefix('c') {
            if let Some(pid) = current_pid {
                let command = value.trim().to_string();
                if !result.iter().any(|(existing, _)| *existing == pid) {
                    result.push((pid, command));
                }
            }
        }
    }
    result
}

fn parse_lsof_field(output: &str, field: char) -> Option<String> {
    output
        .lines()
        .filter_map(|line| line.strip_prefix(field))
        .map(str::trim)
        .find(|value| !value.is_empty())
        .map(str::to_string)
}

fn listener_source_root(listener: &ListenerProcess, port: u16) -> Option<PathBuf> {
    let home = std::env::var_os("HOME").map(PathBuf::from);
    let forbidden = |path: &Path| {
        path == Path::new("/")
            || path == Path::new("/System")
            || path == Path::new("/usr")
            || path == Path::new("/private")
            || home.as_deref() == Some(path)
    };
    if let Some(cwd) = &listener.cwd {
        if cwd.is_dir() && !forbidden(cwd) && looks_like_source_root(cwd) {
            return Some(cwd.clone());
        }
    }
    if let Some(executable) = &listener.executable {
        if let Some(parent) = executable.parent() {
            if parent.is_dir() && !forbidden(parent) && looks_like_source_root(parent) {
                return Some(parent.to_path_buf());
            }
        }
    }
    // A cwd with no manifest/direct source file can still be a small app root;
    // accept it only when it is not a system or home directory.
    if let Some(cwd) = &listener.cwd {
        if cwd.is_dir() && !forbidden(cwd) {
            return Some(cwd.clone());
        }
    }
    let _ = port;
    None
}

fn looks_like_source_root(dir: &Path) -> bool {
    for manifest in [
        "Cargo.toml",
        "package.json",
        "pyproject.toml",
        "requirements.txt",
        "go.mod",
        "build.gradle",
        "pom.xml",
        "Gemfile",
    ] {
        if dir.join(manifest).is_file() {
            return true;
        }
    }
    for subdir in ["src", "app", "lib", "routes", "api"] {
        if dir.join(subdir).is_dir() {
            return true;
        }
    }
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.filter_map(Result::ok) {
            if entry
                .file_type()
                .map(|kind| kind.is_file())
                .unwrap_or(false)
                && is_source(&entry.path())
            {
                return true;
            }
        }
    }
    false
}

fn is_source(path: &Path) -> bool {
    path.extension()
        .and_then(|value| value.to_str())
        .map(|extension| SOURCE_EXTENSIONS.contains(&extension.to_ascii_lowercase().as_str()))
        .unwrap_or(false)
}

fn unsupported_extension(path: &Path) -> Option<String> {
    let extension = path
        .extension()
        .and_then(|value| value.to_str())?
        .to_ascii_lowercase();
    if extension.is_empty()
        || STATIC_EXTENSIONS.contains(&extension.as_str())
        || NON_SOURCE_EXTENSIONS.contains(&extension.as_str())
    {
        return None;
    }
    Some(extension)
}

fn collect_files(
    root: &Path,
    dir: &Path,
    files: &mut Vec<PathBuf>,
    depth: usize,
    truncated: &mut bool,
    unsupported: &mut BTreeMap<String, usize>,
) -> Result<(), SourceContextError> {
    if files.len() >= MAX_FILES {
        *truncated = true;
        return Ok(());
    }
    if depth > MAX_DEPTH {
        *truncated = true;
        return Ok(());
    }
    let mut entries: Vec<_> = fs::read_dir(dir)?.filter_map(Result::ok).collect();
    entries.sort_by_key(|entry| entry.file_name());
    for entry in entries {
        if files.len() >= MAX_FILES {
            *truncated = true;
            break;
        }
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        if file_type.is_symlink() {
            continue;
        }
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().to_string();
        if file_type.is_dir() {
            if name.starts_with('.') || SKIP_DIRS.contains(&name.as_str()) {
                continue;
            }
            collect_files(root, &path, files, depth + 1, truncated, unsupported)?;
        } else if file_type.is_file() {
            if is_source(&path) {
                // Keep paths relative to the scan root later; root is passed
                // for symmetry and to make the recursion self-documenting.
                let _ = root;
                files.push(path);
            } else if let Some(extension) = unsupported_extension(&path) {
                *unsupported.entry(extension).or_insert(0) += 1;
            }
        }
    }
    Ok(())
}

fn looks_like_route_line(lower: &str) -> bool {
    ROUTE_KEYWORDS.iter().any(|keyword| lower.contains(keyword))
        || lower.contains("/api/")
        || lower.contains("/v1/")
        || lower.contains("/v2/")
        || lower.contains("/v3/")
}

fn quoted_strings(line: &str) -> Vec<String> {
    let mut result = Vec::new();
    let mut chars = line.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch != '"' && ch != '\'' && ch != '`' {
            continue;
        }
        let quote = ch;
        let mut value = String::new();
        while let Some(next) = chars.next() {
            if next == '\\' {
                if let Some(escaped) = chars.next() {
                    value.push(escaped);
                }
                continue;
            }
            if next == quote {
                break;
            }
            value.push(next);
        }
        if !value.is_empty() {
            result.push(value);
        }
    }
    result
}

fn is_route_candidate(literal: &str, route_line: &str) -> bool {
    let value = literal.trim();
    if value.is_empty()
        || !value.starts_with('/')
        || value.starts_with("//")
        || value.len() > 120
        || value.contains(char::is_whitespace)
        || value.contains("://")
        || value.contains('?')
    {
        return false;
    }
    if let Some(segment) = value.rsplit('/').next() {
        if let Some((_, extension)) = segment.rsplit_once('.') {
            if STATIC_EXTENSIONS.contains(&extension.to_ascii_lowercase().as_str()) {
                return false;
            }
        }
    }
    looks_like_route_line(route_line)
        || value.starts_with("/api/")
        || value.starts_with("/v1/")
        || value.starts_with("/v2/")
        || value.starts_with("/v3/")
}

fn normalize_route(value: &str) -> String {
    let mut route = value.trim().to_string();
    while route.len() > 1 && route.ends_with('/') {
        route.pop();
    }
    route
}

fn has_parameter_segment(pattern: &str) -> bool {
    pattern.split('/').any(|segment| {
        segment == "*"
            || segment.starts_with(':')
            || (segment.starts_with('{') && segment.ends_with('}'))
            || (segment.starts_with('<') && segment.ends_with('>'))
    })
}

fn route_matches(pattern: &str, path: &str) -> bool {
    let pattern_parts: Vec<&str> = pattern.split('/').filter(|part| !part.is_empty()).collect();
    let path_parts: Vec<&str> = path.split('/').filter(|part| !part.is_empty()).collect();
    let wildcard_tail = pattern_parts.last() == Some(&"**") || pattern_parts.last() == Some(&"*");
    let compare_count = if wildcard_tail {
        pattern_parts.len() - 1
    } else {
        pattern_parts.len()
    };
    if wildcard_tail {
        if path_parts.len() < compare_count {
            return false;
        }
    } else if pattern_parts.len() != path_parts.len() {
        return false;
    }
    for index in 0..compare_count {
        let pattern_part = pattern_parts[index];
        let path_part = path_parts[index];
        if pattern_part == "*" {
            continue;
        }
        if pattern_part.starts_with(':') && pattern_part.len() > 1 {
            continue;
        }
        if pattern_part.starts_with('{') && pattern_part.ends_with('}') && pattern_part.len() > 2 {
            continue;
        }
        if pattern_part.starts_with('<') && pattern_part.ends_with('>') && pattern_part.len() > 2 {
            continue;
        }
        if pattern_part != path_part {
            return false;
        }
    }
    true
}

fn sink_weight(category: &str) -> u32 {
    match category {
        "sql" | "command" => 5,
        "deserialize" => 4,
        "file" => 3,
        "template" => 2,
        _ => 1,
    }
}

fn fnv1a64(text: &str) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    for byte in text.bytes() {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

fn sanitize_canary_salt(salt: &str) -> String {
    salt.chars()
        .filter(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_'))
        .take(64)
        .collect()
}

fn canary_path(route: &str, file: &str, salt: &str) -> String {
    let suffix: String = route
        .trim_matches('/')
        .chars()
        .take(64)
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || matches!(ch, '/' | '-' | '_') {
                ch
            } else {
                '_'
            }
        })
        .collect();
    let hash_input = if salt.is_empty() {
        format!("{route}|{file}")
    } else {
        format!("{route}|{file}|{salt}")
    };
    let hash = fnv1a64(&hash_input);
    if suffix.is_empty() {
        format!("{SOURCE_CANARY_PREFIX}{hash:016x}")
    } else {
        format!("{SOURCE_CANARY_PREFIX}{hash:016x}/{suffix}")
    }
}

fn request_path(event: &SecurityEvent) -> Option<String> {
    let raw = event.feature_str("path").map(str::to_string).or_else(|| {
        event.feature_str("url").map(|url| {
            let after_scheme = url.split_once("://").map(|(_, rest)| rest).unwrap_or(url);
            after_scheme
                .split_once('/')
                .map(|(_, path)| format!("/{path}"))
                .unwrap_or_else(|| "/".to_string())
        })
    })?;
    let without_query = raw.split('?').next().unwrap_or("").trim();
    if without_query.is_empty() {
        None
    } else {
        Some(without_query.to_string())
    }
}

fn request_payload(event: &SecurityEvent) -> String {
    let mut text = String::new();
    for key in ["query", "body", "semantic", "analysis"] {
        if let Some(value) = event.feature_str(key) {
            if text.len() >= 8192 {
                break;
            }
            let take: String = value.chars().take(4096).collect();
            text.push(' ');
            text.push_str(&take);
        }
    }
    text.to_lowercase()
}

impl SourceContext {
    /// One matching tainted flow for a route, when present. Read-only helper.
    pub fn first_flow(&self, route: &str, file: &str, sink: &str) -> Option<SourceDataFlow> {
        self.flows
            .iter()
            .find(|flow| flow.route == route && flow.file == file && flow.sink == sink)
            .cloned()
    }
}

const INPUT_KEYWORDS: &[&str] = &[
    "request",
    "req",
    "query",
    "params",
    "body",
    "args",
    "input",
    "form",
    "payload",
    "user_input",
    "r.url",
    "r.form",
];

fn route_param_names(route: &str) -> Vec<String> {
    let mut names = Vec::new();
    for part in route.split('/') {
        let trimmed = part.trim();
        let name = if trimmed.starts_with(':') && trimmed.len() > 1 {
            &trimmed[1..]
        } else if ((trimmed.starts_with('{') && trimmed.ends_with('}'))
            || (trimmed.starts_with('<') && trimmed.ends_with('>')))
            && trimmed.len() > 2
        {
            &trimmed[1..trimmed.len() - 1]
        } else {
            continue;
        };
        let name = name.split(':').next().unwrap_or(name).to_ascii_lowercase();
        if is_identifier(&name) && !names.contains(&name) {
            names.push(name);
        }
    }
    names
}

fn is_identifier(value: &str) -> bool {
    let mut chars = value.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_')
        && chars.all(|ch| ch.is_ascii_alphanumeric() || ch == '_')
}

fn contains_identifier(haystack: &str, identifier: &str) -> bool {
    if identifier.is_empty() {
        return false;
    }
    let bytes = haystack.as_bytes();
    let needle = identifier.as_bytes();
    if needle.len() > bytes.len() {
        return false;
    }
    let is_word = |byte: u8| byte.is_ascii_alphanumeric() || byte == b'_';
    let mut start = 0;
    while let Some(offset) = haystack[start..].find(identifier) {
        let at = start + offset;
        let end = at + needle.len();
        let left_ok = at == 0 || !is_word(bytes[at - 1]);
        let right_ok = end >= bytes.len() || !is_word(bytes[end]);
        if left_ok && right_ok {
            return true;
        }
        start = end;
        if start >= haystack.len() {
            break;
        }
    }
    false
}

fn handler_parameters(lines: &[&str], route_index: usize, end: usize) -> Vec<String> {
    let mut params = Vec::new();
    let stop = (route_index + 6).min(end);
    for line in &lines[route_index + 1..stop] {
        let lower = line.trim().to_ascii_lowercase();
        let declaration = lower.starts_with("def ")
            || lower.starts_with("async def ")
            || lower.starts_with("function ")
            || lower.starts_with("async function ")
            || lower.starts_with("fn ")
            || lower.starts_with("pub fn ")
            || lower.starts_with("pub async fn ")
            || lower.starts_with("func ");
        if !declaration {
            continue;
        }
        let Some((_, after)) = lower.split_once('(') else {
            continue;
        };
        let Some((inside, _)) = after.split_once(')') else {
            continue;
        };
        for part in inside.split(',') {
            let name = part
                .trim()
                .split([':', ' ', '&'])
                .next()
                .unwrap_or("")
                .trim_start_matches("mut ");
            if is_identifier(name) && !matches!(name, "self" | "cls" | "c" | "ctx" | "context") {
                params.push(name.to_string());
            }
        }
        break;
    }
    params
}

fn assignment_target(line: &str) -> Option<(&str, &str)> {
    let trimmed = line.trim();
    let trimmed = trimmed
        .strip_prefix("let mut ")
        .or_else(|| trimmed.strip_prefix("let "))
        .or_else(|| trimmed.strip_prefix("const "))
        .or_else(|| trimmed.strip_prefix("var "))
        .unwrap_or(trimmed);
    let (left, right) = if let Some((left, right)) = trimmed.split_once(":=") {
        (left, right)
    } else {
        let index = trimmed.find('=')?;
        if trimmed[index + 1..].starts_with('=') {
            return None;
        }
        (&trimmed[..index], &trimmed[index + 1..])
    };
    // A quoted string or call expression on the left (for example `=` inside
    // a SQL literal) is not an assignment target.
    if left.chars().any(|ch| {
        matches!(
            ch,
            '(' | ')' | '"' | '\'' | '.' | '[' | ']' | ';' | '{' | '}'
        )
    }) {
        return None;
    }
    let target = left
        .split(|ch: char| ch.is_whitespace() || ch == ',' || ch == ';')
        .rev()
        .find(|part| !part.is_empty())?
        .trim_matches(|ch: char| !(ch.is_ascii_alphanumeric() || ch == '_'));
    if is_identifier(target) {
        Some((target, right))
    } else {
        None
    }
}

fn extract_data_flows(
    route: &str,
    file: &str,
    content: &str,
    route_index: usize,
) -> Vec<SourceDataFlow> {
    let lines: Vec<&str> = content.lines().collect();
    if route_index >= lines.len() {
        return Vec::new();
    }
    let end = (route_index + 120).min(lines.len());
    let mut handler_end = end;
    for (offset, line) in lines
        .iter()
        .enumerate()
        .skip(route_index + 1)
        .take(end - route_index - 1)
    {
        let lower = line.trim_start().to_ascii_lowercase();
        if looks_like_route_line(&lower) {
            // Do not cross into a neighbouring route declaration, but keep
            // decorator lines that belong to the same handler.
            if quoted_strings(line)
                .iter()
                .any(|literal| is_route_candidate(literal, &lower))
            {
                handler_end = offset;
                break;
            }
        }
    }
    let route_params = route_param_names(route);
    let mut tainted: BTreeSet<String> = route_params.iter().cloned().collect();
    let mut derived: BTreeSet<String> = route_params.into_iter().collect();
    for keyword in INPUT_KEYWORDS {
        tainted.insert((*keyword).to_string());
    }
    for param in handler_parameters(&lines, route_index, handler_end) {
        tainted.insert(param.clone());
        derived.insert(param);
    }
    let mut flows = Vec::new();
    for (index, line) in lines
        .iter()
        .enumerate()
        .skip(route_index + 1)
        .take(handler_end.saturating_sub(route_index + 1))
    {
        let lower = line.trim().to_ascii_lowercase();
        if lower.is_empty()
            || lower.starts_with("//")
            || lower.starts_with('#')
            || lower.starts_with("/*")
            || lower.starts_with('*')
        {
            continue;
        }
        if let Some((target, right)) = assignment_target(&lower) {
            if tainted.iter().any(|name| contains_identifier(right, name)) {
                tainted.insert(target.to_string());
                derived.insert(target.to_string());
            }
        }
        for (category, needles) in SINK_PATTERNS {
            if !needles.iter().any(|needle| lower.contains(needle)) {
                continue;
            }
            let tainted_var = derived
                .iter()
                .chain(tainted.iter())
                .find(|name| contains_identifier(&lower, name))
                .cloned();
            let Some(tainted_var) = tainted_var else {
                continue;
            };
            flows.push(SourceDataFlow {
                route: route.to_string(),
                file: file.to_string(),
                sink: (*category).to_string(),
                line: index + 1,
                variable: tainted_var,
            });
        }
    }
    flows
}

#[cfg(test)]
mod tests {
    use super::*;
    use securitai_core::{EventSource, EventType, SecurityEvent};

    fn temp_tree(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "securitai-source-{label}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(dir.join("src")).unwrap();
        dir
    }

    fn sample_tree(label: &str) -> PathBuf {
        let root = temp_tree(label);
        fs::write(
            root.join("src/app.py"),
            r#"
from flask import Flask, request
app = Flask(__name__)

@app.get("/api/search")
def search():
    q = request.args.get("q")
    return db.execute("SELECT * FROM docs WHERE body = " + q)

@app.get("/api/health")
def health():
    return "ok"

@app.get("/api/users/<id>")
def user(id):
    return open("/data/" + id).read()

app.post("/api/notes", create_note)
"#,
        )
        .unwrap();
        fs::write(
            root.join("src/health.py"),
            "from flask import Flask\napp = Flask(__name__)\n\n@app.get(\"/api/ping\")\ndef ping():\n    return 'ok'\n",
        )
        .unwrap();
        fs::write(root.join("README.md"), "# not source").unwrap();
        root
    }

    fn event(method: &str, path: &str, query: &str) -> SecurityEvent {
        let mut event = SecurityEvent::new(EventSource::Web, EventType::HttpRequest)
            .with_feature("method", method)
            .with_feature("url", format!("https://example.test{path}"))
            .with_feature("path", path);
        if !query.is_empty() {
            event = event.with_feature("query", query);
        }
        event
    }

    #[test]
    fn scans_routes_and_sinks_and_ignores_other_files() {
        let root = sample_tree("scan");
        let context = SourceContext::analyze(&root).unwrap();
        assert_eq!(context.report().files_scanned, 2);
        assert!(context.report().routes >= 5, "{:?}", context.report());
        assert!(context.report().sinks >= 2, "{:?}", context.report());
        assert_eq!(context.report().languages.get("py"), Some(&2));
        assert_eq!(context.report().unsupported_files, 0);
        // Unsupported source languages are counted, never guessed at.
        fs::write(root.join("src/App.vue"), "<template><div/></template>").unwrap();
        let with_vue = SourceContext::analyze(&root).unwrap();
        assert_eq!(with_vue.report().unsupported_files, 1);
        assert_eq!(with_vue.report().unsupported_languages.get("vue"), Some(&1));
        assert!(!with_vue.report().languages.contains_key("vue"));
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn grounds_route_sink_and_payload_marker() {
        let root = sample_tree("ground");
        let context = SourceContext::analyze(&root).unwrap();
        let attack = context
            .ground_request(&event("GET", "/api/search", "q=1' or '1'='1"))
            .expect("sql marker should ground against the search route");
        assert_eq!(attack.route, "/api/search");
        assert!(attack.sinks.contains(&"sql".to_string()));
        assert!(context
            .ground_request(&event("GET", "/api/search", "q=hello+world"))
            .is_none());
        // Route in a file without a risky sink never grounds, even with a marker.
        assert!(context
            .ground_request(&event("GET", "/api/ping", "x=1' or '1'='1"))
            .is_none());
        // Sinks are associated at file level: another route in the sink file
        // is grounded too. This is a documented approximation.
        assert!(context
            .ground_request(&event("GET", "/api/health", "x=1' or '1'='1"))
            .is_some());
        // Parameterised route matches and uses the file's file sink.
        let traversal = context
            .ground_request(&event("GET", "/api/users/42", "name=../../etc/passwd"))
            .expect("file marker should ground on parameterised route");
        assert_eq!(traversal.route, "/api/users/<id>");
        assert!(traversal.sinks.contains(&"file".to_string()));
        // API-like quotes are still candidate routes; non-HTTP abstains.
        assert!(context
            .ground_request(
                &SecurityEvent::new(EventSource::Endpoint, EventType::FileCreated)
                    .with_feature("path", "/api/search")
            )
            .is_none());
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn analyzer_is_bounded_to_the_hold_band() {
        let root = sample_tree("analyzer");
        let context = Arc::new(SourceContext::analyze(&root).unwrap());
        let analyzer = SourceContextAnalyzer::new(context);
        assert_eq!(analyzer.id(), SOURCE_CONTEXT_ANALYZER_ID);
        assert!(analyzer.reliability() <= 0.50);
        assert!(100.0f32 * analyzer.reliability() < 80.0);
        let attack = event("GET", "/api/search", "q=1' or '1'='1");
        let empty = securitai_rules::RuleEvaluation::default();
        let output = analyzer
            .analyze(&AnalysisInput {
                event: &attack,
                rules: &empty,
            })
            .unwrap();
        assert_eq!(output.risk_score, 100.0);
        assert_eq!(output.recommendation, Some(Recommendation::Review));
        assert!(output
            .detail
            .as_ref()
            .and_then(|detail| detail.get("route"))
            .is_some());
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn extracts_route_local_tainted_flows_and_rotates_canary_salt() {
        let root = sample_tree("flow");
        let mut context = SourceContext::analyze(&root).unwrap();
        let flows = context.flows_for("/api/search", "src/app.py");
        assert!(
            flows
                .iter()
                .any(|flow| flow.sink == "sql" && flow.variable == "q"),
            "{flows:?}"
        );
        let route = context
            .api_map()
            .into_iter()
            .find(|route| route.route == "/api/search")
            .expect("search route");
        assert!(route.reachable);
        assert!(route.tainted_flows >= 1);
        assert!(route.flow_sinks.contains(&"sql".to_string()));
        let grounded = context
            .ground_request(&event("GET", "/api/search", "q=1' or '1'='1"))
            .expect("grounded request");
        assert!(grounded.flow.is_some());

        let before: Vec<String> = context
            .canaries()
            .into_iter()
            .map(|item| item.path)
            .collect();
        let salt = context.rotate_canary_salt();
        assert!(!salt.is_empty());
        let after: Vec<String> = context
            .canaries()
            .into_iter()
            .map(|item| item.path)
            .collect();
        assert_ne!(before, after);
        assert!(after
            .iter()
            .all(|path| path.starts_with(SOURCE_CANARY_PREFIX)));

        let seeded_a = SourceContext::analyze(&root)
            .unwrap()
            .with_canary_salt("deploy-1");
        let seeded_b = SourceContext::analyze(&root)
            .unwrap()
            .with_canary_salt("deploy-1");
        assert_eq!(seeded_a.canaries(), seeded_b.canaries());
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn lsof_output_parsers_are_deterministic() {
        let listeners = parse_lsof_listeners("p1234\ncnode\np5678\ncpython3\np1234\ncnode\n");
        assert_eq!(
            listeners,
            vec![(1234, "node".to_string()), (5678, "python3".to_string())]
        );
        assert_eq!(
            parse_lsof_field("p1234\nfcwd\nn/Users/alice/app\n", 'n').as_deref(),
            Some("/Users/alice/app")
        );
        assert!(parse_lsof_field("p1234\nfcwd\n", 'n').is_none());
    }

    #[test]
    fn route_patterns_match_literals_and_parameters() {
        assert!(route_matches("/api/search", "/api/search"));
        assert!(!route_matches("/api/search", "/api/search/extra"));
        assert!(route_matches("/api/users/:id", "/api/users/42"));
        assert!(route_matches("/api/users/{id}", "/api/users/42"));
        assert!(route_matches("/api/users/<int:id>", "/api/users/42"));
        assert!(route_matches("/files/*", "/files/a/b"));
        assert!(!route_matches("/api/users/:id", "/api/orders/42"));
    }
}

//! Securitai Security — local web dashboard (Phase 8).
//!
//! A local HTTP server bound to loopback. It exists so an operator can see
//! detections, incidents, rules, policy, traffic and quarantine state in a
//! browser without a desktop app, and can run every CLI command from the same
//! screen (the control plane lives in [`actions`]).
//!
//! ## Security model
//!
//! * binds loopback only (the caller chooses the address; `127.0.0.1` is the
//!   documented default),
//! * every `/api/*` call except `/api/health` needs `Authorization: Bearer
//!   <token>`; the token lives in `<data_dir>/dashboard-token` with mode 0600,
//! * a request whose `Host` is not loopback is refused (DNS-rebinding defence),
//! * a cross-site `Origin` is refused,
//! * responses are `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`
//!   and served with a restrictive CSP,
//! * `POST` endpoints also require the `X-Securitai-Csrf` header, which a
//!   cross-site form or `fetch` cannot send without a CORS preflight this
//!   server never approves;
//! * every control action is passed to the same binary as separate `argv`
//!   entries (never a shell), and every call is appended to the audit chain;
//! * long-running commands (gateway, agent, DNS proxy) are supervised as child
//!   processes whose output can be read and stopped from the UI.
//!
//! The UI is plain HTML + one ES module written in TypeScript and compiled to
//! `web/app.js` (`npx tsc web/app.ts --target es2020 --module es2020`). The
//! compiled file is embedded in the binary.

use securitai_runtime::{SecurityEngine, DEFAULT_POLICY_ID};
use securitai_waf::{declared_content_length, parse_head, HttpLimits};
use serde_json::json;

mod actions;
mod processes;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use std::time::Instant;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Notify;

const INDEX_HTML: &str = include_str!("../web/index.html");
const APP_JS: &str = include_str!("../web/app.js");
const HEAD_LIMIT: usize = 16 * 1024;
const BODY_LIMIT: usize = 1024 * 1024;
/// Diagnostics walk the whole database and audit chain; the dashboard polls
/// every five seconds, so never repeat that work more often than this.
const DIAGNOSTICS_TTL: Duration = Duration::from_secs(30);
/// `models_report` loads and probes the NEXUS bundle. Reuse that result while
/// the operator is on the models tab instead of reloading it every poll.
const MODELS_TTL: Duration = Duration::from_secs(30);

#[derive(Debug, Clone)]
pub struct DashboardConfig {
    pub listen: SocketAddr,
    pub token: String,
    /// Binary the control plane executes. Defaults to the running executable.
    pub cli_binary: Option<PathBuf>,
}

impl DashboardConfig {
    pub fn new(listen: SocketAddr, token: impl Into<String>) -> Self {
        Self {
            listen,
            token: token.into(),
            cli_binary: None,
        }
    }

    /// Points the control plane at a specific binary (tests).
    pub fn with_cli_binary(mut self, path: impl Into<PathBuf>) -> Self {
        self.cli_binary = Some(path.into());
        self
    }
}

/// Loopback dashboard: read views plus the CLI control plane.
pub struct Dashboard {
    engine: Arc<SecurityEngine>,
    config: DashboardConfig,
    requests: Arc<AtomicU64>,
    actions: actions::ActionRunner,
    diagnostics_cache: Mutex<Option<(Instant, serde_json::Value)>>,
    models_cache: Mutex<Option<(Instant, serde_json::Value)>>,
}

impl Dashboard {
    pub fn new(engine: Arc<SecurityEngine>, config: DashboardConfig) -> Self {
        let binary = config.cli_binary.clone().unwrap_or_else(|| {
            std::env::current_exe().unwrap_or_else(|_| PathBuf::from("securitai"))
        });
        let actions = actions::ActionRunner::new(binary, engine.config().database_path.clone());
        Self {
            engine,
            config,
            requests: Arc::new(AtomicU64::new(0)),
            actions,
            diagnostics_cache: Mutex::new(None),
            models_cache: Mutex::new(None),
        }
    }

    pub async fn bind(self: Arc<Self>) -> std::io::Result<DashboardHandle> {
        let listener = TcpListener::bind(self.config.listen).await?;
        let local_addr = listener.local_addr()?;
        let shutdown = Arc::new(Notify::new());
        let stop = shutdown.clone();
        let dashboard = self.clone();

        let join = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = stop.notified() => break,
                    accepted = listener.accept() => {
                        let Ok((stream, _peer)) = accepted else { continue };
                        let dashboard = dashboard.clone();
                        tokio::spawn(async move {
                            dashboard.serve(stream).await;
                        });
                    }
                }
            }
        });

        Ok(DashboardHandle {
            local_addr,
            token: self.config.token.clone(),
            requests: self.requests.clone(),
            shutdown,
            join,
        })
    }

    async fn serve(&self, mut stream: TcpStream) {
        self.requests.fetch_add(1, Ordering::Relaxed);
        let mut buffer = Vec::new();
        let mut chunk = [0u8; 2048];
        let head_end = loop {
            match stream.read(&mut chunk).await {
                Ok(0) => return,
                Ok(read) => buffer.extend_from_slice(&chunk[..read]),
                Err(_) => return,
            }
            if buffer.len() > HEAD_LIMIT {
                respond(&mut stream, 431, "text/plain", b"request head too large").await;
                return;
            }
            if let Some(index) = find_head_end(&buffer) {
                break index;
            }
        };

        let limits = HttpLimits::default();
        let mut request = match parse_head(&buffer[..head_end], &limits, "http", "127.0.0.1") {
            Ok(request) => request,
            Err(_) => {
                respond(&mut stream, 400, "text/plain", b"malformed request").await;
                return;
            }
        };

        if let Ok(Some(length)) = declared_content_length(&request.headers) {
            if length > BODY_LIMIT {
                respond(&mut stream, 413, "text/plain", b"request body too large").await;
                return;
            }
            let mut body: Vec<u8> = buffer[head_end..].to_vec();
            while body.len() < length {
                match stream.read(&mut chunk).await {
                    Ok(0) => break,
                    Ok(read) => body.extend_from_slice(&chunk[..read]),
                    Err(_) => break,
                }
            }
            if body.len() < length {
                respond(&mut stream, 400, "text/plain", b"incomplete request body").await;
                return;
            }
            body.truncate(length);
            request.body = body;
        }

        if !is_loopback_host(&request.host) {
            respond(
                &mut stream,
                403,
                "text/plain",
                b"dashboard only answers loopback hosts",
            )
            .await;
            return;
        }
        if let Some(origin) = request.header("origin") {
            if !origin_allowed(origin) {
                respond(
                    &mut stream,
                    403,
                    "text/plain",
                    b"cross-origin request refused",
                )
                .await;
                return;
            }
        }

        let path = request.path();
        let target = request.target.clone();
        match path.as_str() {
            "/" | "/index.html" => {
                respond(
                    &mut stream,
                    200,
                    "text/html; charset=utf-8",
                    INDEX_HTML.as_bytes(),
                )
                .await
            }
            "/app.js" => {
                respond(
                    &mut stream,
                    200,
                    "text/javascript; charset=utf-8",
                    APP_JS.as_bytes(),
                )
                .await
            }
            "/api/health" => {
                respond_json(
                    &mut stream,
                    200,
                    &json!({ "ok": true, "engine": "securitai" }),
                )
                .await
            }
            _ if path.starts_with("/api/") => {
                if !self.authorized(&request) {
                    respond_json(
                        &mut stream,
                        401,
                        &json!({ "error": "missing or invalid dashboard token" }),
                    )
                    .await;
                    return;
                }
                let method = request.method.as_str();
                if method != "GET" && method != "POST" {
                    respond_json(&mut stream, 405, &json!({ "error": "method not allowed" })).await;
                    return;
                }
                if method == "POST" && !self.csrf_ok(&request) {
                    respond_json(
                        &mut stream,
                        403,
                        &json!({ "error": "missing X-Securitai-Csrf header" }),
                    )
                    .await;
                    return;
                }
                let (status, body) = self.api(method, &path, &target, &request.body).await;
                respond_json(&mut stream, status, &body).await;
            }
            _ => respond(&mut stream, 404, "text/plain", b"not found").await,
        }
    }

    fn authorized(&self, request: &securitai_waf::ParsedRequest) -> bool {
        if let Some(header) = request.header("authorization") {
            if let Some(token) = header.strip_prefix("Bearer ") {
                return constant_time_eq(token.trim(), &self.config.token);
            }
        }
        if let Some(token) = request.header("x-securitai-token") {
            return constant_time_eq(token.trim(), &self.config.token);
        }
        false
    }

    /// Dispatches one authenticated API call: GET reads, POST executes an
    /// action from the CLI command tree.
    async fn api(
        &self,
        method: &str,
        path: &str,
        target: &str,
        body: &[u8],
    ) -> (u16, serde_json::Value) {
        match (method, path) {
            ("GET", "/api/actions") => {
                return (200, json!({ "actions": actions::catalog() }));
            }
            ("POST", "/api/actions") => return self.run_action(body).await,
            ("GET", "/api/processes") => {
                return (200, json!({ "processes": self.actions.list() }));
            }
            ("GET", other) if other.starts_with("/api/processes/") => {
                let id = &other["/api/processes/".len()..];
                return match self.actions.describe(id) {
                    Ok(value) => (200, value),
                    Err(error) => (404, json!({ "error": error })),
                };
            }
            ("POST", other) if other.starts_with("/api/processes/") => {
                let rest = &other["/api/processes/".len()..];
                let Some(id) = rest.strip_suffix("/stop") else {
                    return (404, json!({ "error": "not found" }));
                };
                return match self.actions.stop(id).await {
                    Ok(value) => (200, value),
                    Err(error) => (404, json!({ "error": error })),
                };
            }
            ("GET", other) if other.starts_with("/api/judgment/") => {
                let id = &other["/api/judgment/".len()..];
                return match self.engine.judgment_card(id) {
                    Ok(card) => match serde_json::to_value(card) {
                        Ok(value) => (200, value),
                        Err(error) => (500, json!({ "error": error.to_string() })),
                    },
                    Err(error) => (404, json!({ "error": error.to_string() })),
                };
            }
            ("POST", "/api/feedback") => return self.submit_feedback(body),
            ("GET", _) => {}
            _ => return (405, json!({ "error": "method not allowed" })),
        }
        match self.read_api(path, target) {
            Ok(value) => (200, value),
            Err(error) => (500, json!({ "error": error })),
        }
    }

    async fn run_action(&self, body: &[u8]) -> (u16, serde_json::Value) {
        let request: actions::ActionRequest = match serde_json::from_slice(body) {
            Ok(request) => request,
            Err(error) => {
                return (
                    400,
                    json!({ "error": format!("invalid action body: {error}") }),
                )
            }
        };
        let (spec, argv) = match actions::prepare(&request.name, &request.params) {
            Ok(prepared) => prepared,
            Err(error) => return (400, json!({ "error": error })),
        };
        let background = request.background || spec.long_running;
        let command_line = argv.join(" ");
        let outcome = if background {
            self.actions.start(&spec.name, &argv)
        } else {
            self.actions.run(&argv).await
        };
        let (status, value) = match outcome {
            Ok(value) => (200, value),
            Err(error) => (500, json!({ "error": error })),
        };
        let detail = value
            .get("stdout")
            .and_then(serde_json::Value::as_str)
            .map(|text| truncate(text, 500))
            .unwrap_or_default();
        let _ = self.engine.storage().append_audit(
            "dashboard",
            &format!("action:{}", spec.name),
            Some(&command_line),
            if status == 200 { "accepted" } else { "error" },
            Some(&detail),
        );
        (
            status,
            json!({
                "action": spec.name,
                "argv": argv,
                "background": background,
                "result": value,
            }),
        )
    }

    /// Records a local analyst label for one stored detection. The label is a
    /// reviewer disposition only; it never changes stored decisions or rules.
    fn submit_feedback(&self, body: &[u8]) -> (u16, serde_json::Value) {
        let payload: serde_json::Value = match serde_json::from_slice(body) {
            Ok(value) => value,
            Err(error) => {
                return (
                    400,
                    json!({ "error": format!("invalid feedback body: {error}") }),
                )
            }
        };
        let text = |key: &str| payload.get(key).and_then(serde_json::Value::as_str);
        let detection_id = text("detection_id").unwrap_or("");
        let label = text("label").unwrap_or("");
        let analyst = text("analyst").unwrap_or("");
        let note = text("note").unwrap_or("");
        match self
            .engine
            .record_feedback(detection_id, label, analyst, note)
        {
            Ok(record) => {
                let card = self.engine.judgment_card(&record.detection_id).ok();
                (
                    200,
                    json!({
                        "feedback": record,
                        "card": card,
                    }),
                )
            }
            Err(error) => (400, json!({ "error": error.to_string() })),
        }
    }

    fn csrf_ok(&self, request: &securitai_waf::ParsedRequest) -> bool {
        match request.header(actions::CSRF_HEADER) {
            Some(value) => {
                let value = value.trim();
                value == "1" || constant_time_eq(value, &self.config.token)
            }
            None => false,
        }
    }

    fn read_api(&self, path: &str, target: &str) -> Result<serde_json::Value, String> {
        let limit = query_param(target, "limit")
            .and_then(|value| value.parse::<usize>().ok())
            .unwrap_or(20)
            .clamp(1, 200);
        let storage = self.engine.storage();

        match path {
            "/api/status" => serde_json::to_value(self.engine.status().map_err(err)?).map_err(err),
            "/api/diagnostics" => self.cached_diagnostics(),
            "/api/triage" => {
                serde_json::to_value(self.engine.review_queue(limit).map_err(err)?).map_err(err)
            }
            "/api/events" => {
                let detections = storage.list_detections(limit).map_err(err)?;
                let events = storage.list_events(limit).map_err(err)?;
                Ok(json!({
                    "detections": detections,
                    "events": events.iter().map(|stored| &stored.event).collect::<Vec<_>>(),
                }))
            }
            "/api/rules" => serde_json::to_value(storage.list_rules().map_err(err)?).map_err(err),
            "/api/incidents" => {
                serde_json::to_value(storage.list_incidents(limit).map_err(err)?).map_err(err)
            }
            "/api/quarantine" => {
                serde_json::to_value(storage.list_quarantined_files(limit).map_err(err)?)
                    .map_err(err)
            }
            "/api/policy" => {
                let policy = storage
                    .load_policy(DEFAULT_POLICY_ID)
                    .map_err(err)?
                    .ok_or_else(|| "no policy installed".to_string())?;
                serde_json::to_value(policy).map_err(err)
            }
            "/api/transactions" => {
                let filter = securitai_storage::TransactionFilter {
                    host: query_param(target, "host"),
                    status: query_param(target, "status"),
                    decision: query_param(target, "decision"),
                };
                Ok(json!({
                    "overview": storage.transaction_overview().map_err(err)?,
                    "transactions": storage.list_transactions(limit, &filter).map_err(err)?,
                }))
            }
            "/api/models" => Ok(self.cached_models()),
            other if other.starts_with("/api/transactions/") => {
                let id = &other["/api/transactions/".len()..];
                let transaction = storage
                    .transaction(id)
                    .map_err(err)?
                    .ok_or_else(|| format!("no transaction '{id}'"))?;
                Ok(json!({
                    "transaction": transaction,
                    "messages": storage.transaction_messages(id).map_err(err)?,
                    "inferences": storage.transaction_inferences(id).map_err(err)?,
                }))
            }
            other => Err(format!("unknown endpoint '{other}'")),
        }
    }

    fn cached_diagnostics(&self) -> Result<serde_json::Value, String> {
        let mut cache = self
            .diagnostics_cache
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some((at, value)) = cache.as_ref() {
            if at.elapsed() < DIAGNOSTICS_TTL {
                return Ok(value.clone());
            }
        }
        let value = serde_json::to_value(self.engine.diagnostics().map_err(err)?).map_err(err)?;
        *cache = Some((Instant::now(), value.clone()));
        Ok(value)
    }

    fn cached_models(&self) -> serde_json::Value {
        let mut cache = self
            .models_cache
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some((at, value)) = cache.as_ref() {
            if at.elapsed() < MODELS_TTL {
                return value.clone();
            }
        }
        let value = models_report(self.engine.as_ref());
        *cache = Some((Instant::now(), value.clone()));
        value
    }
}

/// The A–F bundle state, for the models tab.
fn models_report(engine: &securitai_runtime::SecurityEngine) -> serde_json::Value {
    let Some(dir) = securitai_nexus::default_bundle_dir() else {
        return json!({
            "available": false,
            "reason": "no NEXUS bundle configured",
            "engine": engine.nexus_state().map(|state| state.summary()),
        });
    };
    match securitai_nexus::Runner::load(&dir) {
        Ok(runner) => {
            let mut report = securitai_nexus::availability_report(&runner);
            report["bundle_dir"] = json!(dir.display().to_string());
            report
        }
        Err(error) => json!({
            "available": false,
            "bundle_dir": dir.display().to_string(),
            "reason": error.to_string(),
        }),
    }
}

fn err(error: impl std::fmt::Display) -> String {
    error.to_string()
}

/// Handle to a running dashboard.
pub struct DashboardHandle {
    pub local_addr: SocketAddr,
    pub token: String,
    requests: Arc<AtomicU64>,
    shutdown: Arc<Notify>,
    join: tokio::task::JoinHandle<()>,
}

impl DashboardHandle {
    /// URL that carries the token in the fragment so it never reaches the
    /// server, the access log or a `Referer` header.
    pub fn url(&self) -> String {
        format!("http://{}/#token={}", self.local_addr, self.token)
    }

    pub fn requests(&self) -> u64 {
        self.requests.load(Ordering::Relaxed)
    }

    pub async fn shutdown(self) {
        self.shutdown.notify_waiters();
        let _ = tokio::time::timeout(Duration::from_secs(2), self.join).await;
    }
}

/// Loads the dashboard token, creating it on first run with mode 0600.
pub fn load_or_create_token(data_dir: &Path) -> std::io::Result<String> {
    let path: PathBuf = data_dir.join("dashboard-token");
    if let Ok(existing) = std::fs::read_to_string(&path) {
        let trimmed = existing.trim().to_string();
        if trimmed.len() >= 32 {
            return Ok(trimmed);
        }
    }
    std::fs::create_dir_all(data_dir)?;
    let token = format!(
        "{}{}",
        uuid::Uuid::new_v4().simple(),
        uuid::Uuid::new_v4().simple()
    );
    std::fs::write(&path, format!("{token}\n"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(token)
}

fn is_loopback_host(host: &str) -> bool {
    let host = host.trim();
    let host = host
        .strip_prefix('[')
        .and_then(|rest| rest.split(']').next())
        .unwrap_or(host);
    let host = host.split(':').next().unwrap_or(host);
    matches!(host, "127.0.0.1" | "localhost" | "::1") || host.starts_with("127.")
}

fn origin_allowed(origin: &str) -> bool {
    let Some(rest) = origin
        .strip_prefix("http://")
        .or_else(|| origin.strip_prefix("https://"))
    else {
        return false;
    };
    is_loopback_host(rest)
}

fn query_param(target: &str, name: &str) -> Option<String> {
    let (_, query) = target.split_once('?')?;
    for pair in query.split('&') {
        let (key, value) = pair.split_once('=')?;
        if key == name {
            return Some(securitai_waf::decode_component(value, true));
        }
    }
    None
}

fn constant_time_eq(left: &str, right: &str) -> bool {
    let left = left.as_bytes();
    let right = right.as_bytes();
    let mut difference = left.len() ^ right.len();
    for index in 0..left.len().max(right.len()) {
        let a = left.get(index).copied().unwrap_or(0);
        let b = right.get(index).copied().unwrap_or(0);
        difference |= (a ^ b) as usize;
    }
    difference == 0
}

async fn respond_json(stream: &mut TcpStream, status: u16, body: &serde_json::Value) {
    let body = serde_json::to_vec(body).unwrap_or_else(|_| b"{}".to_vec());
    respond(stream, status, "application/json", &body).await;
}

async fn respond(stream: &mut TcpStream, status: u16, content_type: &str, body: &[u8]) {
    let head = format!(
        "HTTP/1.1 {status} {}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\nContent-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; script-src 'self'; connect-src 'self'; img-src 'self' data:\r\nX-Frame-Options: DENY\r\n\r\n",
        status_text(status),
        body.len()
    );
    let _ = stream.write_all(head.as_bytes()).await;
    let _ = stream.write_all(body).await;
    let _ = stream.shutdown().await;
}

fn find_head_end(buffer: &[u8]) -> Option<usize> {
    buffer
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .map(|index| index + 4)
}

fn truncate(text: &str, limit: usize) -> String {
    if text.chars().count() <= limit {
        return text.to_string();
    }
    let mut out: String = text.chars().take(limit).collect();
    out.push('…');
    out
}

fn status_text(status: u16) -> &'static str {
    match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        413 => "Payload Too Large",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        _ => "Error",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use securitai_core::EngineConfig;

    fn workspace(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "securitai-dashboard-{label}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    async fn request(addr: SocketAddr, raw: &str) -> String {
        let mut stream = TcpStream::connect(addr).await.unwrap();
        stream.write_all(raw.as_bytes()).await.unwrap();
        let mut response = Vec::new();
        let _ = stream.read_to_end(&mut response).await;
        String::from_utf8_lossy(&response).into_owned()
    }

    fn token() -> String {
        "a".repeat(64)
    }

    #[tokio::test]
    async fn api_requires_the_token_and_serves_read_only_data() {
        let dir = workspace("api");
        let engine =
            Arc::new(SecurityEngine::bootstrap(EngineConfig::with_data_dir(&dir)).expect("engine"));
        let dashboard = Arc::new(Dashboard::new(
            engine.clone(),
            DashboardConfig::new("127.0.0.1:0".parse().unwrap(), token()),
        ));
        let handle = dashboard.bind().await.unwrap();
        let addr = handle.local_addr;

        let unauthorized = request(
            addr,
            "GET /api/status HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(unauthorized.starts_with("HTTP/1.1 401"), "{unauthorized}");

        let authorized = request(
            addr,
            &format!(
                "GET /api/status HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {}\r\nConnection: close\r\n\r\n",
                token()
            ),
        )
        .await;
        assert!(authorized.starts_with("HTTP/1.1 200"), "{authorized}");
        assert!(authorized.contains("\"tier\""), "{authorized}");
        assert!(authorized.contains("Cache-Control: no-store"));

        let health = request(
            addr,
            "GET /api/health HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(health.starts_with("HTTP/1.1 200"));
        assert!(health.contains("\"ok\":true"));

        handle.shutdown().await;
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn serves_the_ui_and_refuses_foreign_hosts_and_origins() {
        let dir = workspace("ui");
        let engine =
            Arc::new(SecurityEngine::bootstrap(EngineConfig::with_data_dir(&dir)).expect("engine"));
        let dashboard = Arc::new(Dashboard::new(
            engine,
            DashboardConfig::new("127.0.0.1:0".parse().unwrap(), token()),
        ));
        let handle = dashboard.bind().await.unwrap();
        let addr = handle.local_addr;

        let index = request(
            addr,
            "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(index.starts_with("HTTP/1.1 200"), "{index}");
        assert!(index.contains("Securitai"));
        assert!(index.contains("Content-Security-Policy"));

        let rebinding = request(
            addr,
            "GET /api/health HTTP/1.1\r\nHost: evil.example\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(rebinding.starts_with("HTTP/1.1 403"), "{rebinding}");

        let cross_origin = request(
            addr,
            "GET /api/health HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: https://evil.example\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(cross_origin.starts_with("HTTP/1.1 403"), "{cross_origin}");

        handle.shutdown().await;
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn mutations_need_the_csrf_header_and_execute_the_cli() {
        let dir = workspace("actions");
        let engine =
            Arc::new(SecurityEngine::bootstrap(EngineConfig::with_data_dir(&dir)).expect("engine"));
        // `/bin/echo` stands in for the CLI so the test checks the bridge, not
        // the engine: it exits 0 and echoes the argv it was given.
        let dashboard = Arc::new(Dashboard::new(
            engine,
            DashboardConfig::new("127.0.0.1:0".parse().unwrap(), token())
                .with_cli_binary("/bin/echo"),
        ));
        let handle = dashboard.bind().await.unwrap();
        let addr = handle.local_addr;
        let body = r#"{"name":"status"}"#;

        let without_csrf = request(
            addr,
            &format!(
                "POST /api/actions HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                token(),
                body.len()
            ),
        )
        .await;
        assert!(without_csrf.starts_with("HTTP/1.1 403"), "{without_csrf}");

        let accepted = request(
            addr,
            &format!(
                "POST /api/actions HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {}\r\nContent-Type: application/json\r\nX-Securitai-Csrf: 1\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                token(),
                body.len()
            ),
        )
        .await;
        assert!(accepted.starts_with("HTTP/1.1 200"), "{accepted}");
        assert!(accepted.contains("\"exit_code\":0"), "{accepted}");
        assert!(accepted.contains("status"), "{accepted}");

        let catalog = request(
            addr,
            &format!(
                "GET /api/actions HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {}\r\nConnection: close\r\n\r\n",
                token()
            ),
        )
        .await;
        assert!(catalog.starts_with("HTTP/1.1 200"), "{catalog}");
        assert!(catalog.contains("proxy run"), "{catalog}");

        handle.shutdown().await;
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn triage_queue_judgment_card_and_feedback_api() {
        use securitai_core::{EventSource, EventType, SecurityEvent};
        let dir = workspace("triage");
        let engine =
            Arc::new(SecurityEngine::bootstrap(EngineConfig::with_data_dir(&dir)).expect("engine"));
        let event = SecurityEvent::new(EventSource::Web, EventType::HttpRequest)
            .with_feature("method", "GET")
            .with_feature("url", "https://example.test/search")
            .with_feature("path", "/search")
            .with_feature("query", "' OR 1=1 --");
        let evaluated = engine.evaluate(&event).expect("evaluate");
        let detection_id = evaluated.detection_id.clone();
        let dashboard = Arc::new(Dashboard::new(
            engine,
            DashboardConfig::new("127.0.0.1:0".parse().unwrap(), token()),
        ));
        let handle = dashboard.bind().await.unwrap();
        let addr = handle.local_addr;

        let queue = request(
            addr,
            &format!(
                "GET /api/triage?limit=5 HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {}\r\nConnection: close\r\n\r\n",
                token()
            ),
        )
        .await;
        assert!(queue.starts_with("HTTP/1.1 200"), "{queue}");
        assert!(queue.contains("\"items\""), "{queue}");
        assert!(queue.contains(&detection_id), "{queue}");
        assert!(queue.contains("\"block_ready\""), "{queue}");
        assert!(queue.contains("\"evidence_classes\""), "{queue}");

        let card = request(
            addr,
            &format!(
                "GET /api/judgment/{detection_id} HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {}\r\nConnection: close\r\n\r\n",
                token()
            ),
        )
        .await;
        assert!(card.starts_with("HTTP/1.1 200"), "{card}");
        assert!(card.contains("recommended_action"), "{card}");
        assert!(card.contains("block_readiness"), "{card}");

        let missing = request(
            addr,
            &format!(
                "GET /api/judgment/no-such-detection HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {}\r\nConnection: close\r\n\r\n",
                token()
            ),
        )
        .await;
        assert!(missing.starts_with("HTTP/1.1 404"), "{missing}");

        let body = format!(
            "{{\"detection_id\":\"{detection_id}\",\"label\":\"confirmed_threat\",\"analyst\":\"reviewer1\",\"note\":\"verified\"}}"
        );
        let without_csrf = request(
            addr,
            &format!(
                "POST /api/feedback HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                token(),
                body.len()
            ),
        )
        .await;
        assert!(without_csrf.starts_with("HTTP/1.1 403"), "{without_csrf}");

        let accepted = request(
            addr,
            &format!(
                "POST /api/feedback HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {}\r\nContent-Type: application/json\r\nX-Securitai-Csrf: 1\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                token(),
                body.len()
            ),
        )
        .await;
        assert!(accepted.starts_with("HTTP/1.1 200"), "{accepted}");
        assert!(accepted.contains("confirmed_threat"), "{accepted}");

        let refreshed = request(
            addr,
            &format!(
                "GET /api/triage?limit=5 HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {}\r\nConnection: close\r\n\r\n",
                token()
            ),
        )
        .await;
        assert!(refreshed.contains("confirmed_threat"), "{refreshed}");

        handle.shutdown().await;
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn processes_api_includes_running_external_securitai_processes() {
        let dir = workspace("external-processes");
        let binary = dir.join("securitai");
        std::os::unix::fs::symlink("/bin/sleep", &binary).expect("symlink sleep");
        let mut child = std::process::Command::new(&binary)
            .arg("30")
            .spawn()
            .expect("spawn fake securitai process");
        let child_pid = child.id();
        let engine =
            Arc::new(SecurityEngine::bootstrap(EngineConfig::with_data_dir(&dir)).expect("engine"));
        let dashboard = Arc::new(Dashboard::new(
            engine,
            DashboardConfig::new("127.0.0.1:0".parse().unwrap(), token()),
        ));
        let handle = dashboard.bind().await.unwrap();
        let addr = handle.local_addr;

        let list = request(
            addr,
            &format!(
                "GET /api/processes HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {}\r\nConnection: close\r\n\r\n",
                token()
            ),
        )
        .await;
        let detail = request(
            addr,
            &format!(
                "GET /api/processes/os-{child_pid} HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {}\r\nConnection: close\r\n\r\n",
                token()
            ),
        )
        .await;
        let stop = request(
            addr,
            &format!(
                "POST /api/processes/os-{child_pid}/stop HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {}\r\nX-Securitai-Csrf: 1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                token()
            ),
        )
        .await;

        let _ = child.kill();
        let _ = child.wait();
        handle.shutdown().await;
        let _ = std::fs::remove_dir_all(&dir);

        assert!(list.starts_with("HTTP/1.1 200"), "{list}");
        assert!(
            list.contains(&format!("\"pid\":{child_pid}")),
            "external process missing from list: {list}"
        );
        assert!(list.contains("\"managed\":false"), "{list}");
        assert!(list.contains("\"source\":\"cli\""), "{list}");
        assert!(detail.starts_with("HTTP/1.1 200"), "{detail}");
        assert!(detail.contains("\"executable\""), "{detail}");
        assert!(stop.starts_with("HTTP/1.1 404"), "{stop}");
        assert!(stop.contains("not supervised"), "{stop}");
    }

    #[test]
    fn token_is_created_once_with_owner_only_permissions() {
        let dir = workspace("token");
        let first = load_or_create_token(&dir).unwrap();
        let second = load_or_create_token(&dir).unwrap();
        assert_eq!(first, second);
        assert!(first.len() >= 32);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(dir.join("dashboard-token"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "token file must not be group/world readable");
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

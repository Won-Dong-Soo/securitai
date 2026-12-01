//! Seruritai Security — local web dashboard (Phase 8).
//!
//! A read-only HTTP server bound to loopback. It exists so an operator can see
//! detections, incidents, rules, policy and quarantine state in a browser
//! without a desktop app.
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
//! * there is **no** state-changing endpoint, so there is no CSRF surface;
//!   mutations stay in the CLI, where they are audited.
//!
//! The UI is plain HTML + one ES module written in TypeScript and compiled to
//! `web/app.js` (`npx tsc web/app.ts --target es2020 --module es2020`). The
//! compiled file is embedded in the binary.

use serde_json::json;
use securitai_runtime::{SecurityEngine, DEFAULT_POLICY_ID};
use securitai_waf::{parse_head, HttpLimits};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Notify;

const INDEX_HTML: &str = include_str!("../web/index.html");
const APP_JS: &str = include_str!("../web/app.js");
const HEAD_LIMIT: usize = 16 * 1024;

#[derive(Debug, Clone)]
pub struct DashboardConfig {
    pub listen: SocketAddr,
    pub token: String,
}

impl DashboardConfig {
    pub fn new(listen: SocketAddr, token: impl Into<String>) -> Self {
        Self {
            listen,
            token: token.into(),
        }
    }
}

/// Read-only dashboard server.
pub struct Dashboard {
    engine: Arc<SecurityEngine>,
    config: DashboardConfig,
    requests: Arc<AtomicU64>,
}

impl Dashboard {
    pub fn new(engine: Arc<SecurityEngine>, config: DashboardConfig) -> Self {
        Self {
            engine,
            config,
            requests: Arc::new(AtomicU64::new(0)),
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
        loop {
            match stream.read(&mut chunk).await {
                Ok(0) => return,
                Ok(read) => buffer.extend_from_slice(&chunk[..read]),
                Err(_) => return,
            }
            if buffer.len() > HEAD_LIMIT {
                respond(&mut stream, 431, "text/plain", b"request head too large").await;
                return;
            }
            if buffer.windows(4).any(|window| window == b"\r\n\r\n") {
                break;
            }
        }

        let limits = HttpLimits::default();
        let request = match parse_head(&buffer, &limits, "http", "127.0.0.1") {
            Ok(request) => request,
            Err(_) => {
                respond(&mut stream, 400, "text/plain", b"malformed request").await;
                return;
            }
        };

        if !is_loopback_host(&request.host) {
            respond(&mut stream, 403, "text/plain", b"dashboard only answers loopback hosts").await;
            return;
        }
        if let Some(origin) = request.header("origin") {
            if !origin_allowed(origin) {
                respond(&mut stream, 403, "text/plain", b"cross-origin request refused").await;
                return;
            }
        }

        let path = request.path();
        let target = request.target.clone();
        match path.as_str() {
            "/" | "/index.html" => {
                respond(&mut stream, 200, "text/html; charset=utf-8", INDEX_HTML.as_bytes()).await
            }
            "/app.js" => respond(
                &mut stream,
                200,
                "text/javascript; charset=utf-8",
                APP_JS.as_bytes(),
            )
            .await,
            "/api/health" => {
                respond_json(&mut stream, 200, &json!({ "ok": true, "engine": "seruritai" })).await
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
                let body = match self.api(&path, &target) {
                    Ok(body) => body,
                    Err(error) => {
                        respond_json(&mut stream, 500, &json!({ "error": error })).await;
                        return;
                    }
                };
                respond_json(&mut stream, 200, &body).await;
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
        if let Some(token) = request.header("x-seruritai-token") {
            return constant_time_eq(token.trim(), &self.config.token);
        }
        false
    }

    fn api(&self, path: &str, target: &str) -> Result<serde_json::Value, String> {
        let limit = query_param(target, "limit")
            .and_then(|value| value.parse::<usize>().ok())
            .unwrap_or(20)
            .clamp(1, 200);
        let storage = self.engine.storage();

        match path {
            "/api/status" => serde_json::to_value(self.engine.status().map_err(err)?).map_err(err),
            "/api/diagnostics" => {
                serde_json::to_value(self.engine.diagnostics().map_err(err)?).map_err(err)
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
            "/api/quarantine" => serde_json::to_value(
                storage.list_quarantined_files(limit).map_err(err)?,
            )
            .map_err(err),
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
            "/api/models" => Ok(models_report(self.engine.as_ref())),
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
}

/// The A–E bundle state, for the models tab.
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
    let authority = host.trim();
    if let Some(bracketed) = authority.strip_prefix('[') {
        let Some((address, suffix)) = bracketed.split_once(']') else {
            return false;
        };
        if !suffix.is_empty()
            && (!suffix.starts_with(':') || suffix[1..].parse::<u16>().is_err())
        {
            return false;
        }
        return address
            .parse::<std::net::IpAddr>()
            .is_ok_and(|address| address.is_loopback());
    }

    if let Ok(address) = authority.parse::<std::net::IpAddr>() {
        return address.is_loopback();
    }

    let (hostname, port) = match authority.rsplit_once(':') {
        Some((hostname, port)) => (hostname, Some(port)),
        None => (authority, None),
    };
    if port.is_some_and(|port| port.parse::<u16>().is_err()) {
        return false;
    }
    hostname.eq_ignore_ascii_case("localhost")
        || hostname
            .parse::<std::net::IpAddr>()
            .is_ok_and(|address| address.is_loopback())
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

fn status_text(status: u16) -> &'static str {
    match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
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
            "seruritai-dashboard-{label}-{}-{}",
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

    #[test]
    fn loopback_host_check_handles_ipv4_ipv6_and_optional_ports() {
        for host in [
            "127.0.0.1",
            "127.0.0.1:8788",
            "localhost",
            "localhost:8788",
            "::1",
            "[::1]:8788",
        ] {
            assert!(is_loopback_host(host), "{host}");
        }
        for host in [
            "127.attacker.example",
            "127.0.0.1.attacker.example",
            "[::1]:invalid",
            "[::1]:8788:90",
            "[::1]garbage",
            "127.0.0.1:",
            "127.0.0.1:invalid",
            "127.0.0.1:65536",
            "127.0.0.1:8788:90",
            "192.168.1.1:8788",
            "::1:8788",
            "example.test:8788",
        ] {
            assert!(!is_loopback_host(host), "{host}");
        }
    }

    #[tokio::test]
    async fn api_requires_the_token_and_serves_read_only_data() {
        let dir = workspace("api");
        let engine = Arc::new(
            SecurityEngine::bootstrap(EngineConfig::with_data_dir(&dir)).expect("engine"),
        );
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
        let engine = Arc::new(
            SecurityEngine::bootstrap(EngineConfig::with_data_dir(&dir)).expect("engine"),
        );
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
        assert!(index.contains("Seruritai"));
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

//! Securitai Security — bidirectional web security gateway.
//!
//! Two deployment shapes share one pipeline:
//!
//! * **forward proxy** — the client points at the gateway, so any destination
//!   can be inspected (`GET http://host/path`, or `CONNECT host:443` for TLS),
//! * **reverse proxy** — the gateway sits in front of one upstream.
//!
//! Every transaction is inspected **in both directions**. A permitted request
//! does not make its response trustworthy: the response is parsed, analysed and
//! decided independently before a byte of it reaches the client.
//!
//! Honest scope:
//!
//! * HTTP/1.1. Request and response bodies are bounded by `max_inspect_body`;
//!   a larger body is analysed on its prefix and marked `truncated`.
//! * HTTPS is inspected only for hosts on `mitm_hosts`, and only with the
//!   gateway's local CA trusted by the client (never installed automatically).
//!   Every other CONNECT becomes an opaque tunnel recorded as not inspected.
//! * `enforce = false` (observe) turns every block into a hold: the traffic is
//!   forwarded and the decision is recorded as what *would* have happened.

mod smb;
pub mod tcp;
pub mod tls;

pub use tcp::{TcpProxy, TcpProxyConfig, TcpProxyHandle, TcpStatsSnapshot};

use securitai_core::Priority;
use securitai_nexus::flow::FlowObservation;
use securitai_nexus::graph::{self, HostActivity};
use securitai_nexus::http;
use securitai_nexus::pe;
use securitai_policy::PolicyDecision;
use securitai_runtime::{Direction, ProxyMode, SecurityEngine, TlsMode, TransactionMeta};
use securitai_throttle::{Admission, Scope, StoredThrottle, ThrottleConfig, ThrottleGate};
use securitai_waf::{
    build_event, build_response_event, declared_content_length, parse_head, parse_response_head,
    HttpError, HttpLimits, ParsedRequest, ParsedResponse,
};
use serde::Serialize;
use serde_json::{json, Map, Value};
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Notify;

/// Anything the gateway can speak HTTP over (plain TCP or a TLS session).
trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Stream for T {}
type BoxStream = Box<dyn Stream>;

#[derive(Debug, Clone)]
pub struct ProxyConfig {
    pub listen: SocketAddr,
    pub mode: ProxyMode,
    /// Upstream for reverse mode; forward mode resolves the request's own host.
    pub upstream: Option<SocketAddr>,
    pub limits: HttpLimits,
    pub read_timeout: Duration,
    /// Apply BLOCK to the socket. When false, blocks are recorded as holds.
    pub enforce: bool,
    /// Hosts whose TLS is terminated locally. Everything else is tunnelled.
    pub mitm_hosts: Vec<String>,
    pub ca_dir: PathBuf,
    pub max_inspect_body: usize,
    /// Temporary denial after repeated `allow_and_log` decisions.
    pub throttle: Option<ThrottleConfig>,
    /// Hold a complete download whose body hash is on the fleet blocklist.
    /// The body is saved to the encrypted vault and the client gets 403.
    pub hold_downloads: bool,
    /// Largest complete body buffered for the hold check. A body above this
    /// cap is forwarded without a hold decision.
    pub hold_max_bytes: usize,
    /// Shadow virtual-patch evaluation: only paths with this prefix (if set).
    pub shadow_scope_path: Option<String>,
    /// Shadow virtual-patch evaluation: only this client IP (if set).
    pub shadow_scope_client: Option<IpAddr>,
    /// Answer matched source canary routes locally with a decoy 404.
    pub serve_canaries: bool,
}

impl ProxyConfig {
    /// Reverse proxy in front of a fixed upstream (the Phase 3 behaviour).
    pub fn new(listen: SocketAddr, upstream: SocketAddr) -> Self {
        Self {
            listen,
            mode: ProxyMode::Reverse,
            upstream: Some(upstream),
            limits: HttpLimits::default(),
            read_timeout: Duration::from_secs(10),
            enforce: true,
            mitm_hosts: Vec::new(),
            ca_dir: std::env::temp_dir().join("securitai-ca"),
            max_inspect_body: 1024 * 1024,
            throttle: None,
            hold_downloads: false,
            hold_max_bytes: 64 * 1024 * 1024,
            shadow_scope_path: None,
            shadow_scope_client: None,
            serve_canaries: false,
        }
    }

    /// Forward proxy: the destination comes from the request.
    pub fn forward(listen: SocketAddr) -> Self {
        Self {
            listen,
            mode: ProxyMode::Forward,
            upstream: None,
            limits: HttpLimits::default(),
            read_timeout: Duration::from_secs(10),
            enforce: true,
            mitm_hosts: Vec::new(),
            ca_dir: std::env::temp_dir().join("securitai-ca"),
            max_inspect_body: 1024 * 1024,
            throttle: None,
            hold_downloads: false,
            hold_max_bytes: 64 * 1024 * 1024,
            shadow_scope_path: None,
            shadow_scope_client: None,
            serve_canaries: false,
        }
    }

    pub fn hold_downloads(mut self, enabled: bool) -> Self {
        self.hold_downloads = enabled;
        self
    }

    pub fn hold_max_bytes(mut self, bytes: usize) -> Self {
        self.hold_max_bytes = bytes.max(1);
        self
    }

    /// Limits shadow virtual-patch evaluation to requests under `prefix`.
    pub fn shadow_scope_path(mut self, prefix: Option<String>) -> Self {
        self.shadow_scope_path = prefix
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty());
        self
    }

    /// Limits shadow virtual-patch evaluation to one client address.
    pub fn shadow_scope_client(mut self, client: Option<IpAddr>) -> Self {
        self.shadow_scope_client = client;
        self
    }

    /// Answers matched source canary routes locally with a decoy 404. The
    /// request is still evaluated and recorded; only the upstream leg is skipped.
    pub fn serve_canaries(mut self, enabled: bool) -> Self {
        self.serve_canaries = enabled;
        self
    }

    pub fn observe(mut self) -> Self {
        self.enforce = false;
        self
    }

    pub fn with_ca_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.ca_dir = dir.into();
        self
    }

    pub fn mitm(mut self, hosts: Vec<String>) -> Self {
        self.mitm_hosts = hosts;
        self
    }
}

#[derive(Debug, Default)]
pub struct ProxyStats {
    pub requests: AtomicU64,
    pub blocked: AtomicU64,
    pub held: AtomicU64,
    pub throttled: AtomicU64,
    pub throttle_bans: AtomicU64,
    pub would_throttle: AtomicU64,
    pub forwarded: AtomicU64,
    pub rejected: AtomicU64,
    pub upstream_errors: AtomicU64,
    pub responses_inspected: AtomicU64,
    pub responses_blocked: AtomicU64,
    pub downloads_held: AtomicU64,
    pub downloads_would_hold: AtomicU64,
    pub tunnels: AtomicU64,
    pub mitm: AtomicU64,
    pub tls_failures: AtomicU64,
    pub canaries_served: AtomicU64,
    pub restricted: AtomicU64,
}

#[derive(Debug, Clone, Copy, Default, Serialize)]
pub struct ProxyStatsSnapshot {
    pub requests: u64,
    pub blocked: u64,
    pub held: u64,
    pub throttled: u64,
    pub throttle_bans: u64,
    pub would_throttle: u64,
    pub forwarded: u64,
    pub rejected: u64,
    pub upstream_errors: u64,
    pub responses_inspected: u64,
    pub responses_blocked: u64,
    pub downloads_held: u64,
    pub downloads_would_hold: u64,
    pub tunnels: u64,
    pub mitm: u64,
    pub tls_failures: u64,
    pub canaries_served: u64,
    pub restricted: u64,
}

/// Per-destination observation window used for the flow/graph models.
#[derive(Default)]
struct DestinationWindow {
    flows: VecDeque<FlowObservation>,
    hosts: HashMap<String, HostActivity>,
    client: HostActivity,
    /// Last completed HTTP requests per client address, for F.
    http: HashMap<String, HttpSession>,
}

/// A client's HTTP session: the last completed request rows plus the session
/// boundary markers the training data used (300 s gap, host or UA-family change).
#[derive(Default)]
struct HttpSession {
    rows: VecDeque<[f32; 16]>,
    last_ts: i64,
    started_at: i64,
    count: u32,
    host: String,
    family: &'static str,
}

impl HttpSession {
    fn starts_new(&self, timestamp: i64, host: &str, family: &'static str) -> bool {
        self.last_ts == 0
            || timestamp.saturating_sub(self.last_ts) > 300_000
            || self.host != host
            || self.family != family
    }

    fn reset(&mut self, timestamp: i64) {
        self.rows.clear();
        self.last_ts = 0;
        self.started_at = timestamp;
        self.count = 0;
    }

    /// The three temporal features for the request that is about to be scored.
    /// `count` survives the 32-row retention cap, unlike `rows.len()`.
    fn sample(&self, timestamp: i64) -> (f64, f64, f32) {
        let dt = if self.last_ts == 0 {
            0.0
        } else {
            ((timestamp.saturating_sub(self.last_ts)) as f64 / 1000.0).clamp(0.0, 3600.0)
        };
        let elapsed = if self.started_at == 0 {
            0.0
        } else {
            ((timestamp.saturating_sub(self.started_at)) as f64 / 1000.0).clamp(0.0, 3600.0)
        };
        (dt, elapsed, self.count as f32)
    }
}

fn http_row(
    request: &ParsedRequest,
    user_agent: &str,
    status: u16,
    resp_bytes: u64,
    dt_seconds: f64,
    session_elapsed_seconds: f64,
    session_position: f32,
) -> [f32; 16] {
    http::row(&http::HttpObservation {
        path: http::request_path(&request.target),
        method: &request.method,
        body_len: request.body.len(),
        user_agent,
        status,
        resp_bytes,
        dt_seconds,
        session_elapsed_seconds,
        session_position,
    })
}

/// The gateway.
pub struct Proxy {
    engine: Arc<SecurityEngine>,
    config: ProxyConfig,
    stats: Arc<ProxyStats>,
    windows: Mutex<DestinationWindow>,
    ca: Option<Arc<tls::CertificateAuthority>>,
    connector: Option<tokio_rustls::TlsConnector>,
    throttle: Mutex<Option<ThrottleGate>>,
}

impl Proxy {
    pub fn new(engine: Arc<SecurityEngine>, config: ProxyConfig) -> Self {
        tls::install_crypto_provider();
        let ca = if config.mitm_hosts.is_empty() {
            None
        } else {
            match tls::CertificateAuthority::load_or_create(&config.ca_dir) {
                Ok(ca) => Some(Arc::new(ca)),
                Err(error) => {
                    eprintln!("securitai: TLS inspection disabled: {error}");
                    None
                }
            }
        };
        let connector = ca.as_ref().and_then(|_| tls::upstream_connector().ok());
        let mut throttle = config.throttle.clone().map(ThrottleGate::new);
        if let Some(gate) = throttle.as_mut() {
            match engine
                .storage()
                .throttle_records(false, securitai_core::time::now_millis())
            {
                Ok(records) => gate.restore(records),
                Err(error) => eprintln!("securitai: cannot restore throttle bans: {error}"),
            }
        }
        Self {
            engine,
            config,
            stats: Arc::new(ProxyStats::default()),
            windows: Mutex::new(DestinationWindow::default()),
            ca,
            connector,
            throttle: Mutex::new(throttle),
        }
    }

    /// The client a request comes from. `X-Forwarded-For` is used only when
    /// the direct peer is an operator-trusted proxy.
    fn throttle_client(&self, peer: IpAddr, forwarded_for: Option<&str>) -> IpAddr {
        let guard = self
            .throttle
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard
            .as_ref()
            .map(|gate| gate.client_address(peer, forwarded_for))
            .unwrap_or(peer)
    }

    /// `Some((retry_after_ms, tarpit_ms, reason))` when the client is
    /// temporarily denied.
    fn throttle_check(&self, client: IpAddr) -> Option<(i64, i64, String)> {
        let mut guard = self
            .throttle
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let gate = guard.as_mut()?;
        match gate.admit_at(client, securitai_core::time::now_millis(), Scope::Http) {
            Admission::Admit => None,
            Admission::Reject {
                retry_after_ms,
                tarpit_ms,
                reason,
            } => Some((retry_after_ms, tarpit_ms, reason)),
        }
    }

    /// Counts one `allow_and_log` decision and persists a new ban.
    fn throttle_observe(&self, client: IpAddr) {
        let now = securitai_core::time::now_millis();
        let event = {
            let mut guard = self
                .throttle
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let Some(gate) = guard.as_mut() else {
                return;
            };
            gate.observe(client, now)
        };
        let Some(event) = event else {
            return;
        };
        if event.dry_run {
            self.stats.would_throttle.fetch_add(1, Ordering::Relaxed);
            eprintln!(
                "securitai: would throttle {} for {}s: {}",
                &event.client_key[..12.min(event.client_key.len())],
                event.duration_ms / 1000,
                event.reason
            );
            return;
        }
        self.stats.throttle_bans.fetch_add(1, Ordering::Relaxed);
        let record = StoredThrottle {
            client_key: event.client_key.clone(),
            banned_until: event.banned_until,
            strikes: event.strikes,
            last_seen: now,
            reason: event.reason.clone(),
            scope: event.scope,
        };
        if let Err(error) = self.engine.storage().save_throttle(&record) {
            eprintln!("securitai: cannot persist throttle ban: {error}");
        }
        let detail = format!(
            "scope {}; strikes {}; {}s; {}",
            event.scope.as_str(),
            event.strikes,
            event.duration_ms / 1000,
            event.reason
        );
        let _ = self.engine.storage().append_audit(
            "throttle",
            "ban",
            Some(&event.client_key),
            "success",
            Some(&detail),
        );
        eprintln!(
            "securitai: throttled {} for {}s ({} allow_and_log limit)",
            &event.client_key[..12.min(event.client_key.len())],
            event.duration_ms / 1000,
            event.reason
        );
    }

    fn shadow_in_scope(&self, path: &str, client: IpAddr) -> bool {
        if let Some(prefix) = self.config.shadow_scope_path.as_deref() {
            if !path.starts_with(prefix) {
                return false;
            }
        }
        if let Some(expected) = self.config.shadow_scope_client {
            if client != expected {
                return false;
            }
        }
        true
    }

    /// The CA certificate path, for the operator to trust explicitly.
    pub fn ca_path(&self) -> Option<PathBuf> {
        self.ca.as_ref().map(|ca| ca.ca_path())
    }

    pub async fn bind(self: Arc<Self>) -> std::io::Result<ProxyHandle> {
        let listener = TcpListener::bind(self.config.listen).await?;
        let local_addr = listener.local_addr()?;
        let shutdown = Arc::new(Notify::new());
        let stats = self.stats.clone();
        let proxy = self.clone();
        let stop = shutdown.clone();

        let expire_engine = self.engine.clone();
        let expire_stop = shutdown.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(30));
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            tick.tick().await;
            loop {
                tokio::select! {
                    _ = expire_stop.notified() => break,
                    _ = tick.tick() => {
                        if let Ok(expired) = expire_engine.expire_virtual_patches() {
                            if !expired.is_empty() {
                                eprintln!(
                                    "securitai: expired {} virtual patch rule(s): {}",
                                    expired.len(),
                                    expired.join(", ")
                                );
                            }
                        }
                    }
                }
            }
        });
        let join = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = stop.notified() => break,
                    accepted = listener.accept() => {
                        let Ok((stream, peer)) = accepted else { continue };
                        let proxy = proxy.clone();
                        let stats = proxy.stats.clone();
                        tokio::spawn(async move {
                            if proxy.handle_connection(stream, peer).await.is_err() {
                                stats.rejected.fetch_add(1, Ordering::Relaxed);
                            }
                        });
                    }
                }
            }
        });

        Ok(ProxyHandle {
            local_addr,
            stats,
            shutdown,
            join,
        })
    }

    async fn handle_connection(
        self: Arc<Self>,
        mut stream: TcpStream,
        peer: SocketAddr,
    ) -> Result<(), HttpError> {
        self.stats.requests.fetch_add(1, Ordering::Relaxed);

        let (head, mut leftover) =
            match read_head(&mut stream, self.config.limits.max_head_bytes).await {
                Ok(head) => head,
                Err(error) => {
                    respond_error(&mut stream, 431, "request head too large or incomplete").await;
                    return Err(error);
                }
            };
        let request = match parse_head(&head, &self.config.limits, "http", &peer.ip().to_string()) {
            Ok(request) => request,
            Err(error) => {
                respond_error(&mut stream, 400, "malformed request").await;
                return Err(error);
            }
        };

        if request.method == "CONNECT" {
            self.stats.mitm.fetch_add(0, Ordering::Relaxed);
            return self.handle_connect(stream, request, peer).await;
        }

        let declared = match declared_content_length(&request.headers) {
            Ok(declared) => declared.unwrap_or(0),
            Err(_) => {
                respond_error(&mut stream, 400, "ambiguous request framing").await;
                return Ok(());
            }
        };
        if declared > self.config.limits.max_body_bytes {
            respond_error(&mut stream, 413, "request body too large").await;
            return Ok(());
        }
        let mut body = Vec::with_capacity(declared.min(self.config.max_inspect_body));
        if declared > 0 {
            let from_leftover = leftover.len().min(declared);
            body.extend_from_slice(&leftover[..from_leftover]);
            leftover.clear();
            if body.len() < declared {
                let mut rest = vec![0u8; declared - body.len()];
                if read_exact_timeout(&mut stream, &mut rest, self.config.read_timeout)
                    .await
                    .is_err()
                {
                    respond_error(&mut stream, 408, "timed out reading request body").await;
                    return Ok(());
                }
                body.extend_from_slice(&rest);
            }
        }

        let mut request = request;
        request.body = body;
        self.handle_http(Box::new(stream), request, peer, TlsMode::Plain, None)
            .await
    }

    // ------------------------------------------------------------- plain HTTP

    async fn handle_http(
        self: &Arc<Self>,
        mut client: BoxStream,
        request: ParsedRequest,
        peer: SocketAddr,
        tls_mode: TlsMode,
        fixed_destination: Option<(String, u16)>,
    ) -> Result<(), HttpError> {
        let throttle_client = self.throttle_client(peer.ip(), request.header("x-forwarded-for"));
        if let Some((retry_after_ms, tarpit_ms, reason)) = self.throttle_check(throttle_client) {
            self.stats.throttled.fetch_add(1, Ordering::Relaxed);
            if tarpit_ms > 0 {
                tokio::time::sleep(Duration::from_millis(tarpit_ms as u64)).await;
            }
            respond_throttled(&mut client, retry_after_ms, &reason).await;
            return Ok(());
        }
        let started = Instant::now();
        // A decrypted CONNECT already told us where to go; the inner Host
        // header must not override it.
        let destination = fixed_destination.or_else(|| self.destination(&request));
        let (host, port) = match destination {
            Some(destination) => destination,
            None => {
                respond_error(&mut client, 400, "cannot determine destination").await;
                return Ok(());
            }
        };
        let scheme = if tls_mode == TlsMode::Plain {
            "http"
        } else {
            "https"
        };

        let meta = TransactionMeta::new(
            peer.to_string(),
            self.config.mode,
            tls_mode,
            host.clone(),
            port,
        );
        let _ = self.engine.begin_transaction(&meta);

        // ---- request direction
        let mut event = build_event(&request, &peer.ip().to_string(), Priority::Normal);
        event
            .features
            .insert("scheme".into(), Value::String(scheme.into()));
        event.features.insert(
            "transaction_id".into(),
            Value::String(meta.transaction_id.clone()),
        );
        event
            .features
            .insert("direction".into(), Value::String("request".into()));
        event.context_id = Some(format!("txn:{}", meta.transaction_id));
        sanitize_body(&mut event, &request.body);
        self.attach_features(&mut event, &host, &port, &request, &request.body);

        let request_outcome =
            match self
                .engine
                .evaluate_direction(&meta, Direction::Request, &event, &request.body)
            {
                Ok(outcome) => outcome,
                Err(error) => {
                    // Fail closed for the protected path: never relay an
                    // uninspected request.
                    respond_error(&mut client, 503, "security engine unavailable").await;
                    let _ = self.engine.finish_transaction(
                        &meta,
                        "error",
                        started.elapsed().as_millis() as i64,
                        Some(&error.to_string()),
                        0,
                        0,
                    );
                    return Ok(());
                }
            };
        let request_path = http::request_path(&request.target);
        if self.shadow_in_scope(request_path, peer.ip()) {
            let baseline_restrictive = request_outcome.decision.is_restrictive();
            if let Some(hit) = self
                .engine
                .observe_shadow_patch(&event, baseline_restrictive)
            {
                eprintln!(
                    "securitai: shadow patch candidate would {} request {} (rules: {})",
                    if hit.candidate_decision.is_restrictive() {
                        "restrict"
                    } else {
                        "allow"
                    },
                    request_path,
                    hit.matched_rule_ids.join(",")
                );
            }
        }
        if request_outcome.decision == PolicyDecision::AllowAndLog {
            self.throttle_observe(throttle_client);
        }
        let request_decision = self
            .engine
            .effective_decision(request_outcome.decision, self.config.enforce);
        if request_decision == PolicyDecision::Block {
            self.stats.blocked.fetch_add(1, Ordering::Relaxed);
            respond_blocked(&mut client, &request_outcome.reason).await;
            let _ = self.engine.finish_transaction(
                &meta,
                "request_blocked",
                started.elapsed().as_millis() as i64,
                None,
                0,
                0,
            );
            return Ok(());
        }
        if request_decision == PolicyDecision::Hold {
            self.stats.held.fetch_add(1, Ordering::Relaxed);
        }
        if self.engine.traffic_survival_mode() == securitai_runtime::SurvivalMode::Restricted {
            self.stats.restricted.fetch_add(1, Ordering::Relaxed);
            respond_error(
                &mut client,
                503,
                "restricted survival mode: audit chain invalid or no enabled rules; traffic held",
            )
            .await;
            let _ = self.engine.finish_transaction(
                &meta,
                "survival_restricted",
                started.elapsed().as_millis() as i64,
                Some("restricted survival mode"),
                0,
                0,
            );
            return Ok(());
        }
        if self.config.serve_canaries && self.engine.canary_by_path(request_path).is_some() {
            self.stats.canaries_served.fetch_add(1, Ordering::Relaxed);
            respond_decoy_not_found(&mut client).await;
            let _ = self.engine.finish_transaction(
                &meta,
                "canary_served",
                started.elapsed().as_millis() as i64,
                Some("source canary decoy response"),
                0,
                0,
            );
            return Ok(());
        }

        // ---- upstream
        let upstream_tcp = match self.connect_upstream(&host, port).await {
            Some(stream) => stream,
            None => {
                self.stats.upstream_errors.fetch_add(1, Ordering::Relaxed);
                respond_error(&mut client, 502, "upstream unavailable").await;
                let _ = self.engine.finish_transaction(
                    &meta,
                    "error",
                    started.elapsed().as_millis() as i64,
                    Some("upstream unavailable"),
                    0,
                    0,
                );
                return Ok(());
            }
        };
        // Inside a decrypted session the origin leg is TLS too, verified.
        let mut upstream: BoxStream = if tls_mode == TlsMode::Mitm {
            let connector = match self.connector.as_ref() {
                Some(connector) => connector,
                None => {
                    respond_error(&mut client, 502, "upstream TLS is not configured").await;
                    return Ok(());
                }
            };
            let server_name = match rustls::pki_types::ServerName::try_from(host.clone()) {
                Ok(name) => name,
                Err(_) => {
                    respond_error(&mut client, 502, "invalid upstream name").await;
                    return Ok(());
                }
            };
            match connector.connect(server_name, upstream_tcp).await {
                Ok(stream) => Box::new(stream) as BoxStream,
                Err(_) => {
                    self.stats.upstream_errors.fetch_add(1, Ordering::Relaxed);
                    respond_error(&mut client, 502, "upstream TLS handshake failed").await;
                    let _ = self.engine.finish_transaction(
                        &meta,
                        "error",
                        started.elapsed().as_millis() as i64,
                        Some("upstream TLS handshake failed"),
                        0,
                        0,
                    );
                    return Ok(());
                }
            }
        } else {
            Box::new(upstream_tcp) as BoxStream
        };

        let path = forwarded_target(&request);
        let mut head = format!("{} {} {}\r\n", request.method, path, request.version);
        for (name, value) in &request.headers {
            if is_hop_by_hop_request(name) {
                continue;
            }
            head.push_str(name);
            head.push_str(": ");
            head.push_str(value);
            head.push_str("\r\n");
        }
        head.push_str(&format!("Content-Length: {}\r\n", request.body.len()));
        head.push_str("Connection: close\r\n\r\n");
        if upstream.write_all(head.as_bytes()).await.is_err()
            || upstream.write_all(&request.body).await.is_err()
        {
            self.stats.upstream_errors.fetch_add(1, Ordering::Relaxed);
            respond_error(&mut client, 502, "upstream write failed").await;
            let _ = self.engine.finish_transaction(
                &meta,
                "error",
                started.elapsed().as_millis() as i64,
                Some("upstream write failed"),
                0,
                0,
            );
            return Ok(());
        }

        // ---- response direction
        let (raw_head, leftover) =
            match read_head(&mut upstream, self.config.limits.max_head_bytes).await {
                Ok(value) => value,
                Err(error) => {
                    self.stats.upstream_errors.fetch_add(1, Ordering::Relaxed);
                    respond_error(&mut client, 502, "upstream returned no valid response").await;
                    let _ = self.engine.finish_transaction(
                        &meta,
                        "error",
                        started.elapsed().as_millis() as i64,
                        Some(&format!("upstream head: {error}")),
                        request.body.len() as i64,
                        0,
                    );
                    return Ok(());
                }
            };
        let mut response = match parse_response_head(&raw_head, &self.config.limits) {
            Ok(response) => response,
            Err(_) => {
                respond_error(&mut client, 502, "upstream response was malformed").await;
                let _ = self.engine.finish_transaction(
                    &meta,
                    "error",
                    started.elapsed().as_millis() as i64,
                    Some("upstream response malformed"),
                    0,
                    0,
                );
                return Ok(());
            }
        };

        let streaming = response.is_streaming();
        let chunked = response
            .header("transfer-encoding")
            .map(|value| {
                value
                    .split(',')
                    .any(|token| token.trim().eq_ignore_ascii_case("chunked"))
            })
            .unwrap_or(false);
        let response_length = declared_content_length(&response.headers).ok().flatten();
        // A hold decision needs the whole body. When the feature is on, read
        // up to its own (usually larger) cap so chunked and oversized
        // downloads can be hashed; analysis still sees `max_inspect_body`.
        let hold_check = self.config.hold_downloads && is_download(&response, &request);
        let read_limit = if hold_check {
            self.config.hold_max_bytes.max(self.config.max_inspect_body)
        } else {
            self.config.max_inspect_body
        };
        let mut rest_stream = Vec::new();
        let mut response_complete = false;
        let mut held_body: Option<Vec<u8>> = None;
        if streaming {
            // Event streams and upgrades never have a known end, so they are
            // decided on the head and relayed untouched.
            rest_stream.extend_from_slice(&leftover);
        } else {
            let (buffered, rest) = self.read_body(&mut upstream, leftover, read_limit).await;
            response.body = buffered;
            rest_stream = rest;
            // The buffered prefix alone does not prove EOF. With a declared
            // length, compare against it; without one, an exactly-full read
            // may still have unread bytes, so keep copying until close.
            response_complete = match response_length {
                Some(length) => response.body.len() + rest_stream.len() >= length,
                None => response.body.len() < read_limit,
            };
            if hold_check && response_complete {
                let mut whole = response.body.clone();
                whole.extend_from_slice(&rest_stream);
                // Chunk framing is not file content; decode it before hashing.
                held_body = if chunked {
                    decode_chunked(&whole)
                } else {
                    Some(whole)
                };
                // Analyse at most the inspection budget, but keep every
                // buffered byte for delivery.
                if response.body.len() > self.config.max_inspect_body {
                    let tail = response.body.split_off(self.config.max_inspect_body);
                    rest_stream.splice(0..0, tail);
                    response.truncated = true;
                }
            } else if !response_complete {
                response.truncated = true;
            }
        }
        self.stats
            .responses_inspected
            .fetch_add(1, Ordering::Relaxed);

        let mut response_event = build_response_event(
            &response,
            &request,
            &peer.ip().to_string(),
            &meta.transaction_id,
            Priority::Normal,
        );
        sanitize_body(&mut response_event, &response.body);
        self.attach_features(&mut response_event, &host, &port, &request, &response.body);

        let response_outcome = self.engine.evaluate_direction(
            &meta,
            Direction::Response,
            &response_event,
            &response.body,
        );

        let response_decision = match &response_outcome {
            Ok(outcome) => self
                .engine
                .effective_decision(outcome.decision, self.config.enforce),
            Err(_) => PolicyDecision::AllowAndLog,
        };

        if response_decision == PolicyDecision::Block {
            self.stats.responses_blocked.fetch_add(1, Ordering::Relaxed);
            let reason = response_outcome
                .as_ref()
                .map(|outcome| outcome.reason.clone())
                .unwrap_or_else(|_| "response blocked".to_string());
            respond_blocked(&mut client, &reason).await;
            let _ = self.engine.finish_transaction(
                &meta,
                "response_blocked",
                started.elapsed().as_millis() as i64,
                None,
                request.body.len() as i64,
                0,
            );
            return Ok(());
        }

        // A complete download whose exact body hash is on the fleet blocklist
        // is copied to the encrypted vault before it reaches the client. Only
        // whole bodies qualify: a truncated prefix cannot prove what the file is.
        if let Some(body) = held_body.as_deref().filter(|body| !body.is_empty()) {
            let sha256 = securitai_core::hash::sha256_hex(body);
            if let Ok(true) = self.engine.is_blocked_hash(&sha256) {
                if !self.config.enforce {
                    self.stats
                        .downloads_would_hold
                        .fetch_add(1, Ordering::Relaxed);
                } else {
                    let name = format!("{host}{}", request.target);
                    let reason =
                        format!("fleet blocklist: hash {sha256} was contained on another host");
                    match self.engine.hold_download(&name, body, &reason, "proxy") {
                        Ok(record) => {
                            self.stats.downloads_held.fetch_add(1, Ordering::Relaxed);
                            respond_blocked(
                                &mut client,
                                &format!(
                                    "download held as {} (fleet blocklist)",
                                    record.containment_id
                                ),
                            )
                            .await;
                            let _ = self.engine.finish_transaction(
                                &meta,
                                "download_held",
                                started.elapsed().as_millis() as i64,
                                Some("download body on the fleet blocklist"),
                                request.body.len() as i64,
                                0,
                            );
                            return Ok(());
                        }
                        Err(error) => {
                            // Do not deliver a known-contained body when the
                            // vault cannot take it: fail closed, not open.
                            respond_error(
                                &mut client,
                                503,
                                &format!("download hold failed: {error}"),
                            )
                            .await;
                            let _ = self.engine.finish_transaction(
                                &meta,
                                "error",
                                started.elapsed().as_millis() as i64,
                                Some("download hold failed"),
                                request.body.len() as i64,
                                0,
                            );
                            return Ok(());
                        }
                    }
                }
            }
        }

        // ---- deliver
        // `response.body` is only the inspected prefix when the upstream body
        // is larger than `max_inspect_body`. Preserve the upstream framing so
        // the browser receives the whole body, not a 1 MiB truncated slice.
        let mut out = format!(
            "HTTP/1.1 {} {}\r\n",
            response.status,
            if response.reason.is_empty() {
                "OK"
            } else {
                response.reason.as_str()
            }
        );
        for (name, value) in &response.headers {
            if is_hop_by_hop_response(name) {
                continue;
            }
            out.push_str(name);
            out.push_str(": ");
            out.push_str(value);
            out.push_str("\r\n");
        }
        if let Some(encoding) = response.header("transfer-encoding") {
            out.push_str(&format!("Transfer-Encoding: {encoding}\r\n"));
        } else if let Some(length) = response_length {
            out.push_str(&format!("Content-Length: {length}\r\n"));
        }
        // Without Content-Length or chunked framing, close is the delimiter.
        out.push_str("Connection: close\r\n\r\n");
        let _ = client.write_all(out.as_bytes()).await;
        let _ = client.write_all(&response.body).await;
        let mut sent = response.body.len();
        if !rest_stream.is_empty() {
            sent += rest_stream.len();
            let _ = client.write_all(&rest_stream).await;
        }
        if !response_complete {
            if let Ok(copied) = tokio::io::copy(&mut upstream, &mut client).await {
                sent += copied as usize;
            }
        }
        let _ = client.shutdown().await;
        self.stats.forwarded.fetch_add(1, Ordering::Relaxed);

        self.observe(
            &host,
            &port,
            &request,
            &response,
            &meta,
            &peer.ip().to_string(),
            event.timestamp,
        );
        let _ = self.engine.finish_transaction(
            &meta,
            "completed",
            started.elapsed().as_millis() as i64,
            None,
            request.body.len() as i64,
            sent as i64,
        );
        Ok(())
    }

    // -------------------------------------------------------------- CONNECT

    async fn handle_connect(
        self: &Arc<Self>,
        mut stream: TcpStream,
        request: ParsedRequest,
        peer: SocketAddr,
    ) -> Result<(), HttpError> {
        let Some((host, port)) = split_authority(&request.target) else {
            respond_error(&mut stream, 400, "CONNECT target must be host:port").await;
            return Ok(());
        };

        let intercept = self
            .config
            .mitm_hosts
            .iter()
            .any(|allowed| allowed.eq_ignore_ascii_case(&host));

        let started = Instant::now();
        if !intercept {
            let meta = TransactionMeta::new(
                peer.to_string(),
                self.config.mode,
                TlsMode::Tunnel,
                host.clone(),
                port,
            );
            let _ = self.engine.begin_transaction(&meta);
            // Recorded, never inspected: this is the honest default.
            self.stats.tunnels.fetch_add(1, Ordering::Relaxed);
            let _ = stream
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await;
            let mut upstream = match self.connect_upstream(&host, port).await {
                Some(stream) => stream,
                None => {
                    let _ = self.engine.finish_transaction(
                        &meta,
                        "error",
                        started.elapsed().as_millis() as i64,
                        Some("upstream unavailable"),
                        0,
                        0,
                    );
                    return Ok(());
                }
            };
            let (sent, received) =
                match tokio::io::copy_bidirectional(&mut stream, &mut upstream).await {
                    Ok((a, b)) => (a as i64, b as i64),
                    Err(error) => {
                        let _ = self.engine.finish_transaction(
                            &meta,
                            "error",
                            started.elapsed().as_millis() as i64,
                            Some(&error.to_string()),
                            0,
                            0,
                        );
                        return Ok(());
                    }
                };
            let _ = self.engine.finish_transaction(
                &meta,
                "tunneled",
                started.elapsed().as_millis() as i64,
                None,
                sent,
                received,
            );
            return Ok(());
        }

        // ---- MITM path
        let Some(ca) = self.ca.clone() else {
            respond_error(&mut stream, 501, "TLS inspection is not configured").await;
            return Ok(());
        };
        if self.connector.is_none() {
            respond_error(&mut stream, 501, "TLS inspection is not configured").await;
            return Ok(());
        }
        let _ = stream
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await;
        let acceptor = match ca.acceptor_for(&host) {
            Ok(acceptor) => acceptor,
            Err(error) => {
                eprintln!("securitai: certificate for {host} failed: {error}");
                respond_error(&mut stream, 500, "cannot issue a certificate").await;
                return Ok(());
            }
        };
        let tls_stream =
            match tokio::time::timeout(self.config.read_timeout, acceptor.accept(stream)).await {
                Ok(Ok(stream)) => stream,
                _ => {
                    // The client refused our certificate (pin, or no trust). This is
                    // a finding to report, not a reason to bypass anything.
                    self.stats.tls_failures.fetch_add(1, Ordering::Relaxed);
                    let rejected = TransactionMeta::new(
                        peer.to_string(),
                        self.config.mode,
                        TlsMode::Mitm,
                        host.clone(),
                        port,
                    );
                    let _ = self.engine.begin_transaction(&rejected);
                    let _ = self.engine.finish_transaction(
                        &rejected,
                        "tls_client_rejected",
                        started.elapsed().as_millis() as i64,
                        Some("client aborted the TLS handshake after our certificate"),
                        0,
                        0,
                    );
                    return Ok(());
                }
            };

        // Read the decrypted request and inspect it like plain HTTP.
        let mut boxed: BoxStream = Box::new(tls_stream);
        let (head, leftover) = match read_head(&mut boxed, self.config.limits.max_head_bytes).await
        {
            Ok(value) => value,
            Err(_) => return Ok(()),
        };
        let mut request = match parse_head(&head, &self.config.limits, "https", &host) {
            Ok(request) => request,
            Err(_) => {
                respond_error(&mut boxed, 400, "malformed request inside TLS").await;
                return Ok(());
            }
        };
        let declared = declared_content_length(&request.headers)
            .ok()
            .flatten()
            .unwrap_or(0);
        if declared > self.config.max_inspect_body {
            respond_error(&mut boxed, 413, "request body too large").await;
            return Ok(());
        }
        let mut body = leftover;
        body.truncate(declared);
        if body.len() < declared {
            let mut rest = vec![0u8; declared - body.len()];
            if read_exact_timeout(&mut boxed, &mut rest, self.config.read_timeout)
                .await
                .is_err()
            {
                return Ok(());
            }
            body.extend_from_slice(&rest);
        }
        request.body = body;
        self.handle_http(boxed, request, peer, TlsMode::Mitm, Some((host, port)))
            .await
    }

    // ------------------------------------------------------------- internals

    fn destination(&self, request: &ParsedRequest) -> Option<(String, u16)> {
        if let Some(rest) = request.target.strip_prefix("http://") {
            let authority = rest.split('/').next().unwrap_or(rest);
            return split_authority(authority).map(|(host, port)| (host, port_or(port, 80)));
        }
        if let Some(rest) = request.target.strip_prefix("https://") {
            let authority = rest.split('/').next().unwrap_or(rest);
            return split_authority(authority).map(|(host, port)| (host, port_or(port, 443)));
        }
        match self.config.mode {
            ProxyMode::Reverse => {
                // The destination is the configured upstream, not the Host the
                // client sent (which names the gateway itself).
                let upstream = self.config.upstream?;
                Some((upstream.ip().to_string(), upstream.port()))
            }
            ProxyMode::Forward => {
                if request.host.is_empty() {
                    None
                } else {
                    Some((request.host.clone(), 80))
                }
            }
        }
    }

    async fn connect_upstream(&self, host: &str, port: u16) -> Option<TcpStream> {
        let target = match self.config.mode {
            ProxyMode::Reverse => match self.config.upstream {
                Some(upstream) => upstream,
                None => return None,
            },
            ProxyMode::Forward => {
                let mut resolved = match tokio::time::timeout(
                    self.config.read_timeout,
                    tokio::net::lookup_host((host, port)),
                )
                .await
                {
                    Ok(Ok(iter)) => iter,
                    _ => return None,
                };
                resolved.next()?
            }
        };
        match tokio::time::timeout(self.config.read_timeout, TcpStream::connect(target)).await {
            Ok(Ok(stream)) => Some(stream),
            _ => None,
        }
    }

    /// Reads a response body up to `limit`, returning the buffered part and any
    /// bytes that were read but not inspected.
    async fn read_body<S: AsyncRead + Unpin>(
        &self,
        upstream: &mut S,
        mut buffered: Vec<u8>,
        limit: usize,
    ) -> (Vec<u8>, Vec<u8>) {
        if buffered.len() >= limit {
            let rest = buffered.split_off(limit);
            return (buffered, rest);
        }
        let mut chunk = vec![0u8; 16 * 1024];
        while buffered.len() < limit {
            match upstream.read(&mut chunk).await {
                Ok(0) => break,
                Ok(read) => {
                    let room = limit - buffered.len();
                    let take = read.min(room);
                    buffered.extend_from_slice(&chunk[..take]);
                    if take < read {
                        return (buffered, chunk[take..read].to_vec());
                    }
                }
                Err(_) => break,
            }
        }
        (buffered, Vec::new())
    }

    /// Adds the model inputs the proxy is able to observe.
    fn attach_features(
        &self,
        event: &mut securitai_core::SecurityEvent,
        host: &str,
        port: &u16,
        request: &ParsedRequest,
        body: &[u8],
    ) {
        // A: PE payloads only. The 97-dimension vector is recomputed here
        // because the event carries text, not bytes.
        if !body.is_empty() && pe::looks_like_pe(body) {
            if let Some(features) = pe::ember_features(body) {
                event.features.insert(
                    "pe_features".into(),
                    Value::Array(
                        features
                            .iter()
                            .map(|value| json!(value))
                            .collect::<Vec<_>>(),
                    ),
                );
                event.features.insert(
                    "pe_sha256".into(),
                    Value::String(securitai_core::hash::sha256_hex(body)),
                );
            }
        }

        let mut window = self
            .windows
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        // On the request path the response has not been read yet: reporting
        // the request body as backward bytes would invent a down/up ratio of
        // 1 for every upload. Only the response event knows that direction.
        let response_side = event.feature_str("direction") == Some("response");
        let now = FlowObservation {
            dst_port: *port,
            duration_us: 0,
            bytes_fwd: request.body.len() as u64,
            bytes_bwd: if response_side { body.len() as u64 } else { 0 },
            request_count: 1,
            more_fragments: false,
        };
        event.features.insert(
            "flow_now".into(),
            json!({
                "dst_port": now.dst_port,
                "duration_us": now.duration_us,
                "bytes_fwd": now.bytes_fwd,
                "bytes_bwd": now.bytes_bwd,
                "requests": now.request_count,
            }),
        );
        // B is a sequence model whose newest timestep is the request being
        // decided, so the current observation is appended after the completed
        // flows. Dropping it made B skip the first request entirely and score
        // a window that ended at the previous one.
        let sequence = flow_sequence(&window.flows, now);
        let history: Vec<Value> = sequence
            .iter()
            .map(|flow| {
                json!({
                    "dst_port": flow.dst_port,
                    "duration_us": flow.duration_us,
                    "bytes_fwd": flow.bytes_fwd,
                    "bytes_bwd": flow.bytes_bwd,
                    "requests": flow.request_count,
                })
            })
            .collect();
        event
            .features
            .insert("flow_window".into(), Value::Array(history));
        if let Some(graph) = graph::build(
            &window.client,
            &window.hosts.values().cloned().collect::<Vec<_>>(),
        ) {
            let mut map = Map::new();
            map.insert("x_width".into(), json!(17));
            map.insert(
                "x".into(),
                Value::Array(graph.x.iter().map(|value| json!(value)).collect()),
            );
            map.insert(
                "src".into(),
                Value::Array(graph.src.iter().map(|value| json!(value)).collect()),
            );
            map.insert(
                "dst".into(),
                Value::Array(graph.dst.iter().map(|value| json!(value)).collect()),
            );
            map.insert(
                "weight".into(),
                Value::Array(graph.weight.iter().map(|value| json!(value)).collect()),
            );
            event
                .features
                .insert("host_graph".into(), Value::Object(map));
        }

        // F: HTTP-native sequence. Built on the request path only, because the
        // decision is made before the response exists. A full 16-request
        // window is required; a session that has not reached 16 completed
        // requests leaves the model not applicable rather than padding with
        // invented history.
        if !response_side {
            let client = event
                .feature_str("remote_address")
                .unwrap_or("-")
                .to_string();
            let user_agent = request.header("user-agent").unwrap_or("");
            let family = http::ua_family(user_agent);
            let session_host = if request.host.is_empty() {
                host
            } else {
                &request.host
            };
            let session = window.http.entry(client).or_default();
            if session.starts_new(event.timestamp, session_host, family) {
                session.reset(event.timestamp);
            }
            let (dt_seconds, session_elapsed, session_position) = session.sample(event.timestamp);
            let current = http_row(
                request,
                user_agent,
                0,
                0,
                dt_seconds,
                session_elapsed,
                session_position,
            );
            let mut rows: Vec<[f32; 16]> =
                session.rows.iter().rev().take(15).rev().copied().collect();
            rows.push(current);
            if rows.len() == 16 {
                let values: Vec<f32> = rows.iter().flat_map(|row| row.iter().copied()).collect();
                event.features.insert(
                    "http_window".into(),
                    json!({"time": 16, "width": 16, "values": values}),
                );
            }
            session.host = session_host.to_string();
            session.family = family;
        }
    }

    /// Updates the observation window after a completed transaction.
    #[allow(clippy::too_many_arguments)]
    fn observe(
        &self,
        host: &str,
        port: &u16,
        request: &ParsedRequest,
        response: &ParsedResponse,
        meta: &TransactionMeta,
        remote_address: &str,
        request_ts: i64,
    ) {
        let mut window = self
            .windows
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        window.flows.push_back(FlowObservation {
            dst_port: *port,
            duration_us: 0,
            bytes_fwd: request.body.len() as u64,
            bytes_bwd: response.body.len() as u64,
            request_count: 1,
            more_fragments: false,
        });
        while window.flows.len() > 32 {
            window.flows.pop_front();
        }

        let entry = window.hosts.entry(host.to_string()).or_default();
        entry.requests += 1;
        entry.responses += 1;
        match response.status / 100 {
            2 => entry.success += 1,
            3 => entry.redirects += 1,
            4 => entry.client_errors += 1,
            5 => entry.server_errors += 1,
            _ => {}
        }
        entry.bytes_out += request.body.len() as u64;
        entry.bytes_in += response.body.len() as u64;
        entry.methods[graph::method_slot(&request.method)] += 1;
        entry.distinct_paths = entry.distinct_paths.saturating_add(1);
        if meta.tls_mode != TlsMode::Plain {
            entry.tls_requests += 1;
        }
        entry.total_latency_ms += 1;

        // F: record the completed request with the response values the next
        // window is allowed to see. The current request itself was scored
        // response-blind, before these values existed.
        let user_agent = request.header("user-agent").unwrap_or("");
        let family = http::ua_family(user_agent);
        let session_host = if request.host.is_empty() {
            host
        } else {
            &request.host
        };
        let session = window.http.entry(remote_address.to_string()).or_default();
        if session.starts_new(request_ts, session_host, family) {
            session.reset(request_ts);
        }
        let (dt_seconds, session_elapsed, session_position) = session.sample(request_ts);
        let resp_bytes = response
            .header("content-length")
            .and_then(|value| value.trim().parse::<u64>().ok())
            .unwrap_or(response.body.len() as u64);
        session.rows.push_back(http_row(
            request,
            user_agent,
            response.status,
            resp_bytes,
            dt_seconds,
            session_elapsed,
            session_position,
        ));
        while session.rows.len() > 32 {
            session.rows.pop_front();
        }
        session.count += 1;
        session.last_ts = request_ts;
        session.host = session_host.to_string();
        session.family = family;
    }

    pub fn stats(&self) -> ProxyStatsSnapshot {
        snapshot(&self.stats)
    }
}

fn snapshot(stats: &ProxyStats) -> ProxyStatsSnapshot {
    ProxyStatsSnapshot {
        requests: stats.requests.load(Ordering::Relaxed),
        blocked: stats.blocked.load(Ordering::Relaxed),
        held: stats.held.load(Ordering::Relaxed),
        throttled: stats.throttled.load(Ordering::Relaxed),
        throttle_bans: stats.throttle_bans.load(Ordering::Relaxed),
        would_throttle: stats.would_throttle.load(Ordering::Relaxed),
        forwarded: stats.forwarded.load(Ordering::Relaxed),
        rejected: stats.rejected.load(Ordering::Relaxed),
        upstream_errors: stats.upstream_errors.load(Ordering::Relaxed),
        responses_inspected: stats.responses_inspected.load(Ordering::Relaxed),
        responses_blocked: stats.responses_blocked.load(Ordering::Relaxed),
        downloads_held: stats.downloads_held.load(Ordering::Relaxed),
        downloads_would_hold: stats.downloads_would_hold.load(Ordering::Relaxed),
        tunnels: stats.tunnels.load(Ordering::Relaxed),
        mitm: stats.mitm.load(Ordering::Relaxed),
        tls_failures: stats.tls_failures.load(Ordering::Relaxed),
        canaries_served: stats.canaries_served.load(Ordering::Relaxed),
        restricted: stats.restricted.load(Ordering::Relaxed),
    }
}

/// Binary payloads (a PE upload, an image, a compressed archive) cannot be
/// carried as event text: NUL bytes are rejected by event validation. The bytes
/// are still analysed (model A reads `pe_features`) and stored, so the event
/// keeps a digest and a flag instead of a mangled string.
fn is_hop_by_hop_request(name: &str) -> bool {
    [
        "connection",
        "proxy-connection",
        "keep-alive",
        "transfer-encoding",
        "content-length",
        "upgrade",
        "proxy-authorization",
    ]
    .iter()
    .any(|candidate| name.eq_ignore_ascii_case(candidate))
}

fn is_hop_by_hop_response(name: &str) -> bool {
    [
        "connection",
        "keep-alive",
        "transfer-encoding",
        "content-length",
    ]
    .iter()
    .any(|candidate| name.eq_ignore_ascii_case(candidate))
}

fn sanitize_body(event: &mut securitai_core::SecurityEvent, body: &[u8]) {
    if !body.contains(&0) {
        return;
    }
    event.features.remove("body");
    event
        .features
        .insert("body_binary".into(), Value::Bool(true));
    event.features.insert(
        "body_sha256".into(),
        Value::String(securitai_core::hash::sha256_hex(body)),
    );
    event
        .features
        .insert("body_size".into(), Value::from(body.len() as i64));
}

/// The newest 16 observations, ending with the request being decided.
fn flow_sequence(
    history: &VecDeque<FlowObservation>,
    now: FlowObservation,
) -> Vec<FlowObservation> {
    const WINDOW: usize = 16;
    let mut sequence: Vec<FlowObservation> = history
        .iter()
        .rev()
        .take(WINDOW - 1)
        .rev()
        .copied()
        .collect();
    sequence.push(now);
    sequence
}

fn port_or(port: u16, default: u16) -> u16 {
    if port == 0 {
        default
    } else {
        port
    }
}

fn split_authority(authority: &str) -> Option<(String, u16)> {
    let authority = authority.rsplit('@').next().unwrap_or(authority);
    if let Some((host, port)) = authority.rsplit_once(':') {
        if let Ok(port) = port.parse::<u16>() {
            if host.is_empty() {
                return None;
            }
            return Some((host.trim_matches(['[', ']']).to_string(), port));
        }
    }
    Some((authority.trim_matches(['[', ']']).to_string(), 0))
}

fn forwarded_target(request: &ParsedRequest) -> String {
    for prefix in ["http://", "https://"] {
        if let Some(rest) = request.target.strip_prefix(prefix) {
            return match rest.find('/') {
                Some(index) => rest[index..].to_string(),
                None => "/".to_string(),
            };
        }
    }
    request.target.clone()
}

/// Handle to a running proxy.
pub struct ProxyHandle {
    pub local_addr: SocketAddr,
    stats: Arc<ProxyStats>,
    shutdown: Arc<Notify>,
    join: tokio::task::JoinHandle<()>,
}

impl ProxyHandle {
    pub fn stats(&self) -> ProxyStatsSnapshot {
        snapshot(&self.stats)
    }

    /// Stops accepting new connections.
    pub async fn shutdown(self) {
        self.shutdown.notify_waiters();
        let _ = tokio::time::timeout(Duration::from_secs(2), self.join).await;
    }
}

async fn read_head<S: AsyncRead + Unpin>(
    stream: &mut S,
    limit: usize,
) -> Result<(Vec<u8>, Vec<u8>), HttpError> {
    let mut buffer = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];
    loop {
        let read = stream
            .read(&mut chunk)
            .await
            .map_err(|_| HttpError::HeadTooLarge(limit))?;
        if read == 0 {
            return Err(HttpError::HeadTooLarge(limit));
        }
        buffer.extend_from_slice(&chunk[..read]);
        if buffer.len() > limit {
            return Err(HttpError::HeadTooLarge(limit));
        }
        if let Some(position) = find_head_end(&buffer) {
            let leftover = buffer[position + 4..].to_vec();
            buffer.truncate(position);
            return Ok((buffer, leftover));
        }
    }
}

fn find_head_end(buffer: &[u8]) -> Option<usize> {
    buffer.windows(4).position(|window| window == b"\r\n\r\n")
}

async fn read_exact_timeout<S: AsyncRead + Unpin>(
    stream: &mut S,
    buffer: &mut [u8],
    timeout: Duration,
) -> Result<(), ()> {
    match tokio::time::timeout(timeout, stream.read_exact(buffer)).await {
        Ok(Ok(_)) => Ok(()),
        _ => Err(()),
    }
}

async fn respond_decoy_not_found<S: AsyncWrite + Unpin>(stream: &mut S) {
    // Deliberately indistinguishable from an ordinary missing route: no
    // Securitai header, no canary identifier and no hint that it was recorded.
    let body = "Not Found";
    let response = format!(
        "HTTP/1.1 404 Not Found\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\nCache-Control: no-store\r\n\r\n{}",
        body.len(),
        body
    );
    let _ = stream.write_all(response.as_bytes()).await;
    let _ = stream.shutdown().await;
}

async fn respond_error<S: AsyncWrite + Unpin>(stream: &mut S, status: u16, message: &str) {
    let body = format!("{{\"error\":\"{message}\",\"engine\":\"securitai\"}}");
    let response = format!(
        "HTTP/1.1 {status} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\nCache-Control: no-store\r\n\r\n{}",
        status_text(status),
        body.len(),
        body
    );
    let _ = stream.write_all(response.as_bytes()).await;
    let _ = stream.shutdown().await;
}

async fn respond_throttled<S: AsyncWrite + Unpin>(
    stream: &mut S,
    retry_after_ms: i64,
    reason: &str,
) {
    let retry_after_seconds = ((retry_after_ms.max(0) + 999) / 1000).max(1);
    let body = format!(
        "{{\"throttled\":true,\"engine\":\"securitai\",\"retry_after_ms\":{retry_after_ms},\"reason\":{}}}",
        serde_json::to_string(reason).unwrap_or_else(|_| "\"throttled\"".to_string())
    );
    let response = format!(
        "HTTP/1.1 429 Too Many Requests\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\nCache-Control: no-store\r\nRetry-After: {retry_after_seconds}\r\nX-Securitai-Decision: throttle\r\nX-Securitai-Gate: throttle\r\n\r\n{}",
        body.len(),
        body
    );
    let _ = stream.write_all(response.as_bytes()).await;
    let _ = stream.shutdown().await;
}

/// Decodes one complete HTTP/1.1 chunked body. Returns `None` when the stream
/// is incomplete or malformed, so a partial body never looks like a whole file.
fn decode_chunked(raw: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut position = 0;
    loop {
        let line_end = raw[position..]
            .windows(2)
            .position(|window| window == b"\r\n")?
            + position;
        let size_line = std::str::from_utf8(&raw[position..line_end]).ok()?;
        let size = usize::from_str_radix(size_line.split(';').next()?.trim(), 16).ok()?;
        position = line_end + 2;
        if size == 0 {
            return Some(out);
        }
        let end = position.checked_add(size)?;
        if end > raw.len() {
            return None;
        }
        out.extend_from_slice(&raw[position..end]);
        if raw.get(end..end + 2)? != b"\r\n" {
            return None;
        }
        position = end + 2;
    }
}

/// True for bodies that are meant to be saved and run later.
fn is_download(response: &ParsedResponse, request: &ParsedRequest) -> bool {
    if let Some(disposition) = response.header("content-disposition") {
        if disposition.to_ascii_lowercase().contains("attachment") {
            return true;
        }
    }
    let content_type = response
        .header("content-type")
        .unwrap_or_default()
        .to_ascii_lowercase();
    if [
        "application/octet-stream",
        "application/x-msdownload",
        "application/zip",
        "application/x-apple-diskimage",
        "application/vnd.microsoft.portable-executable",
    ]
    .iter()
    .any(|prefix| content_type.starts_with(prefix))
    {
        return true;
    }
    let path = request
        .target
        .split(['?', '#'])
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase();
    [
        ".exe", ".dmg", ".pkg", ".msi", ".scr", ".zip", ".apk", ".bat", ".cmd", ".ps1", ".sh",
    ]
    .iter()
    .any(|extension| path.ends_with(extension))
}

async fn respond_blocked<S: AsyncWrite + Unpin>(stream: &mut S, reason: &str) {
    let body = format!(
        "{{\"blocked\":true,\"engine\":\"securitai\",\"reason\":{}}}",
        serde_json::to_string(reason).unwrap_or_else(|_| "\"blocked\"".to_string())
    );
    let response = format!(
        "HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\nCache-Control: no-store\r\nX-Securitai-Decision: block\r\n\r\n{}",
        body.len(),
        body
    );
    let _ = stream.write_all(response.as_bytes()).await;
    let _ = stream.shutdown().await;
}

fn status_text(status: u16) -> &'static str {
    match status {
        400 => "Bad Request",
        403 => "Forbidden",
        429 => "Too Many Requests",
        408 => "Request Timeout",
        413 => "Payload Too Large",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        _ => "Error",
    }
}

#[cfg(test)]
mod session_tests {
    use super::{decode_chunked, http_row, HttpSession, ParsedRequest};

    fn close(actual: f64, expected: f64) {
        assert!((actual - expected).abs() < 1e-6, "{actual} != {expected}");
    }

    #[test]
    fn session_features_are_zero_based_and_reset_per_session() {
        let mut session = HttpSession::default();
        assert!(session.starts_new(1_000, "example.test", "tooling"));
        session.reset(1_000);

        let (dt, elapsed, position) = session.sample(1_000);
        close(dt, 0.0);
        close(elapsed, 0.0);
        close(position as f64, 0.0);

        // The first completed request advances the count by one.
        session.count = 1;
        session.last_ts = 1_000;
        let (dt, elapsed, position) = session.sample(6_000);
        close(dt, 5.0);
        close(elapsed, 5.0);
        close(position as f64, 1.0);

        // Position is the session ordinal, not the retained-row length.
        session.count = 40;
        session.last_ts = 6_000;
        close(session.sample(7_000).2 as f64, 40.0);

        session.rows.push_back([0.0; 16]);
        session.reset(10_000);
        assert!(session.rows.is_empty());
        let (dt, elapsed, position) = session.sample(25_000);
        close(dt, 0.0);
        close(elapsed, 15.0);
        close(position as f64, 0.0);
    }

    #[test]
    fn chunked_bodies_are_decoded_only_when_complete() {
        let complete = b"4\r\nMZ f\r\n6;name=x\r\nake-bi\r\n0\r\n\r\n";
        assert_eq!(decode_chunked(complete).unwrap(), b"MZ fake-bi");
        assert!(decode_chunked(b"4\r\nMZ f\r\n").is_none());
        assert!(decode_chunked(b"zz\r\n").is_none());
    }

    #[test]
    fn sampled_session_values_are_the_encoded_f_columns() {
        let request = ParsedRequest {
            method: "GET".into(),
            target: "/x".into(),
            version: "HTTP/1.1".into(),
            headers: Vec::new(),
            body: Vec::new(),
            scheme: "http".into(),
            host: "example.test".into(),
        };
        let row = http_row(&request, "curl/8", 200, 10, 5.0, 20.0, 2.0);
        close(row[13] as f64, 5.0_f64.ln_1p());
        close(row[14] as f64, 20.0_f64.ln_1p());
        close(row[15] as f64, 2.0_f64.ln_1p());
    }
}

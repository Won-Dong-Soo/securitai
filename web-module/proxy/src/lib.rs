//! Seruritai Security — bidirectional web security gateway.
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

pub mod tls;

use securitai_core::Priority;
use securitai_nexus::flow::FlowObservation;
use securitai_nexus::graph::{self, HostActivity};
use securitai_nexus::pe;
use securitai_policy::PolicyDecision;
use securitai_runtime::{Direction, ProxyMode, SecurityEngine, TlsMode, TransactionMeta};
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
            ca_dir: std::env::temp_dir().join("seruritai-ca"),
            max_inspect_body: 1024 * 1024,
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
            ca_dir: std::env::temp_dir().join("seruritai-ca"),
            max_inspect_body: 1024 * 1024,
        }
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
    pub forwarded: AtomicU64,
    pub rejected: AtomicU64,
    pub upstream_errors: AtomicU64,
    pub responses_inspected: AtomicU64,
    pub responses_blocked: AtomicU64,
    pub tunnels: AtomicU64,
    pub mitm: AtomicU64,
    pub tls_failures: AtomicU64,
}

#[derive(Debug, Clone, Copy, Default, Serialize)]
pub struct ProxyStatsSnapshot {
    pub requests: u64,
    pub blocked: u64,
    pub held: u64,
    pub forwarded: u64,
    pub rejected: u64,
    pub upstream_errors: u64,
    pub responses_inspected: u64,
    pub responses_blocked: u64,
    pub tunnels: u64,
    pub mitm: u64,
    pub tls_failures: u64,
}

/// Observation window scoped to one client IP and destination.
#[derive(Default)]
struct DestinationWindow {
    flows: VecDeque<FlowObservation>,
    http_sequence: VecDeque<HttpSequenceEntry>,
    hosts: HashMap<String, HostActivity>,
    client: HostActivity,
}

#[derive(Clone)]
struct HttpSequenceEntry {
    requested_at: Instant,
    session_started_at: Instant,
    ua_family: usize,
    session_position: usize,
    features: [f32; securitai_nexus::http_sequence::FEATURE_WIDTH],
}

const MAX_HTTP_SEQUENCE_HISTORY: usize = 128;
const HTTP_SEQUENCE_SESSION_GAP: Duration = Duration::from_secs(300);

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct ObservationKey {
    client_ip: IpAddr,
    destination: String,
    port: u16,
}

impl ObservationKey {
    fn new(client_ip: IpAddr, destination: &str, port: u16) -> Self {
        Self {
            client_ip,
            destination: destination.to_ascii_lowercase(),
            port,
        }
    }
}

const MAX_OBSERVATION_CONTEXTS: usize = 1024;

#[derive(Default)]
struct ObservationWindows {
    contexts: HashMap<ObservationKey, DestinationWindow>,
    insertion_order: VecDeque<ObservationKey>,
}

impl ObservationWindows {
    fn get(&self, key: &ObservationKey) -> Option<&DestinationWindow> {
        self.contexts.get(key)
    }

    fn get_or_insert(&mut self, key: &ObservationKey) -> &mut DestinationWindow {
        if !self.contexts.contains_key(key) {
            if self.contexts.len() >= MAX_OBSERVATION_CONTEXTS {
                if let Some(oldest) = self.insertion_order.pop_front() {
                    self.contexts.remove(&oldest);
                }
            }
            self.insertion_order.push_back(key.clone());
        }
        self.contexts.entry(key.clone()).or_default()
    }
}

/// The gateway.
pub struct Proxy {
    engine: Arc<SecurityEngine>,
    config: ProxyConfig,
    stats: Arc<ProxyStats>,
    windows: Mutex<ObservationWindows>,
    ca: Option<Arc<tls::CertificateAuthority>>,
    connector: Option<tokio_rustls::TlsConnector>,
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
                    eprintln!("seruritai: TLS inspection disabled: {error}");
                    None
                }
            }
        };
        let connector = ca
            .as_ref()
            .and_then(|_| tls::upstream_connector().ok());
        Self {
            engine,
            config,
            stats: Arc::new(ProxyStats::default()),
            windows: Mutex::new(ObservationWindows::default()),
            ca,
            connector,
        }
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
        let request = match parse_head(
            &head,
            &self.config.limits,
            "http",
            &peer.ip().to_string(),
        ) {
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
        let request_started_at = Instant::now();
        self.handle_http(
            Box::new(stream),
            request,
            peer,
            TlsMode::Plain,
            None,
            request_started_at,
        )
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
        request_started_at: Instant,
    ) -> Result<(), HttpError> {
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
        let scheme = if tls_mode == TlsMode::Plain { "http" } else { "https" };

        let meta = TransactionMeta::new(
            peer.to_string(),
            self.config.mode,
            tls_mode,
            host.clone(),
            port,
        );
        let observation_key = ObservationKey::new(peer.ip(), &host, port);
        let _ = self.engine.begin_transaction(&meta);

        // ---- request direction
        let mut event = build_event(&request, &peer.ip().to_string(), Priority::Normal);
        event.features.insert("scheme".into(), Value::String(scheme.into()));
        event.features.insert(
            "transaction_id".into(),
            Value::String(meta.transaction_id.clone()),
        );
        event.features.insert(
            "direction".into(),
            Value::String("request".into()),
        );
        event.context_id = Some(format!("txn:{}", meta.transaction_id));
        sanitize_body(&mut event, &request.body);
        let http_sequence_entry = self.attach_features(
            &mut event,
            &observation_key,
            &request,
            &request.body,
            request_started_at,
        );

        let request_outcome = match self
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
        let request_decision = self
            .engine
            .effective_decision(request_outcome.decision, self.config.enforce);
        if request_decision == PolicyDecision::Block {
            self.stats.blocked.fetch_add(1, Ordering::Relaxed);
            respond_blocked(
                &mut client,
                &meta.transaction_id,
                &request_outcome.reason,
                &request_outcome.matched_rule_ids,
            )
            .await;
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
            let lower = name.to_ascii_lowercase();
            if matches!(
                lower.as_str(),
                "connection" | "proxy-connection" | "keep-alive" | "transfer-encoding"
                    | "content-length" | "upgrade" | "proxy-authorization"
            ) {
                continue;
            }
            head.push_str(&format!("{name}: {value}\r\n"));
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
        let mut rest_stream = Vec::new();
        let mut response_complete = false;
        if streaming {
            // Decide on the head, then relay the stream untouched.
            rest_stream.extend_from_slice(&leftover);
        } else {
            let (buffered, rest) = self
                .read_body(&mut upstream, leftover, self.config.max_inspect_body)
                .await;
            response.body = buffered;
            rest_stream = rest;
            response_complete = rest_stream.is_empty();
            if !response_complete {
                response.truncated = true;
            }
        }
        self.stats.responses_inspected.fetch_add(1, Ordering::Relaxed);

        let mut response_event =
            build_response_event(&response, &request, &peer.ip().to_string(), &meta.transaction_id, Priority::Normal);
        sanitize_body(&mut response_event, &response.body);
        let _ = self.attach_features(
            &mut response_event,
            &observation_key,
            &request,
            &response.body,
            request_started_at,
        );

        let response_outcome = match self.engine.evaluate_direction(
            &meta,
            Direction::Response,
            &response_event,
            &response.body,
        ) {
            Ok(outcome) => outcome,
            Err(error) => {
                respond_error(&mut client, 503, "security engine unavailable").await;
                let _ = self.engine.finish_transaction(
                    &meta,
                    "error",
                    started.elapsed().as_millis() as i64,
                    Some(&format!("response evaluation failed: {error}")),
                    request.body.len() as i64,
                    0,
                );
                return Ok(());
            }
        };
        let response_decision = self
            .engine
            .effective_decision(response_outcome.decision, self.config.enforce);

        if response_decision == PolicyDecision::Block {
            self.stats.responses_blocked.fetch_add(1, Ordering::Relaxed);
            respond_blocked(
                &mut client,
                &meta.transaction_id,
                &response_outcome.reason,
                &response_outcome.matched_rule_ids,
            )
            .await;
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

        // ---- deliver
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
            let lower = name.to_ascii_lowercase();
            if matches!(
                lower.as_str(),
                "connection" | "keep-alive" | "transfer-encoding" | "content-length"
            ) {
                continue;
            }
            out.push_str(&format!("{name}: {value}\r\n"));
        }
        if streaming {
            // Keep the upstream framing (chunked or close) for the stream.
            if let Some(encoding) = response.header("transfer-encoding") {
                out.push_str(&format!("Transfer-Encoding: {encoding}\r\n"));
            }
            out.push_str("Connection: close\r\n\r\n");
        } else {
            out.push_str(&format!("Content-Length: {}\r\n", response.body.len()));
            out.push_str("Connection: close\r\n\r\n");
        }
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
            &observation_key,
            &request,
            &response,
            &meta,
            http_sequence_entry,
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
            let (sent, received) = match tokio::io::copy_bidirectional(&mut stream, &mut upstream).await
            {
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
                eprintln!("seruritai: certificate for {host} failed: {error}");
                respond_error(&mut stream, 500, "cannot issue a certificate").await;
                return Ok(());
            }
        };
        let tls_stream = match tokio::time::timeout(self.config.read_timeout, acceptor.accept(stream)).await
        {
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
        let (head, leftover) = match read_head(&mut boxed, self.config.limits.max_head_bytes).await {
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
        let request_started_at = Instant::now();
        self.handle_http(
            boxed,
            request,
            peer,
            TlsMode::Mitm,
            Some((host, port)),
            request_started_at,
        )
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
        key: &ObservationKey,
        request: &ParsedRequest,
        body: &[u8],
        request_started_at: Instant,
    ) -> HttpSequenceEntry {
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

        let windows = self
            .windows
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let user_agent = request.header("user-agent").unwrap_or("");
        let ua_family = securitai_nexus::http_sequence::ua_family_code(user_agent);
        let history = windows
            .get(key)
            .map(|window| active_http_sequence(&window.http_sequence, request_started_at, ua_family))
            .unwrap_or_default();
        let session_started_at = history
            .first()
            .map(|entry| entry.session_started_at)
            .unwrap_or(request_started_at);
        let session_position = history
            .last()
            .map(|entry| entry.session_position.saturating_add(1))
            .unwrap_or(0);
        let dt = history
            .last()
            .map(|entry| request_started_at.saturating_duration_since(entry.requested_at))
            .unwrap_or_default();
        let current_features = securitai_nexus::http_sequence::feature_row(
            &request.target,
            &request.method,
            ua_family,
            String::from_utf8_lossy(body).chars().count(),
            0,
            0,
            dt,
            request_started_at.saturating_duration_since(session_started_at),
            session_position,
        );
        if history.len() >= securitai_nexus::http_sequence::WINDOW_LEN - 1 {
            let mut rows: Vec<Value> = history
                .iter()
                .rev()
                .take(securitai_nexus::http_sequence::WINDOW_LEN - 1)
                .rev()
                .map(|entry| {
                    Value::Array(
                        entry
                            .features
                            .iter()
                            .map(|value| json!(value))
                            .collect(),
                    )
                })
                .collect();
            rows.push(Value::Array(
                current_features
                    .iter()
                    .map(|value| json!(value))
                    .collect(),
            ));
            event
                .features
                .insert("http_sequence".into(), Value::Array(rows));
        }
        let now = FlowObservation {
            dst_port: key.port,
            duration_us: 0,
            bytes_fwd: request.body.len() as u64,
            bytes_bwd: body.len() as u64,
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
        if let Some(window) = windows.get(key) {
            let history: Vec<Value> = window
                .flows
                .iter()
                .rev()
                .take(16)
                .rev()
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
            if !history.is_empty() {
                event
                    .features
                    .insert("flow_window".into(), Value::Array(history));
            }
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
        }
        HttpSequenceEntry {
            requested_at: request_started_at,
            session_started_at,
            ua_family,
            session_position,
            features: current_features,
        }
    }

    /// Updates the observation window after a completed transaction.
    fn observe(
        &self,
        key: &ObservationKey,
        request: &ParsedRequest,
        response: &ParsedResponse,
        meta: &TransactionMeta,
        mut http_sequence_entry: HttpSequenceEntry,
    ) {
        let mut windows = self
            .windows
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let window = windows.get_or_insert(key);
        window.flows.push_back(FlowObservation {
            dst_port: key.port,
            duration_us: 0,
            bytes_fwd: request.body.len() as u64,
            bytes_bwd: response.body.len() as u64,
            request_count: 1,
            more_fragments: false,
        });
        while window.flows.len() > 32 {
            window.flows.pop_front();
        }

        let entry = window.hosts.entry(key.destination.clone()).or_default();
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

        let response_bytes = response
            .header("content-length")
            .and_then(|length| length.parse::<usize>().ok())
            .unwrap_or(response.body.len());
        http_sequence_entry.features[8] = (response.status / 100).min(5) as f32;
        http_sequence_entry.features[9] = (response_bytes as f32).ln_1p();
        let insert_at = window
            .http_sequence
            .iter()
            .position(|entry| entry.requested_at > http_sequence_entry.requested_at)
            .unwrap_or(window.http_sequence.len());
        window.http_sequence.insert(insert_at, http_sequence_entry);
        while window.http_sequence.len() > MAX_HTTP_SEQUENCE_HISTORY {
            window.http_sequence.pop_front();
        }
    }

    pub fn stats(&self) -> ProxyStatsSnapshot {
        snapshot(&self.stats)
    }
}

fn active_http_sequence(
    entries: &VecDeque<HttpSequenceEntry>,
    now: Instant,
    ua_family: usize,
) -> Vec<&HttpSequenceEntry> {
    let Some(latest) = entries.back() else {
        return Vec::new();
    };
    if latest.ua_family != ua_family
        || now.saturating_duration_since(latest.requested_at) > HTTP_SEQUENCE_SESSION_GAP
    {
        return Vec::new();
    }

    let mut start = entries.len() - 1;
    while start > 0 {
        let current = &entries[start];
        let previous = &entries[start - 1];
        if previous.ua_family != ua_family
            || current.requested_at.saturating_duration_since(previous.requested_at)
                > HTTP_SEQUENCE_SESSION_GAP
        {
            break;
        }
        start -= 1;
    }
    entries.iter().skip(start).collect()
}

fn snapshot(stats: &ProxyStats) -> ProxyStatsSnapshot {
    ProxyStatsSnapshot {
        requests: stats.requests.load(Ordering::Relaxed),
        blocked: stats.blocked.load(Ordering::Relaxed),
        held: stats.held.load(Ordering::Relaxed),
        forwarded: stats.forwarded.load(Ordering::Relaxed),
        rejected: stats.rejected.load(Ordering::Relaxed),
        upstream_errors: stats.upstream_errors.load(Ordering::Relaxed),
        responses_inspected: stats.responses_inspected.load(Ordering::Relaxed),
        responses_blocked: stats.responses_blocked.load(Ordering::Relaxed),
        tunnels: stats.tunnels.load(Ordering::Relaxed),
        mitm: stats.mitm.load(Ordering::Relaxed),
        tls_failures: stats.tls_failures.load(Ordering::Relaxed),
    }
}

/// Binary payloads (a PE upload, an image, a compressed archive) cannot be
/// carried as event text: NUL bytes are rejected by event validation. The bytes
/// are still analysed (model A reads `pe_features`) and stored, so the event
/// keeps a digest and a flag instead of a mangled string.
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
    event.features.insert(
        "body_size".into(),
        Value::from(body.len() as i64),
    );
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
    buffer
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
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

async fn respond_error<S: AsyncWrite + Unpin>(stream: &mut S, status: u16, message: &str) {
    let body = format!("{{\"error\":\"{message}\",\"engine\":\"seruritai\"}}");
    let response = format!(
        "HTTP/1.1 {status} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\nCache-Control: no-store\r\n\r\n{}",
        status_text(status),
        body.len(),
        body
    );
    let _ = stream.write_all(response.as_bytes()).await;
    let _ = stream.shutdown().await;
}

async fn respond_blocked<S: AsyncWrite + Unpin>(
    stream: &mut S,
    transaction_id: &str,
    reason: &str,
    matched_rule_ids: &[String],
) {
    let body = serde_json::json!({
        "blocked": true,
        "engine": "seruritai",
        "transaction_id": transaction_id,
        "reason": reason,
        "matched_rule_ids": matched_rule_ids,
    })
    .to_string();
    let response = format!(
        "HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\nCache-Control: no-store\r\nX-Seruritai-Decision: block\r\nX-Seruritai-Transaction-ID: {}\r\n\r\n{}",
        body.len(),
        transaction_id,
        body
    );
    let _ = stream.write_all(response.as_bytes()).await;
    let _ = stream.shutdown().await;
}

fn status_text(status: u16) -> &'static str {
    match status {
        400 => "Bad Request",
        403 => "Forbidden",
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
mod observation_window_tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn key(client: Ipv4Addr, destination: &str, port: u16) -> ObservationKey {
        ObservationKey::new(IpAddr::V4(client), destination, port)
    }

    #[test]
    fn observation_state_is_isolated_by_client_and_destination() {
        let mut windows = ObservationWindows::default();
        let first = key(Ipv4Addr::new(192, 0, 2, 1), "Example.test", 443);
        let same = key(Ipv4Addr::new(192, 0, 2, 1), "example.test", 443);
        let other_client = key(Ipv4Addr::new(192, 0, 2, 2), "example.test", 443);
        let other_destination = key(Ipv4Addr::new(192, 0, 2, 1), "other.test", 443);
        let other_port = key(Ipv4Addr::new(192, 0, 2, 1), "example.test", 8443);

        let window = windows.get_or_insert(&first);
        window.flows.push_back(FlowObservation {
            dst_port: 443,
            duration_us: 0,
            bytes_fwd: 128,
            bytes_bwd: 256,
            request_count: 1,
            more_fragments: false,
        });
        window
            .hosts
            .entry(first.destination.clone())
            .or_default()
            .requests = 1;

        assert_eq!(
            windows.get(&same).unwrap().flows[0].bytes_fwd,
            128,
            "same client/destination should retain its context"
        );
        assert!(
            windows.get(&other_client).is_none(),
            "a different client must not inherit flow history"
        );
        assert!(
            windows.get(&other_destination).is_none(),
            "a different destination must not inherit host activity"
        );
        assert!(
            windows.get(&other_port).is_none(),
            "a different destination port must not inherit flow history"
        );
    }

    #[test]
    fn observation_contexts_are_bounded_and_evict_oldest_first() {
        let mut windows = ObservationWindows::default();
        let first = key(Ipv4Addr::from(0u32), "example.test", 443);
        for client in 0..MAX_OBSERVATION_CONTEXTS as u32 {
            let key = key(Ipv4Addr::from(client), "example.test", 443);
            windows.get_or_insert(&key);
        }

        let newest = key(
            Ipv4Addr::from(MAX_OBSERVATION_CONTEXTS as u32),
            "example.test",
            443,
        );
        windows.get_or_insert(&newest);

        assert_eq!(windows.contexts.len(), MAX_OBSERVATION_CONTEXTS);
        assert!(windows.get(&first).is_none());
        assert!(windows.get(&newest).is_some());
    }

    fn sequence_entry(requested_at: Instant, ua_family: usize) -> HttpSequenceEntry {
        HttpSequenceEntry {
            requested_at,
            session_started_at: requested_at,
            ua_family,
            session_position: 0,
            features: [0.0; securitai_nexus::http_sequence::FEATURE_WIDTH],
        }
    }

    #[test]
    fn http_sequence_requires_a_contiguous_same_ua_session() {
        let now = Instant::now();
        let mut entries = VecDeque::new();
        for index in 0..15 {
            entries.push_back(sequence_entry(
                now - Duration::from_secs((15 - index) as u64),
                2,
            ));
        }
        assert_eq!(active_http_sequence(&entries, now, 2).len(), 15);
        assert!(active_http_sequence(&entries, now, 1).is_empty());
        assert!(active_http_sequence(&entries, now + HTTP_SEQUENCE_SESSION_GAP, 2).is_empty());

        entries.push_back(sequence_entry(now, 1));
        assert_eq!(active_http_sequence(&entries, now, 1).len(), 1);
    }
}

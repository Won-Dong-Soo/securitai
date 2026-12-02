//! Inline TCP payload inspection.
//!
//! HTTP has request boundaries; a generic TCP stream does not.  This gateway
//! therefore inspects each direction in bounded chunks, carrying a small tail
//! into the next chunk so a signature split across reads is still visible.  A
//! blocking decision closes the connection before the current chunk reaches
//! the other side.
//!
//! Honest scope:
//!
//! * plaintext application payloads only — TLS bytes are opaque without a
//!   protocol-specific MITM setup,
//! * rules plus a TCP-specific payload semantic model; the HTTP semantic model
//!   is not applied to arbitrary TCP protocols,
//! * chunk-level inspection: protocols whose attack meaning requires a
//!   protocol-aware parser (database wire formats, binary RPC) are not decoded.

use securitai_core::{EventSource, EventType, Priority, SecurityEvent};
use securitai_policy::PolicyDecision;
use securitai_runtime::SecurityEngine;
use serde::Serialize;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Notify;

const DEFAULT_MAX_INSPECT_BYTES: usize = 16 * 1024;
const TAIL_BYTES: usize = 1024;
const READ_BUFFER_BYTES: usize = 16 * 1024;

#[derive(Debug, Clone)]
pub struct TcpProxyConfig {
    pub listen: SocketAddr,
    pub upstream: SocketAddr,
    /// Apply BLOCK by closing the connection.  When false, decisions are
    /// recorded and the flow is forwarded.
    pub enforce: bool,
    pub connect_timeout: Duration,
    pub read_timeout: Duration,
    pub max_inspect_bytes: usize,
}

impl TcpProxyConfig {
    pub fn new(listen: SocketAddr, upstream: SocketAddr) -> Self {
        Self {
            listen,
            upstream,
            enforce: true,
            connect_timeout: Duration::from_secs(10),
            read_timeout: Duration::from_secs(60),
            max_inspect_bytes: DEFAULT_MAX_INSPECT_BYTES,
        }
    }

    pub fn observe(mut self) -> Self {
        self.enforce = false;
        self
    }
}

#[derive(Debug, Default)]
struct TcpStats {
    connections: AtomicU64,
    blocked: AtomicU64,
    held: AtomicU64,
    bytes_forwarded: AtomicU64,
    errors: AtomicU64,
}

#[derive(Debug, Clone, Copy, Default, Serialize)]
pub struct TcpStatsSnapshot {
    pub connections: u64,
    pub blocked: u64,
    pub held: u64,
    pub bytes_forwarded: u64,
    pub errors: u64,
}

/// The inline TCP gateway.
pub struct TcpProxy {
    engine: Arc<SecurityEngine>,
    config: TcpProxyConfig,
    stats: Arc<TcpStats>,
}

impl TcpProxy {
    pub fn new(engine: Arc<SecurityEngine>, config: TcpProxyConfig) -> Self {
        Self {
            engine,
            config,
            stats: Arc::new(TcpStats::default()),
        }
    }

    pub async fn bind(self: Arc<Self>) -> std::io::Result<TcpProxyHandle> {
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
                            stats.connections.fetch_add(1, Ordering::Relaxed);
                            if proxy.handle_connection(stream, peer).await.is_err() {
                                stats.errors.fetch_add(1, Ordering::Relaxed);
                            }
                        });
                    }
                }
            }
        });

        Ok(TcpProxyHandle {
            local_addr,
            stats,
            shutdown,
            join,
        })
    }

    async fn handle_connection(
        self: Arc<Self>,
        client: TcpStream,
        peer: SocketAddr,
    ) -> std::io::Result<()> {
        let upstream = match tokio::time::timeout(
            self.config.connect_timeout,
            TcpStream::connect(self.config.upstream),
        )
        .await
        {
            Ok(Ok(stream)) => stream,
            Ok(Err(error)) => return Err(error),
            Err(_) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "upstream connection timed out",
                ))
            }
        };

        let (client_read, client_write) = client.into_split();
        let (upstream_read, upstream_write) = upstream.into_split();
        let to_upstream = self.clone().relay(
            client_read,
            upstream_write,
            peer,
            "request",
            "client_to_server",
        );
        let to_client = self.relay(
            upstream_read,
            client_write,
            peer,
            "response",
            "server_to_client",
        );

        // Both directions share one connection lifecycle.  When one side ends
        // or a block closes it, dropping the other half closes the flow.
        tokio::select! {
            result = to_upstream => result,
            result = to_client => result,
        }
    }

    async fn relay<R, W>(
        self: Arc<Self>,
        mut reader: R,
        mut writer: W,
        peer: SocketAddr,
        direction: &'static str,
        flow_direction: &'static str,
    ) -> std::io::Result<()>
    where
        R: AsyncRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        let mut buffer = vec![0u8; READ_BUFFER_BYTES];
        let mut tail: Vec<u8> = Vec::new();

        loop {
            let read = match tokio::time::timeout(
                self.config.read_timeout,
                reader.read(&mut buffer),
            )
            .await
            {
                Ok(Ok(0)) => return Ok(()),
                Ok(Ok(read)) => read,
                Ok(Err(error)) => return Err(error),
                Err(_) => return Ok(()),
            };

            let mut window = Vec::with_capacity(tail.len() + read);
            window.extend_from_slice(&tail);
            window.extend_from_slice(&buffer[..read]);

            match self.inspect(&window, peer, direction, flow_direction) {
                Ok(PolicyDecision::Block) if self.config.enforce => {
                    self.stats.blocked.fetch_add(1, Ordering::Relaxed);
                    return Ok(());
                }
                Ok(PolicyDecision::Block) => {
                    self.stats.held.fetch_add(1, Ordering::Relaxed);
                }
                Ok(_) => {}
                Err(error) => {
                    // A gateway must not forward bytes it could not inspect.
                    return Err(std::io::Error::other(error));
                }
            }

            writer.write_all(&buffer[..read]).await?;
            writer.flush().await?;
            self.stats
                .bytes_forwarded
                .fetch_add(read as u64, Ordering::Relaxed);

            if window.len() > TAIL_BYTES {
                tail = window[window.len() - TAIL_BYTES..].to_vec();
            } else {
                tail = window;
            }
        }
    }

    fn inspect(
        &self,
        payload: &[u8],
        peer: SocketAddr,
        direction: &str,
        flow_direction: &str,
    ) -> Result<PolicyDecision, String> {
        let truncated = payload.len() > self.config.max_inspect_bytes;
        let analysis: String = String::from_utf8_lossy(payload)
            .replace('\0', "\\0")
            .chars()
            .take(self.config.max_inspect_bytes)
            .collect();
        if analysis.trim().is_empty() {
            return Ok(PolicyDecision::Allow);
        }

        // The semantic model was trained on client request payloads.  Apply it
        // to that direction only; server responses still go through rules but
        // cannot turn a normal banner or error message into an AI block.  A
        // binary/TLS chunk has no visible text and is left to the rules.
        let semantic = if flow_direction == "client_to_server" {
            tcp_semantic_document(&analysis, self.config.max_inspect_bytes)
        } else {
            None
        };

        let upstream = self.config.upstream;
        let mut event = SecurityEvent::new(EventSource::Network, EventType::NetworkConnection)
            .with_priority(Priority::High)
            .with_feature("remote_address", upstream.ip().to_string())
            .with_feature("remote_host", upstream.ip().to_string())
            .with_feature("remote_port", upstream.port() as i64)
            .with_feature("client_address", peer.ip().to_string())
            .with_feature("client_port", peer.port() as i64)
            .with_feature("protocol", "tcp")
            .with_feature("direction", direction)
            .with_feature("tcp_direction", flow_direction)
            .with_feature("analysis", analysis)
            .with_feature("payload_bytes", payload.len() as i64)
            .with_feature("truncated", truncated)
            .with_context_id(format!("tcp:{}:{}", peer, upstream));
        if let Some(semantic) = semantic {
            event = event.with_feature("semantic", semantic);
        }

        self.engine
            .evaluate(&event)
            .map(|evaluated| evaluated.outcome.decision)
            .map_err(|error| error.to_string())
    }

    pub fn stats(&self) -> TcpStatsSnapshot {
        snapshot(&self.stats)
    }
}

/// Builds the same visible-payload document the TCP model was trained on.
/// Binary chunks are deliberately skipped; escaped NULs and other text remain.
fn tcp_semantic_document(text: &str, limit: usize) -> Option<String> {
    let sample: String = text.chars().take(limit).collect();
    if sample.trim().is_empty() {
        return None;
    }
    let total = sample.chars().count();
    let printable = sample
        .chars()
        .filter(|ch| ch.is_ascii_graphic() || matches!(ch, ' ' | '\n' | '\r' | '\t'))
        .count();
    if total == 0 || printable * 100 < total * 85 {
        return None;
    }
    Some(format!("\n{sample}"))
}

fn snapshot(stats: &TcpStats) -> TcpStatsSnapshot {
    TcpStatsSnapshot {
        connections: stats.connections.load(Ordering::Relaxed),
        blocked: stats.blocked.load(Ordering::Relaxed),
        held: stats.held.load(Ordering::Relaxed),
        bytes_forwarded: stats.bytes_forwarded.load(Ordering::Relaxed),
        errors: stats.errors.load(Ordering::Relaxed),
    }
}

pub struct TcpProxyHandle {
    pub local_addr: SocketAddr,
    stats: Arc<TcpStats>,
    shutdown: Arc<Notify>,
    join: tokio::task::JoinHandle<()>,
}

impl TcpProxyHandle {
    pub fn stats(&self) -> TcpStatsSnapshot {
        snapshot(&self.stats)
    }

    pub async fn shutdown(self) {
        self.shutdown.notify_waiters();
        let _ = tokio::time::timeout(Duration::from_secs(2), self.join).await;
    }
}

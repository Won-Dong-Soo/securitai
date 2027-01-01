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
//! * chunk-level inspection by default.  The opt-in `--smb` mode adds an
//!   SMB1/SMB2 frame parser and a per-connection TreeId/FileId ledger, so SMB2
//!   metadata (share, path, access mask, IOCTL, NTLMSSP type) is inspected as
//!   structure rather than as lossy text.  SMB3 encrypted/compressed frames
//!   stay opaque.

use crate::smb::{self, SmbMessage, SmbSession};
use securitai_core::{EventSource, EventType, Priority, SecurityEvent};
use securitai_policy::PolicyDecision;
use securitai_runtime::SecurityEngine;
use securitai_throttle::{Admission, Scope, StoredThrottle, TcpUnit, ThrottleConfig, ThrottleGate};
use serde::Serialize;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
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
    /// Parse SMB1/SMB2 framing and inspect SMB metadata (opt-in).
    pub smb: bool,
    /// Temporary denial after repeated `allow_and_log` decisions.
    pub throttle: Option<ThrottleConfig>,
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
            smb: false,
            throttle: None,
        }
    }

    /// Enables the client reputation gate for this listener.
    pub fn with_throttle(mut self, throttle: ThrottleConfig) -> Self {
        self.throttle = Some(throttle);
        self
    }

    pub fn observe(mut self) -> Self {
        self.enforce = false;
        self
    }

    /// Enables the SMB1/SMB2 frame parser for this listener.
    pub fn with_smb(mut self) -> Self {
        self.smb = true;
        self
    }
}

#[derive(Debug, Default)]
struct TcpStats {
    connections: AtomicU64,
    blocked: AtomicU64,
    held: AtomicU64,
    throttled: AtomicU64,
    throttle_bans: AtomicU64,
    would_throttle: AtomicU64,
    bytes_forwarded: AtomicU64,
    errors: AtomicU64,
    smb_frames: AtomicU64,
    smb_requests: AtomicU64,
    smb_responses: AtomicU64,
    smb_opaque: AtomicU64,
    smb_errors: AtomicU64,
}

#[derive(Debug, Clone, Copy, Default, Serialize)]
pub struct TcpStatsSnapshot {
    pub connections: u64,
    pub blocked: u64,
    pub held: u64,
    pub throttled: u64,
    pub throttle_bans: u64,
    pub would_throttle: u64,
    pub bytes_forwarded: u64,
    pub errors: u64,
    pub smb_frames: u64,
    pub smb_requests: u64,
    pub smb_responses: u64,
    pub smb_opaque: u64,
    pub smb_errors: u64,
}

/// The inline TCP gateway.
pub struct TcpProxy {
    engine: Arc<SecurityEngine>,
    config: TcpProxyConfig,
    stats: Arc<TcpStats>,
    throttle: Mutex<Option<ThrottleGate>>,
}

impl TcpProxy {
    pub fn new(engine: Arc<SecurityEngine>, config: TcpProxyConfig) -> Self {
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
            stats: Arc::new(TcpStats::default()),
            throttle: Mutex::new(throttle),
        }
    }

    fn throttle_check(&self, peer: SocketAddr) -> Option<(i64, i64, String)> {
        let mut guard = self
            .throttle
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let gate = guard.as_mut()?;
        match gate.admit_at(peer.ip(), securitai_core::time::now_millis(), Scope::Tcp) {
            Admission::Admit => None,
            Admission::Reject {
                retry_after_ms,
                tarpit_ms,
                reason,
            } => Some((retry_after_ms, tarpit_ms, reason)),
        }
    }

    /// Counts one client-direction `allow_and_log` decision. Returns true when
    /// a new ban was started, so the current connection can be closed.
    fn throttle_observe(&self, peer: SocketAddr, counted: &mut bool) -> bool {
        let now = securitai_core::time::now_millis();
        let event = {
            let mut guard = self
                .throttle
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let Some(gate) = guard.as_mut() else {
                return false;
            };
            if gate.config().tcp_unit == TcpUnit::Connection {
                if *counted {
                    return false;
                }
                *counted = true;
            }
            gate.observe(peer.ip(), now)
        };
        let Some(event) = event else {
            return false;
        };
        if event.dry_run {
            self.stats.would_throttle.fetch_add(1, Ordering::Relaxed);
            eprintln!(
                "securitai: would throttle {} for {}s: {}",
                &event.client_key[..12.min(event.client_key.len())],
                event.duration_ms / 1000,
                event.reason
            );
            return false;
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
        true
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
        if let Some((retry_after_ms, tarpit_ms, reason)) = self.throttle_check(peer) {
            self.stats.throttled.fetch_add(1, Ordering::Relaxed);
            if tarpit_ms > 0 {
                tokio::time::sleep(Duration::from_millis(tarpit_ms as u64)).await;
            }
            eprintln!(
                "securitai: refused {} for {}s: {reason}",
                peer.ip(),
                (retry_after_ms.max(0) + 999) / 1000
            );
            return Ok(());
        }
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
        // SMB state (TreeId -> share, FileId -> path) is shared by both
        // directions: a CREATE response teaches the later WRITE request.
        let smb = self.config.smb.then(|| Arc::new(SmbSession::default()));
        let to_upstream = self.clone().relay(
            client_read,
            upstream_write,
            peer,
            "request",
            "client_to_server",
            smb.clone(),
        );
        let to_client = self.relay(
            upstream_read,
            client_write,
            peer,
            "response",
            "server_to_client",
            smb,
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
        reader: R,
        writer: W,
        peer: SocketAddr,
        direction: &'static str,
        flow_direction: &'static str,
        smb: Option<Arc<SmbSession>>,
    ) -> std::io::Result<()>
    where
        R: AsyncRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        match smb {
            Some(session) => {
                self.relay_smb(reader, writer, peer, direction, flow_direction, session)
                    .await
            }
            None => {
                self.relay_plain(reader, writer, peer, direction, flow_direction, Vec::new())
                    .await
            }
        }
    }

    /// The original chunk-level relay.  `initial_tail` is used when an SMB
    /// connection was classified as non-SMB after the first read and those
    /// bytes have already been forwarded.
    async fn relay_plain<R, W>(
        self: Arc<Self>,
        mut reader: R,
        mut writer: W,
        peer: SocketAddr,
        direction: &'static str,
        flow_direction: &'static str,
        mut tail: Vec<u8>,
    ) -> std::io::Result<()>
    where
        R: AsyncRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        let mut buffer = vec![0u8; READ_BUFFER_BYTES];
        let mut throttle_counted = false;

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

            let decision = match self.inspect(&window, peer, direction, flow_direction) {
                Ok(decision) => decision,
                Err(error) => {
                    // A gateway must not forward bytes it could not inspect.
                    return Err(std::io::Error::other(error));
                }
            };
            match decision {
                PolicyDecision::Block if self.config.enforce => {
                    self.stats.blocked.fetch_add(1, Ordering::Relaxed);
                    return Ok(());
                }
                PolicyDecision::Block => {
                    self.stats.held.fetch_add(1, Ordering::Relaxed);
                }
                _ => {}
            }
            if decision == PolicyDecision::AllowAndLog
                && flow_direction == "client_to_server"
                && self.throttle_observe(peer, &mut throttle_counted)
            {
                return Ok(());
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

    /// SMB-aware relay: buffers complete Direct TCP messages, parses their
    /// SMB2 header and metadata, and only then forwards the message.  A message
    /// larger than the buffer is inspected on its header prefix and streamed.
    #[allow(clippy::too_many_arguments)]
    async fn relay_smb<R, W>(
        self: Arc<Self>,
        mut reader: R,
        mut writer: W,
        peer: SocketAddr,
        direction: &'static str,
        flow_direction: &'static str,
        session: Arc<SmbSession>,
    ) -> std::io::Result<()>
    where
        R: AsyncRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        let mut buffer = vec![0u8; READ_BUFFER_BYTES];
        let mut pending: Vec<u8> = Vec::new();
        let mut skip_remaining = 0usize;
        let mut classified = false;
        let mut throttle_counted = false;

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
            pending.extend_from_slice(&buffer[..read]);

            if !classified {
                // Wait for enough bytes to recognise the SMB protocol id; a
                // non-zero first byte can never be a Direct TCP header.
                if pending.len() < 8 {
                    if pending.first().is_some_and(|byte| *byte != 0) {
                        return self
                            .relay_non_smb(reader, writer, peer, direction, flow_direction, pending)
                            .await;
                    }
                    continue;
                }
                if !smb::looks_like_smb(&pending) {
                    return self
                        .relay_non_smb(reader, writer, peer, direction, flow_direction, pending)
                        .await;
                }
                classified = true;
            }

            // Already-decided prefix of an oversized message: forward the
            // remaining data without buffering it.
            if skip_remaining > 0 {
                let take = skip_remaining.min(pending.len());
                if take > 0 {
                    writer.write_all(&pending[..take]).await?;
                    writer.flush().await?;
                    self.stats
                        .bytes_forwarded
                        .fetch_add(take as u64, Ordering::Relaxed);
                    pending.drain(..take);
                    skip_remaining -= take;
                }
                if skip_remaining > 0 {
                    continue;
                }
                // The large message ended inside this read; fall through so a
                // complete next frame already buffered is inspected now.
            }

            loop {
                let info = match smb::frame_info(&pending) {
                    Ok(Some(info)) => info,
                    Ok(None) => break,
                    Err(error) => {
                        self.stats.smb_errors.fetch_add(1, Ordering::Relaxed);
                        return Err(std::io::Error::other(error));
                    }
                };

                let (frame, truncated) = if info.message_len > smb::MAX_BUFFERED_MESSAGE {
                    let inspect_len = 4 + smb::HEADER_INSPECT_BYTES;
                    if pending.len() < inspect_len {
                        break;
                    }
                    (pending[..inspect_len].to_vec(), true)
                } else {
                    if pending.len() < info.total_len {
                        break;
                    }
                    (pending[..info.total_len].to_vec(), false)
                };

                let decision = self
                    .inspect_smb(&frame, peer, direction, flow_direction, &session, truncated)
                    .map_err(std::io::Error::other)?;
                match decision {
                    PolicyDecision::Block if self.config.enforce => {
                        self.stats.blocked.fetch_add(1, Ordering::Relaxed);
                        return Ok(());
                    }
                    PolicyDecision::Block => {
                        self.stats.held.fetch_add(1, Ordering::Relaxed);
                    }
                    _ => {}
                }
                if decision == PolicyDecision::AllowAndLog
                    && flow_direction == "client_to_server"
                    && self.throttle_observe(peer, &mut throttle_counted)
                {
                    return Ok(());
                }

                writer.write_all(&frame).await?;
                writer.flush().await?;
                self.stats
                    .bytes_forwarded
                    .fetch_add(frame.len() as u64, Ordering::Relaxed);
                pending.drain(..frame.len());

                if truncated {
                    skip_remaining = info.message_len - smb::HEADER_INSPECT_BYTES;
                    break;
                }
            }
        }
    }

    /// The first SMB-mode read was not SMB: inspect it with the normal chunk
    /// rules, forward it, and continue in the original relay.
    async fn relay_non_smb<R, W>(
        self: Arc<Self>,
        reader: R,
        mut writer: W,
        peer: SocketAddr,
        direction: &'static str,
        flow_direction: &'static str,
        pending: Vec<u8>,
    ) -> std::io::Result<()>
    where
        R: AsyncRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        let decision = self
            .inspect(&pending, peer, direction, flow_direction)
            .map_err(std::io::Error::other)?;
        if decision == PolicyDecision::Block {
            if self.config.enforce {
                self.stats.blocked.fetch_add(1, Ordering::Relaxed);
                return Ok(());
            }
            self.stats.held.fetch_add(1, Ordering::Relaxed);
        }
        writer.write_all(&pending).await?;
        writer.flush().await?;
        self.stats
            .bytes_forwarded
            .fetch_add(pending.len() as u64, Ordering::Relaxed);
        let tail = if pending.len() > TAIL_BYTES {
            pending[pending.len() - TAIL_BYTES..].to_vec()
        } else {
            pending
        };
        self.relay_plain(reader, writer, peer, direction, flow_direction, tail)
            .await
    }

    /// Parses every message in one SMB frame (a compound frame yields several)
    /// and aggregates the decision.  A block in any message blocks the frame.
    fn inspect_smb(
        &self,
        frame: &[u8],
        peer: SocketAddr,
        direction: &str,
        flow_direction: &str,
        session: &SmbSession,
        truncated: bool,
    ) -> Result<PolicyDecision, String> {
        let message = frame
            .get(4..)
            .ok_or_else(|| "short SMB transport frame".to_string())?;
        let messages = smb::parse_frame(message, truncated).map_err(|error| {
            self.stats.smb_errors.fetch_add(1, Ordering::Relaxed);
            error.to_string()
        })?;

        let mut decision = PolicyDecision::Allow;
        for mut message in messages {
            self.stats.smb_frames.fetch_add(1, Ordering::Relaxed);
            if message.is_response {
                self.stats.smb_responses.fetch_add(1, Ordering::Relaxed);
            } else {
                self.stats.smb_requests.fetch_add(1, Ordering::Relaxed);
            }
            if message.opaque {
                self.stats.smb_opaque.fetch_add(1, Ordering::Relaxed);
            }
            session.resolve(&mut message);
            let current =
                self.evaluate_smb(&message, peer, direction, flow_direction, truncated)?;
            session.commit(&message);
            if current == PolicyDecision::Block {
                decision = PolicyDecision::Block;
                break;
            }
            if current == PolicyDecision::Hold {
                decision = PolicyDecision::Hold;
            }
        }
        Ok(decision)
    }

    /// Builds a structured SMB event.  `protocol=smb` keeps the text-trained
    /// TCP semantic model out of this path: SMB is binary and its meaning is in
    /// the parsed fields, not in an n-gram of the wire bytes.
    fn evaluate_smb(
        &self,
        message: &SmbMessage,
        peer: SocketAddr,
        direction: &str,
        flow_direction: &str,
        truncated: bool,
    ) -> Result<PolicyDecision, String> {
        let upstream = self.config.upstream;
        let mut event = SecurityEvent::new(EventSource::Network, EventType::NetworkConnection)
            .with_priority(Priority::High)
            .with_feature("remote_address", upstream.ip().to_string())
            .with_feature("remote_host", upstream.ip().to_string())
            .with_feature("remote_port", upstream.port() as i64)
            .with_feature("client_address", peer.ip().to_string())
            .with_feature("client_port", peer.port() as i64)
            .with_feature("protocol", "smb")
            .with_feature("transport", "tcp")
            .with_feature("direction", direction)
            .with_feature("tcp_direction", flow_direction)
            .with_feature(
                "smb_direction",
                if message.is_response {
                    "response"
                } else {
                    "request"
                },
            )
            .with_feature("analysis", message.summary())
            .with_feature("smb_version", message.version as i64)
            .with_feature("smb_command", message.command_name.clone())
            .with_feature("smb_command_id", message.command as i64)
            .with_feature("smb_status", message.status as i64)
            .with_feature("smb_flags", message.flags as i64)
            .with_feature("smb_message_id", format!("{:016x}", message.message_id))
            .with_feature("smb_tree_id", message.tree_id as i64)
            .with_feature("smb_session_id", format!("{:016x}", message.session_id))
            .with_feature("smb_compound", message.compound)
            .with_feature("smb_opaque", message.opaque)
            .with_feature("smb_truncated", truncated)
            .with_feature("smb_admin_share", message.admin_share)
            .with_feature("smb_executable", message.executable)
            .with_feature("smb_ads", message.ads)
            .with_feature("smb_delete_on_close", message.delete_on_close)
            .with_feature("smb_pass_the_hash", message.pass_the_hash())
            .with_feature("smb_anonymous", message.anonymous)
            .with_feature("smb_fsrvp", message.fsrvp)
            .with_feature("smb_seq_admin", message.seq_admin_tree)
            .with_feature("smb_seq_write", message.seq_write)
            .with_feature("smb_seq_exec_write", message.seq_exec_write)
            .with_feature("smb_seq_shadow", message.seq_shadow)
            .with_feature("smb_seq_service_pipe", message.seq_service_pipe)
            .with_feature("smb_seq_rename_exec", message.seq_rename_exec)
            .with_feature("smb_seq_ipc_lsarpc_only", message.seq_ipc_lsarpc_only)
            .with_context_id(format!("tcp:{}:{}", peer, upstream));

        if let Some(share) = &message.share {
            event = event.with_feature("smb_share", share.clone());
        }
        if let Some(path) = &message.path {
            event = event.with_feature("smb_path", path.clone());
        }
        if let Some(pipe) = &message.pipe {
            event = event.with_feature("smb_pipe", pipe.clone());
        }
        if let Some(rename) = &message.rename_to {
            event = event.with_feature("smb_rename_to", rename.clone());
        }
        if let Some(access) = message.desired_access {
            event = event.with_feature("smb_desired_access", access as i64);
        }
        if let Some(disposition) = message.create_disposition {
            event = event.with_feature("smb_create_disposition", disposition as i64);
        }
        if let Some(options) = message.create_options {
            event = event.with_feature("smb_create_options", options as i64);
        }
        if let Some(code) = message.ioctl {
            event = event
                .with_feature("smb_ioctl_code", code as i64)
                .with_feature("smb_ioctl", smb::ioctl_feature(code));
        }
        if let Some(kind) = message.ntlmssp_type {
            event = event.with_feature("smb_ntlmssp_type", kind as i64);
        }
        if let Some(length) = message.data_len {
            event = event.with_feature("smb_data_len", length as i64);
        }
        if !message.dialects.is_empty() {
            event = event.with_feature(
                "smb_dialects",
                message
                    .dialects
                    .iter()
                    .map(|dialect| format!("0x{dialect:04X}"))
                    .collect::<Vec<_>>()
                    .join(","),
            );
        }
        if let Some(signing) = message.signing_required {
            event = event.with_feature("smb_signing_required", signing);
        }

        self.engine
            .evaluate(&event)
            .map(|evaluated| evaluated.outcome.decision)
            .map_err(|error| error.to_string())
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
        throttled: stats.throttled.load(Ordering::Relaxed),
        throttle_bans: stats.throttle_bans.load(Ordering::Relaxed),
        would_throttle: stats.would_throttle.load(Ordering::Relaxed),
        bytes_forwarded: stats.bytes_forwarded.load(Ordering::Relaxed),
        errors: stats.errors.load(Ordering::Relaxed),
        smb_frames: stats.smb_frames.load(Ordering::Relaxed),
        smb_requests: stats.smb_requests.load(Ordering::Relaxed),
        smb_responses: stats.smb_responses.load(Ordering::Relaxed),
        smb_opaque: stats.smb_opaque.load(Ordering::Relaxed),
        smb_errors: stats.smb_errors.load(Ordering::Relaxed),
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

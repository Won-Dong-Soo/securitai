//! Local DNS forwarder with inline policy evaluation.

use securitai_core::{EventSource, EventType, Priority, SecurityEvent};
use securitai_policy::PolicyDecision;
use securitai_runtime::SecurityEngine;
use serde::Serialize;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::sync::Notify;

const MAX_UDP_PACKET: usize = 1500;

#[derive(Debug, Clone)]
pub struct DnsProxyConfig {
    pub listen: SocketAddr,
    pub upstream: SocketAddr,
    pub upstream_timeout: Duration,
}

impl DnsProxyConfig {
    pub fn new(listen: SocketAddr, upstream: SocketAddr) -> Self {
        Self {
            listen,
            upstream,
            upstream_timeout: Duration::from_secs(3),
        }
    }
}

#[derive(Debug, Default)]
pub struct DnsStats {
    pub queries: AtomicU64,
    pub blocked: AtomicU64,
    pub forwarded: AtomicU64,
    pub failed: AtomicU64,
}

#[derive(Debug, Clone, Copy, Default, Serialize)]
pub struct DnsStatsSnapshot {
    pub queries: u64,
    pub blocked: u64,
    pub forwarded: u64,
    pub failed: u64,
}

/// Runs a UDP DNS forwarder.
pub struct DnsProxy;

/// Handle to a running DNS proxy.
pub struct DnsProxyHandle {
    pub local_addr: SocketAddr,
    stats: Arc<DnsStats>,
    shutdown: Arc<Notify>,
    join: tokio::task::JoinHandle<()>,
}

impl DnsProxyHandle {
    pub fn stats(&self) -> DnsStatsSnapshot {
        DnsStatsSnapshot {
            queries: self.stats.queries.load(Ordering::Relaxed),
            blocked: self.stats.blocked.load(Ordering::Relaxed),
            forwarded: self.stats.forwarded.load(Ordering::Relaxed),
            failed: self.stats.failed.load(Ordering::Relaxed),
        }
    }

    pub async fn shutdown(self) {
        self.shutdown.notify_waiters();
        let _ = tokio::time::timeout(Duration::from_secs(2), self.join).await;
    }
}

impl DnsProxy {
    /// Binds the listener and starts serving.
    pub async fn spawn(
        engine: Arc<SecurityEngine>,
        config: DnsProxyConfig,
    ) -> std::io::Result<DnsProxyHandle> {
        let socket = Arc::new(UdpSocket::bind(config.listen).await?);
        let local_addr = socket.local_addr()?;
        let stats = Arc::new(DnsStats::default());
        let shutdown = Arc::new(Notify::new());
        let stop = shutdown.clone();
        let task_stats = stats.clone();
        let upstream = config.upstream;
        let timeout = config.upstream_timeout;

        let join = tokio::spawn(async move {
            let mut buffer = vec![0u8; MAX_UDP_PACKET];
            loop {
                tokio::select! {
                    _ = stop.notified() => break,
                    received = socket.recv_from(&mut buffer) => {
                        let Ok((length, peer)) = received else { continue };
                        let packet = &buffer[..length];
                        task_stats.queries.fetch_add(1, Ordering::Relaxed);

                        let Some(name) = parse_question_name(packet) else {
                            task_stats.failed.fetch_add(1, Ordering::Relaxed);
                            continue;
                        };

                        let should_block = evaluate_name(&engine, &name, peer).await;
                        if should_block {
                            task_stats.blocked.fetch_add(1, Ordering::Relaxed);
                            if let Some(response) = nxdomain_response(packet) {
                                let _ = socket.send_to(&response, peer).await;
                            }
                            continue;
                        }

                        match forward(packet, upstream, timeout).await {
                            Some(response) => {
                                task_stats.forwarded.fetch_add(1, Ordering::Relaxed);
                                let _ = socket.send_to(&response, peer).await;
                            }
                            None => {
                                task_stats.failed.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                    }
                }
            }
        });

        Ok(DnsProxyHandle {
            local_addr,
            stats,
            shutdown,
            join,
        })
    }
}

async fn evaluate_name(engine: &Arc<SecurityEngine>, name: &str, peer: SocketAddr) -> bool {
    let event = SecurityEvent::new(EventSource::Network, EventType::DnsQuery)
        .with_feature("query", name.to_string())
        .with_feature("query_len", name.len() as i64)
        .with_feature("remote_address", peer.ip().to_string())
        .with_priority(Priority::Normal);

    let engine = engine.clone();
    let result = tokio::task::spawn_blocking(move || engine.evaluate(&event)).await;
    matches!(
        result,
        Ok(Ok(evaluated)) if evaluated.decision() == PolicyDecision::Block
    )
}

async fn forward(packet: &[u8], upstream: SocketAddr, timeout: Duration) -> Option<Vec<u8>> {
    let client = UdpSocket::bind("127.0.0.1:0").await.ok()?;
    client.send_to(packet, upstream).await.ok()?;
    let mut response = vec![0u8; MAX_UDP_PACKET];
    match tokio::time::timeout(timeout, client.recv_from(&mut response)).await {
        Ok(Ok((length, _))) => {
            response.truncate(length);
            Some(response)
        }
        _ => None,
    }
}

/// Extracts the first question name from a DNS query.
///
/// Bounds-checked and label-length-checked: malformed or hostile packets return
/// `None` instead of panicking.
pub fn parse_question_name(packet: &[u8]) -> Option<String> {
    if packet.len() < 12 {
        return None;
    }
    let question_count = u16::from_be_bytes([packet[4], packet[5]]);
    if question_count == 0 {
        return None;
    }
    let mut offset = 12usize;
    let mut labels: Vec<String> = Vec::new();
    let mut total = 0usize;
    loop {
        let length = *packet.get(offset)? as usize;
        offset += 1;
        if length == 0 {
            break;
        }
        if length > 63 {
            return None;
        }
        let end = offset.checked_add(length)?;
        let label = packet.get(offset..end)?;
        if !label
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        {
            return None;
        }
        total += length + 1;
        if total > 253 {
            return None;
        }
        labels.push(String::from_utf8_lossy(label).into_owned());
        offset = end;
    }
    if labels.is_empty() {
        return None;
    }
    Some(labels.join("."))
}

/// Builds an `NXDOMAIN` response for a query, preserving the question section.
pub fn nxdomain_response(query: &[u8]) -> Option<Vec<u8>> {
    if query.len() < 12 {
        return None;
    }
    let mut offset = 12usize;
    loop {
        let length = *query.get(offset)? as usize;
        offset += 1;
        if length == 0 {
            break;
        }
        if length > 63 {
            return None;
        }
        offset = offset.checked_add(length)?;
        if offset > query.len() {
            return None;
        }
    }
    let end = offset.checked_add(4)?;
    if end > query.len() {
        return None;
    }
    let mut response = query[..end].to_vec();
    response[2] = (response[2] & 0x01) | 0x80; // keep RD, set QR
    response[3] = (response[3] & 0xF0) | 0x03; // rcode = NXDOMAIN
    for byte in response.iter_mut().take(12).skip(6) {
        *byte = 0; // no answer / authority / additional records
    }
    Some(response)
}

#[cfg(test)]
mod tests {
    use super::*;
    use securitai_core::EngineConfig;
    use std::path::PathBuf;
    use tokio::net::UdpSocket as TokioUdp;

    fn query_packet(name: &str) -> Vec<u8> {
        let mut packet = vec![
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        for label in name.split('.') {
            packet.push(label.len() as u8);
            packet.extend_from_slice(label.as_bytes());
        }
        packet.push(0);
        packet.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
        packet
    }

    fn workspace(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "securitai-dns-{label}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn parses_a_question_name() {
        let packet = query_packet("example.test");
        assert_eq!(
            parse_question_name(&packet).as_deref(),
            Some("example.test")
        );
    }

    #[test]
    fn rejects_malformed_packets_without_panicking() {
        assert!(parse_question_name(&[]).is_none());
        assert!(parse_question_name(&[0u8; 11]).is_none());
        assert!(parse_question_name(&[0u8; 12]).is_none());
        // label length 200 is invalid
        let mut bad = vec![0u8; 12];
        bad[5] = 1;
        bad.push(200);
        assert!(parse_question_name(&bad).is_none());
        // truncated label
        let mut truncated = vec![0u8; 12];
        truncated[5] = 1;
        truncated.push(10);
        truncated.extend_from_slice(b"abc");
        assert!(parse_question_name(&truncated).is_none());
        // non-alphanumeric label bytes
        let mut junk = vec![0u8; 12];
        junk[5] = 1;
        junk.push(2);
        junk.extend_from_slice(&[0x01, 0x02]);
        junk.push(0);
        assert!(parse_question_name(&junk).is_none());
    }

    #[test]
    fn nxdomain_response_preserves_the_question() {
        let query = query_packet("blocked.test");
        let response = nxdomain_response(&query).unwrap();
        assert_eq!(response[0..2], query[0..2], "transaction id is preserved");
        assert_eq!(response[2] & 0x80, 0x80, "QR bit set");
        assert_eq!(response[3] & 0x0f, 0x03, "NXDOMAIN rcode");
        assert_eq!(&response[6..12], &[0, 0, 0, 0, 0, 0]);
        assert_eq!(
            parse_question_name(&response).as_deref(),
            Some("blocked.test")
        );
    }

    #[tokio::test]
    async fn blocked_names_get_nxdomain_and_clean_names_are_forwarded() {
        let dir = workspace("proxy");
        let engine =
            Arc::new(SecurityEngine::bootstrap(EngineConfig::with_data_dir(&dir)).expect("engine"));

        // Fake upstream that answers every query with a fixed A record response.
        let upstream = TokioUdp::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        let upstream_task = tokio::spawn(async move {
            let mut buffer = vec![0u8; 1500];
            loop {
                let Ok((length, peer)) = upstream.recv_from(&mut buffer).await else {
                    break;
                };
                let mut response = buffer[..length].to_vec();
                response[2] |= 0x80;
                response[7] = 1; // one answer
                response.extend_from_slice(&[
                    0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0, 0, 0, 60, 0, 4, 127, 0, 0, 1,
                ]);
                let _ = upstream.send_to(&response, peer).await;
            }
        });

        // Deterministic block target. DNS confidence is weighted at 0.75, and
        // confidence grows with *corroborating rules*, so a single rule can at
        // most reach 0.54 and a block needs three independent rules agreeing.
        // These three do, which exercises the real corroboration path.
        let rules = [
            r#"{"id":"test.dns.blocked-1","name":"Blocked test domain","version":1,
                "enabled":true,"priority":90,"event_types":["dns_query"],"match_mode":"all",
                "conditions":[{"field":"features.query","op":"ends_with","value":".blocked.test"}],
                "risk_score":92,"severity":"critical","action":"block"}"#,
            r#"{"id":"test.dns.blocked-2","name":"Blocked test keyword","version":1,
                "enabled":true,"priority":90,"event_types":["dns_query"],"match_mode":"all",
                "conditions":[{"field":"features.query","op":"contains","value":"malware"}],
                "risk_score":90,"severity":"critical","action":"block"}"#,
            r#"{"id":"test.dns.blocked-3","name":"Long blocked query","version":1,
                "enabled":true,"priority":90,"event_types":["dns_query"],"match_mode":"all",
                "conditions":[{"field":"features.query","op":"ends_with","value":".blocked.test"},{"field":"features.query_len","op":"greater_or_equal","value":5}],
                "risk_score":88,"severity":"high","action":"block"}"#,
        ];
        for text in rules {
            let rule: securitai_rules::Rule = serde_json::from_str(text).unwrap();
            engine.install_rule(rule).unwrap();
        }

        let direct = SecurityEvent::new(EventSource::Network, EventType::DnsQuery)
            .with_feature("query", "malware.blocked.test")
            .with_feature("query_len", 20i64)
            .with_feature("remote_address", "127.0.0.1")
            .with_priority(Priority::Normal);
        let evaluated = engine.evaluate(&direct).unwrap();
        assert_eq!(
            evaluated.decision(),
            PolicyDecision::Block,
            "risk {} confidence {}",
            evaluated.assessment.risk_score,
            evaluated.assessment.confidence
        );

        let handle = DnsProxy::spawn(
            engine.clone(),
            DnsProxyConfig::new("127.0.0.1:0".parse().unwrap(), upstream_addr),
        )
        .await
        .unwrap();
        let proxy_addr = handle.local_addr;

        let client = TokioUdp::bind("127.0.0.1:0").await.unwrap();
        let mut buffer = vec![0u8; 1500];

        // Clean name: forwarded, answer present.
        client
            .send_to(&query_packet("example.test"), proxy_addr)
            .await
            .unwrap();
        let (length, _) =
            tokio::time::timeout(Duration::from_secs(3), client.recv_from(&mut buffer))
                .await
                .unwrap()
                .unwrap();
        assert!(buffer[2] & 0x80 == 0x80);
        assert_eq!(buffer[6..8], [0, 1], "upstream answer relayed");
        assert!(length > 12);

        // Blocked name -> NXDOMAIN, never forwarded.
        client
            .send_to(&query_packet("malware.blocked.test"), proxy_addr)
            .await
            .unwrap();
        let (_, _) = tokio::time::timeout(Duration::from_secs(3), client.recv_from(&mut buffer))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(buffer[3] & 0x0f, 0x03, "NXDOMAIN for a blocked query");

        let stats = handle.stats();
        assert_eq!(stats.queries, 2);
        assert_eq!(stats.blocked, 1);
        assert_eq!(stats.forwarded, 1);

        handle.shutdown().await;
        upstream_task.abort();
        // Two proxied queries plus the one direct evaluation above.
        assert_eq!(engine.storage().stats().unwrap().events, 3);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

//! Gateway-level tests for the client reputation gate.
//!
//! A real HTTP or TCP gateway, a real engine, a real SQLite database and a
//! real loopback upstream are used. The assertions are on the bytes a client
//! receives and on the bans the database keeps, not on an internal helper.

use securitai_proxy::{Proxy, ProxyConfig, TcpProxy, TcpProxyConfig};
use securitai_rules::load_rules;
use securitai_runtime::SecurityEngine;
use securitai_tests::TestWorkspace;
use securitai_throttle::{client_key, Scope, StoredThrottle, ThrottleConfig};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const RULES: &str = r#"[
    {
        "id": "test.throttle-logme",
        "name": "Monitor logme for the reputation gate",
        "version": 1,
        "priority": 10,
        "event_types": ["http_request"],
        "conditions": [
            {"field": "features.path", "op": "equals", "value": "/logme"}
        ],
        "risk_score": 30,
        "severity": "info",
        "action": "monitor"
    },
    {
        "id": "test.throttle-ping",
        "name": "Monitor PING for the TCP reputation gate",
        "version": 1,
        "priority": 10,
        "event_types": ["network_connection"],
        "conditions": [
            {"field": "features.analysis", "op": "contains", "value": "PING"}
        ],
        "risk_score": 30,
        "severity": "info",
        "action": "monitor"
    }
]"#;

const OK_RESPONSE: &[u8] =
    b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 5\r\n\r\nhello";

struct Upstream {
    addr: SocketAddr,
    hits: Arc<AtomicUsize>,
    received: Arc<AtomicUsize>,
}

async fn upstream(response: Vec<u8>) -> Upstream {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let received = Arc::new(AtomicUsize::new(0));
    let counter = hits.clone();
    let bytes = received.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            let response = response.clone();
            let counter = counter.clone();
            let bytes = bytes.clone();
            tokio::spawn(async move {
                let request = read_request(&mut socket).await;
                bytes.fetch_add(request.len(), Ordering::SeqCst);
                counter.fetch_add(1, Ordering::SeqCst);
                let _ = socket.write_all(&response).await;
                let _ = socket.shutdown().await;
            });
        }
    });
    Upstream {
        addr,
        hits,
        received,
    }
}

async fn echo_upstream() -> Upstream {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let received = Arc::new(AtomicUsize::new(0));
    let counter = hits.clone();
    let bytes = received.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            let counter = counter.clone();
            let bytes = bytes.clone();
            tokio::spawn(async move {
                let mut buffer = [0u8; 64];
                let read = socket.read(&mut buffer).await.unwrap_or(0);
                counter.fetch_add(1, Ordering::SeqCst);
                bytes.fetch_add(read, Ordering::SeqCst);
                if read > 0 {
                    let _ = socket.write_all(b"PONG").await;
                }
                let _ = socket.shutdown().await;
            });
        }
    });
    Upstream {
        addr,
        hits,
        received,
    }
}

async fn read_request(socket: &mut TcpStream) -> Vec<u8> {
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 1024];
    loop {
        let read = socket.read(&mut chunk).await.unwrap_or(0);
        if read == 0 {
            break;
        }
        buffer.extend_from_slice(&chunk[..read]);
        if buffer.windows(4).any(|window| window == b"\r\n\r\n") {
            break;
        }
    }
    buffer
}

fn engine(label: &str) -> (TestWorkspace, Arc<SecurityEngine>) {
    let workspace = TestWorkspace::new(label);
    let engine = Arc::new(workspace.engine());
    for rule in load_rules(RULES).unwrap() {
        engine.install_rule(rule).unwrap();
    }
    (workspace, engine)
}

async fn start_http(
    engine: Arc<SecurityEngine>,
    upstream: SocketAddr,
    throttle: ThrottleConfig,
) -> (SocketAddr, Arc<Proxy>) {
    let mut config = ProxyConfig::new("127.0.0.1:0".parse().unwrap(), upstream);
    config.throttle = Some(throttle);
    let proxy = Arc::new(Proxy::new(engine, config));
    let handle = proxy.clone().bind().await.unwrap();
    (handle.local_addr, proxy)
}

async fn exchange(addr: SocketAddr, request: &[u8]) -> String {
    let mut socket = TcpStream::connect(addr).await.unwrap();
    socket.write_all(request).await.unwrap();
    let mut response = Vec::new();
    socket.read_to_end(&mut response).await.unwrap();
    String::from_utf8_lossy(&response).into_owned()
}

fn logme() -> &'static [u8] {
    b"GET /logme HTTP/1.1\r\nHost: example.test\r\n\r\n"
}

fn throttle(limit: usize, scope: Scope) -> ThrottleConfig {
    ThrottleConfig {
        allow_and_log_limit: limit,
        base_ban_ms: 5_000,
        max_ban_ms: 5_000,
        scope,
        ..ThrottleConfig::default()
    }
}

fn records(engine: &SecurityEngine) -> Vec<StoredThrottle> {
    engine
        .storage()
        .throttle_records(true, securitai_core::time::now_millis())
        .unwrap()
}

#[tokio::test]
async fn http_limit_refuses_persists_and_unbans() {
    let (_workspace, engine) = engine("throttle-http-persist");
    let upstream = upstream(OK_RESPONSE.to_vec()).await;
    let config = throttle(2, Scope::Http);
    let (addr, proxy) = start_http(engine.clone(), upstream.addr, config.clone()).await;

    for request in 1..=3 {
        let response = exchange(addr, logme()).await;
        assert!(
            response.starts_with("HTTP/1.1 200"),
            "request {request} should be forwarded: {response}"
        );
    }
    let response = exchange(addr, logme()).await;
    assert!(response.starts_with("HTTP/1.1 429"), "{response}");
    assert!(response.to_lowercase().contains("retry-after:"));
    assert_eq!(upstream.hits.load(Ordering::SeqCst), 3);
    assert_eq!(proxy.stats().throttled, 1);
    assert_eq!(proxy.stats().throttle_bans, 1);

    // A new gateway process restores the ban from SQLite.
    let (restarted, _) = start_http(engine.clone(), upstream.addr, config.clone()).await;
    let response = exchange(restarted, logme()).await;
    assert!(
        response.starts_with("HTTP/1.1 429"),
        "the ban did not survive a restart: {response}"
    );

    let key = client_key("127.0.0.1".parse().unwrap(), None);
    assert!(engine.storage().delete_throttle(&key).unwrap());
    let (unbanned, _) = start_http(engine.clone(), upstream.addr, config).await;
    let response = exchange(unbanned, logme()).await;
    assert!(
        response.starts_with("HTTP/1.1 200"),
        "unban did not clear the persisted ban: {response}"
    );
    assert_eq!(upstream.hits.load(Ordering::SeqCst), 4);
}

#[tokio::test]
async fn an_http_only_ban_does_not_refuse_or_widen_to_tcp() {
    let (_workspace, engine) = engine("throttle-http-scope");
    let upstream = upstream(OK_RESPONSE.to_vec()).await;
    let (http_addr, _) = start_http(engine.clone(), upstream.addr, throttle(0, Scope::Http)).await;
    let response = exchange(http_addr, logme()).await;
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    let key = client_key("127.0.0.1".parse().unwrap(), None);
    let ban = &records(&engine)[0];
    assert_eq!(ban.client_key, key);
    assert_eq!(ban.scope, Scope::Http);

    let echo = echo_upstream().await;
    let tcp_config = TcpProxyConfig::new("127.0.0.1:0".parse().unwrap(), echo.addr)
        .with_throttle(throttle(0, Scope::Both));
    let tcp = Arc::new(TcpProxy::new(engine.clone(), tcp_config));
    let handle = tcp.clone().bind().await.unwrap();
    let mut client = TcpStream::connect(handle.local_addr).await.unwrap();
    client.write_all(b"PING\r\n").await.unwrap();
    let mut response = [0u8; 16];
    let read = tokio::time::timeout(Duration::from_secs(2), client.read(&mut response))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&response[..read], b"PONG");
    assert_eq!(echo.received.load(Ordering::SeqCst), 6);
    assert_eq!(
        records(&engine)[0].scope,
        Scope::Http,
        "the TCP observation widened the HTTP-only ban"
    );
    assert_eq!(tcp.stats().throttled, 0);
    handle.shutdown().await;
}

#[tokio::test]
async fn tcp_limit_closes_and_shares_its_ban_with_http() {
    let (_workspace, engine) = engine("throttle-tcp-share");
    let echo = echo_upstream().await;
    let tcp_config = TcpProxyConfig::new("127.0.0.1:0".parse().unwrap(), echo.addr)
        .with_throttle(throttle(0, Scope::Both));
    let tcp = Arc::new(TcpProxy::new(engine.clone(), tcp_config));
    let handle = tcp.clone().bind().await.unwrap();

    let mut client = TcpStream::connect(handle.local_addr).await.unwrap();
    client.write_all(b"PING\r\n").await.unwrap();
    let mut buffer = [0u8; 1];
    let closed = tokio::time::timeout(Duration::from_secs(2), client.read(&mut buffer)).await;
    assert!(
        matches!(closed, Ok(Ok(0)) | Ok(Err(_)) | Err(_)),
        "the crossing connection was not closed: {closed:?}"
    );
    assert_eq!(echo.received.load(Ordering::SeqCst), 0);
    assert_eq!(records(&engine)[0].scope, Scope::Both);
    handle.shutdown().await;

    let upstream = upstream(OK_RESPONSE.to_vec()).await;
    let (http_addr, _) = start_http(engine.clone(), upstream.addr, throttle(60, Scope::Both)).await;
    let response = exchange(http_addr, logme()).await;
    assert!(
        response.starts_with("HTTP/1.1 429"),
        "the TCP ban did not reach the HTTP gateway: {response}"
    );
    assert_eq!(upstream.hits.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn trusted_forwarded_for_is_the_client_key() {
    let (_workspace, engine) = engine("throttle-xff");
    let upstream = upstream(OK_RESPONSE.to_vec()).await;
    let mut config = throttle(0, Scope::Http);
    config.trusted_proxies = vec![securitai_throttle::Cidr::parse("127.0.0.0/8").unwrap()];
    let (addr, _) = start_http(engine.clone(), upstream.addr, config).await;
    let forwarded =
        b"GET /logme HTTP/1.1\r\nHost: example.test\r\nX-Forwarded-For: 203.0.113.9\r\n\r\n";
    let first = exchange(addr, forwarded).await;
    assert!(first.starts_with("HTTP/1.1 200"), "{first}");
    let second = exchange(addr, forwarded).await;
    assert!(second.starts_with("HTTP/1.1 429"), "{second}");
    let direct = exchange(addr, logme()).await;
    assert!(
        direct.starts_with("HTTP/1.1 200"),
        "the proxy's own address must be a different client: {direct}"
    );

    let forwarded_key = client_key("203.0.113.9".parse::<IpAddr>().unwrap(), None);
    assert!(records(&engine)
        .iter()
        .any(|record| record.client_key == forwarded_key));
    assert_eq!(upstream.hits.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn score_mode_bans_without_a_hard_window() {
    let (_workspace, engine) = engine("throttle-score");
    let upstream = upstream(OK_RESPONSE.to_vec()).await;
    let config = ThrottleConfig {
        mode: securitai_throttle::Mode::Score,
        allow_and_log_limit: 0,
        score_per_request: 1.0,
        score_threshold: 1.5,
        score_half_life_ms: 60_000,
        base_ban_ms: 5_000,
        max_ban_ms: 5_000,
        scope: Scope::Http,
        ..ThrottleConfig::default()
    };
    let (addr, _) = start_http(engine, upstream.addr, config).await;
    let first = exchange(addr, logme()).await;
    assert!(first.starts_with("HTTP/1.1 200"), "{first}");
    let second = exchange(addr, logme()).await;
    assert!(second.starts_with("HTTP/1.1 200"), "{second}");
    let third = exchange(addr, logme()).await;
    assert!(third.starts_with("HTTP/1.1 429"), "{third}");
    assert_eq!(upstream.hits.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn tarpit_delays_the_refusal() {
    let (_workspace, engine) = engine("throttle-tarpit");
    let upstream = upstream(OK_RESPONSE.to_vec()).await;
    let mut config = throttle(0, Scope::Http);
    config.tarpit_ms = 150;
    let (addr, _) = start_http(engine, upstream.addr, config).await;
    let first = exchange(addr, logme()).await;
    assert!(first.starts_with("HTTP/1.1 200"), "{first}");
    let started = Instant::now();
    let second = exchange(addr, logme()).await;
    assert!(second.starts_with("HTTP/1.1 429"), "{second}");
    assert!(
        started.elapsed() >= Duration::from_millis(100),
        "the tarpit delay was skipped"
    );
}

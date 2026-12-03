//! End-to-end gateway tests over loopback sockets.
//!
//! A real `SecurityEngine`, a real SQLite database, a real client socket and a
//! real upstream server. Nothing here mocks the decision path: these tests
//! assert on the bytes a client receives.

use securitai_proxy::{Proxy, ProxyConfig};
use securitai_runtime::SecurityEngine;
use securitai_tests::TestWorkspace;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

struct Upstream {
    addr: SocketAddr,
    hits: Arc<AtomicUsize>,
}

/// A one-request-at-a-time test server that records how often it was reached.
async fn upstream(response: Vec<u8>) -> Upstream {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let counter = hits.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            let response = response.clone();
            let counter = counter.clone();
            tokio::spawn(async move {
                let _ = read_request(&mut socket).await;
                counter.fetch_add(1, Ordering::SeqCst);
                let _ = socket.write_all(&response).await;
                let _ = socket.shutdown().await;
            });
        }
    });
    Upstream { addr, hits }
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
        if let Some(position) = buffer.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&buffer[..position]).to_lowercase();
            let length = head
                .lines()
                .find_map(|line| line.strip_prefix("content-length:"))
                .and_then(|value| value.trim().parse::<usize>().ok())
                .unwrap_or(0);
            if buffer.len() >= position + 4 + length {
                break;
            }
        }
    }
    buffer
}

async fn start(config: ProxyConfig, engine: Arc<SecurityEngine>) -> (SocketAddr, Arc<Proxy>) {
    let proxy = Arc::new(Proxy::new(engine, config));
    let handle = proxy.clone().bind().await.unwrap();
    (handle.local_addr, proxy)
}

/// Sends raw bytes and returns everything the gateway sent back.
async fn exchange(addr: SocketAddr, request: &[u8]) -> String {
    let mut socket = TcpStream::connect(addr).await.unwrap();
    socket.write_all(request).await.unwrap();
    let mut response = Vec::new();
    socket.read_to_end(&mut response).await.unwrap();
    String::from_utf8_lossy(&response).into_owned()
}

fn engine() -> (TestWorkspace, Arc<SecurityEngine>) {
    let workspace = TestWorkspace::new("gateway");
    let engine = Arc::new(workspace.engine());
    (workspace, engine)
}

const OK_RESPONSE: &[u8] =
    b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 5\r\n\r\nhello";

#[tokio::test]
async fn blocks_malicious_request_before_it_reaches_upstream() {
    let (_workspace, engine) = engine();
    let upstream = upstream(OK_RESPONSE.to_vec()).await;
    let (addr, _proxy) = start(
        ProxyConfig::new("127.0.0.1:0".parse().unwrap(), upstream.addr),
        engine.clone(),
    )
    .await;

    let body = "id=1 union all select password from users";
    let request = format!(
        "POST /login HTTP/1.1\r\nHost: example.test\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    let response = exchange(addr, request.as_bytes()).await;

    assert!(response.starts_with("HTTP/1.1 403"), "{response}");
    assert_eq!(
        upstream.hits.load(Ordering::SeqCst),
        0,
        "upstream was reached"
    );
    let stats = engine.storage().stats().unwrap();
    assert_eq!(stats.transactions, 1);
    assert_eq!(stats.blocked, 1);
}

#[tokio::test]
async fn rules_block_login_attacks_with_ai_disabled() {
    let workspace = TestWorkspace::new("gateway-rules-only");
    let mut config = workspace.config();
    config.no_ai = true;
    let engine = Arc::new(SecurityEngine::bootstrap(config).unwrap());
    assert!(!engine.ai_active(), "AI must be off for this regression");

    let upstream = upstream(OK_RESPONSE.to_vec()).await;
    let (addr, _proxy) = start(
        ProxyConfig::new("127.0.0.1:0".parse().unwrap(), upstream.addr),
        engine.clone(),
    )
    .await;

    let cases: [(&str, &str, &str); 3] = [
        (
            "/login",
            "application/x-www-form-urlencoded",
            "username=admin&password=%27+OR+%271%27%3D%271",
        ),
        (
            "/api/auth/login",
            "application/json",
            r#"{"username":"admin' OR '1'='1","password":"x"}"#,
        ),
        (
            "/api/auth/login",
            "application/json",
            r#"{"username":{"$ne":null},"password":{"$ne":null}}"#,
        ),
    ];
    for (target, content_type, body) in cases {
        let request = format!(
            "POST {target} HTTP/1.1\r\nHost: example.test\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let response = exchange(addr, request.as_bytes()).await;
        assert!(
            response.starts_with("HTTP/1.1 403"),
            "{target} {body} was not blocked without AI: {response}"
        );
    }
    assert_eq!(
        upstream.hits.load(Ordering::SeqCst),
        0,
        "a blocked login attack reached the upstream"
    );
}

#[tokio::test]
async fn same_origin_private_login_reaches_upstream() {
    let (_workspace, engine) = engine();
    let upstream = upstream(OK_RESPONSE.to_vec()).await;
    let (addr, _proxy) = start(
        ProxyConfig::new("127.0.0.1:0".parse().unwrap(), upstream.addr),
        engine.clone(),
    )
    .await;

    let body = "username=admin&password=Passw0rd%21";
    let request = format!(
        "POST / HTTP/1.1\r\nHost: 192.168.45.85:8787\r\nOrigin: http://192.168.45.85:8787\r\nReferer: http://192.168.45.85:8787/\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    let response = exchange(addr, request.as_bytes()).await;

    assert!(
        response.starts_with("HTTP/1.1 200"),
        "a normal login was blocked: {response}"
    );
    assert_eq!(
        upstream.hits.load(Ordering::SeqCst),
        1,
        "the normal login did not reach the upstream"
    );
}

#[tokio::test]
async fn private_url_ssrf_in_query_and_body_is_still_blocked_with_ai_disabled() {
    let workspace = TestWorkspace::new("gateway-private-ssrf");
    let mut config = workspace.config();
    config.no_ai = true;
    let engine = Arc::new(SecurityEngine::bootstrap(config).unwrap());
    assert!(!engine.ai_active(), "AI must be off for this regression");

    let upstream = upstream(OK_RESPONSE.to_vec()).await;
    let (addr, _proxy) = start(
        ProxyConfig::new("127.0.0.1:0".parse().unwrap(), upstream.addr),
        engine.clone(),
    )
    .await;

    let cases: [(&str, &str, &str); 3] = [
        ("GET", "/fetch?url=http://192.168.45.85:8787/admin", ""),
        ("POST", "/fetch", "url=http://10.0.0.5/internal"),
        ("POST", "/fetch", r#"{"url":"http://172.16.0.10/internal"}"#),
    ];
    for (method, target, body) in cases {
        let content_type = if body.starts_with('{') {
            "application/json"
        } else {
            "application/x-www-form-urlencoded"
        };
        let request = if body.is_empty() {
            format!("{method} {target} HTTP/1.1\r\nHost: example.test\r\n\r\n")
        } else {
            format!(
                "{method} {target} HTTP/1.1\r\nHost: example.test\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            )
        };
        let response = exchange(addr, request.as_bytes()).await;
        assert!(
            response.starts_with("HTTP/1.1 403"),
            "{method} {target} {body} was not blocked: {response}"
        );
    }
    assert_eq!(
        upstream.hits.load(Ordering::SeqCst),
        0,
        "a private-URL SSRF request reached the upstream"
    );
}

#[tokio::test]
async fn forwards_benign_traffic_and_records_both_directions() {
    let (_workspace, engine) = engine();
    let upstream = upstream(OK_RESPONSE.to_vec()).await;
    let (addr, _proxy) = start(
        ProxyConfig::new("127.0.0.1:0".parse().unwrap(), upstream.addr),
        engine.clone(),
    )
    .await;

    let response = exchange(
        addr,
        b"GET /index.html HTTP/1.1\r\nHost: example.test\r\n\r\n",
    )
    .await;

    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    assert!(response.ends_with("hello"), "{response}");
    assert_eq!(upstream.hits.load(Ordering::SeqCst), 1);
    let stats = engine.storage().stats().unwrap();
    assert_eq!(stats.transactions, 1);
    assert_eq!(
        stats.stored_bodies, 1,
        "benign response body was not stored"
    );
}

#[tokio::test]
async fn blocks_a_malicious_response_that_the_request_did_not_reveal() {
    let (_workspace, engine) = engine();
    let payload = b"union all select password from users";
    let mut upstream_response = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\n\r\n",
        payload.len()
    )
    .into_bytes();
    upstream_response.extend_from_slice(payload);
    let upstream = upstream(upstream_response).await;
    let (addr, proxy) = start(
        ProxyConfig::new("127.0.0.1:0".parse().unwrap(), upstream.addr),
        engine.clone(),
    )
    .await;

    let response = exchange(addr, b"GET /page HTTP/1.1\r\nHost: example.test\r\n\r\n").await;

    assert!(response.starts_with("HTTP/1.1 403"), "{response}");
    assert!(!response.contains("password from users"), "{response}");
    assert_eq!(upstream.hits.load(Ordering::SeqCst), 1);
    assert_eq!(proxy.stats().responses_blocked, 1);
}

#[tokio::test]
async fn observe_mode_forwards_and_records_what_it_would_have_blocked() {
    let (_workspace, engine) = engine();
    let upstream = upstream(OK_RESPONSE.to_vec()).await;
    let (addr, proxy) = start(
        ProxyConfig::new("127.0.0.1:0".parse().unwrap(), upstream.addr).observe(),
        engine.clone(),
    )
    .await;

    let response = exchange(
        addr,
        b"GET /search?q=1+union+select+1 HTTP/1.1\r\nHost: example.test\r\n\r\n",
    )
    .await;

    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    assert_eq!(proxy.stats().held, 1);
    assert_eq!(proxy.stats().blocked, 0);
}

#[tokio::test]
async fn connect_tunnels_without_inspection_and_records_it() {
    let (_workspace, engine) = engine();
    // A plain TCP echo server stands in for a TLS origin: the point is that the
    // gateway relays bytes it cannot inspect.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut chunk = [0u8; 4096];
                while let Ok(read) = socket.read(&mut chunk).await {
                    if read == 0 {
                        break;
                    }
                    if socket.write_all(&chunk[..read]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });

    let (addr, proxy) = start(
        ProxyConfig::forward("127.0.0.1:0".parse().unwrap()),
        engine.clone(),
    )
    .await;

    let mut socket = TcpStream::connect(addr).await.unwrap();
    let connect = format!(
        "CONNECT 127.0.0.1:{} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
        echo_addr.port(),
        echo_addr.port()
    );
    socket.write_all(connect.as_bytes()).await.unwrap();
    let mut head = vec![0u8; 64];
    let read = socket.read(&mut head).await.unwrap();
    let head = String::from_utf8_lossy(&head[..read]).into_owned();
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");

    socket.write_all(b"opaque-bytes").await.unwrap();
    let mut echoed = [0u8; 12];
    socket.read_exact(&mut echoed).await.unwrap();
    assert_eq!(&echoed, b"opaque-bytes");

    assert_eq!(proxy.stats().tunnels, 1);
    assert_eq!(proxy.stats().responses_inspected, 0);
    let stats = engine.storage().stats().unwrap();
    assert_eq!(stats.transactions, 1);
}

#[tokio::test]
async fn large_responses_are_forwarded_in_full_after_prefix_inspection() {
    let (_workspace, engine) = engine();
    let body = vec![b'x'; 200_000];
    let mut raw_response = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/javascript\r\nContent-Length: {}\r\n\r\n",
        body.len()
    )
    .into_bytes();
    raw_response.extend_from_slice(&body);
    let upstream = upstream(raw_response).await;

    let mut config = ProxyConfig::new("127.0.0.1:0".parse().unwrap(), upstream.addr);
    config.max_inspect_body = 64;
    config = config.observe();
    let (addr, _proxy) = start(config, engine.clone()).await;
    let response = exchange(addr, b"GET /main.js HTTP/1.1\r\nHost: example.test\r\n\r\n").await;

    let (head, received) = response.split_once("\r\n\r\n").expect("complete response");
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    let declared = head
        .lines()
        .find_map(|line| line.strip_prefix("Content-Length: "))
        .expect("Content-Length")
        .parse::<usize>()
        .unwrap();
    assert_eq!(declared, body.len(), "the full upstream length is kept");
    assert_eq!(
        received.len(),
        body.len(),
        "the browser receives every byte"
    );
    assert!(received.bytes().all(|byte| byte == b'x'));
}

#[tokio::test]
async fn rejects_oversized_and_malformed_requests() {
    let (_workspace, engine) = engine();
    let upstream = upstream(OK_RESPONSE.to_vec()).await;
    let (addr, _proxy) = start(
        ProxyConfig::new("127.0.0.1:0".parse().unwrap(), upstream.addr),
        engine.clone(),
    )
    .await;

    let oversized = exchange(
        addr,
        b"POST /upload HTTP/1.1\r\nHost: example.test\r\nContent-Length: 99999999\r\n\r\n",
    )
    .await;
    assert!(oversized.starts_with("HTTP/1.1 413"), "{oversized}");

    let malformed = exchange(addr, b"not-http\r\n\r\n").await;
    assert!(malformed.starts_with("HTTP/1.1 400"), "{malformed}");
    assert_eq!(upstream.hits.load(Ordering::SeqCst), 0);
}

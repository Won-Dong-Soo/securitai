//! End-to-end tests for the inline TCP gateway.
//!
//! A real proxy, a real loopback upstream and the real rule/policy engine.  The
//! tests assert on bytes at the client and at the upstream, not on an internal
//! decision helper.

use securitai_proxy::{TcpProxy, TcpProxyConfig, TcpProxyHandle};
use securitai_tests::TestWorkspace;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

struct Upstream {
    addr: SocketAddr,
    received: Arc<AtomicUsize>,
}

async fn upstream(response: &'static [u8]) -> Upstream {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let received = Arc::new(AtomicUsize::new(0));
    let count = received.clone();
    tokio::spawn(async move {
        let Ok((mut socket, _)) = listener.accept().await else {
            return;
        };
        let mut buffer = [0u8; 256];
        let read = socket.read(&mut buffer).await.unwrap_or(0);
        count.store(read, Ordering::SeqCst);
        if read > 0 {
            let _ = socket.write_all(response).await;
        }
        let _ = socket.shutdown().await;
    });
    Upstream { addr, received }
}

async fn start(upstream: SocketAddr) -> (TcpProxyHandle, TestWorkspace) {
    let workspace = TestWorkspace::new("tcp-gateway");
    let engine = Arc::new(workspace.engine());
    let config = TcpProxyConfig::new("127.0.0.1:0".parse().unwrap(), upstream);
    let proxy = Arc::new(TcpProxy::new(engine, config));
    let handle = proxy.bind().await.unwrap();
    (handle, workspace)
}

#[test]
fn default_configuration_enforces_blocks() {
    let config = TcpProxyConfig::new(
        "127.0.0.1:0".parse().unwrap(),
        "127.0.0.1:1".parse().unwrap(),
    );
    assert!(
        config.enforce,
        "the TCP gateway must block by default; --observe is the explicit opt-out"
    );
}

#[tokio::test]
async fn benign_plaintext_flow_is_forwarded_both_ways() {
    let upstream = upstream(b"PONG\r\n").await;
    let (handle, _workspace) = start(upstream.addr).await;

    let mut client = TcpStream::connect(handle.local_addr).await.unwrap();
    client.write_all(b"PING\r\n").await.unwrap();

    let mut response = [0u8; 16];
    let read = tokio::time::timeout(Duration::from_secs(2), client.read(&mut response))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&response[..read], b"PONG\r\n");
    assert_eq!(upstream.received.load(Ordering::SeqCst), 6);

    handle.shutdown().await;
}

#[tokio::test]
async fn sql_injection_payload_closes_the_tcp_flow_before_upstream() {
    let upstream = upstream(b"OK\r\n").await;
    let (handle, _workspace) = start(upstream.addr).await;

    let mut client = TcpStream::connect(handle.local_addr).await.unwrap();
    client
        .write_all(b"username=admin&password=x' OR '1'='1")
        .await
        .unwrap();

    let mut response = [0u8; 1];
    let read = tokio::time::timeout(Duration::from_secs(2), client.read(&mut response))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(read, 0, "the blocked flow should be closed");
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(
        upstream.received.load(Ordering::SeqCst),
        0,
        "blocked TCP payload reached the upstream"
    );
    assert_eq!(handle.stats().blocked, 1);

    handle.shutdown().await;
}

#[tokio::test]
async fn tcp_semantic_model_blocks_a_payload_without_a_rule_match() {
    let upstream = upstream(b"OK\r\n").await;
    let (handle, _workspace) = start(upstream.addr).await;

    let mut client = TcpStream::connect(handle.local_addr).await.unwrap();
    // The built-in command-injection rules match `; id`, `; uname`, `; curl`,
    // and similar variants, but not this base64 invocation.  The embedded TCP
    // semantic model scores it as an attack, so this exercises the AI path
    // rather than a pre-existing deterministic signature.
    client.write_all(b"x=1; base64 -d").await.unwrap();

    let mut response = [0u8; 1];
    let read = tokio::time::timeout(Duration::from_secs(2), client.read(&mut response))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(read, 0, "the AI-blocked flow should be closed");
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(
        upstream.received.load(Ordering::SeqCst),
        0,
        "AI-blocked TCP payload reached the upstream"
    );
    assert_eq!(handle.stats().blocked, 1);

    handle.shutdown().await;
}

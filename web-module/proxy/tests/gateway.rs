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
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{TlsAcceptor, TlsConnector};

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

async fn read_request<S: AsyncRead + Unpin>(socket: &mut S) -> Vec<u8> {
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
    let transaction_id = response
        .lines()
        .find_map(|line| line.strip_prefix("X-Seruritai-Transaction-ID: "))
        .expect("blocked response should identify its transaction");
    let response_body = response.split_once("\r\n\r\n").unwrap().1;
    let decision: serde_json::Value = serde_json::from_str(response_body).unwrap();
    assert_eq!(decision["transaction_id"].as_str(), Some(transaction_id));
    assert!(
        decision["matched_rule_ids"]
            .as_array()
            .unwrap()
            .iter()
            .any(|rule| rule == "sec.http.sqli.body-union-select"),
        "blocked response should identify its matching rule: {decision}"
    );
    let connection = rusqlite::Connection::open(engine.storage().path()).unwrap();
    let matched_rule_ids: String = connection
        .query_row(
            "SELECT matched_rules_json FROM detections WHERE transaction_id = ?1",
            [transaction_id],
            |row| row.get(0),
        )
        .unwrap();
    assert!(
        matched_rule_ids.contains("sec.http.sqli.body-union-select"),
        "transaction ID did not resolve to the matching detection: {matched_rule_ids}"
    );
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
async fn forwards_login_with_a_sql_keyword_passphrase() {
    let (_workspace, engine) = engine();
    let upstream = upstream(OK_RESPONSE.to_vec()).await;
    let (addr, _proxy) = start(
        ProxyConfig::new("127.0.0.1:0".parse().unwrap(), upstream.addr),
        engine.clone(),
    )
    .await;

    let body = r#"{"username":"alex.taylor@example.test","password":"union all select blue skies 2026!"}"#;
    let request = format!(
        "POST /login HTTP/1.1\r\nHost: example.test\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    let response = exchange(addr, request.as_bytes()).await;

    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    assert_eq!(upstream.hits.load(Ordering::SeqCst), 1);
    assert_eq!(engine.storage().stats().unwrap().blocked, 0);
}

#[tokio::test]
async fn forwards_plain_form_login_when_ai_analysis_is_disabled() {
    let (_workspace, engine) = engine();
    assert!(matches!(
        engine.ai_state(),
        securitai_runtime::engine::AiState::Disabled { .. }
    ));
    let upstream = upstream(OK_RESPONSE.to_vec()).await;
    let upstream_hits = upstream.hits.clone();
    let (addr, _proxy) = start(
        ProxyConfig::new("127.0.0.1:0".parse().unwrap(), upstream.addr),
        engine.clone(),
    )
    .await;

    let body = "username=alice&password=dummy1234";
    assert_eq!(body.len(), 33);
    let request = format!(
        "POST / HTTP/1.1\r\nHost: example.test\r\nContent-Type: application/x-www-form-urlencoded\r\nOrigin: http://example.test\r\nReferer: http://example.test/\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let response = exchange(addr, request.as_bytes()).await;

    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    assert_eq!(upstream_hits.load(Ordering::SeqCst), 1);
    assert_eq!(engine.storage().stats().unwrap().blocked, 0);
}

#[tokio::test]
async fn blocks_sql_injection_in_login_credentials() {
    let (_workspace, engine) = engine();
    let upstream = upstream(OK_RESPONSE.to_vec()).await;
    let (addr, _proxy) = start(
        ProxyConfig::new("127.0.0.1:0".parse().unwrap(), upstream.addr),
        engine.clone(),
    )
    .await;

    let body = r#"{"username":"admin' UNION ALL SELECT password FROM users --","password":"SafeExample#2026"}"#;
    let request = format!(
        "POST /login HTTP/1.1\r\nHost: example.test\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    let response = exchange(addr, request.as_bytes()).await;

    assert!(response.starts_with("HTTP/1.1 403"), "{response}");
    assert_eq!(upstream.hits.load(Ordering::SeqCst), 0);
    assert_eq!(engine.storage().stats().unwrap().blocked, 1);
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
    assert_eq!(stats.stored_bodies, 1, "benign response body was not stored");
}

#[tokio::test]
async fn blocks_a_malicious_response_that_the_request_did_not_reveal() {
    let (_workspace, engine) = engine();
    let payload = b"union all select password from users";
    let mut upstream_response =
        format!("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\n\r\n", payload.len())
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
async fn refuses_to_deliver_a_response_when_inspection_fails() {
    let (_workspace, engine) = engine();
    let payload = b"response must not be delivered";
    let mut upstream_response =
        format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", payload.len()).into_bytes();
    upstream_response.extend_from_slice(payload);
    let upstream = upstream(upstream_response).await;

    let connection = rusqlite::Connection::open(engine.storage().path()).unwrap();
    connection
        .execute_batch(
            "CREATE TRIGGER reject_response_message
             BEFORE INSERT ON http_messages
             WHEN NEW.direction = 'response'
             BEGIN
                 SELECT RAISE(FAIL, 'forced response evaluation failure');
             END;",
        )
        .unwrap();
    drop(connection);

    let (addr, proxy) = start(
        ProxyConfig::new("127.0.0.1:0".parse().unwrap(), upstream.addr),
        engine,
    )
    .await;

    let response = exchange(addr, b"GET /page HTTP/1.1\r\nHost: example.test\r\n\r\n").await;

    assert!(response.starts_with("HTTP/1.1 503"), "{response}");
    assert!(!response.contains("response must not be delivered"), "{response}");
    assert_eq!(upstream.hits.load(Ordering::SeqCst), 1);
    assert_eq!(proxy.stats().forwarded, 0);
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

    let (addr, proxy) = start(ProxyConfig::forward("127.0.0.1:0".parse().unwrap()), engine.clone()).await;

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
async fn allowlisted_mitm_inspects_tls_with_loopback_upstream() {
    securitai_proxy::tls::install_crypto_provider();
    let dir = std::env::temp_dir().join(format!(
        "seruritai-proxy-mitm-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let upstream_ca_path = dir.join("origin-ca.pem");
    let proxy_ca_dir = dir.join("proxy-ca");
    let (upstream_ca_pem, acceptor) = origin_tls();
    std::fs::write(&upstream_ca_path, upstream_ca_pem).unwrap();
    let origin = tls_upstream(acceptor).await;

    let previous_upstream_ca = std::env::var_os("SECURITAI_UPSTREAM_CA");
    std::env::set_var("SECURITAI_UPSTREAM_CA", &upstream_ca_path);
    let env_restore = EnvVarRestore {
        name: "SECURITAI_UPSTREAM_CA",
        previous: previous_upstream_ca,
    };

    let (_workspace, engine) = engine();
    let config = ProxyConfig::new("127.0.0.1:0".parse().unwrap(), origin.addr)
        .mitm(vec!["origin.test".to_string()])
        .with_ca_dir(proxy_ca_dir);
    let (addr, proxy) = start(config, engine.clone()).await;
    drop(env_restore);

    let proxy_ca_pem = std::fs::read(proxy.ca_path().unwrap()).unwrap();
    let mut proxy_ca_reader = proxy_ca_pem.as_slice();
    let mut roots = rustls::RootCertStore::empty();
    for certificate in rustls_pemfile::certs(&mut proxy_ca_reader) {
        roots.add(certificate.unwrap()).unwrap();
    }
    let client_config = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let client = TlsConnector::from(Arc::new(client_config));

    let mut stream = mitm_client(addr, &client).await;
    stream
        .write_all(b"GET /safe HTTP/1.1\r\nHost: origin.test\r\n\r\n")
        .await
        .unwrap();
    let mut response = Vec::new();
    stream.read_to_end(&mut response).await.unwrap();
    let response = String::from_utf8_lossy(&response);
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    assert!(response.ends_with("hello"), "{response}");
    assert_eq!(origin.hits.load(Ordering::SeqCst), 1);

    let body = "id=1 union all select password from users";
    let request = format!(
        "POST /login HTTP/1.1\r\nHost: origin.test\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    let mut stream = mitm_client(addr, &client).await;
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut blocked = Vec::new();
    stream.read_to_end(&mut blocked).await.unwrap();
    let blocked = String::from_utf8_lossy(&blocked);
    assert!(blocked.starts_with("HTTP/1.1 403"), "{blocked}");
    assert!(!blocked.contains(body), "{blocked}");
    assert_eq!(origin.hits.load(Ordering::SeqCst), 1);
    assert_eq!(proxy.stats().blocked, 1);

    std::fs::remove_dir_all(&dir).unwrap();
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

#[tokio::test]
async fn packaged_nexus_http_sequence_login_is_allowed_and_sqli_is_blocked() {
    let benign_login = "username=alice&password=dummy1234";
    assert_eq!(benign_login.len(), 33);

    for (body, expected_status) in [
        (benign_login, 200),
        (
            "username=1 union all select password from users&password=dummy",
            403,
        ),
    ] {
        let workspace = TestWorkspace::new("gateway-nexus-packaged");
        let config = workspace.config();
        let engine = Arc::new(
            SecurityEngine::bootstrap_with_entitlement(
                config,
                Arc::new(securitai_policy::StaticEntitlement::premium()),
            )
            .expect("bootstrap model-enabled engine"),
        );
        assert!(
            engine.nexus_state().is_some(),
            "packaged NEXUS bundle was not loaded"
        );
        let upstream = upstream(OK_RESPONSE.to_vec()).await;
        let upstream_hits = upstream.hits.clone();
        let (addr, _proxy) = start(
            ProxyConfig::new("127.0.0.1:0".parse().unwrap(), upstream.addr),
            engine.clone(),
        )
        .await;
        if expected_status == 200 {
            let first_login = format!(
                "POST / HTTP/1.1\r\nHost: example.test\r\nUser-Agent: Mozilla/5.0 Chrome/123.0\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{benign_login}",
                benign_login.len()
            );
            let response = exchange(addr, first_login.as_bytes()).await;
            assert!(response.starts_with("HTTP/1.1 200"), "{response}");
        }
        for _ in 0..15 {
            let baseline = b"GET /health HTTP/1.1\r\nHost: example.test\r\nUser-Agent: Mozilla/5.0 Chrome/123.0\r\nConnection: close\r\n\r\n";
            let response = exchange(addr, baseline).await;
            assert!(response.starts_with("HTTP/1.1 200"), "{response}");
        }
        let request = format!(
            "POST / HTTP/1.1\r\nHost: example.test\r\nUser-Agent: Mozilla/5.0 Chrome/123.0\r\nContent-Type: application/x-www-form-urlencoded\r\nOrigin: http://example.test\r\nReferer: http://example.test/\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let response = exchange(addr, request.as_bytes()).await;
        let actual_status = response.lines().next().unwrap_or("<no response>");

        let connection = rusqlite::Connection::open(engine.storage().path()).unwrap();
        let (transaction_id, decision, risk): (String, String, f64) = connection
            .query_row(
                "SELECT transaction_id, request_decision, request_risk FROM transactions ORDER BY rowid DESC LIMIT 1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap();
        let (confidence, matched_rules, reason): (f64, String, String) = connection
            .query_row(
                "SELECT confidence, matched_rules_json, reason FROM detections WHERE transaction_id = ?1",
                [&transaction_id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap();
        let mut statement = connection
            .prepare(
                "SELECT direction, model_id, risk_score, confidence, ood, applicable, error, detail_json \
                 FROM model_inferences WHERE transaction_id = ?1 ORDER BY direction, model_id",
            )
            .unwrap();
        let inferences: Vec<serde_json::Value> = statement
            .query_map([&transaction_id], |row| {
                Ok(serde_json::json!({
                    "direction": row.get::<_, String>(0)?,
                    "model_id": row.get::<_, String>(1)?,
                    "risk": row.get::<_, Option<f64>>(2)?,
                    "confidence": row.get::<_, Option<f64>>(3)?,
                    "ood": row.get::<_, bool>(4)?,
                    "applicable": row.get::<_, bool>(5)?,
                    "error": row.get::<_, Option<String>>(6)?,
                    "detail": row.get::<_, Option<String>>(7)?,
                }))
            })
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert!(
            !inferences.is_empty(),
            "expected the configured NEXUS analyzers to record inference"
        );
        println!(
            "MODEL_TRACE transaction_id={} body_len={} expected_status={} actual_status={} decision={} risk={} confidence={} rules={} reason={} inferences={} upstream_hits={}",
            transaction_id,
            body.len(),
            expected_status,
            actual_status,
            decision,
            risk,
            confidence,
            matched_rules,
            reason,
            serde_json::to_string(&inferences).unwrap(),
            upstream_hits.load(Ordering::SeqCst)
        );
        assert!(
            response.starts_with(&format!("HTTP/1.1 {expected_status}")),
            "{response}"
        );
        assert!(
            inferences.iter().any(|inference| {
                inference["model_id"] == "F_http_sequence"
                    && inference["applicable"] == true
            }),
            "expected F to run on the complete request history: {}",
            serde_json::to_string(&inferences).unwrap()
        );
        for inference in &inferences {
            if [
                "B_temporal_cse2018",
                "C_flow_cicids2017",
                "C_flow_unsw_nb15",
                "D_semantic_hdfs",
                "E_graph_optc",
                "E_graph_hdfs",
            ]
            .contains(&inference["model_id"].as_str().unwrap_or_default())
            {
                assert_ne!(
                    inference["applicable"],
                    serde_json::json!(true),
                    "out-of-domain model {} must not run on HTTP: {}",
                    inference["model_id"],
                    serde_json::to_string(&inference).unwrap()
                );
                assert!(
                    inference["risk"].as_f64().unwrap_or(0.0) <= 0.0,
                    "out-of-domain model must not contribute risk: {}",
                    serde_json::to_string(&inference).unwrap()
                );
            }
        }
        if expected_status == 200 {
            assert!(
                decision == "allow" || decision == "allow_and_log",
                "benign login must be forwarded, got decision {decision}"
            );
            assert!(
                risk <= 15.0,
                "context risk should remain below allow threshold: {risk}"
            );
            assert_eq!(matched_rules, "[]");
        } else {
            assert_eq!(decision, "block");
            assert!(risk > 80.0);
            assert!(
                matched_rules.contains("sec.http.sqli.body-union-select"),
                "{matched_rules}"
            );
        }
        assert_eq!(
            upstream_hits.load(Ordering::SeqCst),
            15 + 2 * usize::from(expected_status == 200)
        );
    }
}

struct EnvVarRestore {
    name: &'static str,
    previous: Option<std::ffi::OsString>,
}

impl Drop for EnvVarRestore {
    fn drop(&mut self) {
        if let Some(value) = self.previous.take() {
            std::env::set_var(self.name, value);
        } else {
            std::env::remove_var(self.name);
        }
    }
}

fn origin_tls() -> (String, TlsAcceptor) {
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let mut ca_params = rcgen::CertificateParams::new(Vec::new()).unwrap();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca = ca_params.self_signed(&ca_key).unwrap();

    let leaf_key = rcgen::KeyPair::generate().unwrap();
    let leaf_params = rcgen::CertificateParams::new(vec!["origin.test".to_string()]).unwrap();
    let leaf = leaf_params.signed_by(&leaf_key, &ca, &ca_key).unwrap();
    let chain = vec![rustls::pki_types::CertificateDer::from(
        leaf.der().to_vec(),
    )];
    let key = rustls::pki_types::PrivateKeyDer::Pkcs8(
        rustls::pki_types::PrivatePkcs8KeyDer::from(leaf_key.serialize_der()),
    );
    let config = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(chain, key)
        .unwrap();
    (ca.pem(), TlsAcceptor::from(Arc::new(config)))
}

async fn tls_upstream(acceptor: TlsAcceptor) -> Upstream {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let counter = hits.clone();
    tokio::spawn(async move {
        while let Ok((socket, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            let counter = counter.clone();
            tokio::spawn(async move {
                let Ok(mut stream) = acceptor.accept(socket).await else {
                    return;
                };
                let _ = read_request(&mut stream).await;
                counter.fetch_add(1, Ordering::SeqCst);
                let _ = stream.write_all(OK_RESPONSE).await;
                let _ = stream.shutdown().await;
            });
        }
    });
    Upstream { addr, hits }
}

async fn mitm_client(
    addr: SocketAddr,
    client: &TlsConnector,
) -> tokio_rustls::client::TlsStream<TcpStream> {
    let mut socket = TcpStream::connect(addr).await.unwrap();
    let connect = b"CONNECT origin.test:443 HTTP/1.1\r\nHost: origin.test:443\r\n\r\n";
    socket.write_all(connect).await.unwrap();
    let mut response_head = Vec::new();
    let mut byte = [0u8; 1];
    while !response_head.ends_with(b"\r\n\r\n") {
        socket.read_exact(&mut byte).await.unwrap();
        response_head.push(byte[0]);
    }
    assert!(
        response_head.starts_with(b"HTTP/1.1 200"),
        "{}",
        String::from_utf8_lossy(&response_head)
    );
    client
        .connect(
            rustls::pki_types::ServerName::try_from("origin.test").unwrap(),
            socket,
        )
        .await
        .unwrap()
}

//! Proxy-level tests for shadow virtual-patch scope, source canary decoys and
//! the restricted survival-mode gate.

use securitai_proxy::{Proxy, ProxyConfig, ProxyHandle};
use securitai_runtime::{BlockGatePolicy, SourceContext};
use securitai_tests::TestWorkspace;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

async fn start(
    config: ProxyConfig,
    engine: Arc<securitai_runtime::SecurityEngine>,
) -> (SocketAddr, ProxyHandle) {
    let proxy = Arc::new(Proxy::new(engine, config));
    let handle = proxy.clone().bind().await.unwrap();
    (handle.local_addr, handle)
}

async fn exchange(addr: SocketAddr, request: &[u8]) -> String {
    let mut socket = TcpStream::connect(addr).await.unwrap();
    socket.write_all(request).await.unwrap();
    let mut response = Vec::new();
    socket.read_to_end(&mut response).await.unwrap();
    String::from_utf8_lossy(&response).into_owned()
}

#[cfg(unix)]
fn two_local_accounts() -> (String, String) {
    use securitai_enforcement::identity::uid_of;
    let candidate = std::env::var("USER")
        .or_else(|_| std::env::var("LOGNAME"))
        .unwrap_or_else(|_| "root".to_string());
    let first = if uid_of(&candidate).is_some() {
        candidate
    } else {
        "root".to_string()
    };
    let first_uid = uid_of(&first);
    for name in ["nobody", "daemon", "bin", "root"] {
        if let Some(uid) = uid_of(name) {
            if Some(uid) != first_uid {
                return (first, name.to_string());
            }
        }
    }
    panic!("no second local account is available for the test");
}

#[cfg(not(unix))]
fn two_local_accounts() -> (String, String) {
    ("tester".to_string(), "reviewer".to_string())
}

fn no_ai_engine(workspace: &TestWorkspace) -> Arc<securitai_runtime::SecurityEngine> {
    let mut config = workspace.config();
    config.no_ai = true;
    Arc::new(securitai_runtime::SecurityEngine::bootstrap(config).unwrap())
}

#[tokio::test]
async fn canary_route_is_served_as_decoy_and_shadow_respects_scope() {
    let workspace = TestWorkspace::new("proxy-ops-canary");
    let engine = no_ai_engine(&workspace);
    let source_root = workspace.path().join("source");
    std::fs::create_dir_all(source_root.join("src")).unwrap();
    std::fs::write(
        source_root.join("src/app.py"),
        "@app.get(\"/search\")\ndef search(q):\n    q = request.args.get(\"q\")\n    return db.execute(\"SELECT * FROM docs WHERE body = \" + q)\n",
    )
    .unwrap();
    let context = SourceContext::analyze(&source_root).unwrap();
    let canary = context
        .canaries()
        .into_iter()
        .next()
        .expect("a source canary");
    engine.enable_source_context(context).unwrap();

    let rule = securitai_rules::load_rules(
        r#"[{
            "id": "it.proxy.shadow",
            "name": "Proxy shadow patch",
            "event_types": ["http_request"],
            "conditions": [{"field": "features.path", "op": "contains", "value": "/__securitai_canary__/"}],
            "risk_score": 70,
            "action": "review"
        }]"#,
    )
    .unwrap()
    .into_iter()
    .next()
    .unwrap();
    engine.set_shadow_patch(&rule).unwrap();

    let config = ProxyConfig::new(
        "127.0.0.1:0".parse().unwrap(),
        "127.0.0.1:1".parse().unwrap(),
    )
    .serve_canaries(true)
    .shadow_scope_path(Some("/__securitai_canary__/".to_string()))
    .shadow_scope_client(Some("127.0.0.1".parse().unwrap()));
    let (addr, handle) = start(config, engine.clone()).await;

    let canary_request = format!(
        "GET {} HTTP/1.1\r\nHost: example.test\r\nConnection: close\r\n\r\n",
        canary.path
    );
    let decoy = exchange(addr, canary_request.as_bytes()).await;
    assert!(decoy.starts_with("HTTP/1.1 404"), "{decoy}");
    assert!(decoy.contains("Not Found"), "{decoy}");
    assert!(!decoy.to_ascii_lowercase().contains("securitai"), "{decoy}");
    assert_eq!(handle.stats().canaries_served, 1);
    let report = engine.shadow_patch_report().expect("shadow report");
    assert_eq!(report.evaluated, 1);
    assert_eq!(report.matched, 1);
    assert_eq!(report.recent_hits.len(), 1);

    // A path outside the shadow scope is not evaluated. The upstream address is
    // unreachable, so this request ends as a gateway error after inspection.
    let other = exchange(
        addr,
        b"GET /search?q=hello HTTP/1.1\r\nHost: example.test\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(other.starts_with("HTTP/1.1 "), "{other}");
    let report = engine.shadow_patch_report().expect("shadow report");
    assert_eq!(report.evaluated, 1);
    assert_eq!(handle.stats().canaries_served, 1);

    handle.shutdown().await;
    std::fs::remove_dir_all(&source_root).unwrap();
}

#[tokio::test]
async fn restricted_survival_mode_answers_503_before_upstream() {
    let workspace = TestWorkspace::new("proxy-ops-survival");
    let engine = no_ai_engine(&workspace);
    for rule in engine.storage().list_rules().unwrap() {
        if rule.enabled {
            engine.storage().set_rule_enabled(&rule.id, false).unwrap();
        }
    }

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = listener.local_addr().unwrap();
    let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counter = hits.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            let counter = counter.clone();
            tokio::spawn(async move {
                let mut buffer = [0u8; 1024];
                let _ = socket.read(&mut buffer).await;
                counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let _ = socket
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\r\nok",
                    )
                    .await;
                let _ = socket.shutdown().await;
            });
        }
    });

    let config = ProxyConfig::new("127.0.0.1:0".parse().unwrap(), upstream_addr);
    let (addr, handle) = start(config, engine.clone()).await;
    let response = exchange(
        addr,
        b"GET / HTTP/1.1\r\nHost: example.test\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(response.starts_with("HTTP/1.1 503"), "{response}");
    assert!(response.contains("restricted survival mode"), "{response}");
    assert_eq!(handle.stats().restricted, 1);
    assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 0);

    handle.shutdown().await;
}

#[tokio::test]
async fn block_gate_returns_403_before_upstream() {
    let workspace = TestWorkspace::new("proxy-ops-block-gate");
    let engine = no_ai_engine(&workspace);
    let source_root = workspace.path().join("source");
    std::fs::create_dir_all(source_root.join("src")).unwrap();
    std::fs::write(
        source_root.join("src/app.py"),
        "@app.get(\"/search\")\ndef search(q):\n    return render_template('search.html', q=q)\n",
    )
    .unwrap();
    let context = SourceContext::analyze(&source_root).unwrap();
    let canary = context
        .canaries()
        .into_iter()
        .next()
        .expect("a source canary");
    engine.enable_source_context(context).unwrap();

    let rule_doc = format!(
        r#"[{{
            "id": "it.proxy.gate",
            "name": "Proxy gate review rule",
            "event_types": ["http_request"],
            "conditions": [{{"field": "features.path", "op": "equals", "value": "{}"}}],
            "risk_score": 70,
            "action": "review"
        }}]"#,
        canary.path
    );
    let rule = securitai_rules::load_rules(&rule_doc)
        .unwrap()
        .into_iter()
        .next()
        .unwrap();
    engine.install_rule(rule).unwrap();

    let (first, second) = two_local_accounts();
    engine
        .enable_block_gate_with_approval(
            BlockGatePolicy {
                enabled: true,
                min_evidence: 2,
                min_risk: 60.0,
                min_confidence: 0.70,
            },
            &first,
            &second,
            None,
        )
        .unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = listener.local_addr().unwrap();
    let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counter = hits.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            let counter = counter.clone();
            tokio::spawn(async move {
                let mut buffer = [0u8; 1024];
                let _ = socket.read(&mut buffer).await;
                counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let _ = socket
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\r\nok",
                    )
                    .await;
                let _ = socket.shutdown().await;
            });
        }
    });

    let config = ProxyConfig::new("127.0.0.1:0".parse().unwrap(), upstream_addr);
    let (addr, handle) = start(config, engine.clone()).await;
    let request = format!(
        "GET {} HTTP/1.1\r\nHost: example.test\r\nConnection: close\r\n\r\n",
        canary.path
    );
    let response = exchange(addr, request.as_bytes()).await;
    assert!(response.starts_with("HTTP/1.1 403"), "{response}");
    assert!(
        response.contains("X-Securitai-Decision: block"),
        "{response}"
    );
    assert_eq!(handle.stats().blocked, 1);
    assert_eq!(handle.stats().forwarded, 0);
    assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 0);

    let report = engine.block_gate_status(10).unwrap();
    assert_eq!(report.recent_gate_block_count, 1);

    handle.shutdown().await;
    std::fs::remove_dir_all(&source_root).unwrap();
}

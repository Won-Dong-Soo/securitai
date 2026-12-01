//! Parity and behaviour tests against the committed tiny fixture.
//!
//! The fixture in `tests/fixtures/http-bundle` is produced by
//! `scripts/make_test_fixture.py`: a real sklearn pipeline of the same shape as
//! the production model, fitted on synthetic rows. Because it is committed, the
//! parity check runs on every `cargo test` instead of depending on the 4.4 GB
//! joblib models.

use securitai_ai::{Bundle, BundleError, StaticModelAnalyzer};
use securitai_core::{EventSource, EventType, SecurityEvent};
use std::path::{Path, PathBuf};

fn fixture_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/http-bundle")
}

fn http_event(path: &str, query: Option<&str>, user_agent: &str, status: i64) -> SecurityEvent {
    let mut event = SecurityEvent::new(EventSource::Web, EventType::HttpRequest)
        .with_feature("method", "GET")
        .with_feature("path", path)
        .with_feature("status_code", status)
        .with_feature("remote_address", "172.26.0.9");
    if let Some(query) = query {
        event = event.with_feature("query", query);
    }
    let mut headers = serde_json::Map::new();
    headers.insert(
        "user-agent".to_string(),
        serde_json::Value::String(user_agent.to_string()),
    );
    headers.insert(
        "host".to_string(),
        serde_json::Value::String("localhost:8080".to_string()),
    );
    event
        .features
        .insert("headers".to_string(), serde_json::Value::Object(headers));
    event
}

#[test]
fn the_committed_fixture_reproduces_its_sklearn_reference() {
    let bundle = Bundle::load(fixture_dir()).expect("fixture bundle loads");
    let report = bundle
        .verify_parity()
        .expect("fixture carries a parity file");

    assert_eq!(report.rows, 4, "four reference rows are committed");
    assert_eq!(bundle.model_version(), "fixture-tiny-1.0");
    assert!(
        report.is_pass(),
        "the Rust port drifted from the sklearn reference: {report:?}"
    );
}

#[test]
fn the_fixture_classifies_benign_and_injection_events() {
    let analyzer = StaticModelAnalyzer::from_bundle(
        Bundle::load(fixture_dir()).expect("fixture bundle loads"),
    );

    let benign = analyzer.score_event(&http_event(
        "/tienda1/publico/anadir.jsp",
        Some("id=2"),
        "Mozilla/5.0 (Macintosh) Chrome/44.0",
        200,
    ));
    let injection = analyzer.score_event(&http_event(
        "/tienda1/publico/buscar.jsp",
        Some("buscar=' OR '1'='1"),
        "sqlmap/1.5.2#stable",
        500,
    ));

    assert_eq!(benign.label, "000 - Normal");
    assert_eq!(injection.label, "066 - SQL Injection");
    assert!(
        injection.risk_score > benign.risk_score,
        "injection {} should outrank benign {}",
        injection.risk_score,
        benign.risk_score
    );
    assert!(benign.risk_score < 50.0);
    assert!(injection.risk_score > 50.0);
}

#[test]
fn an_unknown_header_case_still_maps_onto_the_user_agent_column() {
    let analyzer = StaticModelAnalyzer::from_bundle(
        Bundle::load(fixture_dir()).expect("fixture bundle loads"),
    );
    let mut event = http_event(
        "/tienda1/publico/buscar.jsp",
        Some("buscar=' OR '1'='1"),
        "sqlmap/1.5.2#stable",
        500,
    );
    // Move the header to a differently-cased key: the model must still see it.
    event.features.insert(
        "headers".to_string(),
        serde_json::json!({ "User-Agent": "sqlmap/1.5.2#stable" }),
    );
    let score = analyzer.score_event(&event);
    assert_eq!(score.label, "066 - SQL Injection");
}

#[test]
fn a_tampered_blob_is_refused() {
    let original = fixture_dir();
    let copied = std::env::temp_dir().join(format!(
        "securitai-ai-fixture-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&copied).expect("create temp fixture dir");
    for entry in std::fs::read_dir(&original).expect("read fixture dir") {
        let entry = entry.expect("fixture entry");
        let target = copied.join(entry.file_name());
        std::fs::copy(entry.path(), &target).expect("copy fixture file");
    }

    let coef = copied.join("coef.f64");
    let mut bytes = std::fs::read(&coef).expect("read coefficients");
    bytes[0] ^= 0xff;
    std::fs::write(&coef, &bytes).expect("tamper with coefficients");

    let error = Bundle::load(&copied).expect_err("a tampered bundle must not load");
    assert!(
        matches!(error, BundleError::Integrity(_)),
        "expected an integrity failure, got {error:?}"
    );

    // The untouched fixture still loads, so the failure is the tamper alone.
    assert!(Bundle::load(&original).is_ok());
    std::fs::remove_dir_all(&copied).ok();
}

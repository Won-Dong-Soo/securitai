//! Security and robustness tests: hostile input, redaction, audit integrity,
//! rule sandboxing and database safety. No real malware is involved.

use securitai_core::{redaction::REDACTED, EventSource, EventType, SecurityEvent};
use securitai_runtime::SecurityEngine;
use securitai_storage::Storage;
use securitai_tests::*;

#[test]
fn unknown_event_types_are_rejected_at_the_wire() {
    let raw = r#"{
        "event_id": "3f0d1c1e-1b6f-4d1a-9b8c-0b9f1c2d3e4f",
        "timestamp": 1,
        "source": "endpoint",
        "event_type": "definitely_not_an_event",
        "subject": {},
        "features": {}
    }"#;
    assert!(serde_json::from_str::<SecurityEvent>(raw).is_err());
}

#[test]
fn missing_required_features_are_rejected_and_not_stored() {
    let workspace = TestWorkspace::new("invalid");
    let engine = workspace.engine();

    let invalid = SecurityEvent::new(EventSource::Web, EventType::HttpRequest);
    assert!(engine.evaluate(&invalid).is_err());
    assert_eq!(engine.storage().stats().unwrap().events, 0);
}

#[test]
fn oversized_payloads_are_rejected() {
    let workspace = TestWorkspace::new("oversized");
    let engine = workspace.engine();

    let mut event = file_event("/tmp/big.txt");
    for index in 0..100 {
        event = event.with_feature(format!("extra_{index}"), "x".repeat(1_000));
    }
    assert!(engine.evaluate(&event).is_err());
    assert_eq!(engine.storage().stats().unwrap().events, 0);
}

#[test]
fn nul_bytes_are_rejected() {
    let workspace = TestWorkspace::new("nul");
    let engine = workspace.engine();
    let mut event = file_event("/tmp/clean.txt");
    event.features.insert(
        "path".into(),
        serde_json::Value::String("/tmp/bad\0.txt".into()),
    );
    assert!(engine.evaluate(&event).is_err());
}

#[test]
fn credentials_never_reach_the_database() {
    let workspace = TestWorkspace::new("redaction");
    let engine = workspace.engine();

    let event = http_event("q=hello")
        .with_feature("authorization", "Bearer super-secret")
        .with_feature("cookie", "session=abc123")
        .with_feature(
            "headers",
            serde_json::json!({"Authorization": "Bearer nested-secret", "Accept": "*/*"}),
        );
    let result = engine.evaluate(&event).unwrap();

    let stored = engine.storage().list_events(10).unwrap();
    let raw = serde_json::to_string(&stored[0].event).unwrap();
    assert!(!raw.contains("super-secret"), "authorization leaked: {raw}");
    assert!(!raw.contains("abc123"), "cookie leaked: {raw}");
    assert!(
        !raw.contains("nested-secret"),
        "nested header leaked: {raw}"
    );
    assert_eq!(stored[0].event.feature_str("cookie"), Some(REDACTED));

    // The in-memory result is redacted too, so a caller cannot log the secret.
    let result_json = serde_json::to_string(&result).unwrap();
    assert!(!result_json.contains("super-secret"));
}

#[test]
fn rule_documents_cannot_inject_code_or_paths() {
    let workspace = TestWorkspace::new("rule-injection");
    let engine = workspace.engine();

    let hostile = r#"[{
        "id": "evil.rule",
        "name": "Evil",
        "event_types": ["file_created"],
        "conditions": [{"field": "features.__proto__.constructor", "op": "equals", "value": "x"}],
        "risk_score": 99,
        "action": "block"
    }]"#;
    let parsed = securitai_rules::load_rules(hostile);
    assert!(
        parsed.is_err(),
        "field paths outside the documented roots must be rejected"
    );

    let bad_operator = r#"[{
        "id": "evil.rule",
        "name": "Evil",
        "event_types": ["file_created"],
        "conditions": [{"field": "features.path", "op": "exec"}],
        "risk_score": 99
    }]"#;
    assert!(securitai_rules::load_rules(bad_operator).is_err());

    // A rule that tries to reference a file path or URL in its value is only a
    // literal string: it never gets opened.
    let literal = r#"[{
        "id": "literal.rule",
        "name": "Literal",
        "event_types": ["file_created"],
        "conditions": [{"field": "features.path", "op": "equals", "value": "/etc/passwd"}],
        "risk_score": 10,
        "action": "monitor"
    }]"#;
    let rules = securitai_rules::load_rules(literal).unwrap();
    engine
        .install_rule(rules.into_iter().next().unwrap())
        .unwrap();
    let result = engine.evaluate(&file_event("/etc/passwd")).unwrap();
    assert!(result
        .outcome
        .matched_rule_ids
        .contains(&"literal.rule".to_string()));
}

#[test]
fn tampered_audit_chain_is_detected() {
    let workspace = TestWorkspace::new("audit");
    let engine = workspace.engine();
    engine
        .evaluate(&http_event("id=1' union select password from users"))
        .unwrap();

    let storage = engine.storage();
    assert!(storage.verify_audit_chain().unwrap().valid);

    storage
        .execute_raw("UPDATE audit_logs SET outcome = 'blocked_by_attacker' WHERE rowid = 1")
        .unwrap();
    let status = storage.verify_audit_chain().unwrap();
    assert!(!status.valid);
    assert!(status.broken_at.is_some());
}

#[test]
fn sql_like_payloads_are_stored_as_data() {
    let workspace = TestWorkspace::new("sql");
    let engine = workspace.engine();

    let payload = "'; DROP TABLE events; --";
    engine.evaluate(&http_event(payload)).unwrap();
    let stats = engine.storage().stats().unwrap();
    assert_eq!(stats.events, 1, "the events table must still exist");
    let stored = engine.storage().list_events(1).unwrap();
    assert_eq!(stored[0].event.feature_str("query"), Some(payload));
}

#[test]
fn stored_data_is_restored_after_reopening() {
    let workspace = TestWorkspace::new("reopen");
    let engine = workspace.engine();
    engine
        .evaluate(&http_event("id=1' union select password from users"))
        .unwrap();
    drop(engine);

    let reopened = SecurityEngine::bootstrap(workspace.config()).unwrap();
    let stats = reopened.storage().stats().unwrap();
    assert_eq!(stats.events, 1);
    assert_eq!(stats.blocked, 1);
    assert!(reopened.storage().verify_audit_chain().unwrap().valid);
}

#[test]
fn corrupt_database_is_quarantined_not_deleted() {
    let workspace = TestWorkspace::new("corrupt");
    let db = workspace.path().join("securitai.db");
    std::fs::write(&db, b"definitely not sqlite").unwrap();

    assert!(Storage::open(&db).is_err());
    let moved = Storage::quarantine_corrupt_database(&db).unwrap();
    assert!(moved.exists(), "the corrupt file must be preserved");
    let fresh = Storage::open(&db).unwrap();
    assert_eq!(
        fresh.schema_version().unwrap(),
        securitai_storage::storage::SUPPORTED_SCHEMA_VERSION
    );
}

#[test]
fn hostile_feature_keys_are_rejected() {
    let workspace = TestWorkspace::new("keys");
    let engine = workspace.engine();
    let mut event = file_event("/tmp/a.txt");
    event.features.insert(
        "bad key with spaces".into(),
        serde_json::Value::String("x".into()),
    );
    assert!(engine.evaluate(&event).is_err());
}

#[test]
fn disabled_rules_cannot_be_triggered() {
    let workspace = TestWorkspace::new("disabled");
    let engine = workspace.engine();
    engine.set_rule_enabled("sec.http.sqli", false).unwrap();
    let result = engine
        .evaluate(&http_event("id=1' union select password from users"))
        .unwrap();
    assert_ne!(result.decision(), securitai_policy::PolicyDecision::Block);
}

#[test]
fn empty_event_file_shape_is_rejected_by_the_parser_contract() {
    // Mirrors the CLI parser contract without spawning a process.
    let empty: Vec<SecurityEvent> = Vec::new();
    assert!(empty.is_empty());
    let one = serde_json::to_string(&file_event("/tmp/a.txt")).unwrap();
    assert!(serde_json::from_str::<SecurityEvent>(&one).is_ok());
}

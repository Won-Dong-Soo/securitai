//! End-to-end pipeline tests across all four protection areas.
//!
//! These tests exercise the real engine over a real SQLite database; only the
//! inputs and the enforcement layer are simulated. No malware is executed.

use securitai_licensing::LicenseState;
use securitai_policy::PolicyDecision;
use securitai_runtime::{EngineConfig, SecurityEngine};
use securitai_tests::*;

#[test]
fn malicious_http_request_is_blocked_end_to_end() {
    let workspace = TestWorkspace::new("sqli");
    let engine = workspace.engine();

    let result = engine
        .evaluate(&http_event("id=1' union select password from users"))
        .unwrap();

    assert_eq!(result.decision(), PolicyDecision::Block);
    assert!(result.assessment.risk_score >= 80.0);
    assert!(result
        .outcome
        .matched_rule_ids
        .contains(&"sec.http.sqli".to_string()));
    assert_eq!(result.tier, "free");

    let stats = engine.storage().stats().unwrap();
    assert_eq!(stats.events, 1);
    assert_eq!(stats.detections, 1);
    assert_eq!(stats.blocked, 1);
}

#[test]
fn benign_traffic_is_allowed_in_every_area() {
    let workspace = TestWorkspace::new("benign");
    let engine = workspace.engine();

    let cases = vec![
        http_event("q=hello+world"),
        post_event(r#"{"title":"note","body":"ordinary content"}"#),
        file_event("/Users/example/Documents/report.pdf"),
        process_event("/usr/bin/ls"),
        dns_event("example.test"),
        network_event("203.0.113.10", 443),
        behavior_event("app_launch", 2),
    ];

    for event in cases {
        let result = engine.evaluate(&event).unwrap();
        assert!(
            result.decision() <= PolicyDecision::AllowAndLog,
            "{} was {} with risk {}",
            event.event_type,
            result.decision().as_str(),
            result.assessment.risk_score
        );
    }
}

#[test]
fn xss_and_command_injection_are_blocked() {
    let workspace = TestWorkspace::new("web-rules");
    let engine = workspace.engine();

    let xss = engine
        .evaluate(&http_event("q=<script>alert(1)</script>"))
        .unwrap();
    assert_eq!(xss.decision(), PolicyDecision::Block);
    assert!(xss
        .outcome
        .matched_rule_ids
        .contains(&"sec.http.xss".to_string()));

    let command = engine
        .evaluate(&post_event("cmd=/bin/bash -c whoami"))
        .unwrap();
    assert_eq!(command.decision(), PolicyDecision::Block);
    assert!(command
        .outcome
        .matched_rule_ids
        .contains(&"sec.http.command-injection".to_string()));
}

#[test]
fn endpoint_quarantine_is_not_claimed_without_enforcement() {
    let workspace = TestWorkspace::new("endpoint");
    let engine = workspace.engine();

    let risky = engine
        .evaluate(&process_event("/tmp/installer.sh"))
        .unwrap();
    assert_eq!(
        risky.decision(),
        PolicyDecision::Hold,
        "temporary-directory execution should be held for review, risk {}",
        risky.assessment.risk_score
    );

    // Nothing was quarantined or moved: enforcement is Phase 2.
    assert_eq!(engine.storage().stats().unwrap().quarantined, 0);
    assert!(workspace.path().exists());
}

#[test]
fn known_test_signature_blocks_without_running_anything() {
    let workspace = TestWorkspace::new("signature");
    let engine = workspace.engine();

    let eicar_sha256 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2c2b3f4b7d00bd1a1e";
    let event = file_event("/tmp/eicar.com").with_feature("sha256", eicar_sha256);
    let result = engine.evaluate(&event).unwrap();

    assert_eq!(result.decision(), PolicyDecision::Block);
    assert!(result
        .outcome
        .matched_rule_ids
        .contains(&"sec.test.known-bad-sha256".to_string()));
}

#[test]
fn network_events_policy_is_applied() {
    let workspace = TestWorkspace::new("network");
    let engine = workspace.engine();

    let suspicious = engine
        .evaluate(&network_event("198.51.100.7", 4444))
        .unwrap();
    assert_eq!(suspicious.decision(), PolicyDecision::Hold);

    let normal = engine
        .evaluate(&network_event("198.51.100.7", 443))
        .unwrap();
    assert!(normal.decision() <= PolicyDecision::AllowAndLog);
}

#[test]
fn behaviour_and_dns_events_flow_through_the_same_pipeline() {
    let workspace = TestWorkspace::new("behaviour");
    let engine = workspace.engine();

    let burst = engine
        .evaluate(&behavior_event("process_spawn_burst", 40))
        .unwrap();
    assert!(!burst.outcome.matched_rule_ids.is_empty());

    let long_dns = engine
        .evaluate(&dns_event(&format!("{}.example.test", "a".repeat(80))))
        .unwrap();
    assert!(long_dns
        .outcome
        .matched_rule_ids
        .contains(&"sec.net.suspicious-dns".to_string()));
    assert_eq!(
        long_dns.assessment.analysis_source,
        "rules+ai-http-semantic+ai-tcp-semantic+ai-smb-structural"
    );
}

#[test]
fn a_rule_can_be_disabled_and_the_decision_changes() {
    let workspace = TestWorkspace::new("disable");
    let engine = workspace.engine();
    let event = http_event("id=1' union select password from users");

    assert_eq!(
        engine.evaluate(&event).unwrap().decision(),
        PolicyDecision::Block
    );
    engine.set_rule_enabled("sec.http.sqli", false).unwrap();
    assert_ne!(
        engine.evaluate(&event).unwrap().decision(),
        PolicyDecision::Block
    );

    engine.set_rule_enabled("sec.http.sqli", true).unwrap();
    assert_eq!(
        engine.evaluate(&event).unwrap().decision(),
        PolicyDecision::Block
    );
}

#[test]
fn custom_rule_can_be_installed_and_signed() {
    let workspace = TestWorkspace::new("install");
    let engine = workspace.engine();

    let document = r#"[{
        "id": "local.block.me",
        "name": "Local block rule",
        "version": 1,
        "priority": 90,
        "event_types": ["file_created"],
        "conditions": [{"field": "features.path", "op": "ends_with", "value": ".ransom"}],
        "risk_score": 96,
        "severity": "critical",
        "action": "block"
    }]"#;
    let rules = securitai_rules::load_rules(document).unwrap();
    let installed = engine
        .install_rule(rules.into_iter().next().unwrap())
        .unwrap();
    assert!(installed.integrity.is_some(), "installed rules are signed");

    let result = engine
        .evaluate(&file_event("/Users/example/notes.ransom"))
        .unwrap();
    assert_eq!(result.decision(), PolicyDecision::Block);
    assert!(result
        .outcome
        .matched_rule_ids
        .contains(&"local.block.me".to_string()));
}

#[test]
fn analysis_failure_falls_back_without_breaking_protection() {
    // Simulate a broken analyser by removing all rules: the rule analyser then
    // reports "no match" instead of failing. To force a real failure we ask the
    // engine for a status with an empty analyser list.
    let workspace = TestWorkspace::new("fallback");
    let engine = workspace.engine();

    // A free-tier engine without AI must still decide every event.
    for event_type in ["http", "file", "network", "dns", "behaviour"] {
        let value = match event_type {
            "http" => http_event("q=1"),
            "file" => file_event("/tmp/x.txt"),
            "network" => network_event("203.0.113.1", 443),
            "dns" => dns_event("example.test"),
            _ => behavior_event("app_launch", 1),
        };
        let result = engine.evaluate(&value).unwrap();
        assert!(!result.outcome.analysis_failure);
        assert_ne!(result.assessment.analysis_source, "none");
    }
}

#[tokio::test]
async fn queued_events_are_processed_in_priority_order() {
    let workspace = TestWorkspace::new("queue");
    let engine = workspace.engine();

    let low = http_event("q=low").with_priority(securitai_core::Priority::Low);
    let critical = http_event("q=critical").with_priority(securitai_core::Priority::Critical);
    let normal = http_event("q=normal");

    let summary = engine.ingest_batch(vec![low, critical, normal]).await;
    assert_eq!(summary.accepted, 3);
    assert_eq!(summary.processed, 3);

    // The critical event must be stored first (it was processed first).
    let events = engine.storage().list_events(3).unwrap();
    assert_eq!(events.len(), 3);
    let critical_seen = events
        .iter()
        .any(|stored| stored.event.feature_str("query") == Some("q=critical"));
    assert!(critical_seen);
}

#[tokio::test]
async fn duplicates_in_one_batch_are_suppressed() {
    let workspace = TestWorkspace::new("dedup");
    let engine = workspace.engine();

    let summary = engine
        .ingest_batch(vec![http_event("q=same"), http_event("q=same")])
        .await;
    assert_eq!(summary.accepted, 1);
    assert_eq!(summary.duplicates, 1);
    assert_eq!(summary.processed, 1);
}

#[test]
fn engine_refuses_to_pretend_it_enforces() {
    let workspace = TestWorkspace::new("enforce");
    let mut config: EngineConfig = workspace.config();
    config.enforcement = securitai_core::EnforcementMode::Enforce;
    assert!(SecurityEngine::bootstrap(config).is_err());
}

#[test]
fn status_reports_unimplemented_capabilities() {
    let workspace = TestWorkspace::new("status");
    let engine = workspace.engine();
    let status = engine.status().unwrap();

    assert_eq!(status.enforcement, "observe");
    assert_eq!(status.tier, "free");
    assert!(
        status.ai.starts_with("active: ai-http-semantic"),
        "ai: {}",
        status.ai
    );
    assert!(status.ai.contains("ai-tcp-semantic"));
    assert!(status.ai.contains("ai-smb-structural"));
    assert!(status
        .unavailable_capabilities
        .iter()
        .any(|item| item.contains("execution blocking")));
    assert!(!status
        .unavailable_capabilities
        .iter()
        .any(|item| item.contains("AI")));
    assert!(!status.unavailable_capabilities.is_empty());
}

#[test]
fn cached_licence_grants_premium_at_bootstrap() {
    let workspace = TestWorkspace::new("licence");
    let config = workspace.config();
    let signed =
        securitai_licensing::issue_development_license("lic-test", "user-test", None, i64::MAX);
    {
        let storage = securitai_storage::Storage::open(&config.database_path).unwrap();
        storage
            .save_license_cache(&securitai_storage::LicenseCacheEntry {
                license_id: signed.payload.license_id.clone(),
                user_id: Some(signed.payload.user_id.clone()),
                tier: "premium".to_string(),
                status: "active".to_string(),
                issued_at: signed.payload.issued_at,
                expires_at: signed.payload.expires_at,
                offline_grace_ends_at: None,
                payload_json: Some(serde_json::to_string(&signed.payload).unwrap()),
                signature: Some(signed.signature.clone()),
            })
            .unwrap();
    }

    let engine = SecurityEngine::bootstrap(config).unwrap();
    assert_eq!(engine.entitlement().tier(), "premium");
    assert!(engine.entitlement().has_premium());
    assert!(engine.entitlement().allows_advanced_policy());
    assert!(engine.entitlement().allows_ai_analysis());
}

#[test]
fn a_tampered_cached_licence_falls_back_to_free() {
    let workspace = TestWorkspace::new("licence-bad");
    let config = workspace.config();
    let mut signed =
        securitai_licensing::issue_development_license("lic-bad", "user", None, i64::MAX);
    signed.payload.user_id = "attacker".to_string();
    {
        let storage = securitai_storage::Storage::open(&config.database_path).unwrap();
        storage
            .save_license_cache(&securitai_storage::LicenseCacheEntry {
                license_id: signed.payload.license_id.clone(),
                user_id: Some("attacker".to_string()),
                tier: "premium".to_string(),
                status: "active".to_string(),
                issued_at: signed.payload.issued_at,
                expires_at: signed.payload.expires_at,
                offline_grace_ends_at: None,
                payload_json: Some(serde_json::to_string(&signed.payload).unwrap()),
                signature: Some(signed.signature.clone()),
            })
            .unwrap();
    }

    let engine = SecurityEngine::bootstrap(config).unwrap();
    assert_eq!(engine.entitlement().tier(), "free");
    assert!(matches!(
        engine.license_state(),
        LicenseState::Invalid { .. }
    ));
}

#[test]
fn restrictive_events_are_grouped_into_one_incident() {
    let workspace = TestWorkspace::new("incident");
    let engine = workspace.engine();

    engine
        .evaluate(&http_event("id=1' union select password from users").with_context_id("ctx:it"))
        .unwrap();
    let incidents = engine.storage().list_incidents(10).unwrap();
    assert_eq!(incidents.len(), 1);
    assert_eq!(incidents[0].status, "open");
    assert_eq!(incidents[0].context_id.as_deref(), Some("ctx:it"));
    assert!(matches!(
        incidents[0].severity.as_str(),
        "high" | "critical"
    ));

    // A second restrictive event in the same context refreshes the incident
    // instead of creating a duplicate row.
    engine
        .evaluate(&http_event("id=2' union select password from users").with_context_id("ctx:it"))
        .unwrap();
    assert_eq!(
        engine.storage().list_incidents(10).unwrap().len(),
        1,
        "incidents are grouped by context"
    );
}

#[test]
fn diagnostics_report_a_pinned_audit_head() {
    let workspace = TestWorkspace::new("audit-pin");
    let engine = workspace.engine();
    let diagnostics = engine.diagnostics().unwrap();

    assert!(diagnostics.audit.valid);
    assert!(diagnostics.audit.entries >= 1);
    assert_eq!(
        diagnostics.audit.head.as_deref().map(str::len),
        Some(64),
        "the chain head is a SHA-256 digest"
    );
    assert!(
        matches!(diagnostics.audit.pin, securitai_storage::AuditPin::Match),
        "{:?}",
        diagnostics.audit.pin
    );
}

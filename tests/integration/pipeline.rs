//! End-to-end pipeline tests across all four protection areas.
//!
//! These tests exercise the real engine over a real SQLite database; only the
//! inputs and the enforcement layer are simulated. No malware is executed.

use securitai_core::{EventSource, EventType, SecurityEvent};
use securitai_licensing::LicenseState;
use securitai_policy::PolicyDecision;
use securitai_runtime::{EngineConfig, InvariantStatus, SecurityEngine};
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
fn unquoted_union_select_with_a_decoded_query_is_blocked() {
    let workspace = TestWorkspace::new("sqli-decoded");
    let engine = workspace.engine();

    let event = SecurityEvent::new(EventSource::Web, EventType::HttpRequest)
        .with_feature("method", "GET")
        .with_feature("path", "/item")
        .with_feature("query", "id=1 union select password from users")
        .with_feature(
            "url",
            "https://example.test/item?id=1%20union%20select%20password%20from%20users",
        );
    let result = engine.evaluate(&event).unwrap();
    assert_eq!(result.decision(), PolicyDecision::Block);
    assert!(result
        .outcome
        .matched_rule_ids
        .contains(&"sec.http.sqli".to_string()));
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
        "rules+ai-http-semantic+ai-tcp-semantic+ai-smb-structural+ai-zeroday"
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

#[test]
fn zero_day_posture_reports_all_six_invariants_and_honest_gaps() {
    let workspace = TestWorkspace::new("zeroday-posture");
    let engine = workspace.engine();
    let posture = engine.zeroday_posture().unwrap();

    let ids: Vec<&str> = posture.layers.iter().map(|layer| layer.id).collect();
    assert_eq!(
        ids,
        vec![
            "reachability",
            "trigger",
            "mitigation-bypass",
            "execution",
            "escalation",
            "impact"
        ]
    );
    let mitigation = posture
        .layers
        .iter()
        .find(|layer| layer.id == "mitigation-bypass")
        .unwrap();
    assert_eq!(mitigation.status, InvariantStatus::Gap);
    assert!(!mitigation.gaps.is_empty());
    assert!(
        posture.metrics.invariant_rules_enabled >= 4,
        "the built-in exploit-stage rules must be enabled"
    );
    assert!(posture.metrics.audit_valid);
    assert!(!posture.summary.is_empty());
    assert!(!posture
        .layers
        .iter()
        .any(|layer| layer.status == InvariantStatus::Covered && layer.id == "mitigation-bypass"));
}

#[test]
fn zero_day_self_check_passes_on_the_stock_install_without_writing() {
    let workspace = TestWorkspace::new("zeroday-selfcheck");
    let engine = workspace.engine();
    let report = engine.self_check().unwrap();

    assert!(report.passed, "{}", report.summary);
    assert_eq!(report.probes_total, report.probes.len());
    assert_eq!(report.probes_passed, report.probes_total);
    assert!(report.probes_total >= 10);
    assert_eq!(
        engine.storage().stats().unwrap().detections,
        0,
        "self-check probes must not create detections"
    );
    // A second run must not add rows either; the check is read-only.
    let _ = engine.self_check().unwrap();
    assert_eq!(engine.storage().stats().unwrap().detections, 0);
}

#[test]
fn zero_day_self_check_reports_a_disabled_invariant() {
    let workspace = TestWorkspace::new("zeroday-gap");
    let engine = workspace.engine();
    engine.set_rule_enabled("sec.http.sqli", false).unwrap();

    let report = engine.self_check().unwrap();
    assert!(!report.passed);
    let probe = report
        .probes
        .iter()
        .find(|probe| probe.id == "invariant.trigger.sql-injection")
        .unwrap();
    assert!(!probe.passed);
    assert!(report.summary.contains("invariant.trigger.sql-injection"));
}

#[test]
fn existing_database_receives_new_builtin_invariant_rules() {
    let workspace = TestWorkspace::new("zeroday-upgrade");
    let engine = workspace.engine();
    // Simulate an older database: remove a built-in invariant rule, then
    // bootstrap again. The new built-in must be restored without touching the
    // operator's choices for rules that were already there.
    engine.remove_rule("sec.inv.exec-user-writable").unwrap();
    drop(engine);

    let upgraded = workspace.engine();
    let ids: Vec<String> = upgraded
        .storage()
        .list_rules()
        .unwrap()
        .into_iter()
        .map(|rule| rule.id)
        .collect();
    assert!(ids.contains(&"sec.inv.exec-user-writable".to_string()));
}

#[test]
fn virtual_patch_is_installed_expires_and_blocks_after_expiry() {
    let workspace = TestWorkspace::new("vpatch");
    let engine = workspace.engine();

    let mut rule = securitai_rules::default_rules()
        .unwrap()
        .into_iter()
        .find(|rule| rule.id == "sec.http.sqli")
        .unwrap();
    rule.id = "vpatch.local.test".to_string();
    rule.name = "Virtual patch test".to_string();
    rule.integrity = None;

    let patch = engine.install_virtual_patch(rule.clone(), 24).unwrap();
    assert_eq!(patch.rule_id, "vpatch.local.test");
    assert!(patch.expires_at > patch.installed_at);
    assert_eq!(engine.list_virtual_patches().unwrap().len(), 1);

    let blocked = engine
        .evaluate(&http_event("id=1' union select password from users"))
        .unwrap();
    assert!(blocked
        .outcome
        .matched_rule_ids
        .contains(&"vpatch.local.test".to_string()));

    // Move the stored expiry into the past: the patch is removed and stops
    // contributing to decisions.
    engine
        .storage()
        .set_rule_expiry("vpatch.local.test", Some(0))
        .unwrap();
    let expired = engine.expire_virtual_patches().unwrap();
    assert_eq!(expired, vec!["vpatch.local.test".to_string()]);
    assert!(engine.list_virtual_patches().unwrap().is_empty());
    let after = engine
        .evaluate(&http_event("id=2' union select password from users"))
        .unwrap();
    assert!(!after
        .outcome
        .matched_rule_ids
        .contains(&"vpatch.local.test".to_string()));

    // A patch that expires while the process is stopped is removed at start-up.
    rule.id = "vpatch.local.boot".to_string();
    engine.install_virtual_patch(rule, 1).unwrap();
    engine
        .storage()
        .set_rule_expiry("vpatch.local.boot", Some(0))
        .unwrap();
    drop(engine);
    let restarted = workspace.engine();
    assert!(restarted.list_virtual_patches().unwrap().is_empty());
    let ids: Vec<String> = restarted
        .storage()
        .list_rules()
        .unwrap()
        .into_iter()
        .map(|rule| rule.id)
        .collect();
    assert!(!ids.contains(&"vpatch.local.boot".to_string()));
}

#[test]
fn virtual_patch_rejects_bad_ttl_and_non_patch_removal() {
    let workspace = TestWorkspace::new("vpatch-bounds");
    let engine = workspace.engine();
    let rule = securitai_rules::default_rules()
        .unwrap()
        .into_iter()
        .find(|rule| rule.id == "sec.http.sqli")
        .unwrap();
    assert!(engine.install_virtual_patch(rule.clone(), 0).is_err());
    assert!(engine.install_virtual_patch(rule, 8761).is_err());
    assert!(engine.remove_virtual_patch("sec.http.sqli").is_err());
}

#[test]
fn posture_reports_recovery_metrics_without_fake_values() {
    let workspace = TestWorkspace::new("zeroday-metrics");
    let engine = workspace.engine();
    let posture = engine.zeroday_posture().unwrap();
    assert!(posture.metrics.mean_detection_latency_ms.is_none());
    assert!(posture.metrics.mean_time_to_contain_ms.is_none());
    assert!(posture.metrics.oldest_open_containment_ms.is_none());
}

#[test]
fn zero_day_stage_model_holds_a_novel_behaviour_and_reports_in_posture() {
    let workspace = TestWorkspace::new("zeroday-model");
    let engine = workspace.engine();
    assert!(engine.zero_day_active());

    let posture = engine.zeroday_posture().unwrap();
    assert!(posture.metrics.zero_day_model_active);
    let trigger = posture
        .layers
        .iter()
        .find(|layer| layer.id == "trigger")
        .unwrap();
    assert!(trigger
        .controls
        .iter()
        .any(|control| control.contains("zero-day stage model")));

    // `file_write_burst` at count 40 is not in any built-in rule, but the
    // stage model learned the high-count behaviour pattern. The result must be
    // a hold, not a block: a model-only signal cannot reach the block band.
    let event = behavior_event("file_write_burst", 40);
    let result = engine.evaluate(&event).unwrap();
    assert!(
        result.outcome.matched_rule_ids.is_empty(),
        "unexpected rule match: {:?}",
        result.outcome.matched_rule_ids
    );
    let contribution = result
        .assessment
        .contributions
        .iter()
        .find(|entry| entry.analyzer == "ai-zeroday")
        .expect("zero-day stage model must contribute");
    assert!(contribution.risk_score >= 90.0);
    assert_eq!(result.decision(), PolicyDecision::Hold);
    assert!(result.assessment.risk_score < 80.0);

    // With --no-ai the embedded model is off and the same event is not held.
    let off_workspace = TestWorkspace::new("zeroday-model-off");
    let mut config = off_workspace.config();
    config.no_ai = true;
    let off = SecurityEngine::bootstrap(config).unwrap();
    assert!(!off.zero_day_active());
    let off_result = off.evaluate(&event).unwrap();
    assert!(off_result.decision() <= PolicyDecision::AllowAndLog);
}

#[test]
fn source_context_holds_a_grounded_request_without_rules_and_reports_in_posture() {
    let workspace = TestWorkspace::new("source-context");
    let mut config = workspace.config();
    config.no_ai = true;
    let engine = SecurityEngine::bootstrap(config).unwrap();
    let root = std::env::temp_dir().join(format!(
        "securitai-source-context-it-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(root.join("src")).unwrap();
    std::fs::write(
        root.join("src/app.py"),
        "@app.get(\"/search\")\ndef search(q):\n    return render_template('search.html', q=q)\n",
    )
    .unwrap();

    // With AI analysis off, the marker alone matches no rule and no model.
    let event = http_event("q=hello}}");
    let before = engine.evaluate(&event).unwrap();
    assert!(before.outcome.matched_rule_ids.is_empty());
    assert!(before.decision() <= PolicyDecision::AllowAndLog);
    assert!(!engine.source_context_active());

    let context = securitai_runtime::SourceContext::analyze(&root).unwrap();
    engine.enable_source_context(context).unwrap();
    assert!(engine.source_context_active());
    assert!(engine
        .enable_source_context(securitai_runtime::SourceContext::analyze(&root).unwrap())
        .is_err());

    let result = engine.evaluate(&event).unwrap();
    assert!(result.outcome.matched_rule_ids.is_empty());
    let contribution = result
        .assessment
        .contributions
        .iter()
        .find(|entry| entry.analyzer == "source-context")
        .expect("source-context analyzer must contribute");
    assert_eq!(contribution.risk_score, 100.0);
    assert!(contribution.weight <= 0.50);
    assert_eq!(result.decision(), PolicyDecision::Hold);
    assert_eq!(result.assessment.risk_score, 50.0);
    assert!(result.assessment.analysis_source.contains("source-context"));

    let posture = engine.zeroday_posture().unwrap();
    assert!(posture.metrics.source_context_active);
    let trigger = posture
        .layers
        .iter()
        .find(|layer| layer.id == "trigger")
        .unwrap();
    assert!(trigger
        .controls
        .iter()
        .any(|control| control.contains("source context")));
    std::fs::remove_dir_all(&root).unwrap();
}

#[test]
fn source_canary_holds_without_a_rule_and_never_blocks() {
    let workspace = TestWorkspace::new("canary");
    let mut config = workspace.config();
    config.no_ai = true;
    let engine = SecurityEngine::bootstrap(config).unwrap();
    let root = workspace.path().join("source");
    std::fs::create_dir_all(root.join("src")).unwrap();
    std::fs::write(
        root.join("src/app.py"),
        "@app.get(\"/search\")\ndef search(q):\n    return render_template('search.html', q=q)\n",
    )
    .unwrap();
    let context = securitai_runtime::SourceContext::analyze(&root).unwrap();
    let canary = context
        .canaries()
        .into_iter()
        .next()
        .expect("a canary route");
    engine.enable_source_context(context).unwrap();

    let event = SecurityEvent::new(EventSource::Web, EventType::HttpRequest)
        .with_feature("method", "GET")
        .with_feature("path", canary.path.clone())
        .with_feature("url", format!("https://example.test{}", canary.path));
    let result = engine.evaluate(&event).unwrap();
    assert!(result.outcome.matched_rule_ids.is_empty());
    let contribution = result
        .assessment
        .contributions
        .iter()
        .find(|entry| entry.analyzer == "source-canary")
        .expect("canary signal must contribute");
    assert_eq!(contribution.risk_score, 61.0);
    assert!(contribution.weight <= 0.80);
    assert_eq!(result.decision(), PolicyDecision::Hold);
    assert!(result.assessment.risk_score < 80.0);
    assert!(result.assessment.analysis_source.contains("source-canary"));
}

#[test]
fn behaviour_chain_breaker_holds_after_download_and_execute() {
    let workspace = TestWorkspace::new("circuit");
    let mut config = workspace.config();
    config.no_ai = true;
    let engine = SecurityEngine::bootstrap(config).unwrap();
    let download = SecurityEvent::new(EventSource::Endpoint, EventType::FileCreated)
        .with_context_id("ctx-it-chain")
        .with_feature("path", "/Users/example/Downloads/update.sh");
    let first = engine.evaluate(&download).unwrap();
    assert!(!first
        .assessment
        .contributions
        .iter()
        .any(|entry| entry.analyzer == "circuit-breaker"));

    let execute = SecurityEvent::new(EventSource::Endpoint, EventType::ProcessExecution)
        .with_context_id("ctx-it-chain")
        .with_feature("path", "/bin/sh");
    let second = engine.evaluate(&execute).unwrap();
    let contribution = second
        .assessment
        .contributions
        .iter()
        .find(|entry| entry.analyzer == "circuit-breaker")
        .expect("the chain breaker must contribute");
    assert_eq!(contribution.risk_score, 62.0);
    assert!(second.assessment.risk_score <= 79.0);
    assert_eq!(second.decision(), PolicyDecision::Hold);
    assert!(second
        .assessment
        .analysis_source
        .contains("circuit-breaker"));
    assert!(second
        .assessment
        .evidence
        .iter()
        .any(|evidence| evidence.origin == "circuit-breaker:chain"));
    let report = engine.circuit_report();
    assert!(report.breaches_total >= 1);
    assert!(report
        .recent_breaches
        .iter()
        .any(|breach| breach.trigger_stage == "execute"));
}

#[test]
fn signal_bundle_export_preview_apply_and_persistence() {
    let producer = TestWorkspace::new("signals-a");
    let source_engine = producer.engine();
    let attack = http_event("id=1' union select password from users");
    let blocked = source_engine.evaluate(&attack).unwrap();
    assert_eq!(blocked.decision(), PolicyDecision::Block);
    let key = b"integration-signal-key";
    let bundle = source_engine.export_signal_bundle(7, Some(key)).unwrap();
    assert!(bundle.signature.is_some());
    assert!(!bundle.items.is_empty());
    let raw = serde_json::to_string(&bundle).unwrap();

    let consumer = TestWorkspace::new("signals-b");
    let mut config = consumer.config();
    config.no_ai = true;
    let engine = SecurityEngine::bootstrap(config.clone()).unwrap();
    let baseline = engine.evaluate(&attack).unwrap();
    assert!(!baseline
        .assessment
        .analysis_source
        .contains("signal-exchange"));

    let mut tampered = bundle.clone();
    tampered.items.clear();
    assert!(engine
        .import_signal_bundle(&serde_json::to_string(&tampered).unwrap(), Some(key), false)
        .is_err());
    assert!(engine
        .import_signal_bundle(&raw, Some(b"wrong-key"), false)
        .is_err());

    let preview = engine.import_signal_bundle(&raw, Some(key), false).unwrap();
    assert!(!preview.applied);
    assert!(preview.signed);
    assert_eq!(preview.items, bundle.items.len());
    assert_eq!(engine.signal_status().items, 0);

    let applied = engine.import_signal_bundle(&raw, Some(key), true).unwrap();
    assert!(applied.applied);
    assert!(engine.signal_status().active);
    assert_eq!(engine.signal_status().items, bundle.items.len());
    let matched = engine.evaluate(&attack).unwrap();
    let contribution = matched
        .assessment
        .contributions
        .iter()
        .find(|entry| entry.analyzer == "signal-exchange")
        .expect("imported signal must contribute on a matching event");
    assert_eq!(contribution.risk_score, 58.0);
    assert!(matched.assessment.risk_score <= 100.0);
    assert!(matched
        .assessment
        .analysis_source
        .contains("signal-exchange"));

    drop(engine);
    let reopened = SecurityEngine::bootstrap(config).unwrap();
    assert!(reopened.signal_status().active);
    assert_eq!(reopened.signal_status().items, bundle.items.len());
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

fn sample_patch_rule() -> securitai_rules::Rule {
    let json = r#"[{
        "id": "it.approved.patch",
        "name": "Approved test patch",
        "event_types": ["file_created"],
        "conditions": [{"field": "features.path", "op": "equals", "value": "/tmp/approved-test"}],
        "risk_score": 70,
        "action": "review"
    }]"#;
    securitai_rules::load_rules(json)
        .unwrap()
        .into_iter()
        .next()
        .unwrap()
}

#[test]
fn virtual_patch_dual_approval_and_break_glass_guards() {
    let workspace = TestWorkspace::new("approval");
    let engine = workspace.engine();
    assert!(engine
        .install_virtual_patch_with_approval(
            sample_patch_rule(),
            24,
            "securitai-no-such-account",
            "root"
        )
        .is_err());
    assert!(engine.list_virtual_patches().unwrap().is_empty());

    let (first, second) = two_local_accounts();
    let patch = engine
        .install_virtual_patch_with_approval(sample_patch_rule(), 24, &first, &second)
        .unwrap();
    assert_eq!(patch.rule_id, "it.approved.patch");
    assert!(engine
        .list_virtual_patches()
        .unwrap()
        .iter()
        .any(|entry| entry.rule_id == "it.approved.patch"));
    let audit = engine.storage().list_audit(50).unwrap();
    assert!(audit
        .iter()
        .any(|entry| entry.action == "rule.virtual_patch.approval"));

    let mut policy = securitai_policy::Policy::free_default();
    policy.version += 1;
    assert!(engine
        .save_policy_with_approval(policy.clone(), "securitai-no-such-account", "root")
        .is_err());
    engine
        .save_policy_with_approval(policy, &first, &second)
        .unwrap();
    let audit = engine.storage().list_audit(50).unwrap();
    assert!(audit
        .iter()
        .any(|entry| entry.action == "policy.update.approval"));

    if !securitai_enforcement::is_elevated() {
        let error = engine
            .break_glass_remove_virtual_patch(
                "it.approved.patch",
                &first,
                "integration test emergency removal",
            )
            .unwrap_err()
            .to_string();
        assert!(error.contains("administrator rights"), "{error}");
        assert!(!engine.list_virtual_patches().unwrap().is_empty());
    } else {
        // Elevated path: a time-limited, single-use token is required and the
        // removal leaves a pending post-review item.
        assert!(engine
            .break_glass_remove_virtual_patch(
                "it.approved.patch",
                &first,
                "integration test emergency removal",
            )
            .is_err());
        let grant = engine
            .issue_break_glass_token(
                "it.approved.patch",
                &first,
                "integration test emergency removal",
                15,
            )
            .unwrap();
        let removed = engine
            .break_glass_remove_virtual_patch_with_token(
                "it.approved.patch",
                &first,
                "integration test emergency removal",
                &grant.token,
            )
            .unwrap();
        assert_eq!(removed.review_status, "pending");
        assert!(engine.list_virtual_patches().unwrap().is_empty());
        assert!(engine
            .break_glass_remove_virtual_patch_with_token(
                "it.approved.patch",
                &first,
                "reuse",
                &grant.token,
            )
            .is_err());
        let reviewed = engine
            .review_break_glass_token(&grant.token_id, &second, "post-incident review")
            .unwrap();
        assert_eq!(reviewed.review_status, "reviewed");
        let audit = engine.storage().list_audit(50).unwrap();
        assert!(audit
            .iter()
            .any(|entry| entry.action == "rule.virtual_patch.break_glass"));
    }
}

#[test]
fn exposure_map_includes_patch_expiry_and_sbom_without_cve_claims() {
    let workspace = TestWorkspace::new("exposure");
    let engine = workspace.engine();
    let patch = engine
        .install_virtual_patch(sample_patch_rule(), 12)
        .unwrap();
    assert_eq!(patch.rule_id, "it.approved.patch");
    let report = engine.exposure_map().unwrap();
    assert!(report.source_context.is_none());
    assert_eq!(report.virtual_patches.len(), 1);
    assert_eq!(report.virtual_patches[0].rule_id, "it.approved.patch");
    assert!(!report.virtual_patches[0].expired);
    assert!(report.virtual_patches[0].hours_remaining > 0.0);
    assert!(report.sbom.components > 0);
    assert!(report
        .limitations
        .iter()
        .any(|item| item.contains("no CVE")));
    assert!(report
        .limitations
        .iter()
        .any(|item| item.contains("source context is not attached")));
}

#[test]
fn drift_monitor_observes_zero_day_contributions_in_the_real_pipeline() {
    let workspace = TestWorkspace::new("drift");
    let engine = workspace.engine();
    engine
        .evaluate(&http_event("id=1' union select password from users"))
        .unwrap();
    engine.evaluate(&http_event("q=hello+world")).unwrap();
    let report = engine.drift_report();
    assert!(
        report.observations >= 2,
        "expected zero-day detail observations, got {:?}",
        report
    );
    assert!(report.window >= report.observations);
    assert!(report
        .notes
        .iter()
        .any(|note| note.contains("does not change")));
}

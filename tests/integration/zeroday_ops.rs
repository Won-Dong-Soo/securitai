//! Integration tests for the zero-day operations roadmap: reviewer feedback,
//! approval factors, persistent circuit state, playbooks, advisory matching,
//! read-only fuzzing, shadow patches, signal transport/revocation and backup.

use securitai_core::{EventSource, EventType, SecurityEvent};
use securitai_policy::PolicyDecision;
use securitai_runtime::{
    build_advisory_feed, AdvisoryEntry, BlockGatePolicy, SecurityEngine, SurvivalMode,
};
use securitai_tests::*;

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
        "id": "it.ops.patch",
        "name": "Ops test patch",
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

fn no_ai_engine(workspace: &TestWorkspace) -> SecurityEngine {
    let mut config = workspace.config();
    config.no_ai = true;
    SecurityEngine::bootstrap(config).unwrap()
}

fn attack_event() -> SecurityEvent {
    http_event("id=1' union select password from users")
}

#[test]
fn analyst_feedback_appears_in_queue_and_judgment_card() {
    let workspace = TestWorkspace::new("ops-feedback");
    let engine = no_ai_engine(&workspace);
    let evaluated = engine.evaluate(&attack_event()).unwrap();
    let id = evaluated.detection_id.clone();

    let record = engine
        .record_feedback(&id, "confirmed_threat", "analyst1", "verified payload")
        .unwrap();
    assert_eq!(record.label, "confirmed_threat");
    assert!(engine
        .record_feedback(&id, "not_a_label", "analyst1", "")
        .is_err());
    assert!(engine
        .record_feedback("no-such-detection", "false_positive", "analyst1", "")
        .is_err());

    let card = engine.judgment_card(&id).unwrap();
    let feedback = card.feedback.expect("card carries the feedback");
    assert_eq!(feedback.analyst, "analyst1");
    assert_eq!(feedback.note, "verified payload");
    assert!(!card.evidence.is_empty());
    assert!(!card.review_steps.is_empty());

    let queue = engine.review_queue(10).unwrap();
    let item = queue
        .items
        .iter()
        .find(|item| item.detection_id == id)
        .expect("detection in queue");
    assert_eq!(item.feedback_label.as_deref(), Some("confirmed_threat"));

    let counts = engine.feedback_counts().unwrap();
    assert_eq!(counts.total, 1);
    assert_eq!(counts.by_label.get("confirmed_threat"), Some(&1));
    assert!(engine
        .storage()
        .list_audit(50)
        .unwrap()
        .iter()
        .any(|entry| entry.action == "analyst.feedback"));

    // A later disposition replaces the earlier label for the same detection.
    engine
        .record_feedback(&id, "false_positive", "analyst2", "rechecked")
        .unwrap();
    let card = engine.judgment_card(&id).unwrap();
    assert_eq!(card.feedback.unwrap().label, "false_positive");
    assert_eq!(engine.feedback_counts().unwrap().total, 1);
}

#[test]
fn approval_passphrase_factor_is_enforced_and_cleared() {
    let workspace = TestWorkspace::new("ops-passphrase");
    let engine = no_ai_engine(&workspace);
    let (first, second) = two_local_accounts();
    let secret = "correct-horse-battery-42";

    engine.set_approval_passphrase(secret).unwrap();
    assert!(engine.approval_status().unwrap().passphrase_configured);

    let missing = engine
        .install_virtual_patch_with_approval_and_passphrase(
            sample_patch_rule(),
            24,
            &first,
            &second,
            None,
        )
        .unwrap_err()
        .to_string();
    assert!(
        missing.contains("SECURITAI_APPROVAL_PASSPHRASE"),
        "{missing}"
    );

    let wrong = engine
        .install_virtual_patch_with_approval_and_passphrase(
            sample_patch_rule(),
            24,
            &first,
            &second,
            Some("wrong-passphrase"),
        )
        .unwrap_err()
        .to_string();
    assert!(wrong.contains("incorrect"), "{wrong}");
    assert!(engine.list_virtual_patches().unwrap().is_empty());

    engine
        .install_virtual_patch_with_approval_and_passphrase(
            sample_patch_rule(),
            24,
            &first,
            &second,
            Some(secret),
        )
        .unwrap();
    assert_eq!(engine.list_virtual_patches().unwrap().len(), 1);

    assert!(engine.clear_approval_passphrase().unwrap());
    assert!(!engine.approval_status().unwrap().passphrase_configured);
    let mut policy = securitai_policy::Policy::free_default();
    policy.version += 1;
    engine
        .save_policy_with_approval_and_passphrase(policy, &first, &second, None)
        .unwrap();
    // The stored value is an Argon2id hash, never the plaintext passphrase.
    let stored = engine
        .storage()
        .get_setting("zeroday.approval.passphrase.v1")
        .unwrap();
    assert!(!stored.unwrap_or_default().contains(secret));
}

#[test]
fn circuit_state_survives_engine_restart() {
    let workspace = TestWorkspace::new("ops-circuit");
    let mut config = workspace.config();
    config.no_ai = true;
    let engine = SecurityEngine::bootstrap(config.clone()).unwrap();
    let download = SecurityEvent::new(EventSource::Endpoint, EventType::FileCreated)
        .with_context_id("ctx-ops-chain")
        .with_feature("path", "/Users/example/Downloads/update.sh");
    engine.evaluate(&download).unwrap();
    let execute = SecurityEvent::new(EventSource::Endpoint, EventType::ProcessExecution)
        .with_context_id("ctx-ops-chain")
        .with_feature("path", "/bin/sh");
    let second = engine.evaluate(&execute).unwrap();
    assert_eq!(second.decision(), PolicyDecision::Hold);
    let states = engine.storage().list_circuit_states(20).unwrap();
    assert!(!states.is_empty());

    drop(engine);
    let reopened = SecurityEngine::bootstrap(config).unwrap();
    // Only the execute stage is evaluated after restart: the restored chain
    // state from the first process must still trip the breaker.
    let third = reopened.evaluate(&execute).unwrap();
    let contribution = third
        .assessment
        .contributions
        .iter()
        .find(|entry| entry.analyzer == "circuit-breaker")
        .expect("restored circuit state must contribute after restart");
    assert_eq!(contribution.risk_score, 62.0);
    assert_eq!(third.decision(), PolicyDecision::Hold);
}

#[test]
fn playbook_dry_run_apply_and_rollback_are_audited() {
    let workspace = TestWorkspace::new("ops-playbook");
    let engine = no_ai_engine(&workspace);
    let (first, second) = two_local_accounts();
    let dry = engine
        .run_virtual_patch_playbook(sample_patch_rule(), 4, &first, &second, None, true)
        .unwrap();
    assert_eq!(dry.status, "dry_run");
    assert!(engine.list_virtual_patches().unwrap().is_empty());

    let hosts = workspace.path().join("hosts");
    std::fs::write(&hosts, "127.0.0.1 localhost\n").unwrap();
    let hosts_dry = engine
        .run_hosts_block_playbook(
            vec!["malware.example".to_string()],
            Some(hosts.clone()),
            &first,
            &second,
            None,
            true,
        )
        .unwrap();
    assert_eq!(hosts_dry.status, "dry_run");
    assert_eq!(
        std::fs::read_to_string(&hosts).unwrap(),
        "127.0.0.1 localhost\n"
    );

    let active = engine
        .run_virtual_patch_playbook(sample_patch_rule(), 4, &first, &second, None, false)
        .unwrap();
    assert_eq!(active.status, "active");
    assert_eq!(engine.list_virtual_patches().unwrap().len(), 1);
    let runs = engine.list_playbook_runs(10).unwrap();
    assert_eq!(runs.len(), 3);

    let rolled = engine
        .rollback_playbook_run(&active.run_id, &first, "test rollback")
        .unwrap();
    assert_eq!(rolled.status, "rolled_back");
    assert!(engine.list_virtual_patches().unwrap().is_empty());
    assert!(engine
        .rollback_playbook_run(&active.run_id, &first, "twice")
        .is_err());
}

#[test]
fn advisory_feed_matches_sbom_and_rejects_stale_or_tampered_feeds() {
    let workspace = TestWorkspace::new("ops-advisory");
    let engine = no_ai_engine(&workspace);
    let now = securitai_core::time::now_millis();
    let key = b"advisory-test-key";
    let feed = build_advisory_feed(
        "offline-test-feed",
        now - 3_600_000,
        None,
        vec![
            AdvisoryEntry {
                id: "CVE-OPS-RANGE".to_string(),
                package: "serde".to_string(),
                versions: Vec::new(),
                introduced: Some("0.1.0".to_string()),
                fixed: Some("99.0.0".to_string()),
                severity: "high".to_string(),
                summary: "range test".to_string(),
                status: Some("affected".to_string()),
            },
            AdvisoryEntry {
                id: "CVE-OPS-VEX".to_string(),
                package: "serde".to_string(),
                versions: Vec::new(),
                introduced: Some("0.1.0".to_string()),
                fixed: Some("99.0.0".to_string()),
                severity: "critical".to_string(),
                summary: "vex suppressed".to_string(),
                status: Some("not_affected".to_string()),
            },
        ],
        Some(key),
    )
    .unwrap();
    let raw = serde_json::to_string(&feed).unwrap();
    let patch = engine
        .install_virtual_patch(sample_patch_rule(), 1)
        .unwrap();
    assert_eq!(patch.rule_id, "it.ops.patch");
    let report = engine
        .exposure_map_with_advisories(Some(&raw), Some(key), 30, 24)
        .unwrap();
    assert!(!report.patch_alerts.is_empty());
    assert!(report.virtual_patches[0].expires_within_alert);
    assert!(report
        .limitations
        .iter()
        .any(|item| item.contains("no CVE")));
    let advisories = report.advisories.expect("advisory report");
    assert!(advisories.digest_verified);
    assert!(advisories.signed);
    assert_eq!(advisories.vex_excluded, 1);
    assert!(advisories
        .matches
        .iter()
        .any(|item| item.advisory_id == "CVE-OPS-RANGE"));
    assert!(!advisories
        .matches
        .iter()
        .any(|item| item.advisory_id == "CVE-OPS-VEX"));
    assert!(engine
        .exposure_map_with_advisories(Some(&raw), Some(b"wrong-key"), 30, 24)
        .is_err());

    let mut tampered = feed.clone();
    tampered.advisories[0].summary = "changed".to_string();
    let error = engine
        .exposure_map_with_advisories(
            Some(&serde_json::to_string(&tampered).unwrap()),
            Some(key),
            30,
            24,
        )
        .unwrap_err()
        .to_string();
    assert!(error.contains("digest"), "{error}");

    let stale =
        build_advisory_feed("stale-feed", now - 40 * 86_400_000, None, Vec::new(), None).unwrap();
    let error = engine
        .exposure_map_with_advisories(Some(&serde_json::to_string(&stale).unwrap()), None, 30, 24)
        .unwrap_err()
        .to_string();
    assert!(error.contains("stale"), "{error}");
}

#[test]
fn fuzz_report_is_deterministic_and_read_only() {
    let workspace = TestWorkspace::new("ops-fuzz");
    let engine = no_ai_engine(&workspace);
    engine.evaluate(&attack_event()).unwrap();
    let before = engine.storage().stats().unwrap();
    let first = engine.fuzz_report(16, 42).unwrap();
    let second = engine.fuzz_report(16, 42).unwrap();
    assert!(first.read_only);
    assert_eq!(first.attack_cases, 16);
    assert_eq!(first.attack_detected, second.attack_detected);
    assert_eq!(first.benign_false_positives, second.benign_false_positives);
    assert!(!first.notes.is_empty());
    let after = engine.storage().stats().unwrap();
    assert_eq!(before.events, after.events);
    assert_eq!(before.detections, after.detections);
    assert_eq!(before.audit_entries, after.audit_entries);
}

#[test]
fn shadow_patch_observes_without_changing_live_decisions() {
    let workspace = TestWorkspace::new("ops-shadow");
    let engine = no_ai_engine(&workspace);
    let event = SecurityEvent::new(EventSource::Web, EventType::HttpRequest)
        .with_feature("method", "GET")
        .with_feature("url", "https://example.test/search")
        .with_feature("path", "/search")
        .with_feature("query", "q=hello+world");
    let baseline = engine.evaluate(&event).unwrap();
    assert!(!baseline.decision().is_restrictive());

    let rule = securitai_rules::load_rules(
        r#"[{
            "id": "it.ops.shadow",
            "name": "Ops shadow patch",
            "event_types": ["http_request"],
            "conditions": [{"field": "features.query", "op": "contains", "value": "hello"}],
            "risk_score": 70,
            "action": "review"
        }]"#,
    )
    .unwrap()
    .into_iter()
    .next()
    .unwrap();
    let installed = engine.set_shadow_patch(&rule).unwrap();
    assert!(installed.rule_ids.contains(&"it.ops.shadow".to_string()));
    let hit = engine
        .observe_shadow_patch(&event, baseline.decision().is_restrictive())
        .expect("shadow candidate should match");
    assert!(hit.candidate_decision.is_restrictive());
    assert_eq!(hit.matched_rule_ids, vec!["it.ops.shadow".to_string()]);
    let report = engine.shadow_patch_report().unwrap();
    assert_eq!(report.evaluated, 1);
    assert_eq!(report.matched, 1);
    assert_eq!(report.newly_restrictive, 1);
    assert_eq!(
        engine.evaluate(&event).unwrap().decision(),
        baseline.decision()
    );
    assert!(!engine
        .storage()
        .list_rules()
        .unwrap()
        .iter()
        .any(|entry| entry.id == "it.ops.shadow"));
    assert!(engine.clear_shadow_patch().unwrap());
    assert!(engine.shadow_patch_report().is_none());
}

#[test]
fn signal_feed_publish_fetch_revoke_and_min_hits_roundtrip() {
    let producer = TestWorkspace::new("ops-signals-producer");
    let source = no_ai_engine(&producer);
    // Two distinct events exercise the local observation counter.
    source.evaluate(&attack_event()).unwrap();
    source.evaluate(&attack_event()).unwrap();
    let key = b"ops-signal-key";
    let bundle = source
        .export_signal_bundle_with_min_hits(7, Some(key), 2)
        .unwrap();
    assert!(!bundle.items.is_empty());
    let filtered = source
        .export_signal_bundle_with_min_hits(7, Some(key), 3)
        .unwrap();
    assert!(filtered.items.is_empty());

    let feed_dir = producer.path().join("feed");
    let published = source
        .publish_signal_bundle(&feed_dir, 7, Some(key), 2)
        .unwrap();
    assert!(published.is_file());
    assert!(source.publish_signal_bundle(&feed_dir, 7, None, 2).is_err());
    // A stray invalid JSON file is reported and skipped, not applied.
    std::fs::write(feed_dir.join("bad.json"), "{\"schema\": 999}").unwrap();

    let consumer = TestWorkspace::new("ops-signals-consumer");
    let target = no_ai_engine(&consumer);
    let preview = target
        .fetch_signal_directory(&feed_dir, Some(key), false)
        .unwrap();
    assert_eq!(preview.valid, 1);
    assert_eq!(preview.invalid, 1);
    assert_eq!(preview.applied_bundles, 0);
    assert_eq!(target.signal_status().items, 0);

    let applied = target
        .fetch_signal_directory(&feed_dir, Some(key), true)
        .unwrap();
    assert_eq!(applied.applied_bundles, 1);
    assert_eq!(target.signal_status().items, bundle.items.len());
    let again = target
        .fetch_signal_directory(&feed_dir, Some(key), true)
        .unwrap();
    assert_eq!(again.applied_bundles, 0);
    assert_eq!(again.skipped_seen, 1);

    let (first, _second) = two_local_accounts();
    let revoked = bundle.items[0].clone();
    let status = source
        .revoke_signal(&revoked.kind, &revoked.hash, &first)
        .unwrap();
    assert_eq!(status.revoked, 1);
    assert_eq!(status.items, bundle.items.len() - 1);
    assert!(source
        .revoke_signal("not-a-kind", &revoked.hash, &first)
        .is_err());
    assert!(source
        .revoke_signal(&revoked.kind, "deadbeef", &first)
        .is_err());
    assert!(source
        .revoke_signal(&revoked.kind, &revoked.hash, "securitai-no-such-account")
        .is_err());
    let revocation_path = source
        .publish_revocation_list(&feed_dir, 7, Some(key))
        .unwrap();
    assert!(revocation_path.is_file());
    assert!(source.publish_revocation_list(&feed_dir, 7, None).is_err());

    // The consumer removes the revoked hash from its stored set.
    let refreshed = target
        .fetch_signal_directory(&feed_dir, Some(key), true)
        .unwrap();
    assert_eq!(refreshed.revocations_applied, 1);
    assert_eq!(target.signal_status().revoked, 1);
    assert_eq!(target.signal_status().items, bundle.items.len() - 1);

    // A fresh receiver applies the bundle and the revocation list together;
    // the revoked item must not remain active.
    let fresh = TestWorkspace::new("ops-signals-fresh");
    let fresh_engine = no_ai_engine(&fresh);
    let fresh_report = fresh_engine
        .fetch_signal_directory(&feed_dir, Some(key), true)
        .unwrap();
    assert_eq!(fresh_report.applied_bundles, 1);
    assert_eq!(fresh_report.revocations_applied, 1);
    assert_eq!(fresh_engine.signal_status().revoked, 1);
    assert_eq!(fresh_engine.signal_status().items, bundle.items.len() - 1);
}

#[test]
fn storage_backup_preserves_integrity_and_data() {
    let workspace = TestWorkspace::new("ops-backup");
    let engine = no_ai_engine(&workspace);
    engine.evaluate(&attack_event()).unwrap();
    let backup_path = workspace.path().join("backup.db");
    let created = engine.storage().backup(&backup_path).unwrap();
    assert_eq!(created, backup_path);
    assert!(backup_path.is_file());
    let restored = securitai_storage::Storage::open(&backup_path).unwrap();
    assert!(restored
        .integrity_check()
        .unwrap()
        .eq_ignore_ascii_case("ok"));
    assert_eq!(restored.list_detections(10).unwrap().len(), 1);
    assert_eq!(restored.schema_version().unwrap(), 5);
    drop(restored);

    // The current docs-only survival check reports a valid mode; if all rules
    // are disabled the engine reports Restricted (the proxy gate uses this).
    let workspace_survival = TestWorkspace::new("ops-survival");
    let survival_engine = no_ai_engine(&workspace_survival);
    // Populate the first survival-mode check only after disabling all rules so
    // the short-lived cache does not hide the transition.
    for rule in survival_engine.storage().list_rules().unwrap() {
        if rule.enabled {
            survival_engine
                .storage()
                .set_rule_enabled(&rule.id, false)
                .unwrap();
        }
    }
    assert_eq!(
        survival_engine.traffic_survival_mode(),
        SurvivalMode::Restricted
    );
}

#[test]
fn block_gate_promotes_rule_and_canary_hold_to_block_after_approval() {
    let workspace = TestWorkspace::new("ops-block-gate");
    let engine = no_ai_engine(&workspace);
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

    let rule_doc = format!(
        r#"[{{
            "id": "it.ops.gate",
            "name": "Gate review rule",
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

    let make_event = || {
        SecurityEvent::new(EventSource::Web, EventType::HttpRequest)
            .with_feature("method", "GET")
            .with_feature("path", canary.path.clone())
            .with_feature("url", format!("https://example.test{}", canary.path))
    };

    // Default: rule + canary remain a hold, and triage reports the evidence.
    let baseline = engine.evaluate(&make_event()).unwrap();
    assert_eq!(baseline.decision(), PolicyDecision::Hold);
    assert!(baseline
        .outcome
        .matched_rule_ids
        .contains(&"it.ops.gate".to_string()));
    assert!(!baseline.block_gate.enabled);
    assert!(!baseline.block_gate.promoted);
    assert_eq!(baseline.block_gate.independent_classes, 2);
    assert!(baseline.block_gate.deterministic_anchor);
    assert!(!baseline.triage().block_gate);
    assert!(!baseline.triage().model_only);

    let baseline_item = engine
        .review_queue(10)
        .unwrap()
        .items
        .into_iter()
        .find(|item| item.detection_id == baseline.detection_id)
        .expect("baseline in queue");
    assert!(!baseline_item.block_gate);
    assert!(baseline_item.block_ready);
    assert!(baseline_item
        .evidence_classes
        .contains(&"canary_route".to_string()));
    assert!(baseline_item
        .evidence_classes
        .contains(&"deterministic_rule".to_string()));

    let (first, second) = two_local_accounts();
    // One account, an unknown account, or a weak confidence floor is refused.
    assert!(engine
        .enable_block_gate_with_approval(BlockGatePolicy::default(), &first, &first, None)
        .is_err());
    assert!(engine
        .enable_block_gate_with_approval(
            BlockGatePolicy::default(),
            &first,
            "securitai-no-such-account",
            None
        )
        .is_err());
    let config = BlockGatePolicy {
        enabled: true,
        min_evidence: 2,
        min_risk: 60.0,
        min_confidence: 0.70,
    };
    let weak = BlockGatePolicy {
        min_confidence: 0.50,
        ..config.clone()
    };
    assert!(engine
        .enable_block_gate_with_approval(weak, &first, &second, None)
        .is_err());

    let version_before = engine
        .storage()
        .load_policy(securitai_runtime::DEFAULT_POLICY_ID)
        .unwrap()
        .unwrap_or_default()
        .version;
    let enabled = engine
        .enable_block_gate_with_approval(config, &first, &second, None)
        .unwrap();
    assert!(enabled.enabled);
    let stored = engine
        .storage()
        .load_policy(securitai_runtime::DEFAULT_POLICY_ID)
        .unwrap()
        .expect("policy stored");
    assert_eq!(stored.version, version_before + 1);
    assert!(stored.block_gate.as_ref().is_some_and(|gate| gate.enabled));
    assert!(engine
        .storage()
        .list_audit(100)
        .unwrap()
        .iter()
        .any(|entry| entry.action == "block_gate.enable"));
    assert!(engine
        .storage()
        .list_audit(100)
        .unwrap()
        .iter()
        .any(|entry| entry.action == "policy.update.approval"));

    // Same evidence now becomes a new block through the explicit gate.
    let promoted = engine.evaluate(&make_event()).unwrap();
    assert_eq!(promoted.decision(), PolicyDecision::Block);
    assert!(promoted.block_gate.promoted);
    assert!(promoted.block_gate.enabled);
    assert!(promoted.outcome.reason.contains("block-gate:"));
    assert!(promoted
        .block_gate
        .evidence_classes
        .contains(&"deterministic_rule".to_string()));
    assert!(promoted
        .block_gate
        .evidence_classes
        .contains(&"canary_route".to_string()));
    let triage = promoted.triage();
    assert!(triage.block_gate);
    assert!(!triage.model_only);
    assert_eq!(
        triage.tier,
        securitai_runtime::UncertaintyTier::Deterministic
    );
    assert!(triage.recommended_action.contains("gate block"));
    assert!(engine
        .storage()
        .list_audit(100)
        .unwrap()
        .iter()
        .any(|entry| entry.action == "block_gate.promote"));

    let card = engine.judgment_card(&promoted.detection_id).unwrap();
    assert!(card.tier.block_gate);
    assert!(card
        .block_readiness
        .evidence_classes
        .contains(&"deterministic_rule".to_string()));
    assert!(card
        .block_readiness
        .evidence_classes
        .contains(&"canary_route".to_string()));
    assert!(card
        .review_steps
        .iter()
        .any(|step| step.contains("explicit block gate")));

    let queue_item = engine
        .review_queue(10)
        .unwrap()
        .items
        .into_iter()
        .find(|item| item.detection_id == promoted.detection_id)
        .expect("promoted detection in queue");
    assert!(queue_item.block_gate);
    assert!(!queue_item.block_ready);

    let status = engine.block_gate_status(50).unwrap();
    assert!(status.enabled);
    assert!(status.configured);
    assert!(status.recent_gate_block_count >= 1);
    assert!(status
        .recent_gate_blocks
        .iter()
        .any(|block| block.detection_id == promoted.detection_id));

    // Disabling restores the hold-only default.
    engine
        .disable_block_gate_with_approval(&first, &second, None)
        .unwrap();
    let disabled = engine.evaluate(&make_event()).unwrap();
    assert_eq!(disabled.decision(), PolicyDecision::Hold);
    assert!(!disabled.block_gate.enabled);
    assert!(!disabled.block_gate.promoted);
    assert!(!engine.block_gate_status(10).unwrap().enabled);
    assert!(engine
        .storage()
        .list_audit(100)
        .unwrap()
        .iter()
        .any(|entry| entry.action == "block_gate.disable"));
}

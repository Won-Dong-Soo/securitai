use std::process::Command;

#[test]
fn securitai_binary_discovers_packaged_nexus_from_an_unconfigured_directory() {
    let temp_dir =
        std::env::temp_dir().join(format!("securitai-cli-model-status-{}", std::process::id()));
    std::fs::create_dir_all(&temp_dir).unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_securitai"))
        .current_dir(&temp_dir)
        .env("HOME", &temp_dir)
        .env_remove(securitai_nexus::BUNDLE_ENV)
        .args(["model", "status"])
        .output()
        .unwrap();

    std::fs::remove_dir_all(&temp_dir).unwrap();
    assert!(
        output.status.success(),
        "model status failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(
        stdout.contains("Legacy HTTP classifier (ai-http-static)"),
        "{stdout}"
    );
    assert!(stdout.contains("legacy build"), "{stdout}");
    assert!(stdout.contains("NEXUS model bundle"), "{stdout}");
    assert!(
        stdout.contains("8 total, 7 executable, 1 unavailable"),
        "{stdout}"
    );
    assert!(
        stdout.contains("A_static_ember (PE body only), F_http_sequence (HTTP requests)"),
        "{stdout}"
    );
}

#[test]
fn diagnostics_succeeds_with_a_fresh_database() {
    let temp_dir = std::env::temp_dir().join(format!(
        "securitai-cli-clean-diagnostics-{}",
        std::process::id()
    ));
    std::fs::create_dir_all(&temp_dir).unwrap();
    let database = temp_dir.join("securitai.db");

    let output = Command::new(env!("CARGO_BIN_EXE_securitai"))
        .current_dir(&temp_dir)
        .env("HOME", &temp_dir)
        .env_remove(securitai_nexus::BUNDLE_ENV)
        .args(["--db", database.to_str().unwrap(), "diagnostics"])
        .output()
        .unwrap();

    assert!(
        output.status.success(),
        "diagnostics failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).unwrap();
    let legacy_note = stdout
        .lines()
        .find(|line| line.contains("Legacy HTTP classifier (ai-http-static)"))
        .unwrap_or_else(|| panic!("missing separate legacy classifier note: {stdout}"));
    assert!(legacy_note.contains("SECURITAI_MODELS_DIR"), "{legacy_note}");
    assert!(stdout.contains("NEXUS analysis: not loaded"), "{stdout}");
    let rules = securitai_storage::Storage::open(&database)
        .unwrap()
        .list_rules()
        .unwrap();
    assert!(rules
        .iter()
        .all(|rule| rule.conditions.len() <= securitai_rules::model::MAX_CONDITIONS));
    std::fs::remove_dir_all(&temp_dir).unwrap();
}

#[test]
fn diagnostics_migrates_all_oversized_command_rule_variants() {
    let temp_dir =
        std::env::temp_dir().join(format!("securitai-cli-diagnostics-{}", std::process::id()));
    std::fs::create_dir_all(&temp_dir).unwrap();
    let database = temp_dir.join("securitai.db");
    let mut rules = securitai_rules::default_rules().unwrap();
    let expected_command_conditions;
    {
        let command_rule = rules
            .iter_mut()
            .find(|rule| rule.id == "sec.http.command-injection")
            .unwrap();
        let target_conditions = securitai_rules::model::MAX_CONDITIONS + 3;
        let additional_conditions = target_conditions.saturating_sub(command_rule.conditions.len());
        for index in 0..additional_conditions {
            command_rule
                .conditions
                .push(securitai_rules::Condition::new(
                    "features.query",
                    securitai_rules::ConditionOp::Contains,
                    serde_json::Value::String(format!("legacy-command-marker-{index}")),
                ));
        }
        expected_command_conditions = command_rule.conditions.clone();
        command_rule.integrity = None;
    }
    let mut obfuscated_rule = rules
        .iter()
        .find(|rule| rule.id == "sec.http.command-injection")
        .unwrap()
        .clone();
    obfuscated_rule.id = "sec.http.command-injection-obfuscated".to_string();
    obfuscated_rule.name = "Legacy obfuscated command injection".to_string();
    obfuscated_rule.metadata.source = "legacy-import".to_string();
    obfuscated_rule.conditions.clear();
    for index in 0..(securitai_rules::model::MAX_CONDITIONS + 3) {
        obfuscated_rule
            .conditions
            .push(securitai_rules::Condition::new(
                "features.query",
                securitai_rules::ConditionOp::Contains,
                serde_json::Value::String(format!("legacy-obfuscated-marker-{index}")),
            ));
    }
    let expected_obfuscated_conditions = obfuscated_rule.conditions.clone();
    obfuscated_rule.integrity = None;
    rules.push(obfuscated_rule);

    let storage = securitai_storage::Storage::open(&database).unwrap();
    for rule in &rules {
        storage.upsert_rule(rule).unwrap();
    }
    drop(storage);

    let output = Command::new(env!("CARGO_BIN_EXE_securitai"))
        .current_dir(&temp_dir)
        .env("HOME", &temp_dir)
        .env_remove(securitai_nexus::BUNDLE_ENV)
        .args(["--db", database.to_str().unwrap(), "diagnostics"])
        .output()
        .unwrap();

    assert!(
        output.status.success(),
        "diagnostics failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.contains("NEXUS analysis: not loaded"), "{stdout}");
    let migrated = securitai_storage::Storage::open(&database)
        .unwrap()
        .list_rules()
        .unwrap();
    let command_rules: Vec<_> = migrated
        .iter()
        .filter(|rule| {
            rule.id == "sec.http.command-injection"
                || rule.id.starts_with("sec.http.command-injection.part-")
                || rule.id == "sec.http.command-injection-obfuscated"
                || rule
                    .id
                    .starts_with("sec.http.command-injection-obfuscated.part-")
        })
        .collect();
    assert_eq!(command_rules.len(), 4);
    assert!(command_rules
        .iter()
        .all(|rule| rule.conditions.len() <= securitai_rules::model::MAX_CONDITIONS));
    assert_eq!(
        command_rules
            .iter()
            .map(|rule| rule.conditions.len())
            .sum::<usize>(),
        2 * (securitai_rules::model::MAX_CONDITIONS + 3)
    );
    let command_conditions: Vec<_> = command_rules
        .iter()
        .filter(|rule| {
            rule.id == "sec.http.command-injection"
                || rule.id.starts_with("sec.http.command-injection.part-")
        })
        .flat_map(|rule| rule.conditions.iter().cloned())
        .collect();
    assert_eq!(command_conditions, expected_command_conditions);
    let obfuscated_conditions: Vec<_> = command_rules
        .iter()
        .filter(|rule| {
            rule.id == "sec.http.command-injection-obfuscated"
                || rule
                    .id
                    .starts_with("sec.http.command-injection-obfuscated.part-")
        })
        .flat_map(|rule| rule.conditions.iter().cloned())
        .collect();
    assert_eq!(obfuscated_conditions, expected_obfuscated_conditions);
    assert!(command_rules
        .iter()
        .filter(|rule| rule.id.starts_with("sec.http.command-injection-obfuscated"))
        .all(|rule| rule.metadata.source == "legacy-import"));
    std::fs::remove_dir_all(&temp_dir).unwrap();
}

#[test]
fn premium_proxy_startup_loads_packaged_nexus() {
    let temp_dir = std::env::temp_dir().join(format!(
        "securitai-cli-premium-proxy-{}",
        std::process::id()
    ));
    std::fs::create_dir_all(&temp_dir).unwrap();
    let database = temp_dir.join("securitai.db");

    let output = Command::new(env!("CARGO_BIN_EXE_securitai"))
        .current_dir(&temp_dir)
        .env("HOME", &temp_dir)
        .env_remove(securitai_nexus::BUNDLE_ENV)
        .args([
            "--db",
            database.to_str().unwrap(),
            "proxy",
            "run",
            "--mode",
            "reverse",
            "--upstream",
            "127.0.0.1:5000",
            "--listen",
            "127.0.0.1:0",
            "--dev-tier",
            "premium",
            "--duration",
            "1",
        ])
        .output()
        .unwrap();

    std::fs::remove_dir_all(&temp_dir).unwrap();
    assert!(
        output.status.success(),
        "Premium proxy startup failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(
        stdout.contains("Legacy HTTP classifier (ai-http-static):"),
        "{stdout}"
    );
    assert!(
        stdout.contains("NEXUS           7 of 8 models executable"),
        "{stdout}"
    );
}

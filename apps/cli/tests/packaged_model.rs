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
    assert!(stdout.contains("NEXUS HTTP sequence model"), "{stdout}");
    assert!(
        stdout.contains("1 total, 1 executable, 0 unavailable"),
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

    std::fs::remove_dir_all(&temp_dir).unwrap();
    assert!(
        output.status.success(),
        "diagnostics failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.contains("NEXUS analysis: not loaded"), "{stdout}");
}

#[test]
fn diagnostics_migrates_an_oversized_builtin_rule() {
    let temp_dir =
        std::env::temp_dir().join(format!("securitai-cli-diagnostics-{}", std::process::id()));
    std::fs::create_dir_all(&temp_dir).unwrap();
    let database = temp_dir.join("securitai.db");
    let mut rules = securitai_rules::default_rules().unwrap();
    let command_rule = rules
        .iter_mut()
        .find(|rule| rule.id == "sec.http.command-injection")
        .unwrap();
    for index in 0..(securitai_rules::model::MAX_CONDITIONS + 3) {
        command_rule
            .conditions
            .push(securitai_rules::Condition::new(
                "features.query",
                securitai_rules::ConditionOp::Contains,
                serde_json::Value::String(format!("legacy-command-marker-{index}")),
            ));
    }
    command_rule.integrity = None;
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

    std::fs::remove_dir_all(&temp_dir).unwrap();
    assert!(
        output.status.success(),
        "diagnostics failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.contains("NEXUS analysis: not loaded"), "{stdout}");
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
        stdout.contains("NEXUS           1 of 1 models executable"),
        "{stdout}"
    );
}

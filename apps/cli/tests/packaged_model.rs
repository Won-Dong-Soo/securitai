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

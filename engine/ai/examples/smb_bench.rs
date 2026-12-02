//! Micro-benchmark for the embedded structured SMB analyzer.
//!
//! This times the full analyzer path (feature extraction, logistic scoring,
//! evidence/detail construction), not just the dot product.  It is a local
//! CPU benchmark, not a disk or network SMB throughput measurement.
//!
//! Run in release mode:
//!   cargo run --release -p securitai-ai --example smb_bench

use securitai_ai::SmbStructuralAnalyzer;
use securitai_core::{EventSource, EventType, SecurityEvent};
use securitai_risk::{AnalysisInput, RiskAnalyzer};
use securitai_rules::RuleEvaluation;
use std::hint::black_box;
use std::time::Instant;

const WARMUP: usize = 20_000;
const ITERATIONS: usize = 200_000;

fn smb(command: &str) -> SecurityEvent {
    SecurityEvent::new(EventSource::Network, EventType::NetworkConnection)
        .with_feature("protocol", "smb")
        .with_feature("smb_version", 2)
        .with_feature("smb_command", command)
        .with_feature("smb_direction", "request")
        .with_feature("smb_share", "public")
}

fn cases() -> Vec<(&'static str, SecurityEvent, bool)> {
    vec![
        (
            "benign_read",
            smb("read")
                .with_feature("smb_path", "reports/q3.docx")
                .with_feature("smb_data_len", 120_000),
            false,
        ),
        (
            "benign_document_rename",
            smb("set_info")
                .with_feature("smb_path", "docs/a.docx")
                .with_feature("smb_rename_to", "docs/final.docx")
                .with_feature("smb_seq_write", true),
            false,
        ),
        (
            "admin_executable",
            smb("create")
                .with_feature("smb_share", "ADMIN$")
                .with_feature("smb_admin_share", true)
                .with_feature("smb_path", "PSEXESVC.exe")
                .with_feature("smb_executable", true)
                .with_feature("smb_desired_access", 0x0012_019F)
                .with_feature("smb_create_disposition", 5)
                .with_feature("smb_seq_admin", true),
            true,
        ),
        (
            "ransomware_rename",
            smb("set_info")
                .with_feature("smb_share", "finance")
                .with_feature("smb_path", "finance/q3.docx")
                .with_feature("smb_rename_to", "finance/q3.docx.locked")
                .with_feature("smb_seq_write", true),
            true,
        ),
    ]
}

fn percentile(sorted: &[u64], fraction: f64) -> f64 {
    let index = ((sorted.len() - 1) as f64 * fraction).round() as usize;
    sorted[index] as f64 / 1_000.0
}

fn main() {
    let analyzer = SmbStructuralAnalyzer::from_embedded().expect("embedded SMB model");
    let rules = RuleEvaluation::default();

    println!(
        "{:<24} {:>10} {:>8} {:>8} {:>8} {:>8} {:>9} {:>12}",
        "case", "label", "p50_us", "p95_us", "p99_us", "mean_us", "k_events/s", "throughput/s"
    );
    for (name, event, expected_attack) in cases() {
        let input = AnalysisInput {
            event: &event,
            rules: &rules,
        };
        for _ in 0..WARMUP {
            black_box(analyzer.analyze(&input).expect("analyze"));
        }

        let mut samples = Vec::with_capacity(ITERATIONS);
        let wall = Instant::now();
        let mut attack = false;
        for _ in 0..ITERATIONS {
            let started = Instant::now();
            let output = analyzer.analyze(&input).expect("analyze");
            samples.push(started.elapsed().as_nanos() as u64);
            attack = output.risk_score >= 80.0;
            black_box(output);
        }
        let elapsed = wall.elapsed();
        assert_eq!(
            attack, expected_attack,
            "benchmark case '{name}' produced an unexpected decision"
        );

        samples.sort_unstable();
        let mean = samples.iter().map(|sample| *sample as f64).sum::<f64>()
            / samples.len() as f64
            / 1_000.0;
        let throughput = ITERATIONS as f64 / elapsed.as_secs_f64();
        println!(
            "{:<24} {:>10} {:>8.2} {:>8.2} {:>8.2} {:>8.2} {:>9.1} {:>12.0}",
            name,
            if attack { "attack" } else { "normal" },
            percentile(&samples, 0.50),
            percentile(&samples, 0.95),
            percentile(&samples, 0.99),
            mean,
            throughput / 1_000.0,
            throughput,
        );
    }
}

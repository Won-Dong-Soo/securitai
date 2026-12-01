//! Golden parity between `tract` (the shipped runtime) and `onnxruntime` (the
//! reference used by the training project).
//!
//! The fixture holds deterministic inputs and `onnxruntime` probabilities for
//! models with saved goldens. A newer model without a golden gets an explicit
//! shape/inference smoke check until reference outputs are available.

use securitai_nexus::{Feeds, Runner};
use serde_json::Value;
use std::path::PathBuf;

fn fixture() -> Value {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join("nexus_golden.json");
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("cannot read {}: {error}", path.display()));
    serde_json::from_str(&text).expect("golden fixture is valid JSON")
}

fn floats(value: &Value) -> Vec<f32> {
    value
        .as_array()
        .expect("array")
        .iter()
        .map(|item| item.as_f64().expect("number") as f32)
        .collect()
}

fn matrix(value: &Value) -> Vec<Vec<f32>> {
    value
        .as_array()
        .expect("array")
        .iter()
        .map(floats)
        .collect()
}

fn ints(value: &Value) -> Vec<i64> {
    match value {
        Value::Array(items) => items.iter().filter_map(|item| item.as_i64()).collect(),
        _ => panic!("expected an integer array"),
    }
}

fn feeds_for(model_id: &str, inputs: &Value) -> Feeds {
    match model_id {
        "A_static_ember" => Feeds::Features {
            width: 97,
            values: matrix(&inputs["features"]).concat(),
        },
        "B_temporal_cse2018" => {
            // Stored as [batch=1][time][width]; the batch dimension is implicit.
            let rows = matrix(&inputs["sequence"][0]);
            Feeds::Sequence {
                time: rows.len(),
                width: rows.first().map(Vec::len).unwrap_or(0),
                values: rows.concat(),
            }
        }
        "C_flow_cicids2017" => Feeds::Features {
            width: 24,
            values: matrix(&inputs["features"]).concat(),
        },
        "C_flow_unsw_nb15" => Feeds::Features {
            width: 26,
            values: matrix(&inputs["features"]).concat(),
        },
        "D_semantic_hdfs" => Feeds::Tokens {
            values: ints(&inputs["tokens"][0]),
        },
        "F_http_sequence" => {
            let rows = matrix(&inputs["sequence"][0]);
            Feeds::Sequence {
                time: rows.len(),
                width: rows.first().map(Vec::len).unwrap_or(0),
                values: rows.concat(),
            }
        }
        "E_graph_hdfs" | "E_graph_optc" => {
            let rows = matrix(&inputs["x"]);
            Feeds::Graph {
                x_width: rows.first().map(Vec::len).unwrap_or(0),
                x: rows.concat(),
                src: ints(&inputs["src"]),
                dst: ints(&inputs["dst"]),
                weight: floats(&inputs["weight"]),
            }
        }
        other => panic!("no golden input for model {other}"),
    }
}

/// Runs every model present in the selected bundle. The repository ships only
/// the HTTP model; a full training bundle can still be selected by override.
#[test]
fn bundled_models_have_parity_smoke_or_unavailable_status() {
    let Some(dir) = securitai_nexus::default_bundle_dir() else {
        eprintln!("NEXUS bundle not found; set SECURITAI_NEXUS_BUNDLE to run this test");
        return;
    };
    let runner = Runner::load(&dir).expect("bundle loads");
    let golden = fixture();
    let mut checked = 0usize;

    for (model_id, entry) in golden.as_object().expect("object") {
        if !runner.model_ids().iter().any(|id| id == model_id) {
            continue;
        }
        if !runner.is_available(model_id) {
            let reason = runner.unavailable().get(model_id).expect("reason");
            assert!(!reason.is_empty(), "{model_id} must say why it is unavailable");
            eprintln!("{model_id:22} unavailable ({reason})");
            continue;
        }
        let inputs = &entry["inputs"];
        let expected = floats(&entry["outputs"]["probabilities"]);
        let feeds = feeds_for(model_id, inputs);
        let output = runner
            .infer(model_id, &feeds)
            .unwrap_or_else(|error| panic!("{model_id} failed through the runtime: {error}"));

        assert_eq!(
            output.probabilities.len(),
            expected.len(),
            "{model_id}: tract returned {} values, onnxruntime returned {}",
            output.probabilities.len(),
            expected.len()
        );
        for (index, (actual, wanted)) in output.probabilities.iter().zip(&expected).enumerate() {
            let delta = (actual - wanted).abs();
            assert!(
                delta < 1e-4,
                "{model_id}: value {index} is {actual}, onnxruntime says {wanted} (delta {delta})"
            );
        }
        checked += 1;
        eprintln!(
            "{model_id:22} parity ok ({} values, {} us)",
            expected.len(),
            output.elapsed_us
        );
    }

    let mut smoke_checked = 0usize;
    for model_id in runner.model_ids() {
        if golden.get(&model_id).is_some() || !runner.is_available(&model_id) {
            continue;
        }
        assert_eq!(
            model_id, "F_http_sequence",
            "new bundle model needs a reference fixture or an explicit smoke check"
        );
        let output = runner
            .infer(
                &model_id,
                &Feeds::Sequence {
                    time: securitai_nexus::http_sequence::WINDOW_LEN,
                    width: securitai_nexus::http_sequence::FEATURE_WIDTH,
                    values: vec![
                        0.0;
                        securitai_nexus::http_sequence::WINDOW_LEN
                            * securitai_nexus::http_sequence::FEATURE_WIDTH
                    ],
                },
            )
            .expect("F sequence graph accepts its declared shape");
        assert!(
            !output.probabilities.is_empty()
                && output.probabilities.iter().all(|value| value.is_finite()),
            "F must produce finite probabilities"
        );
        smoke_checked += 1;
        eprintln!("{model_id:22} executable smoke (no ONNX Runtime golden yet)");
    }

    assert_eq!(
        checked + smoke_checked + runner.unavailable().len(),
        runner.model_ids().len(),
        "every bundled model must be parity-checked, smoke-checked, or reported unavailable"
    );
    let unavailable: Vec<String> = runner.unavailable().keys().cloned().collect();
    let expected_unavailable = if runner.model_ids().iter().any(|id| id == "D_semantic_hdfs") {
        vec!["D_semantic_hdfs".to_string()]
    } else {
        vec![]
    };
    assert_eq!(
        unavailable,
        expected_unavailable,
        "unexpected availability change: {unavailable:?}"
    );
}

/// A model whose SHA-256 does not match must be refused, not executed.
#[test]
fn a_tampered_model_is_refused() {
    let Some(dir) = securitai_nexus::default_bundle_dir() else {
        return;
    };
    let mut manifest: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(dir.join("nexus_bundle.json")).unwrap())
            .unwrap();
    let temp = std::env::temp_dir().join(format!("nexus-tamper-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&temp);
    std::fs::create_dir_all(temp.join("models")).unwrap();
    for model in manifest["models"].as_object().unwrap().values() {
        let name = model["onnx"].as_str().unwrap();
        std::fs::copy(dir.join("models").join(name), temp.join("models").join(name)).unwrap();
    }
    // Corrupt one model's declared hash.
    let first_model = manifest["models"]
        .as_object()
        .and_then(|models| models.keys().next())
        .expect("bundle declares at least one model")
        .clone();
    manifest["models"][first_model.as_str()]["sha256"] =
        serde_json::json!("0000000000000000000000000000000000000000000000000000000000000000");
    std::fs::write(
        temp.join("nexus_bundle.json"),
        serde_json::to_string_pretty(&manifest).unwrap(),
    )
    .unwrap();

    // A bundle whose weights do not match the manifest must not load at all:
    // running modified weights would make every verdict unverifiable.
    let error = Runner::load(&temp).expect_err("a tampered model must stop the loader");
    assert!(
        error.to_string().contains("sha256 mismatch"),
        "got {error}"
    );
    let _ = std::fs::remove_dir_all(&temp);
}

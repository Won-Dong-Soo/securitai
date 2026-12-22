//! Offline software bill of materials from the embedded Cargo.lock.
//!
//! The command answers "which libraries are inside this binary?" without a
//! network service. It does not claim to know which library has a vulnerability
//! today: advisory matching is a separate offline input.

use serde::Serialize;
use serde_json::{json, Value};

/// Cargo.lock captured when the binary was built.
pub const EMBEDDED_CARGO_LOCK: &str = include_str!("../../../Cargo.lock");

/// One package from Cargo.lock.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SbomComponent {
    pub name: String,
    pub version: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub checksum: Option<String>,
}

/// Parses the subset of Cargo.lock this project writes: `[[package]]` blocks
/// with `name`, `version` and an optional `checksum`.
pub fn parse_cargo_lock(text: &str) -> Vec<SbomComponent> {
    let mut components = Vec::new();
    let mut name: Option<String> = None;
    let mut version: Option<String> = None;
    let mut checksum: Option<String> = None;
    let mut in_package = false;

    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed == "[[package]]" {
            if in_package {
                push_package(&mut components, &mut name, &mut version, &mut checksum);
            }
            in_package = true;
            continue;
        }
        if trimmed.starts_with('[') && trimmed != "[[package]]" {
            if in_package {
                push_package(&mut components, &mut name, &mut version, &mut checksum);
                in_package = false;
            }
            continue;
        }
        if !in_package {
            continue;
        }
        if let Some(value) = quoted_value(trimmed, "name") {
            name = Some(value);
        } else if let Some(value) = quoted_value(trimmed, "version") {
            version = Some(value);
        } else if let Some(value) = quoted_value(trimmed, "checksum") {
            checksum = Some(value);
        }
    }
    if in_package {
        push_package(&mut components, &mut name, &mut version, &mut checksum);
    }
    components
}

fn push_package(
    components: &mut Vec<SbomComponent>,
    name: &mut Option<String>,
    version: &mut Option<String>,
    checksum: &mut Option<String>,
) {
    if let (Some(name), Some(version)) = (name.take(), version.take()) {
        components.push(SbomComponent {
            name,
            version,
            checksum: checksum.take(),
        });
    }
    *name = None;
    *version = None;
    *checksum = None;
}

fn quoted_value(line: &str, key: &str) -> Option<String> {
    let rest = line.strip_prefix(key)?.trim_start();
    let rest = rest.strip_prefix('=')?.trim_start();
    let rest = rest.strip_prefix('"')?;
    let end = rest.find('"')?;
    Some(rest[..end].to_string())
}

/// Builds a CycloneDX 1.5 JSON document from a Cargo.lock text.
pub fn cyclonedx(lock_text: &str, engine_version: &str) -> Value {
    let components: Vec<Value> = parse_cargo_lock(lock_text)
        .into_iter()
        .map(|component| {
            let mut item = json!({
                "type": "library",
                "name": component.name,
                "version": component.version,
                "purl": format!("pkg:cargo/{}@{}", component.name, component.version),
            });
            if let Some(checksum) = component.checksum {
                item["hashes"] = json!([{ "alg": "SHA-256", "content": checksum }]);
            }
            item
        })
        .collect();
    json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "tools": [{ "vendor": "Securitai", "name": "securitai", "version": engine_version }],
            "component": { "type": "application", "name": "securitai", "version": engine_version }
        },
        "components": components
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"
version = 3

[[package]]
name = "alpha"
version = "0.1.0"
dependencies = [
 "beta",
]

[[package]]
name = "beta"
version = "1.2.3"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
"#;

    #[test]
    fn parses_packages_and_checksums() {
        let components = parse_cargo_lock(SAMPLE);
        assert_eq!(components.len(), 2);
        assert_eq!(components[0].name, "alpha");
        assert_eq!(components[0].version, "0.1.0");
        assert!(components[0].checksum.is_none());
        assert_eq!(components[1].name, "beta");
        assert_eq!(components[1].version, "1.2.3");
        assert_eq!(components[1].checksum.as_deref().map(str::len), Some(64));
    }

    #[test]
    fn builds_cyclonedx_document() {
        let document = cyclonedx(SAMPLE, "0.1.0");
        assert_eq!(document["bomFormat"], "CycloneDX");
        assert_eq!(document["specVersion"], "1.5");
        assert_eq!(document["components"].as_array().unwrap().len(), 2);
        assert_eq!(document["components"][1]["purl"], "pkg:cargo/beta@1.2.3");
        assert_eq!(document["components"][1]["hashes"][0]["alg"], "SHA-256");
    }

    #[test]
    fn embedded_lockfile_has_components() {
        let components = parse_cargo_lock(EMBEDDED_CARGO_LOCK);
        assert!(
            components.len() > 50,
            "expected the workspace dependency set"
        );
        assert!(components.iter().any(|component| component.name == "serde"));
    }
}

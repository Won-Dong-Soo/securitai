//! Guarded system-level operations that need administrator rights.
//!
//! Two different things live here:
//!
//! * a reporting function that lists which privileged controls exist in this
//!   build and which are blocked by a missing OS component;
//! * one concrete privileged action, the system resolver block: it writes a
//!   marked section to the hosts file so listed domains resolve to `0.0.0.0`.
//!   It refuses to run without administrator rights and is reversible with
//!   [`remove_hosts_block`].
//!
//! Controls that need a signed system extension (pre-execution blocking,
//! system-wide network filtering) are reported as unavailable instead of being
//! faked.

use serde::Serialize;
use std::path::Path;

pub const HOSTS_BLOCK_BEGIN: &str = "# BEGIN securitai-block";
pub const HOSTS_BLOCK_END: &str = "# END securitai-block";

/// True when the process has administrator rights on this platform.
///
/// Windows administrator detection is not implemented; the function is
/// conservative there and returns `false`.
#[cfg(unix)]
pub fn is_elevated() -> bool {
    extern "C" {
        fn geteuid() -> u32;
    }
    // SAFETY: geteuid takes no arguments, has no preconditions and does not
    // touch memory. It returns the effective user id of this process.
    unsafe { geteuid() == 0 }
}

#[cfg(not(unix))]
pub fn is_elevated() -> bool {
    false
}

/// One system-level control and whether this build can act on it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PrivilegedControl {
    pub id: &'static str,
    pub available: bool,
    pub requires_elevation: bool,
    pub requirement: String,
}

/// Privilege state and system-level control availability.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PrivilegeStatus {
    pub elevated: bool,
    pub platform: String,
    pub note: String,
    pub controls: Vec<PrivilegedControl>,
}

/// Reports elevation and every privileged control known to this build.
pub fn privilege_status() -> PrivilegeStatus {
    let elevated = is_elevated();
    PrivilegeStatus {
        elevated,
        platform: std::env::consts::OS.to_string(),
        note: if elevated {
            "administrator rights are present for the controls that support them".to_string()
        } else {
            "not elevated: privileged controls refuse to run; run them as an administrator"
                .to_string()
        },
        controls: vec![
            PrivilegedControl {
                id: "resolver-hosts-block",
                available: cfg!(unix),
                requires_elevation: true,
                requirement:
                    "administrator (root) and a writable hosts file; adds a reversible marked block"
                        .to_string(),
            },
            PrivilegedControl {
                id: "pre-execution-block",
                available: false,
                requires_elevation: true,
                requirement:
                    "Endpoint Security entitlement and a notarised system extension; not present in this build"
                        .to_string(),
            },
            PrivilegedControl {
                id: "system-network-filter",
                available: false,
                requires_elevation: true,
                requirement:
                    "Network Extension content filter; not present in this build".to_string(),
            },
            PrivilegedControl {
                id: "memory-hardening",
                available: false,
                requires_elevation: true,
                requirement:
                    "OS and toolchain mitigations (W^X, CFI, PAC, ASLR); this app cannot set them"
                        .to_string(),
            },
        ],
    }
}

/// Validates one domain name before it goes into a hosts file.
pub fn validate_host_domain(domain: &str) -> Result<(), String> {
    if domain.is_empty() || domain.len() > 253 {
        return Err("domain must be 1..=253 characters".to_string());
    }
    if !domain.contains('.') {
        return Err(format!("domain '{domain}' must contain at least one dot"));
    }
    for label in domain.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(format!("domain '{domain}' has an empty or oversized label"));
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(format!(
                "domain '{domain}' has a label starting or ending with '-'"
            ));
        }
        if !label
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || character == '-')
        {
            return Err(format!(
                "domain '{domain}' contains a character outside ASCII letters, digits and '-'"
            ));
        }
    }
    Ok(())
}

/// Removes every marked block from hosts text and returns the remaining lines.
pub fn strip_hosts_block(existing: &str) -> Result<String, String> {
    let mut kept = Vec::new();
    let mut in_block = false;
    for line in existing.lines() {
        let trimmed = line.trim();
        if trimmed == HOSTS_BLOCK_BEGIN {
            if in_block {
                return Err("hosts file has a nested securitai block marker".to_string());
            }
            in_block = true;
            continue;
        }
        if trimmed == HOSTS_BLOCK_END {
            if !in_block {
                return Err("hosts file has an end marker without a begin marker".to_string());
            }
            in_block = false;
            continue;
        }
        if !in_block {
            kept.push(line);
        }
    }
    if in_block {
        return Err("hosts file has an unterminated securitai block".to_string());
    }
    Ok(kept.join("\n"))
}

/// Returns hosts text with the marked block replaced by `domains`.
///
/// Duplicate domains are written once. Unrelated lines are preserved.
pub fn render_hosts_with_blocks(existing: &str, domains: &[String]) -> Result<String, String> {
    let mut normalised = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for domain in domains {
        let domain = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        validate_host_domain(&domain)?;
        if seen.insert(domain.clone()) {
            normalised.push(domain);
        }
    }
    let cleaned = strip_hosts_block(existing)?;
    let cleaned = cleaned.trim_end_matches(['\n', '\r']);
    let mut out = String::new();
    if !cleaned.trim().is_empty() {
        out.push_str(cleaned);
        out.push('\n');
    }
    if !normalised.is_empty() {
        if !out.is_empty() {
            out.push('\n');
        }
        out.push_str(HOSTS_BLOCK_BEGIN);
        out.push('\n');
        for domain in &normalised {
            out.push_str("0.0.0.0 ");
            out.push_str(domain);
            out.push('\n');
        }
        out.push_str(HOSTS_BLOCK_END);
        out.push('\n');
    }
    Ok(out)
}

/// Writes the resolver block to `hosts_path`. Requires administrator rights.
pub fn apply_hosts_block(hosts_path: &Path, domains: &[String]) -> Result<String, String> {
    if !cfg!(unix) {
        return Err("hosts blocking is implemented for Unix hosts files only".to_string());
    }
    if !is_elevated() {
        return Err(
            "administrator rights are required to edit the hosts file; run this command as root"
                .to_string(),
        );
    }
    let existing = read_hosts(hosts_path)?;
    let rendered = render_hosts_with_blocks(&existing, domains)?;
    write_hosts_atomic(hosts_path, &rendered)?;
    Ok(rendered)
}

/// Removes the securitai block from `hosts_path`. Requires administrator rights.
pub fn remove_hosts_block(hosts_path: &Path) -> Result<String, String> {
    if !cfg!(unix) {
        return Err("hosts blocking is implemented for Unix hosts files only".to_string());
    }
    if !is_elevated() {
        return Err(
            "administrator rights are required to edit the hosts file; run this command as root"
                .to_string(),
        );
    }
    let existing = read_hosts(hosts_path)?;
    let rendered = render_hosts_with_blocks(&existing, &[])?;
    write_hosts_atomic(hosts_path, &rendered)?;
    Ok(rendered)
}

fn read_hosts(hosts_path: &Path) -> Result<String, String> {
    match std::fs::read_to_string(hosts_path) {
        Ok(text) => Ok(text),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(String::new()),
        Err(error) => Err(format!("cannot read {}: {error}", hosts_path.display())),
    }
}

fn write_hosts_atomic(hosts_path: &Path, contents: &str) -> Result<(), String> {
    let parent = hosts_path
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let file_name = hosts_path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("hosts");
    let temporary = parent.join(format!(".{file_name}.securitai-{}", std::process::id()));
    std::fs::write(&temporary, contents)
        .map_err(|error| format!("cannot write {}: {error}", temporary.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&temporary, std::fs::Permissions::from_mode(0o644)).map_err(
            |error| {
                let _ = std::fs::remove_file(&temporary);
                format!("cannot set permissions on {}: {error}", temporary.display())
            },
        )?;
    }
    if let Err(error) = std::fs::rename(&temporary, hosts_path) {
        let _ = std::fs::remove_file(&temporary);
        return Err(format!("cannot replace {}: {error}", hosts_path.display()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_domains() {
        assert!(validate_host_domain("malware.example").is_ok());
        assert!(validate_host_domain("a-b.example.test").is_ok());
        assert!(validate_host_domain("").is_err());
        assert!(validate_host_domain("localhost").is_err());
        assert!(validate_host_domain("bad domain.example").is_err());
        assert!(validate_host_domain("-bad.example").is_err());
        assert!(validate_host_domain("bad..example").is_err());
        assert!(validate_host_domain("evil.example\n0.0.0.0 other").is_err());
    }

    #[test]
    fn render_adds_replaces_and_removes_the_block() {
        let existing = "127.0.0.1 localhost\n# keep me\n";
        let first =
            render_hosts_with_blocks(existing, &["Evil.Example.".into(), "evil.example".into()])
                .unwrap();
        assert!(first.starts_with("127.0.0.1 localhost\n# keep me\n\n"));
        assert!(first
            .contains("# BEGIN securitai-block\n0.0.0.0 evil.example\n# END securitai-block\n"));
        assert_eq!(first.matches("0.0.0.0 evil.example").count(), 1);

        let second = render_hosts_with_blocks(&first, &["other.example".into()]).unwrap();
        assert!(!second.contains("evil.example"));
        assert!(second.contains("0.0.0.0 other.example"));
        assert_eq!(second.matches(HOSTS_BLOCK_BEGIN).count(), 1);
        assert!(second.contains("# keep me"));

        let removed = render_hosts_with_blocks(&second, &[]).unwrap();
        assert_eq!(removed, "127.0.0.1 localhost\n# keep me\n");
    }

    #[test]
    fn rejects_broken_markers() {
        assert!(strip_hosts_block("# BEGIN securitai-block\n0.0.0.0 x.example\n").is_err());
        assert!(strip_hosts_block("# END securitai-block\n").is_err());
    }
}

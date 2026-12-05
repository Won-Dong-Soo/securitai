//! Process lineage signatures.
//!
//! macOS `ps` reports only a parent PID, and PIDs are reused; Windows may not
//! report a parent at all. A parent PID alone therefore cannot prove that two
//! processes belong to the same execution chain.
//!
//! A signature combines what does survive PID reuse:
//!
//! * the image name,
//! * the parent's start time, when the agent observed that parent, and
//! * a normalised argument vector, when one is available.
//!
//! Normalisation replaces volatile values (long digit and hex runs) with
//! placeholders, so two runs of the same program share a signature even when
//! their arguments carry timestamps or UUIDs.
//!
//! The signature is evidence, not proof: a signature that differs can still
//! describe the same program started with different arguments. Consumers must
//! keep it as a correlation hint.

use securitai_core::hash;

/// Length of the hex fingerprint (128 bits).
const FINGERPRINT_HEX: usize = 32;

/// Normalises one argument by replacing volatile runs.
pub fn normalize_argument(argument: &str) -> String {
    let mut out = String::with_capacity(argument.len());
    let mut rest = argument;
    while let Some(first) = rest.chars().next() {
        if !first.is_ascii_hexdigit() {
            out.push(first);
            rest = &rest[first.len_utf8()..];
            continue;
        }
        let length = rest.chars().take_while(char::is_ascii_hexdigit).count();
        let run: String = rest.chars().take(length).collect();
        let has_letter = run.chars().any(|character| character.is_ascii_alphabetic());
        if length >= 8 && has_letter {
            out.push_str("<hex>");
        } else if length >= 4 && !has_letter {
            out.push_str("<n>");
        } else {
            out.push_str(&run);
        }
        rest = &rest[run.len()..];
    }
    out
}

/// Image name without its directory, so `/usr/bin/curl` and `curl` agree.
pub fn image_name(executable: &str) -> String {
    executable
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(executable)
        .to_string()
}

/// Lineage signature of one process observation.
pub fn signature(executable: &str, parent_started_at: Option<i64>, argv: &[String]) -> String {
    let parent = parent_started_at
        .map(|started_at| started_at.to_string())
        .unwrap_or_else(|| "-".to_string());
    let arguments = argv
        .iter()
        .map(|argument| normalize_argument(argument))
        .collect::<Vec<_>>()
        .join(" ");
    let material = format!(
        "{}\u{1f}{}\u{1f}{}",
        image_name(executable),
        parent,
        arguments
    );
    let digest = hash::sha256_hex(material.as_bytes());
    digest[..FINGERPRINT_HEX].to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_directory_of_the_image_does_not_matter() {
        let left = signature("/usr/bin/curl", Some(1), &[]);
        let right = signature("curl", Some(1), &[]);
        assert_eq!(left, right);
    }

    #[test]
    fn a_different_parent_start_time_changes_the_signature() {
        let left = signature("curl", Some(1), &[]);
        let right = signature("curl", Some(2), &[]);
        assert_ne!(left, right);
        assert_eq!(left.len(), FINGERPRINT_HEX);
    }

    #[test]
    fn volatile_arguments_are_normalised() {
        let left = signature(
            "backup",
            Some(10),
            &["--stamp=1712345678".into(), "--uuid=ab12cd34ef56".into()],
        );
        let right = signature(
            "backup",
            Some(10),
            &["--stamp=1799999999".into(), "--uuid=ffee00112233".into()],
        );
        assert_eq!(left, right);
    }

    #[test]
    fn meaningful_arguments_still_differ() {
        let left = signature("backup", Some(10), &["--dest=/a".into()]);
        let right = signature("backup", Some(10), &["--dest=/b".into()]);
        assert_ne!(left, right);
    }

    #[test]
    fn a_missing_parent_start_time_is_a_stable_placeholder() {
        assert_eq!(signature("sh", None, &[]), signature("sh", None, &[]));
        assert_ne!(signature("sh", None, &[]), signature("sh", Some(5), &[]));
    }

    #[test]
    fn short_numbers_are_preserved() {
        assert_eq!(normalize_argument("--retries=3"), "--retries=3");
        assert_eq!(normalize_argument("--pid=12345"), "--pid=<n>");
    }

    #[test]
    fn long_hex_runs_need_a_letter_to_be_volatile() {
        assert_eq!(normalize_argument("12345678"), "<n>");
        assert_eq!(normalize_argument("deadbeef12"), "<hex>");
        assert_eq!(normalize_argument("1234"), "<n>");
        assert_eq!(normalize_argument("123"), "123");
        assert_eq!(normalize_argument("café123"), "café123");
    }
}

//! Feature construction for the HTTP-native NEXUS sequence model.

use regex::{Regex, RegexBuilder};
use std::sync::OnceLock;
use std::time::Duration;

pub const WINDOW_LEN: usize = 16;
pub const FEATURE_WIDTH: usize = 16;

const METHODS: [&str; 10] = [
    "GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS", "TRACE", "TRACK", "CONNECT",
];

struct Patterns {
    dotdot: Regex,
    split: Regex,
    sql: Regex,
    shell: Regex,
    ua: [Regex; 6],
}

fn compile(pattern: &str) -> Regex {
    RegexBuilder::new(pattern)
        .case_insensitive(true)
        .build()
        .expect("static HTTP sequence regex is valid")
}

fn patterns() -> &'static Patterns {
    static PATTERNS: OnceLock<Patterns> = OnceLock::new();
    PATTERNS.get_or_init(|| Patterns {
        dotdot: compile(r"\.\."),
        split: compile(r"%0d|%0a"),
        sql: compile(
            r"union\s+select|select\s+.+\s+from|or\s+1\s*=\s*1|sleep\s*\(|benchmark\s*\(|information_schema|concat\s*\(|'\s*--",
        ),
        shell: compile(
            r"\|\s*$|\bwget\b|\bcurl\s|\bchmod\b|\b/bin/sh\b|\bcmd\.exe\b|powershell|\$\(",
        ),
        ua: [
            r"sqlmap|nikto|nmap|masscan|gobuster|dirbuster|wfuzz|hydra|python-requests|python-urllib|aiohttp|curl/|wget/|go-http-client|libwww|perl|java/|scrapy|zgrab|nuclei|nessus|acunetix",
            r"Edg/|Edge/",
            r"Chrome/|CriOS",
            r"Firefox/",
            r"Safari/",
            r"bot|spider|crawl|headless|phantom|selenium",
        ]
        .map(compile),
    })
}

/// UA family codes follow the training order: tooling, edge, chrome, firefox,
/// safari, bot, other, empty.
pub fn ua_family_code(user_agent: &str) -> usize {
    if user_agent.is_empty() {
        return 7;
    }
    patterns()
        .ua
        .iter()
        .position(|pattern| pattern.is_match(user_agent))
        .unwrap_or(6)
}

#[allow(clippy::too_many_arguments)]
pub fn feature_row(
    path: &str,
    method: &str,
    ua_family: usize,
    body_chars: usize,
    status: u16,
    response_bytes: usize,
    dt: Duration,
    session_elapsed: Duration,
    position: usize,
) -> [f32; FEATURE_WIDTH] {
    let patterns = patterns();
    let method = method.to_ascii_uppercase();
    let method_code = METHODS
        .iter()
        .position(|candidate| *candidate == method)
        .unwrap_or(METHODS.len());

    [
        ((path.chars().count().min(2048) as f32) + 1.0).ln(),
        path.matches('&').count().min(32) as f32,
        (path.contains('?') as u8) as f32,
        path.matches('%').count().min(32) as f32,
        (patterns.dotdot.is_match(path) as u8) as f32,
        (patterns.split.is_match(path) as u8) as f32,
        (patterns.sql.is_match(path) as u8) as f32,
        (patterns.shell.is_match(path) as u8) as f32,
        (status / 100).min(5) as f32,
        ((response_bytes as f32) + 1.0).ln(),
        ((body_chars.min(4096) as f32) + 1.0).ln(),
        method_code as f32,
        ua_family.min(7) as f32,
        dt.as_secs_f32().clamp(0.0, 3600.0).ln_1p(),
        session_elapsed.as_secs_f32().clamp(0.0, 3600.0).ln_1p(),
        (position.min(100) as f32).ln_1p(),
    ]
}

pub fn normalize_sequence(
    rows: &[[f32; FEATURE_WIDTH]],
    mean: &[f32],
    std: &[f32],
) -> Result<Vec<f32>, String> {
    if rows.len() != WINDOW_LEN {
        return Err(format!(
            "sequence has {} rows, expected {WINDOW_LEN}",
            rows.len()
        ));
    }
    if mean.len() != FEATURE_WIDTH || std.len() != FEATURE_WIDTH {
        return Err(format!(
            "normalization has mean/std widths {}/{}, expected {FEATURE_WIDTH}",
            mean.len(),
            std.len()
        ));
    }
    let mut values = Vec::with_capacity(WINDOW_LEN * FEATURE_WIDTH);
    for row in rows {
        for index in 0..FEATURE_WIDTH {
            let value = row[index];
            if !value.is_finite() || !mean[index].is_finite() || !std[index].is_finite() {
                return Err("sequence or normalization contains a non-finite value".into());
            }
            values.push((value - mean[index]) / std[index].abs().max(1e-6));
        }
    }
    Ok(values)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn feature_row_matches_http_sequence_contract() {
        let row = feature_row(
            "/login?x=1",
            "post",
            ua_family_code("Mozilla/5.0 Chrome/123.0"),
            33,
            0,
            0,
            Duration::from_secs(2),
            Duration::from_secs(10),
            3,
        );
        assert_eq!(row[0], 10.0_f32.ln_1p());
        assert_eq!(row[1], 0.0);
        assert_eq!(row[2], 1.0);
        assert_eq!(row[3], 0.0);
        assert_eq!(row[4..8], [0.0; 4]);
        assert_eq!(row[8], 0.0);
        assert_eq!(row[9], 0.0);
        assert_eq!(row[10], 34.0_f32.ln());
        assert_eq!(row[11], 1.0);
        assert_eq!(row[12], 2.0);
        assert_eq!(row[13], 3.0_f32.ln());
        assert_eq!(row[14], 11.0_f32.ln());
        assert_eq!(row[15], 4.0_f32.ln());
    }

    #[test]
    fn user_agent_family_uses_training_precedence() {
        assert_eq!(ua_family_code("curl/8.0 Chrome/123"), 0);
        assert_eq!(ua_family_code("Mozilla/5.0 Edg/123 Chrome/123"), 1);
        assert_eq!(ua_family_code(""), 7);
        assert_eq!(ua_family_code("Mozilla/5.0"), 6);
    }

    #[test]
    fn sequence_normalization_checks_shape_and_scales_each_feature() {
        let rows = [[2.0; FEATURE_WIDTH]; WINDOW_LEN];
        let normalized =
            normalize_sequence(&rows, &[1.0; FEATURE_WIDTH], &[2.0; FEATURE_WIDTH]).unwrap();
        assert_eq!(normalized.len(), WINDOW_LEN * FEATURE_WIDTH);
        assert!(normalized.iter().all(|value| *value == 0.5));
        assert!(
            normalize_sequence(&rows[..15], &[0.0; FEATURE_WIDTH], &[1.0; FEATURE_WIDTH]).is_err()
        );
    }
}

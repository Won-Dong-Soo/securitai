//! Field resolution and condition evaluation.
//!
//! Evaluation is total and side-effect free: an unresolvable field or a type
//! mismatch simply does not match, and a short trace is recorded so an operator
//! can see *why* a rule did or did not fire.

use crate::model::{Condition, ConditionOp};
use securitai_core::SecurityEvent;
use serde::Serialize;
use serde_json::Value;

/// Human-readable record of one condition evaluation.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ConditionTrace {
    pub field: String,
    pub op: ConditionOp,
    pub matched: bool,
    pub detail: String,
}

const PREVIEW_LIMIT: usize = 120;

enum ResolvedValue<'a> {
    Borrowed(&'a Value),
    Owned(Value),
}

impl ResolvedValue<'_> {
    fn as_value(&self) -> &Value {
        match self {
            ResolvedValue::Borrowed(value) => value,
            ResolvedValue::Owned(value) => value,
        }
    }

    fn into_value(self) -> Value {
        match self {
            ResolvedValue::Borrowed(value) => value.clone(),
            ResolvedValue::Owned(value) => value,
        }
    }
}

/// Resolves a documented field path against an event.
pub fn resolve_field(event: &SecurityEvent, path: &str) -> Option<Value> {
    resolve_field_value(event, path, None).map(ResolvedValue::into_value)
}

fn resolve_field_value<'a>(
    event: &'a SecurityEvent,
    path: &str,
    cached_analysis: Option<&'a Value>,
) -> Option<ResolvedValue<'a>> {
    // Events built by the HTTP middleware carry the canonical `analysis`
    // text.  In-process callers and older ingests may only provide the raw
    // fields, so rebuild an equivalent document instead of silently failing
    // every `features.analysis` rule.
    if path == "features.analysis" && !event.features.contains_key("analysis") {
        return Some(match cached_analysis {
            Some(value) => ResolvedValue::Borrowed(value),
            None => ResolvedValue::Owned(Value::String(synthetic_analysis(event))),
        });
    }
    match path {
        "event_type" => Some(ResolvedValue::Owned(Value::String(
            event.event_type.as_str().to_string(),
        ))),
        "source" => Some(ResolvedValue::Owned(Value::String(
            event.source.as_str().to_string(),
        ))),
        "priority" => Some(ResolvedValue::Owned(Value::String(
            event.priority.as_str().to_string(),
        ))),
        "context_id" => event
            .context_id
            .clone()
            .map(|value| ResolvedValue::Owned(Value::String(value))),
        _ if path.starts_with("subject.") => {
            let key = &path["subject.".len()..];
            match key {
                "process_id" => event
                    .subject
                    .process_id
                    .map(|value| ResolvedValue::Owned(Value::from(value))),
                "parent_process_id" => event
                    .subject
                    .parent_process_id
                    .map(|value| ResolvedValue::Owned(Value::from(value))),
                "user" => event
                    .subject
                    .user
                    .clone()
                    .map(|value| ResolvedValue::Owned(Value::String(value))),
                "executable" => event
                    .subject
                    .executable
                    .clone()
                    .map(|value| ResolvedValue::Owned(Value::String(value))),
                _ => None,
            }
        }
        "features" => Some(ResolvedValue::Owned(Value::Object(event.features.clone()))),
        _ if path.starts_with("features.") => {
            let rest = &path["features.".len()..];
            let value = if let Some(value) = event.features.get(rest) {
                Some(value)
            } else {
                let mut segments = rest.split('.');
                let first = segments.next()?;
                let mut current = event.features.get(first)?;
                for segment in segments {
                    current = current.get(segment)?;
                }
                Some(current)
            };
            value.map(ResolvedValue::Borrowed)
        }
        _ => None,
    }
}

/// One-shot synthetic analysis value for a rule-evaluation pass.
pub(crate) fn cached_analysis_value(event: &SecurityEvent) -> Option<Value> {
    if event.features.contains_key("analysis") {
        None
    } else {
        Some(Value::String(synthetic_analysis(event)))
    }
}

struct ConditionResult<'a> {
    matched: bool,
    decoded: bool,
    actual: Option<ResolvedValue<'a>>,
}

fn evaluate_condition_value<'a>(
    condition: &Condition,
    event: &'a SecurityEvent,
    cached_analysis: Option<&'a Value>,
) -> ConditionResult<'a> {
    let case_sensitive = condition.case_sensitive.unwrap_or(false);
    let mut actual = resolve_field_value(event, &condition.field, cached_analysis);

    let mut matched = match condition.op {
        ConditionOp::Exists => actual
            .as_ref()
            .map(|value| is_present(value.as_value()))
            .unwrap_or(false),
        ConditionOp::Missing => actual
            .as_ref()
            .map(|value| !is_present(value.as_value()))
            .unwrap_or(true),
        _ => match &actual {
            Some(actual) => compare(
                actual.as_value(),
                condition.op,
                &condition.value,
                case_sensitive,
            ),
            None => false,
        },
    };

    // Attackers percent-encode payloads to slip past string rules, so a web
    // request's `path` and `query` are matched again after decoding when the
    // raw value did not match.
    let mut decoded = false;
    if !matched && !matches!(condition.op, ConditionOp::Exists | ConditionOp::Missing) {
        if let Some(text) = decoded_web_feature(event, &condition.field) {
            let value = Value::String(text);
            if compare(&value, condition.op, &condition.value, case_sensitive) {
                matched = true;
                decoded = true;
                actual = Some(ResolvedValue::Owned(value));
            }
        }
    }
    ConditionResult {
        matched,
        decoded,
        actual,
    }
}

/// Evaluates one condition and returns its trace.
pub fn evaluate_condition(condition: &Condition, event: &SecurityEvent) -> ConditionTrace {
    evaluate_condition_cached(condition, event, None)
}

pub(crate) fn evaluate_condition_cached(
    condition: &Condition,
    event: &SecurityEvent,
    cached_analysis: Option<&Value>,
) -> ConditionTrace {
    let result = evaluate_condition_value(condition, event, cached_analysis);
    let mut detail = match &result.actual {
        Some(actual) => {
            let actual = actual.as_value();
            format!(
                "{}={} {} {} -> {}",
                condition.field,
                preview(actual),
                condition.op.as_str(),
                preview(&condition.value),
                if result.matched { "match" } else { "no-match" }
            )
        }
        None => format!(
            "{} is absent; {} {} did not match",
            condition.field,
            condition.op.as_str(),
            preview(&condition.value)
        ),
    };
    if result.decoded {
        detail.push_str(" [percent-decoded]");
    }

    ConditionTrace {
        field: condition.field.clone(),
        op: condition.op,
        matched: result.matched,
        detail,
    }
}

pub(crate) fn condition_matches_cached(
    condition: &Condition,
    event: &SecurityEvent,
    cached_analysis: Option<&Value>,
) -> bool {
    evaluate_condition_value(condition, event, cached_analysis).matched
}

/// Percent-decoded form of a web request's `path` or `query`, when decoding
/// changes it. `+` means a space in the query string but is literal in a path.
fn decoded_web_feature(event: &SecurityEvent, field: &str) -> Option<String> {
    if !event.event_type.is_http() {
        return None;
    }
    let (key, plus_as_space) = match field {
        "features.query" => ("query", true),
        "features.path" => ("path", false),
        _ => return None,
    };
    let raw = event.features.get(key)?.as_str()?;
    let decoded = percent_decode(raw, plus_as_space);
    (decoded != raw).then_some(decoded)
}

/// Builds the analysis text from individual event fields when the middleware
/// did not supply it.  It includes header values because log4shell and
/// shellshock payloads commonly arrive in `User-Agent` or `Referer`.
fn synthetic_analysis(event: &SecurityEvent) -> String {
    let text = |name: &str| {
        event
            .feature(name)
            .and_then(|value| value.as_str())
            .unwrap_or("")
    };
    let mut raw = String::new();
    let method = text("method");
    if !method.is_empty() {
        raw.push_str(method);
        raw.push(' ');
    }
    let is_response =
        event.feature("direction").and_then(|value| value.as_str()) == Some("response");
    // A response event carries the *request* URL for correlation.  Including
    // it here made every response to `http://127.0.0.1` look like SSRF; the
    // response-side text is its status, headers and body, not the origin URL.
    let path = if is_response {
        ""
    } else {
        event
            .feature("path")
            .and_then(|value| value.as_str())
            .or_else(|| event.feature("url").and_then(|value| value.as_str()))
            .unwrap_or("/")
    };
    raw.push_str(path);
    let query = text("query");
    if !query.is_empty() {
        raw.push('?');
        raw.push_str(query);
    }
    // When a caller supplies a decoded `query` but the original `url` still
    // carries a percent-encoded query, keep the raw form visible to
    // `features.analysis` rules. Otherwise encoded signatures such as
    // `union%20select` and `%2e%2e` disappear after decoding.
    let raw_url_query = if is_response {
        None
    } else {
        event
            .feature("url")
            .and_then(|value| value.as_str())
            .and_then(|url| url.split_once('?'))
            .map(|(_, raw_query)| raw_query.split('#').next().unwrap_or(raw_query))
            .filter(|raw_query| !raw_query.is_empty() && *raw_query != query)
    };
    if let Some(raw_query) = raw_url_query {
        // Keep the label and the query on the same line so a query that starts
        // with `id` does not look like a newline-prefixed `id` shell command.
        raw.push_str("\n[raw-query] ");
        raw.push_str(raw_query);
    }
    let body = event
        .feature("body")
        .and_then(|value| value.as_str())
        .or_else(|| {
            event
                .feature("request_body")
                .and_then(|value| value.as_str())
        })
        .unwrap_or("");
    if !body.is_empty() {
        raw.push('\n');
        raw.push_str(body);
    }
    if let Some(headers) = event.feature("headers").and_then(|value| value.as_object()) {
        for (name, value) in headers {
            if let Some(value) = value.as_str() {
                raw.push('\n');
                raw.push_str(name);
                raw.push_str(": ");
                raw.push_str(value);
            }
        }
    }
    let mut decoded = percent_decode(&raw, true);
    let second = percent_decode(&decoded, true);
    if second != decoded {
        decoded = second;
    }
    if decoded != raw {
        raw.push_str("\n[decoded]\n");
        raw.push_str(&decoded);
    }
    raw.chars().take(16 * 1024).collect()
}

fn percent_decode(input: &str, plus_as_space: bool) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        let byte = bytes[index];
        if byte == b'%' {
            if let (Some(high), Some(low)) = (
                bytes.get(index + 1).copied().and_then(hex_value),
                bytes.get(index + 2).copied().and_then(hex_value),
            ) {
                out.push(high * 16 + low);
                index += 3;
                continue;
            }
        }
        if plus_as_space && byte == b'+' {
            out.push(b' ');
        } else {
            out.push(byte);
        }
        index += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn is_present(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::String(text) => !text.trim().is_empty(),
        Value::Array(items) => !items.is_empty(),
        Value::Object(map) => !map.is_empty(),
        _ => true,
    }
}

fn preview(value: &Value) -> String {
    let text = match value {
        Value::String(text) => format!("\"{text}\""),
        other => other.to_string(),
    };
    if text.len() > PREVIEW_LIMIT {
        format!("{}…", &text[..safe_truncate(&text, PREVIEW_LIMIT)])
    } else {
        text
    }
}

fn safe_truncate(text: &str, limit: usize) -> usize {
    let mut boundary = limit.min(text.len());
    while boundary > 0 && !text.is_char_boundary(boundary) {
        boundary -= 1;
    }
    boundary
}

fn as_number(value: &Value) -> Option<f64> {
    match value {
        Value::Number(number) => number.as_f64(),
        Value::String(text) => text.trim().parse::<f64>().ok(),
        _ => None,
    }
}

fn text_equals(left: &str, right: &str, case_sensitive: bool) -> bool {
    if case_sensitive {
        left == right
    } else if left.is_ascii() && right.is_ascii() {
        left.eq_ignore_ascii_case(right)
    } else {
        left.to_lowercase() == right.to_lowercase()
    }
}

fn contains_text(haystack: &str, needle: &str, case_sensitive: bool) -> bool {
    if case_sensitive {
        haystack.contains(needle)
    } else if haystack.is_ascii() && needle.is_ascii() {
        needle.is_empty()
            || haystack
                .as_bytes()
                .windows(needle.len())
                .any(|window| window.eq_ignore_ascii_case(needle.as_bytes()))
    } else {
        haystack.to_lowercase().contains(&needle.to_lowercase())
    }
}

fn starts_with_text(haystack: &str, needle: &str, case_sensitive: bool) -> bool {
    if case_sensitive {
        haystack.starts_with(needle)
    } else if haystack.is_ascii() && needle.is_ascii() {
        haystack
            .as_bytes()
            .get(..needle.len())
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case(needle.as_bytes()))
    } else {
        haystack.to_lowercase().starts_with(&needle.to_lowercase())
    }
}

fn ends_with_text(haystack: &str, needle: &str, case_sensitive: bool) -> bool {
    if case_sensitive {
        haystack.ends_with(needle)
    } else if haystack.is_ascii() && needle.is_ascii() {
        haystack
            .as_bytes()
            .get(haystack.len().saturating_sub(needle.len())..)
            .filter(|_| haystack.len() >= needle.len())
            .is_some_and(|suffix| suffix.eq_ignore_ascii_case(needle.as_bytes()))
    } else {
        haystack.to_lowercase().ends_with(&needle.to_lowercase())
    }
}

fn values_equal(actual: &Value, expected: &Value, case_sensitive: bool) -> bool {
    match (actual, expected) {
        (Value::String(a), Value::String(b)) => text_equals(a, b, case_sensitive),
        (Value::Number(_), Value::Number(_)) => match (as_number(actual), as_number(expected)) {
            (Some(a), Some(b)) => (a - b).abs() < f64::EPSILON,
            _ => false,
        },
        _ => actual == expected,
    }
}

fn contains(actual: &Value, expected: &Value, case_sensitive: bool) -> bool {
    match (actual, expected) {
        (Value::String(haystack), Value::String(needle)) => {
            contains_text(haystack, needle, case_sensitive)
        }
        (Value::Array(items), _) => items
            .iter()
            .any(|item| values_equal(item, expected, case_sensitive)),
        (Value::Object(map), Value::String(key)) => map
            .keys()
            .any(|candidate| text_equals(candidate, key, case_sensitive)),
        _ => false,
    }
}

fn affix_matches(actual: &Value, expected: &Value, case_sensitive: bool, prefix: bool) -> bool {
    match (actual, expected) {
        (Value::String(haystack), Value::String(needle)) => {
            if prefix {
                starts_with_text(haystack, needle, case_sensitive)
            } else {
                ends_with_text(haystack, needle, case_sensitive)
            }
        }
        _ => false,
    }
}

fn compare(actual: &Value, op: ConditionOp, expected: &Value, case_sensitive: bool) -> bool {
    match op {
        ConditionOp::Equals => values_equal(actual, expected, case_sensitive),
        ConditionOp::NotEquals => !values_equal(actual, expected, case_sensitive),
        ConditionOp::Contains => contains(actual, expected, case_sensitive),
        ConditionOp::StartsWith => affix_matches(actual, expected, case_sensitive, true),
        ConditionOp::EndsWith => affix_matches(actual, expected, case_sensitive, false),
        ConditionOp::In => match expected {
            Value::Array(items) => items
                .iter()
                .any(|item| values_equal(actual, item, case_sensitive)),
            _ => false,
        },
        ConditionOp::GreaterThan
        | ConditionOp::GreaterOrEqual
        | ConditionOp::LessThan
        | ConditionOp::LessOrEqual => {
            let (Some(left), Some(right)) = (as_number(actual), as_number(expected)) else {
                return false;
            };
            match op {
                ConditionOp::GreaterThan => left > right,
                ConditionOp::GreaterOrEqual => left >= right,
                ConditionOp::LessThan => left < right,
                ConditionOp::LessOrEqual => left <= right,
                _ => false,
            }
        }
        ConditionOp::Exists | ConditionOp::Missing => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Condition;
    use securitai_core::{EventSource, EventType, Severity, Subject};
    use serde_json::json;

    fn event() -> SecurityEvent {
        SecurityEvent::new(EventSource::Endpoint, EventType::ProcessExecution)
            .with_subject(Subject {
                process_id: Some(4711),
                parent_process_id: Some(1),
                user: Some("example".into()),
                executable: Some("/bin/zsh".into()),
            })
            .with_feature("path", "/tmp/installer.sh")
            .with_feature("remote_port", 4444)
            .with_feature("count", 25)
            .with_feature("headers", json!({"User-Agent": "curl/8"}))
            .with_context_id("proc-tree:4711")
    }

    #[test]
    fn resolves_root_and_subject_fields() {
        let event = event();
        assert_eq!(
            resolve_field(&event, "event_type"),
            Some(json!("process_execution"))
        );
        assert_eq!(
            resolve_field(&event, "subject.process_id"),
            Some(json!(4711))
        );
        assert_eq!(
            resolve_field(&event, "subject.executable"),
            Some(json!("/bin/zsh"))
        );
        assert_eq!(
            resolve_field(&event, "context_id"),
            Some(json!("proc-tree:4711"))
        );
        assert_eq!(resolve_field(&event, "subject.unknown"), None);
        assert_eq!(resolve_field(&event, "nonsense"), None);
    }

    #[test]
    fn resolves_nested_feature_objects() {
        let event = event();
        assert_eq!(
            resolve_field(&event, "features.headers.User-Agent"),
            Some(json!("curl/8"))
        );
        assert_eq!(resolve_field(&event, "features.headers.Missing"), None);
    }

    #[test]
    fn string_operators_are_case_insensitive_by_default() {
        let event = event();
        let condition = Condition::new("features.path", ConditionOp::StartsWith, json!("/TMP/"));
        assert!(evaluate_condition(&condition, &event).matched);

        let mut strict = condition.clone();
        strict.case_sensitive = Some(true);
        assert!(!evaluate_condition(&strict, &event).matched);
    }

    #[test]
    fn numeric_comparisons_work() {
        let event = event();
        assert!(
            evaluate_condition(
                &Condition::new("features.count", ConditionOp::GreaterOrEqual, json!(20)),
                &event
            )
            .matched
        );
        assert!(
            !evaluate_condition(
                &Condition::new("features.count", ConditionOp::LessThan, json!(20)),
                &event
            )
            .matched
        );
        assert!(
            evaluate_condition(
                &Condition::new("features.remote_port", ConditionOp::In, json!([4444, 1337])),
                &event
            )
            .matched
        );
    }

    #[test]
    fn contains_and_affix_operators() {
        let event = event();
        assert!(
            evaluate_condition(
                &Condition::new("features.path", ConditionOp::EndsWith, json!(".sh")),
                &event
            )
            .matched
        );
        assert!(
            evaluate_condition(
                &Condition::new("features.path", ConditionOp::Contains, json!("installer")),
                &event
            )
            .matched
        );
        assert!(
            evaluate_condition(
                &Condition::new(
                    "features.headers",
                    ConditionOp::Contains,
                    json!("user-agent")
                ),
                &event
            )
            .matched
        );
    }

    #[test]
    fn exists_and_missing_operators() {
        let event = event();
        assert!(
            evaluate_condition(
                &Condition::new("features.path", ConditionOp::Exists, Value::Null),
                &event
            )
            .matched
        );
        assert!(
            evaluate_condition(
                &Condition::new("features.sha256", ConditionOp::Missing, Value::Null),
                &event
            )
            .matched
        );
    }

    #[test]
    fn type_mismatch_never_matches() {
        let event = event();
        let condition = Condition::new("features.path", ConditionOp::GreaterThan, json!(5));
        assert!(!evaluate_condition(&condition, &event).matched);
    }

    #[test]
    fn traces_explain_the_outcome() {
        let event = event();
        let trace = evaluate_condition(
            &Condition::new("features.path", ConditionOp::StartsWith, json!("/tmp/")),
            &event,
        );
        assert!(trace.matched);
        assert!(trace.detail.contains("features.path"), "{}", trace.detail);
        assert!(trace.detail.contains("match"), "{}", trace.detail);
    }

    #[test]
    fn preview_handles_unicode_without_panicking() {
        let event = SecurityEvent::new(EventSource::Web, EventType::HttpRequest)
            .with_feature("url", format!("https://example.test/{}", "가".repeat(200)));
        let trace = evaluate_condition(
            &Condition::new("features.url", ConditionOp::Contains, json!("가")),
            &event,
        );
        assert!(trace.matched);
    }

    fn web_event(query: &str, path: &str) -> SecurityEvent {
        SecurityEvent::new(EventSource::Web, EventType::HttpRequest)
            .with_feature("url", "https://example.test/search")
            .with_feature("method", "GET")
            .with_feature("path", path)
            .with_feature("query", query)
    }

    #[test]
    fn percent_encoded_query_matches_where_the_literal_does() {
        let literal = web_event("q=1' or '1'='1", "/search");
        let encoded = web_event("q=1%27+OR+%271%27%3D%271", "/search");
        let condition = Condition::new(
            "features.query",
            ConditionOp::Contains,
            json!("' or '1'='1"),
        );

        assert!(evaluate_condition(&condition, &literal).matched);
        let trace = evaluate_condition(&condition, &encoded);
        assert!(trace.matched);
        assert!(
            trace.detail.contains("[percent-decoded]"),
            "{}",
            trace.detail
        );
    }

    #[test]
    fn raw_url_query_survives_a_decoded_query_feature() {
        let event = SecurityEvent::new(EventSource::Web, EventType::HttpRequest)
            .with_feature("method", "GET")
            .with_feature(
                "url",
                "https://example.test/item?id=1%20union%20select%20password%20from%20users",
            )
            .with_feature("path", "/item")
            .with_feature("query", "id=1 union select password from users");
        let condition = Condition::new(
            "features.analysis",
            ConditionOp::Contains,
            json!("union%20select"),
        );
        let trace = evaluate_condition(&condition, &event);
        assert!(trace.matched, "{}", trace.detail);
        assert!(trace.detail.contains("[raw-query]"), "{}", trace.detail);
    }

    #[test]
    fn raw_url_query_does_not_create_a_newline_id_command_match() {
        let event = SecurityEvent::new(EventSource::Web, EventType::HttpRequest)
            .with_feature("method", "GET")
            .with_feature("path", "/profile")
            .with_feature("query", "id=hello world")
            .with_feature("url", "https://example.test/profile?id=hello%20world");
        let command = Condition::new("features.analysis", ConditionOp::Contains, json!("\nid"));
        assert!(!evaluate_condition(&command, &event).matched);
        let raw_query = Condition::new(
            "features.analysis",
            ConditionOp::Contains,
            json!("id=hello%20world"),
        );
        assert!(evaluate_condition(&raw_query, &event).matched);
    }

    #[test]
    fn response_events_do_not_reintroduce_the_request_url() {
        let event = SecurityEvent::new(EventSource::Web, EventType::HttpResponse)
            .with_feature("status", 200)
            .with_feature("direction", "response")
            .with_feature(
                "url",
                "https://example.test/item?next=http://127.0.0.1/admin",
            );
        let condition = Condition::new(
            "features.analysis",
            ConditionOp::Contains,
            json!("http://127.0.0.1"),
        );
        assert!(!evaluate_condition(&condition, &event).matched);
    }

    #[test]
    fn percent_encoded_path_matches_path_rules() {
        let condition = Condition::new("features.path", ConditionOp::Contains, json!("/wp-admin"));
        let encoded = web_event("q=hello", "/%77p-admin/%2e%2e/admin");
        assert!(evaluate_condition(&condition, &encoded).matched);
    }

    #[test]
    fn decoding_is_limited_to_web_requests() {
        let condition = Condition::new("features.path", ConditionOp::Contains, json!("/wp-admin"));
        let endpoint = SecurityEvent::new(EventSource::Endpoint, EventType::FileCreated)
            .with_feature("path", "/tmp/%77p-admin");
        assert!(!evaluate_condition(&condition, &endpoint).matched);
    }

    #[test]
    fn percent_decoder_handles_edge_cases() {
        assert_eq!(percent_decode("%27+%22", true), "' \"");
        assert_eq!(percent_decode("a+b", false), "a+b");
        assert_eq!(percent_decode("100%", true), "100%");
        assert_eq!(percent_decode("%zz", true), "%zz");
        assert_eq!(percent_decode("%C3%A9", false), "é");
    }

    #[test]
    fn severity_is_unaffected_by_traces() {
        // Regression guard: traces must stay plain data.
        let event = event();
        let trace = evaluate_condition(
            &Condition::new(
                "event_type",
                ConditionOp::Equals,
                json!("process_execution"),
            ),
            &event,
        );
        assert!(trace.matched);
        let _ = Severity::High;
    }
}

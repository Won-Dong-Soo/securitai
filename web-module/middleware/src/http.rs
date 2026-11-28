//! HTTP/1.x request parsing and normalisation.

use securitai_core::{EventSource, EventType, Priority, SecurityEvent};
use serde_json::{Map, Value};
use thiserror::Error;

pub const DEFAULT_HEADER_LIMIT: usize = 32 * 1024;
pub const DEFAULT_MAX_HEADERS: usize = 100;
pub const DEFAULT_MAX_BODY: usize = 1024 * 1024;
const MAX_ANALYSIS_BODY: usize = 8 * 1024;
const MAX_HEADER_VALUE: usize = 1024;
const MAX_LINE: usize = 8 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpLimits {
    pub max_head_bytes: usize,
    pub max_headers: usize,
    pub max_body_bytes: usize,
}

impl Default for HttpLimits {
    fn default() -> Self {
        Self {
            max_head_bytes: DEFAULT_HEADER_LIMIT,
            max_headers: DEFAULT_MAX_HEADERS,
            max_body_bytes: DEFAULT_MAX_BODY,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum HttpError {
    #[error("request head is incomplete or larger than {0} bytes")]
    HeadTooLarge(usize),
    #[error("malformed request line")]
    BadRequestLine,
    #[error("unsupported protocol '{0}' (only HTTP/1.x is parsed)")]
    UnsupportedProtocol(String),
    #[error("malformed header line")]
    BadHeader,
    #[error("too many headers (limit {0})")]
    TooManyHeaders(usize),
    #[error("request body is larger than {0} bytes")]
    BodyTooLarge(usize),
    #[error("conflicting Content-Length and Transfer-Encoding headers")]
    SmugglingAmbiguity,
    #[error("invalid Content-Length")]
    BadContentLength,
    #[error("malformed or unsupported status line")]
    BadStatusLine,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedRequest {
    pub method: String,
    /// Origin-form target as received, e.g. `/search?q=1`.
    pub target: String,
    pub version: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub scheme: String,
    pub host: String,
}

impl ParsedRequest {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }

    /// Path component of the target, percent-decoded.
    pub fn path(&self) -> String {
        let raw = self.target.split('?').next().unwrap_or("/");
        decode_component(raw, false)
    }

    /// Query component, percent-decoded (`+` becomes a space).
    pub fn query(&self) -> Option<String> {
        let (_, query) = self.target.split_once('?')?;
        if query.is_empty() {
            None
        } else {
            Some(decode_component(query, true))
        }
    }
}

/// Parses a request line plus headers from `head` (without the blank line).
pub fn parse_head(
    head: &[u8],
    limits: &HttpLimits,
    scheme: &str,
    host_fallback: &str,
) -> Result<ParsedRequest, HttpError> {
    if head.len() > limits.max_head_bytes {
        return Err(HttpError::HeadTooLarge(limits.max_head_bytes));
    }
    let text = String::from_utf8_lossy(head);
    let mut lines = text.split("\r\n");
    let request_line = lines.next().ok_or(HttpError::BadRequestLine)?;
    let mut parts = request_line.split(' ');
    let method = parts.next().unwrap_or("").to_string();
    let target = parts.next().unwrap_or("").to_string();
    let version = parts.next().unwrap_or("").to_string();
    let extra = parts.next();
    if method.is_empty()
        || target.is_empty()
        || extra.is_some()
        || !method
            .chars()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '-')
        || target.len() > 4096
        || target.chars().any(|c| c.is_control() || c == ' ')
    {
        return Err(HttpError::BadRequestLine);
    }
    if !version.starts_with("HTTP/1.") {
        return Err(HttpError::UnsupportedProtocol(version));
    }

    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if line.len() > MAX_LINE {
            return Err(HttpError::BadHeader);
        }
        if line.starts_with(' ') || line.starts_with('\t') {
            // Obsolete line folding is a smuggling vector; refuse it.
            return Err(HttpError::BadHeader);
        }
        let Some((name, value)) = line.split_once(':') else {
            return Err(HttpError::BadHeader);
        };
        let name = name.trim();
        if name.is_empty()
            || !name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        {
            return Err(HttpError::BadHeader);
        }
        headers.push((name.to_string(), value.trim().to_string()));
        if headers.len() > limits.max_headers {
            return Err(HttpError::TooManyHeaders(limits.max_headers));
        }
    }

    let content_lengths: Vec<&str> = headers
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case("content-length"))
        .map(|(_, value)| value.as_str())
        .collect();
    if content_lengths.len() > 1 && content_lengths.windows(2).any(|pair| pair[0] != pair[1]) {
        return Err(HttpError::SmugglingAmbiguity);
    }
    if !content_lengths.is_empty()
        && headers
            .iter()
            .any(|(name, _)| name.eq_ignore_ascii_case("transfer-encoding"))
    {
        return Err(HttpError::SmugglingAmbiguity);
    }

    let host = headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("host"))
        .map(|(_, value)| value.clone())
        .filter(|value| !value.is_empty() && value.len() <= 255)
        .unwrap_or_else(|| host_fallback.to_string());

    Ok(ParsedRequest {
        method,
        target,
        version,
        headers,
        body: Vec::new(),
        scheme: scheme.to_string(),
        host,
    })
}

/// Declared body length, if the request has one.
pub fn declared_content_length(headers: &[(String, String)]) -> Result<Option<usize>, HttpError> {
    let mut found = None;
    for (name, value) in headers {
        if name.eq_ignore_ascii_case("content-length") {
            let parsed: usize = value.trim().parse().map_err(|_| HttpError::BadContentLength)?;
            if let Some(previous) = found {
                if previous != parsed {
                    return Err(HttpError::SmugglingAmbiguity);
                }
            }
            found = Some(parsed);
        }
    }
    Ok(found)
}

/// Percent-decoding used for analysis.
///
/// Rules must see what the application will see, so `%27` becomes `'` and
/// `%20` becomes a space. Invalid escapes are kept literally instead of being
/// dropped, and the output is bounded.
pub fn decode_component(input: &str, plus_as_space: bool) -> String {
    const MAX_OUTPUT: usize = 8192;
    let bytes = input.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len().min(MAX_OUTPUT));
    let mut index = 0;
    while index < bytes.len() && out.len() < MAX_OUTPUT {
        let byte = bytes[index];
        if byte == b'%' && index + 2 < bytes.len() {
            let high = (bytes[index + 1] as char).to_digit(16);
            let low = (bytes[index + 2] as char).to_digit(16);
            if let (Some(high), Some(low)) = (high, low) {
                out.push((high * 16 + low) as u8);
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

/// Builds the engine event for a parsed request.
pub fn build_event(
    request: &ParsedRequest,
    remote_address: &str,
    priority: Priority,
) -> SecurityEvent {
    let mut features = Map::new();
    features.insert("method".into(), Value::String(request.method.clone()));
    features.insert(
        "url".into(),
        Value::String(format!("{}://{}{}", request.scheme, request.host, request.target)),
    );
    features.insert("path".into(), Value::String(request.path()));
    if let Some(query) = request.query() {
        features.insert("query".into(), Value::String(query));
    }
    if !request.body.is_empty() {
        let truncated = &request.body[..request.body.len().min(MAX_ANALYSIS_BODY)];
        features.insert(
            "body".into(),
            Value::String(String::from_utf8_lossy(truncated).into_owned()),
        );
    }
    let mut headers = Map::new();
    for (name, value) in &request.headers {
        let key = name.to_ascii_lowercase();
        let truncated: String = value.chars().take(MAX_HEADER_VALUE).collect();
        match headers.get_mut(&key) {
            Some(Value::String(existing)) => {
                existing.push_str(", ");
                existing.push_str(&truncated);
            }
            _ => {
                headers.insert(key, Value::String(truncated));
            }
        }
    }
    if !headers.is_empty() {
        features.insert("headers".into(), Value::Object(headers));
    }
    features.insert(
        "remote_address".into(),
        Value::String(remote_address.to_string()),
    );

    let event_type = if request.target.starts_with("/api/") {
        EventType::ApiRequest
    } else {
        EventType::HttpRequest
    };

    let mut event = SecurityEvent::new(EventSource::Web, event_type).with_priority(priority);
    event.features = features;
    event
}

/// One-call inspection helper for in-process middleware use.
pub fn inspect(
    request: ParsedRequest,
    remote_address: &str,
    priority: Priority,
) -> crate::Inspection {
    let event = build_event(&request, remote_address, priority);
    crate::Inspection { request, event }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HEAD: &str = "GET /search?q=hello HTTP/1.1\r\nHost: example.test\r\nUser-Agent: curl/8\r\n\r\n";

    fn head_bytes(text: &str) -> &[u8] {
        text.trim_end_matches("\r\n\r\n").as_bytes()
    }

    #[test]
    fn parses_request_line_headers_and_host() {
        let request = parse_head(
            head_bytes(HEAD),
            &HttpLimits::default(),
            "http",
            "fallback.local",
        )
        .unwrap();
        assert_eq!(request.method, "GET");
        assert_eq!(request.target, "/search?q=hello");
        assert_eq!(request.version, "HTTP/1.1");
        assert_eq!(request.host, "example.test");
        assert_eq!(request.path(), "/search");
        assert_eq!(request.query().as_deref(), Some("q=hello"));
        assert_eq!(request.header("user-agent"), Some("curl/8"));
    }

    #[test]
    fn decodes_percent_escapes_for_analysis() {
        let request = parse_head(
            b"GET /item?id=1%20union%20select%20x HTTP/1.1\r\nHost: a.test",
            &HttpLimits::default(),
            "http",
            "a.test",
        )
        .unwrap();
        assert_eq!(
            request.query().as_deref(),
            Some("id=1 union select x")
        );
        let event = build_event(&request, "127.0.0.1", Priority::Normal);
        assert!(event
            .feature_str("query")
            .unwrap()
            .contains("union select"));
        securitai_core::validate_event(&event).unwrap();
    }

    #[test]
    fn plus_decodes_to_space_only_in_the_query() {
        assert_eq!(decode_component("a+b", true), "a b");
        assert_eq!(decode_component("a+b", false), "a+b");
        assert_eq!(decode_component("bad%zz", true), "bad%zz");
    }

    #[test]
    fn rejects_obsolete_folding_and_bad_headers() {
        let folded = b"GET / HTTP/1.1\r\nHost: a\r\nX: 1\r\n continued";
        assert_eq!(
            parse_head(folded, &HttpLimits::default(), "http", "a"),
            Err(HttpError::BadHeader)
        );
        let bad = b"GET / HTTP/1.1\r\nNoColonHere";
        assert_eq!(
            parse_head(bad, &HttpLimits::default(), "http", "a"),
            Err(HttpError::BadHeader)
        );
    }

    #[test]
    fn rejects_smuggling_ambiguity() {
        let ambiguous =
            b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\nTransfer-Encoding: chunked";
        assert_eq!(
            parse_head(ambiguous, &HttpLimits::default(), "http", "a"),
            Err(HttpError::SmugglingAmbiguity)
        );
        let conflicting = b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\nContent-Length: 6";
        assert_eq!(
            parse_head(conflicting, &HttpLimits::default(), "http", "a"),
            Err(HttpError::SmugglingAmbiguity)
        );
    }

    #[test]
    fn rejects_unsupported_protocols_and_control_characters() {
        assert!(matches!(
            parse_head(b"GET / HTTP/2\r\nHost: a", &HttpLimits::default(), "http", "a"),
            Err(HttpError::UnsupportedProtocol(_))
        ));
        assert_eq!(
            parse_head(b"GET /a b HTTP/1.1\r\nHost: a", &HttpLimits::default(), "http", "a"),
            Err(HttpError::BadRequestLine)
        );
    }

    #[test]
    fn bounds_headers_and_head_size() {
        let mut head = String::from("GET / HTTP/1.1\r\nHost: a\r\n");
        for index in 0..10 {
            head.push_str(&format!("X-{index}: value\r\n"));
        }
        let limits = HttpLimits {
            max_headers: 3,
            ..HttpLimits::default()
        };
        assert_eq!(
            parse_head(head.as_bytes(), &limits, "http", "a"),
            Err(HttpError::TooManyHeaders(3))
        );

        let small = HttpLimits {
            max_head_bytes: 8,
            ..HttpLimits::default()
        };
        assert!(matches!(
            parse_head(head.as_bytes(), &small, "http", "a"),
            Err(HttpError::HeadTooLarge(8))
        ));
    }

    #[test]
    fn api_paths_become_api_events() {
        let request = parse_head(
            b"POST /api/items HTTP/1.1\r\nHost: a.test\r\nContent-Length: 2",
            &HttpLimits::default(),
            "http",
            "a.test",
        )
        .unwrap();
        let event = build_event(&request, "127.0.0.1", Priority::Normal);
        assert_eq!(event.event_type, EventType::ApiRequest);
    }

    #[test]
    fn header_values_are_truncated_and_duplicates_joined() {
        let long_header = format!("X-Long: {}\r\n", "a".repeat(5000));
        let head = format!("GET / HTTP/1.1\r\nHost: a\r\n{long_header}X-Dup: one\r\nX-Dup: two");
        let request = parse_head(
            head.as_bytes(),
            &HttpLimits::default(),
            "http",
            "a",
        )
        .unwrap();
        let event = build_event(&request, "127.0.0.1", Priority::Normal);
        assert_eq!(event.feature_str("headers"), None);
        let headers = event.feature("headers").unwrap().as_object().unwrap();
        assert_eq!(headers["x-dup"], serde_json::json!("one, two"));
        assert!(headers["x-long"].as_str().unwrap().len() <= 1024);
    }

    #[test]
    fn content_length_is_parsed_and_checked() {
        let headers = vec![("Content-Length".to_string(), "42".to_string())];
        assert_eq!(declared_content_length(&headers).unwrap(), Some(42));
        let bad = vec![("Content-Length".to_string(), "four".to_string())];
        assert_eq!(
            declared_content_length(&bad),
            Err(HttpError::BadContentLength)
        );
    }
}

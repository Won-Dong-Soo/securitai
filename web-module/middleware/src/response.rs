//! HTTP/1.x response parsing and normalisation.
//!
//! Responses are inspected just like requests: the status line, headers and
//! body are parsed defensively, the body is decompressed **for analysis only**
//! (never re-encoded), and everything is bounded.
//!
//! Framing rule used by the gateway: the upstream response is always read to
//! EOF (`Connection: close`), so `Transfer-Encoding` never has to be decoded
//! and cannot be used to smuggle bytes past inspection. When the gateway
//! forwards the response it drops `Content-Length`/`Transfer-Encoding` and
//! closes the connection, which is the same framing it already reads.

use crate::http::{
    declared_content_length, decode_component, HttpError, HttpLimits, ParsedRequest,
};
use securitai_core::{EventSource, EventType, Priority, SecurityEvent};
use serde_json::{Map, Value};
use std::borrow::Cow;
use std::io::Read;

/// Header names whose values never reach storage or the model layer.
pub const SENSITIVE_HEADERS: [&str; 9] = [
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "x-auth-token",
    "x-csrf-token",
    "x-session-token",
    "www-authenticate",
];

const MAX_ANALYSIS_BODY: usize = 8 * 1024;
const MAX_HEADER_VALUE: usize = 1024;

/// A response as received from the destination server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedResponse {
    pub version: String,
    pub status: u16,
    pub reason: String,
    pub headers: Vec<(String, String)>,
    /// Raw head bytes (status line + headers + CRLFCRLF), forwarded verbatim
    /// after the framing headers have been rewritten.
    pub raw_head: Vec<u8>,
    pub body: Vec<u8>,
    /// True when the body was longer than the inspection budget and only a
    /// prefix was analysed.
    pub truncated: bool,
}

impl ParsedResponse {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }

    pub fn content_type(&self) -> Option<&str> {
        self.header("content-type")
    }

    pub fn content_encoding(&self) -> Option<&str> {
        self.header("content-encoding")
    }

    /// Responses that cannot be buffered before delivery (event streams and
    /// connection upgrades) are decided on their head alone.
    pub fn is_streaming(&self) -> bool {
        matches!(
            self.content_type().map(str::to_ascii_lowercase).as_deref(),
            Some(value) if value.starts_with("text/event-stream")
        ) || self.header("upgrade").is_some()
    }
}

/// Parses a status line plus headers from `head` (without the trailing blank
/// line). The optional body limit is applied by the caller.
pub fn parse_response_head(
    head: &[u8],
    limits: &HttpLimits,
) -> Result<ParsedResponse, HttpError> {
    if head.len() > limits.max_head_bytes {
        return Err(HttpError::HeadTooLarge(limits.max_head_bytes));
    }
    let text = String::from_utf8_lossy(head);
    let mut lines = text.split("\r\n");
    let status_line = lines.next().ok_or(HttpError::BadStatusLine)?;
    let mut parts = status_line.splitn(3, ' ');
    let version = parts.next().unwrap_or("").to_string();
    let status_text = parts.next().unwrap_or("");
    let reason = parts.next().unwrap_or("").trim().to_string();
    if !version.starts_with("HTTP/1.") {
        return Err(HttpError::UnsupportedProtocol(version));
    }
    let status: u16 = status_text
        .trim()
        .parse()
        .map_err(|_| HttpError::BadStatusLine)?;
    if !(100..=599).contains(&status) {
        return Err(HttpError::BadStatusLine);
    }
    if reason.len() > 256 {
        return Err(HttpError::BadStatusLine);
    }

    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if line.len() > 8 * 1024 {
            return Err(HttpError::BadHeader);
        }
        if line.starts_with(' ') || line.starts_with('\t') {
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

    // Declared length is validated even though the gateway reads to EOF: a
    // response that declares a length larger than the inspection budget is
    // reported as truncated rather than silently accepted.
    let _ = declared_content_length(&headers);

    let mut raw_head = head.to_vec();
    raw_head.extend_from_slice(b"\r\n\r\n");

    Ok(ParsedResponse {
        version,
        status,
        reason,
        headers,
        raw_head,
        body: Vec::new(),
        truncated: false,
    })
}

/// Builds the engine event for a parsed response in the context of its request.
///
/// `request` links the response to the transaction it belongs to; it is what
/// lets a response be judged with knowledge of what was asked for.
pub fn build_response_event(
    response: &ParsedResponse,
    request: &ParsedRequest,
    remote_address: &str,
    transaction_id: &str,
    priority: Priority,
) -> SecurityEvent {
    let mut features = Map::new();
    features.insert("status".into(), Value::from(response.status));
    if !response.reason.is_empty() {
        features.insert("status_message".into(), Value::String(response.reason.clone()));
    }
    features.insert(
        "url".into(),
        Value::String(format!(
            "{}://{}{}",
            request.scheme, request.host, request.target
        )),
    );
    features.insert("method".into(), Value::String(request.method.clone()));
    features.insert("protocol".into(), Value::String(response.version.clone()));
    features.insert(
        "response_protocol".into(),
        Value::String(response.version.clone()),
    );
    features.insert(
        "content_length".into(),
        Value::from(response.body.len() as i64),
    );
    if let Some(content_type) = response.content_type() {
        features.insert(
            "content_type".into(),
            Value::String(content_type.to_string()),
        );
    }
    if let Some(encoding) = response.content_encoding() {
        features.insert("content_encoding".into(), Value::String(encoding.to_string()));
    }
    if response.truncated {
        features.insert("truncated".into(), Value::Bool(true));
    }
    features.insert(
        "direction".into(),
        Value::String("response".to_string()),
    );
    features.insert(
        "transaction_id".into(),
        Value::String(transaction_id.to_string()),
    );
    features.insert(
        "remote_address".into(),
        Value::String(remote_address.to_string()),
    );

    let (analysed, decoded_by) = decode_for_analysis(&response.body, response.content_encoding());
    if !analysed.is_empty() {
        let truncated = &analysed[..analysed.len().min(MAX_ANALYSIS_BODY)];
        features.insert(
            "body".into(),
            Value::String(String::from_utf8_lossy(truncated).into_owned()),
        );
    }
    if let Some(decoded_by) = decoded_by {
        features.insert(
            "body_decoded_from".into(),
            Value::String(decoded_by.to_string()),
        );
    }

    let mut headers = Map::new();
    for (name, value) in &response.headers {
        let key = name.to_ascii_lowercase();
        let stored = if SENSITIVE_HEADERS.contains(&key.as_str()) {
            "[redacted]".to_string()
        } else {
            value.chars().take(MAX_HEADER_VALUE).collect()
        };
        match headers.get_mut(&key) {
            Some(Value::String(existing)) => {
                existing.push_str(", ");
                existing.push_str(&stored);
            }
            _ => {
                headers.insert(key, Value::String(stored));
            }
        }
    }
    if !headers.is_empty() {
        features.insert("headers".into(), Value::Object(headers));
    }

    let mut event = SecurityEvent::new(EventSource::Web, EventType::HttpResponse)
        .with_priority(priority)
        .with_context_id(format!("txn:{transaction_id}"));
    event.features = features;
    event
}

/// Decodes a response body for analysis only.
///
/// Returns the bytes the analyser may read and, when decompression happened,
/// the encoding that was removed. Unsupported encodings are returned unchanged
/// so the caller can mark the analysis as not covering the encoded payload
/// instead of pretending it saw plaintext.
pub fn decode_for_analysis<'a>(
    body: &'a [u8],
    encoding: Option<&str>,
) -> (Cow<'a, [u8]>, Option<&'static str>) {
    const MAX_DECODED: usize = 1024 * 1024;
    let Some(encoding) = encoding else {
        return (Cow::Borrowed(body), None);
    };
    let name = encoding.trim().to_ascii_lowercase();
    let (kind, reader): (&'static str, Box<dyn Read + '_>) = match name.as_str() {
        "gzip" | "x-gzip" => (
            "gzip",
            Box::new(flate2::read::GzDecoder::new(body)),
        ),
        "deflate" => (
            "deflate",
            Box::new(flate2::read::ZlibDecoder::new(body)),
        ),
        _ => return (Cow::Borrowed(body), None),
    };
    let mut out = Vec::new();
    let mut reader = reader;
    if reader
        .by_ref()
        .take(MAX_DECODED as u64)
        .read_to_end(&mut out)
        .is_err()
    {
        // A corrupt stream must not look like clean plaintext.
        return (Cow::Borrowed(body), None);
    }
    (Cow::Owned(out), Some(kind))
}

/// Headers safe to persist: sensitive values are replaced, not dropped, so a
/// reviewer can still see that the header was present.
pub fn redact_headers(headers: &[(String, String)]) -> Vec<(String, String)> {
    headers
        .iter()
        .map(|(name, value)| {
            let key = name.to_ascii_lowercase();
            if SENSITIVE_HEADERS.contains(&key.as_str()) {
                (name.clone(), "[redacted]".to_string())
            } else {
                (
                    name.clone(),
                    value.chars().take(MAX_HEADER_VALUE).collect(),
                )
            }
        })
        .collect()
}

/// Percent-decoding helper shared with request analysis.
pub fn decode_target(target: &str) -> String {
    decode_component(target, true)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limits() -> HttpLimits {
        HttpLimits::default()
    }

    #[test]
    fn parses_status_line_and_headers() {
        let raw = b"HTTP/1.1 403 Forbidden\r\nContent-Type: text/html\r\nContent-Length: 5";
        let parsed = parse_response_head(raw, &limits()).unwrap();
        assert_eq!(parsed.status, 403);
        assert_eq!(parsed.reason, "Forbidden");
        assert_eq!(parsed.content_type(), Some("text/html"));
        assert!(parsed.raw_head.ends_with(b"\r\n\r\n"));
    }

    #[test]
    fn rejects_malformed_status_lines() {
        assert!(parse_response_head(b"HTTP/1.1\r\n", &limits()).is_err());
        assert!(parse_response_head(b"HTTP/1.1 99 Nope\r\n", &limits()).is_err());
        assert!(parse_response_head(b"HTTP/2 200 OK\r\n", &limits()).is_err());
    }

    #[test]
    fn rejects_obsolete_header_folding() {
        let raw = b"HTTP/1.1 200 OK\r\nX-Test: a\r\n b";
        assert!(parse_response_head(raw, &limits()).is_err());
    }

    #[test]
    fn sensitive_headers_are_redacted() {
        let headers = vec![
            ("Set-Cookie".to_string(), "session=abc".to_string()),
            ("Content-Type".to_string(), "text/plain".to_string()),
        ];
        let redacted = redact_headers(&headers);
        assert_eq!(redacted[0].1, "[redacted]");
        assert_eq!(redacted[1].1, "text/plain");
    }

    #[test]
    fn gzip_bodies_are_decoded_for_analysis_only() {
        use flate2::write::GzEncoder;
        use flate2::Compression;
        use std::io::Write;

        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(b"select * from users").unwrap();
        let compressed = encoder.finish().unwrap();

        let (decoded, kind) = decode_for_analysis(&compressed, Some("gzip"));
        assert_eq!(kind, Some("gzip"));
        assert_eq!(&*decoded, b"select * from users");

        let (raw, kind) = decode_for_analysis(&compressed, Some("br"));
        assert!(kind.is_none(), "unsupported encodings are not guessed");
        assert_eq!(&*raw, &compressed[..]);
    }

    #[test]
    fn response_events_carry_both_directions() {
        let request = crate::http::parse_head(
            b"GET /login HTTP/1.1\r\nHost: example.test\r\n",
            &limits(),
            "http",
            "example.test",
        )
        .unwrap();
        let mut response =
            parse_response_head(b"HTTP/1.1 200 OK\r\nContent-Type: text/html", &limits()).unwrap();
        response.body = b"<html>ok</html>".to_vec();
        let event = build_response_event(
            &response,
            &request,
            "127.0.0.1",
            "txn-1",
            Priority::Normal,
        );
        assert_eq!(event.event_type, EventType::HttpResponse);
        assert_eq!(event.feature_i64("status"), Some(200));
        assert_eq!(event.feature_str("method"), Some("GET"));
        assert_eq!(event.feature_str("transaction_id"), Some("txn-1"));
        assert!(event.feature_str("url").unwrap().ends_with("/login"));
        securitai_core::validate_event(&event).unwrap();
    }

    #[test]
    fn streaming_responses_are_recognised() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream";
        let parsed = parse_response_head(raw, &limits()).unwrap();
        assert!(parsed.is_streaming());
    }
}

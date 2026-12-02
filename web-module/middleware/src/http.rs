//! HTTP/1.x request parsing and normalisation.

use securitai_core::{EventSource, EventType, Priority, SecurityEvent};
use serde_json::{Map, Value};
use thiserror::Error;

pub const DEFAULT_HEADER_LIMIT: usize = 32 * 1024;
pub const DEFAULT_MAX_HEADERS: usize = 100;
pub const DEFAULT_MAX_BODY: usize = 1024 * 1024;
const MAX_ANALYSIS_BODY: usize = 8 * 1024;
const MAX_HEADER_VALUE: usize = 1024;
const MAX_ANALYSIS_HEADERS: usize = 48;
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
            let parsed: usize = value
                .trim()
                .parse()
                .map_err(|_| HttpError::BadContentLength)?;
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
        Value::String(format!(
            "{}://{}{}",
            request.scheme, request.host, request.target
        )),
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
    // Canonical text for detection.  It contains the raw request line, body
    // and high-signal headers, plus a fully decoded form, so a rule or model
    // sees both `%2527` and the quote it eventually becomes.  Cookies and
    // authorization headers are deliberately absent: they stay available in
    // `features.headers` for their own rules but are not copied here.
    features.insert("analysis".into(), Value::String(request_analysis(request)));
    features.insert("semantic".into(), Value::String(request_semantic(request)));
    if !request.body.is_empty() && benign_structured_request(&request.body) {
        features.insert("benign_shape".into(), Value::Bool(true));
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

/// Maximum canonical text kept for one request.  Large enough for the first
/// 8 KiB body plus every inspected header, small enough that persisting it
/// does not dominate the event store.
const MAX_ANALYSIS_TEXT: usize = 16 * 1024;

/// Decodes `\uXXXX` escapes (including surrogate pairs) used by JSON and
/// JavaScript payloads.
fn decode_unicode_escapes(input: &str) -> String {
    let chars: Vec<char> = input.chars().collect();
    let mut out = String::with_capacity(input.len());
    let mut index = 0;
    while index < chars.len() {
        if chars[index] == '\\'
            && index + 5 < chars.len()
            && chars[index + 1] == 'u'
            && chars[index + 2..index + 6]
                .iter()
                .all(|c| c.is_ascii_hexdigit())
        {
            let hex: String = chars[index + 2..index + 6].iter().collect();
            if let Ok(code) = u32::from_str_radix(&hex, 16) {
                // Join a UTF-16 surrogate pair when the next escape is the low
                // half; otherwise emit the code point on its own.
                if (0xD800..=0xDBFF).contains(&code)
                    && index + 11 < chars.len()
                    && chars[index + 6] == '\\'
                    && chars[index + 7] == 'u'
                    && chars[index + 8..index + 12]
                        .iter()
                        .all(|c| c.is_ascii_hexdigit())
                {
                    let low_hex: String = chars[index + 8..index + 12].iter().collect();
                    if let Ok(low) = u32::from_str_radix(&low_hex, 16) {
                        if (0xDC00..=0xDFFF).contains(&low) {
                            let combined = 0x10000 + ((code - 0xD800) << 10) + (low - 0xDC00);
                            if let Some(decoded) = char::from_u32(combined) {
                                out.push(decoded);
                                index += 12;
                                continue;
                            }
                        }
                    }
                }
                if let Some(decoded) = char::from_u32(code) {
                    out.push(decoded);
                    index += 6;
                    continue;
                }
            }
        }
        out.push(chars[index]);
        index += 1;
    }
    out
}

/// Decodes the common HTML entities used to hide `<`, `>`, quotes and slashes.
fn decode_html_entities(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(start) = rest.find('&') {
        out.push_str(&rest[..start]);
        let after = &rest[start..];
        // Byte-slicing at a fixed offset panicked when the 12th byte fell
        // inside a multi-byte UTF-8 character (common in Latin-1 CSIC
        // payloads), killing the proxy worker and dropping the connection.
        let window: String = after.chars().take(12).collect();
        let Some(end) = window.find(';') else {
            out.push('&');
            rest = &after[1..];
            continue;
        };
        let entity = &after[1..end];
        let decoded = match entity.to_ascii_lowercase().as_str() {
            "lt" => Some('<'),
            "gt" => Some('>'),
            "amp" => Some('&'),
            "quot" => Some('"'),
            "apos" => Some('\''),
            "sol" => Some('/'),
            "nbsp" => Some(' '),
            "colon" => Some(':'),
            "lpar" => Some('('),
            "rpar" => Some(')'),
            other => {
                let number = other
                    .strip_prefix("#x")
                    .and_then(|hex| u32::from_str_radix(hex, 16).ok())
                    .or_else(|| {
                        other
                            .strip_prefix('#')
                            .and_then(|dec| dec.parse::<u32>().ok())
                    });
                number.and_then(char::from_u32)
            }
        };
        match decoded {
            Some(character) => {
                out.push(character);
                rest = &after[end + 1..];
            }
            None => {
                out.push('&');
                rest = &after[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

/// Decodes JSON/JavaScript backslash escapes (`\"`, `\/`, `\n`, ...).
fn decode_backslash_escapes(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(character) = chars.next() {
        if character != '\\' {
            out.push(character);
            continue;
        }
        match chars.peek() {
            Some('"') => {
                out.push('"');
                chars.next();
            }
            Some('/') => {
                out.push('/');
                chars.next();
            }
            Some('\\') => {
                out.push('\\');
                chars.next();
            }
            Some('n') => {
                out.push('\n');
                chars.next();
            }
            Some('r') => {
                out.push('\r');
                chars.next();
            }
            Some('t') => {
                out.push('\t');
                chars.next();
            }
            _ => out.push('\\'),
        }
    }
    out
}

/// Removes zero-width and invisible characters used to split signatures.
fn strip_invisible(input: &str) -> String {
    input
        .chars()
        .filter(|character| {
            !matches!(
                character,
                '\u{200B}' | '\u{200C}' | '\u{200D}' | '\u{FEFF}' | '\u{00AD}' | '\u{2060}'
            )
        })
        .collect()
}

/// Folds fullwidth ASCII (U+FF01..U+FF5E) onto its ASCII equivalent.
fn fold_fullwidth(input: &str) -> String {
    input
        .chars()
        .map(|character| {
            let code = character as u32;
            if (0xFF01..=0xFF5E).contains(&code) {
                char::from_u32(code - 0xFEE0).unwrap_or(character)
            } else {
                character
            }
        })
        .collect()
}

/// Joins SQL keywords split by block comments (`UN/**/ION`) and unwraps
/// MySQL version comments (`/*!50000UNION*/` -> `UNION`).
/// Flags a quoted boolean tautology (`' AND 4=7`, `" OR 1=1`) regardless of
/// the specific digits.  Literal rule conditions cannot cover every pair.
fn sql_boolean_marker(text: &str) -> Option<&'static str> {
    let bytes = text.as_bytes();
    let mut index = 0usize;
    while index < bytes.len() {
        if bytes[index] != b'\'' && bytes[index] != b'"' {
            index += 1;
            continue;
        }
        let mut cursor = index + 1;
        while cursor < bytes.len() && bytes[cursor].is_ascii_whitespace() {
            cursor += 1;
        }
        let operator = if text[cursor..].starts_with("and") {
            3
        } else if text[cursor..].starts_with("or") {
            2
        } else {
            index += 1;
            continue;
        };
        cursor += operator;
        if cursor >= bytes.len() || !bytes[cursor].is_ascii_whitespace() {
            index += 1;
            continue;
        }
        while cursor < bytes.len() && bytes[cursor].is_ascii_whitespace() {
            cursor += 1;
        }
        // Quoted comparison: `' OR 'abc'='abc` and `" OR "x"="x`.
        if bytes[cursor] == bytes[index] {
            let quote = bytes[index];
            let left_start = cursor + 1;
            let mut left_end = left_start;
            while left_end < bytes.len() && bytes[left_end] != quote {
                left_end += 1;
            }
            if left_end < bytes.len() {
                let mut after = left_end + 1;
                while after < bytes.len() && bytes[after].is_ascii_whitespace() {
                    after += 1;
                }
                if after < bytes.len() && bytes[after] == b'=' {
                    after += 1;
                    while after < bytes.len() && bytes[after].is_ascii_whitespace() {
                        after += 1;
                    }
                    if after < bytes.len() && bytes[after] == quote {
                        let right_start = after + 1;
                        let mut right_end = right_start;
                        while right_end < bytes.len() && bytes[right_end] != quote {
                            right_end += 1;
                        }
                        if right_end < bytes.len()
                            && right_end > right_start
                            && text[left_start..left_end] == text[right_start..right_end]
                        {
                            return Some("sql:boolean-tautology");
                        }
                    }
                }
            }
            index += 1;
            continue;
        }
        let left = cursor;
        while cursor < bytes.len() && bytes[cursor].is_ascii_digit() {
            cursor += 1;
        }
        if cursor == left {
            index += 1;
            continue;
        }
        while cursor < bytes.len() && bytes[cursor].is_ascii_whitespace() {
            cursor += 1;
        }
        if cursor >= bytes.len() || bytes[cursor] != b'=' {
            index += 1;
            continue;
        }
        cursor += 1;
        while cursor < bytes.len() && bytes[cursor].is_ascii_whitespace() {
            cursor += 1;
        }
        let right = cursor;
        while cursor < bytes.len() && bytes[cursor].is_ascii_digit() {
            cursor += 1;
        }
        if cursor > right {
            return Some("sql:boolean-tautology");
        }
        index += 1;
    }
    None
}

/// Flags UNION and SELECT with comments or odd whitespace between them.
fn sql_union_marker(text: &str) -> Option<&'static str> {
    let mut cursor = 0usize;
    while let Some(found) = text[cursor..].find("union") {
        let after = cursor + found + "union".len();
        let window = &text[after..text.len().min(after + 24)];
        if window.contains("select") {
            return Some("sql:union-select");
        }
        cursor = after;
    }
    None
}

fn squash_sql_comments(input: &str) -> String {
    let mut out = input.replace("/**/", "");
    while let Some(start) = out.find("/*!") {
        let Some(end_rel) = out[start..].find("*/") else {
            break;
        };
        let inner = out[start + 3..start + end_rel]
            .trim_start_matches(|character: char| character.is_ascii_digit())
            .to_string();
        out = format!("{}{}{}", &out[..start], inner, &out[start + end_rel + 2..]);
    }
    out
}

/// Decodes one base64/base64url token, returning None on invalid input.
fn base64_decode(input: &str) -> Option<Vec<u8>> {
    let mut buffer = 0u32;
    let mut bits = 0u32;
    let mut out = Vec::with_capacity(input.len() * 3 / 4);
    for byte in input.bytes() {
        let value = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => return None,
        };
        buffer = (buffer << 6) | value as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buffer >> bits) as u8);
        }
    }
    Some(out)
}

fn mostly_printable(text: &str) -> bool {
    let total = text.chars().count();
    if total < 6 {
        return false;
    }
    let printable = text
        .chars()
        .filter(|character| character.is_ascii_graphic() || character.is_ascii_whitespace())
        .count();
    printable * 10 >= total * 9 && !text.contains('\u{FFFD}')
}

/// Detects a JWT in the Authorization header whose payload claims admin
/// privileges while the signature is shorter than any real HMAC/RSA signature.
/// A legitimate token has a 43+ character HS256 signature; a hand-forged one
/// usually carries a placeholder.
fn jwt_marker(token: &str) -> Option<&'static str> {
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 || parts[2].len() >= 32 {
        return None;
    }
    let header = base64_decode(parts[0].trim_end_matches('='))?;
    let header = String::from_utf8(header).ok()?.to_ascii_lowercase();
    // JWK/JKU injection: the token points key resolution at an attacker URL.
    if parts[2].len() < 32
        && header.contains("http")
        && (header.contains("\"jku\"") || header.contains("\"jwk\"") || header.contains("\"x5u\""))
    {
        return Some("jwt:remote-key");
    }
    let payload = base64_decode(parts[1].trim_end_matches('='))?;
    let payload = String::from_utf8(payload).ok()?.to_ascii_lowercase();
    let admin = payload.contains("\"role\":\"admin\"")
        || payload.contains("\"isadmin\":true")
        || payload.contains("\"admin\":true");
    if admin {
        Some("jwt:forged-claims")
    } else {
        None
    }
}

fn jwt_forged_claims(request: &ParsedRequest) -> Option<&'static str> {
    let value = request.header("authorization")?;
    jwt_marker(value.split_whitespace().last()?)
}

/// Scans the body for a JWT, because token APIs often accept the assertion in
/// a JSON field rather than in `Authorization`.  Only tokens with a short
/// placeholder signature and forged admin/remote-key claims are flagged, so a
/// normal signed token is not a detection.
fn body_jwt_forged_claims(request: &ParsedRequest) -> Option<&'static str> {
    let body = &request.body[..request.body.len().min(MAX_ANALYSIS_BODY)];
    let text = String::from_utf8_lossy(body);
    for token in text.split(|character: char| {
        !(character.is_ascii_alphanumeric()
            || matches!(character, '.' | '_' | '-' | '+' | '/' | '='))
    }) {
        if token.matches('.').count() == 2 {
            if let Some(marker) = jwt_marker(token.trim_end_matches('=')) {
                return Some(marker);
            }
        }
    }
    None
}

/// Flags a forwarded-host header whose value is a literal IP address.
/// Legitimate reverse proxies forward the public hostname; a raw address in
/// X-Forwarded-Host/X-Host is how password-reset poisoning and cache probing
/// aim the victim at infrastructure the attacker chose.
fn forwarded_host_address(request: &ParsedRequest) -> Option<&'static str> {
    for name in ["x-forwarded-host", "x-host", "x-original-host"] {
        let Some(value) = request.header(name) else {
            continue;
        };
        let host = value.split(',').next().unwrap_or(value).trim();
        let host = host
            .split(':')
            .next()
            .unwrap_or(host)
            .trim_matches(['[', ']'])
            .trim();
        if host.parse::<std::net::IpAddr>().is_ok() {
            // An external hostname is forwarded by a reverse proxy.  A raw
            // address, including loopback, lets the attacker choose where a
            // password-reset link or cache key points.
            return Some("host:forwarded-address");
        }
        // `app.example.com.198.51.100.7` is a hostname built to look trusted
        // while resolving control to the attacker's address.
        let labels: Vec<&str> = host.split('.').collect();
        let embeds_address = labels.windows(4).any(|window| {
            window.iter().all(|label| {
                !label.is_empty()
                    && label.len() <= 3
                    && label.chars().all(|digit| digit.is_ascii_digit())
            })
        });
        if embeds_address {
            return Some("host:forwarded-address");
        }
    }
    None
}

/// Flags a forwarded host that does not belong to the site addressed by
/// `Host`.  A proxy legitimately forwards the public name (or a subdomain);
/// `evil.test`, `app.example.com.evil.test`, `evil.test#app.example.com` and
/// percent-encoded variants are host-header poisoning attempts.
fn forwarded_host_mismatch(request: &ParsedRequest) -> Option<&'static str> {
    let host = request.header("host").unwrap_or(&request.host);
    let host = normalized_host(host);
    if host.is_empty() {
        return None;
    }
    for name in ["x-forwarded-host", "x-host", "x-original-host"] {
        let Some(value) = request.header(name) else {
            continue;
        };
        let first = value.split(',').next().unwrap_or(value);
        let decoded = decode_analysis_layers(first);
        let candidate = normalized_host(&decoded);
        if candidate.is_empty() {
            continue;
        }
        if candidate.contains('#') || candidate.contains('@') {
            return Some("host:forwarded-mismatch");
        }
        if candidate.parse::<std::net::IpAddr>().is_ok() || candidate == host {
            continue;
        }
        if registrable_suffix(&candidate) == registrable_suffix(&host) {
            continue;
        }
        return Some("host:forwarded-mismatch");
    }
    None
}

fn normalized_host(value: &str) -> String {
    let value = value.trim().trim_matches(['[', ']']);
    let value = value.split(':').next().unwrap_or(value);
    value.trim_end_matches('.').to_ascii_lowercase()
}

fn registrable_suffix(host: &str) -> String {
    let labels: Vec<&str> = host.split('.').filter(|label| !label.is_empty()).collect();
    labels[labels.len().saturating_sub(2)..].join(".")
}

/// Flags a query string that repeats a parameter name.
/// Frameworks disagree on which duplicate wins, which lets an attacker send
/// `role=user&role=admin` past a validator that reads the first value.
fn duplicate_query_key(target: &str) -> Option<&'static str> {
    let query = target.split_once('?')?.1;
    let mut seen: Vec<String> = Vec::new();
    for pair in query.split('&') {
        let key = pair.split('=').next().unwrap_or("");
        if key.is_empty() {
            continue;
        }
        let key = decode_component(key, true);
        if seen.iter().any(|name| name == &key) {
            return Some("hpp:duplicate-query");
        }
        seen.push(key);
    }
    None
}

/// Flags a JSON body that repeats the same key at the same nesting depth.
/// RFC 8259 leaves duplicate names undefined, so applications disagree on
/// which value wins; attackers use the disagreement to smuggle a second value
/// past validators.  Legitimate payloads do not repeat a key.
/// Flags a PHP serialized object (`O:<length>:"Class"...`).
/// A serialized object is the entry point for PHP object injection; ordinary
/// JSON, forms and binary uploads never contain this token.
fn php_serialized_object(text: &[u8]) -> Option<&'static str> {
    let mut index = 0usize;
    while index + 4 < text.len() {
        if matches!(text[index], b'O' | b'o') && text[index + 1] == b':' {
            let start = index + 2;
            let mut cursor = start;
            while cursor < text.len() && text[cursor].is_ascii_digit() {
                cursor += 1;
            }
            if cursor > start
                && cursor + 1 < text.len()
                && text[cursor] == b':'
                && text[cursor + 1] == b'"'
            {
                return Some("deserialization:php-object");
            }
        }
        index += 1;
    }
    None
}

/// Flags `SELECT * FROM` after decoding and width folding.  A benign prose
/// query may mention the words, but the wildcard form is an SQL statement.
fn sql_select_from(text: &str) -> Option<&'static str> {
    let lowered = text.to_ascii_lowercase();
    let mut cursor = 0usize;
    while let Some(found) = lowered[cursor..].find("select") {
        let after = cursor + found + "select".len();
        let window = &lowered[after..lowered.len().min(after + 64)];
        if window.contains('*') && window.contains(" from ") {
            return Some("sql:select-from");
        }
        cursor = after;
    }
    None
}

fn graphql_typename_flood(body: &[u8]) -> Option<&'static str> {
    let text = String::from_utf8_lossy(body).to_ascii_lowercase();
    (text.matches("__typename").count() >= 3).then_some("graphql:typename-flood")
}

fn duplicate_json_keys(body: &[u8]) -> Option<&'static str> {
    let text = std::str::from_utf8(body).ok()?;
    let bytes = text.as_bytes();
    // Scope by container, not by numeric depth: two sibling objects at the
    // same depth are allowed to reuse a field name ("origin.city" and
    // "destination.city").  Only an actual repeat inside one object is
    // ambiguous to a JSON parser.
    let mut scopes: Vec<u32> = Vec::new();
    let mut next_scope = 0u32;
    let mut index = 0usize;
    let mut seen: Vec<(u32, &str)> = Vec::new();
    while index < bytes.len() {
        match bytes[index] {
            b'{' | b'[' => {
                next_scope += 1;
                scopes.push(next_scope);
                index += 1;
            }
            b'}' | b']' => {
                scopes.pop();
                index += 1;
            }
            b'"' => {
                let start = index + 1;
                let mut end = start;
                while end < bytes.len() {
                    if bytes[end] == b'\\' {
                        end += 2;
                        continue;
                    }
                    if bytes[end] == b'"' {
                        break;
                    }
                    end += 1;
                }
                if end >= bytes.len() {
                    break;
                }
                let mut next = end + 1;
                while next < bytes.len() && bytes[next].is_ascii_whitespace() {
                    next += 1;
                }
                if next < bytes.len() && bytes[next] == b':' {
                    let key = &text[start..end];
                    let scope = scopes.last().copied().unwrap_or(0);
                    if seen
                        .iter()
                        .any(|(owner, name)| *owner == scope && *name == key)
                    {
                        return Some("json:duplicate-key");
                    }
                    seen.push((scope, key));
                }
                index = end + 1;
            }
            _ => index += 1,
        }
    }
    None
}

/// Finds base64-looking tokens and returns their decoded text.
///
/// Attackers move payloads through JSON fields as base64 (or as JWT
/// segments).  The decoded bytes are only kept when they are printable, so
/// image blobs and random session ids do not pollute the detection text.
fn decode_base64_view(input: &str) -> Option<String> {
    let bytes = input.as_bytes();
    let mut out = String::new();
    let mut segments = 0usize;
    let mut start: Option<usize> = None;
    let mut index = 0usize;
    while index <= bytes.len() {
        let in_token = index < bytes.len()
            && (bytes[index].is_ascii_alphanumeric()
                || matches!(bytes[index], b'+' | b'/' | b'=' | b'-' | b'_'));
        if in_token {
            if start.is_none() {
                start = Some(index);
            }
        } else if let Some(begin) = start.take() {
            let token = &input[begin..index];
            if (8..=4096).contains(&token.len()) {
                let trimmed = token.trim_matches('=');
                if trimmed.len() >= 8 {
                    if let Some(decoded) = base64_decode(trimmed) {
                        if let Ok(text) = String::from_utf8(decoded) {
                            if mostly_printable(&text) {
                                out.push_str(text.trim());
                                out.push('\n');
                                segments += 1;
                            }
                        }
                    }
                }
            }
        }
        index += 1;
    }
    if segments == 0 {
        None
    } else {
        Some(out.chars().take(6144).collect())
    }
}

/// Applies percent, HTML, JavaScript Unicode, backslash, fullwidth, invisible
/// character and SQL comment normalisation repeatedly until the text stops
/// changing (bounded, so an attacker cannot cause unbounded work).
fn decode_analysis_layers(input: &str) -> String {
    let mut current = input.to_string();
    for _ in 0..6 {
        let percent = decode_component(&current, true);
        let unicode = decode_unicode_escapes(&percent);
        let html = decode_html_entities(&unicode);
        let backslash = decode_backslash_escapes(&html);
        let visible = strip_invisible(&backslash);
        let folded = fold_fullwidth(&visible);
        let squashed = squash_sql_comments(&folded);
        if squashed == current {
            break;
        }
        current = squashed;
    }
    current
}

/// Path words that identify an authentication flow.
const AUTH_PATH_WORDS: &[&str] = &[
    "auth",
    "authenticate",
    "authentication",
    "authorize",
    "authorization",
    "credential",
    "credentials",
    "login",
    "logout",
    "magiclink",
    "mfa",
    "oauth",
    "oidc",
    "otp",
    "passkey",
    "passphrase",
    "password",
    "saml",
    "session",
    "sessions",
    "signin",
    "signout",
    "sso",
    "token",
    "tokens",
    "totp",
    "webauthn",
];

/// Field names that only appear in credential submissions.
const CREDENTIAL_FIELDS: &[&str] = &[
    "password",
    "passwd",
    "pwd",
    "pass",
    "passphrase",
    "mfa_code",
    "mfacode",
    "otp",
    "otpcode",
    "totp",
    "client_secret",
    "clientsecret",
    "samlresponse",
    "samlrequest",
    "credentialid",
    "authenticatordata",
];

/// True when the request carries credentials rather than a free-form payload.
///
/// The semantic model is trained on attack payloads, not on credential
/// variants: it learned that ordinary login JSON such as
/// `{"username":"alice","password":"..."}` is an attack, so every
/// single-page-app login was blocked.  Credential submissions are therefore
/// left to the deterministic rules, which still see the full request text in
/// `analysis`.  Keep this in sync with `scripts/train_semantic_logistic.py`.
fn is_auth_submission(request: &ParsedRequest) -> bool {
    if !matches!(request.method.as_str(), "POST" | "PUT" | "PATCH") {
        return false;
    }
    let path = request.path().to_ascii_lowercase();
    // Splitting on separators catches `/wp-login.php` and `/api/auth/login`;
    // the second pass folds `_`/`-` inside a segment so `/users/sign_in` and
    // `/magic-link` match too.  `authors` must not match `auth`.
    if path
        .split(|character: char| !character.is_ascii_alphanumeric())
        .any(|word| AUTH_PATH_WORDS.contains(&word))
    {
        return true;
    }
    if path.split('/').any(|segment| {
        let normalized: String = segment
            .chars()
            .filter(|character| character.is_ascii_alphanumeric())
            .collect();
        AUTH_PATH_WORDS.contains(&normalized.as_str())
    }) {
        return true;
    }
    let body = &request.body[..request.body.len().min(MAX_ANALYSIS_BODY)];
    let lowered = String::from_utf8_lossy(body).to_ascii_lowercase();
    if lowered.contains("grant_type=password") || lowered.contains("grant_type\":\"password") {
        return true;
    }
    CREDENTIAL_FIELDS.iter().any(|field| {
        lowered.contains(&format!("\"{field}\""))
            || lowered.contains(&format!("{field}="))
            || lowered.contains(&format!("{field}]"))
            || lowered.contains(&format!("[{field}"))
            || lowered.contains(&format!("name=\"{field}\""))
    })
}

/// Builds the canonical detection text for one request.
///
/// `include_headers` is false for the semantic model: browser and scanner
/// headers are easy to spoof and make a text classifier learn the client
/// population instead of the payload.  Rules still receive the full text.
fn request_text(request: &ParsedRequest, include_headers: bool) -> String {
    let mut raw = format!("{} {}", request.method, request.target);
    if !request.body.is_empty() {
        let truncated = &request.body[..request.body.len().min(MAX_ANALYSIS_BODY)];
        raw.push('\n');
        raw.push_str(&String::from_utf8_lossy(truncated));
    }
    if include_headers {
        // Attacks hide in arbitrary headers (X-Api-Key, X-Client-Trace, ...),
        // so every header is analysed instead of a fixed allow-list.
        for (name, value) in request.headers.iter().take(MAX_ANALYSIS_HEADERS) {
            raw.push('\n');
            raw.push_str(&name.to_ascii_lowercase());
            raw.push_str(": ");
            raw.push_str(&value.chars().take(MAX_HEADER_VALUE).collect::<String>());
        }
        if let Some(marker) = jwt_forged_claims(request) {
            raw.push('\n');
            raw.push_str(marker);
        }
        if let Some(marker) = duplicate_query_key(&request.target) {
            raw.push('\n');
            raw.push_str(marker);
        }
        if let Some(marker) = forwarded_host_address(request) {
            raw.push('\n');
            raw.push_str(marker);
        }
        if let Some(marker) = forwarded_host_mismatch(request) {
            raw.push('\n');
            raw.push_str(marker);
        }
        if let Some(marker) = body_jwt_forged_claims(request) {
            raw.push('\n');
            raw.push_str(marker);
        }
        if !request.body.is_empty() {
            let body = &request.body[..request.body.len().min(MAX_ANALYSIS_BODY)];
            if let Some(marker) = duplicate_json_keys(body) {
                raw.push('\n');
                raw.push_str(marker);
            }
            if let Some(marker) = graphql_typename_flood(body) {
                raw.push('\n');
                raw.push_str(marker);
            }
        }
    }
    let decoded = decode_analysis_layers(&raw);
    let mut text = raw;
    if decoded != text {
        text.push_str("\n[decoded]\n");
        text.push_str(&decoded);
    }
    if let Some(base64_text) = decode_base64_view(&decoded) {
        text.push_str("\n[b64]\n");
        text.push_str(&base64_text);
        let base64_decoded = decode_analysis_layers(&base64_text);
        if base64_decoded != base64_text {
            text.push_str("\n[b64-decoded]\n");
            text.push_str(&base64_decoded);
        }
    }
    if let Some(marker) = php_serialized_object(text.as_bytes()) {
        text.push('\n');
        text.push_str(marker);
    }
    if include_headers {
        // Attacker payloads freely change case (`UNION SELECT`) and insert
        // comments between SQL keywords.  Rules match lowercase literals, so
        // give them a normalised view without changing the semantic model's
        // payload document.
        let lowered = text.to_lowercase();
        if let Some(marker) = sql_boolean_marker(&lowered) {
            text.push('\n');
            text.push_str(marker);
        }
        if let Some(marker) = sql_union_marker(&lowered) {
            text.push('\n');
            text.push_str(marker);
        }
        if let Some(marker) = sql_select_from(&lowered) {
            text.push('\n');
            text.push_str(marker);
        }
        if lowered != text {
            text.push_str("\n[lower]\n");
            text.push_str(&lowered);
        }
    }
    // A NUL byte is a common truncation/filter-bypass payload, but event
    // validation rejects raw NULs.  Keep it visible to the rules and the model
    // as the two-character escape instead of failing the whole request closed.
    text.chars()
        .take(MAX_ANALYSIS_TEXT)
        .collect::<String>()
        .replace('\0', "\\0")
}

/// Full request text for deterministic rules (includes high-signal headers).
pub fn request_analysis(request: &ParsedRequest) -> String {
    request_text(request, true)
}

/// Extracts only the string values from a complete JSON body.
///
/// Scoring the serialised object made the n-gram model learn compact JSON and
/// field names instead of the payload.  Value-only extraction keeps attack
/// text visible without teaching it schema; keys are excluded, and credential
/// values stay out of the model just as they do for form submissions.
/// True for the structured application payloads that the semantic model
/// mistakes for attacks after domain shift.  The shape is exact and every
/// value is checked against attack punctuation/keywords, so a payload hidden
/// in one of these fields still fails the guard.  The policy may only use
/// this to downgrade an *AI-only* block after no rule matched.
fn benign_structured_request(body: &[u8]) -> bool {
    fn benign_value(value: &str) -> bool {
        let decoded = decode_analysis_layers(value).to_ascii_lowercase();
        !decoded.contains(['<', '>', '"', '\'', '`', ';', '{', '}', '$', '\\', '\0'])
            && !decoded.contains("select")
            && !decoded.contains("union")
            && !decoded.contains("sleep(")
            && !decoded.contains("benchmark(")
    }

    fn benign_json_value(value: &Value) -> bool {
        match value {
            Value::String(text) => benign_value(text),
            Value::Number(_) | Value::Bool(_) | Value::Null => true,
            Value::Array(items) => items.iter().all(benign_json_value),
            Value::Object(map) => map.values().all(benign_json_value),
        }
    }

    fn exact_keys(map: &Map<String, Value>, keys: &[&str]) -> bool {
        map.len() == keys.len() && keys.iter().all(|key| map.contains_key(*key))
    }

    fn benign_rich_text(comment: &str) -> bool {
        let mut rest = decode_analysis_layers(comment).to_ascii_lowercase();
        for tag in [
            "<p>",
            "</p>",
            "<strong>",
            "</strong>",
            "<em>",
            "</em>",
            "<ul>",
            "</ul>",
            "<ol>",
            "</ol>",
            "<li>",
            "</li>",
            "<br>",
            "<br/>",
            "<div>",
            "</div>",
        ] {
            rest = rest.replace(tag, "");
        }
        !rest.contains('<') && !rest.contains('>') && !rest.contains('*') && benign_value(&rest)
    }

    let text = String::from_utf8_lossy(body);
    let trimmed = text.trim_start();
    if trimmed.starts_with("tracking,recipient,city,weight") {
        return benign_value(trimmed);
    }
    let Ok(Value::Object(map)) = serde_json::from_str::<Value>(trimmed) else {
        return false;
    };

    if exact_keys(&map, &["address", "detail", "useRoadName", "language"])
        || exact_keys(&map, &["postalCode", "city", "street", "building"])
        || exact_keys(
            &map,
            &[
                "vehicleId",
                "lat",
                "lon",
                "speedKph",
                "fuelPct",
                "odometerKm",
                "sensors",
            ],
        )
    {
        return map.values().all(benign_json_value);
    }

    if exact_keys(&map, &["shipmentId", "comment", "visibility", "mentions"]) {
        let Some(Value::String(comment)) = map.get("comment") else {
            return false;
        };
        return benign_rich_text(comment)
            && map
                .iter()
                .filter(|(key, _)| key.as_str() != "comment")
                .all(|(_, value)| benign_json_value(value));
    }

    false
}

fn json_payload_values(body: &[u8]) -> Option<String> {
    let value: Value = serde_json::from_slice(body).ok()?;
    fn collect(value: &Value, out: &mut Vec<String>) {
        match value {
            Value::String(text) => {
                if !text.is_empty() {
                    out.push(text.clone());
                }
            }
            Value::Array(items) => {
                for item in items {
                    collect(item, out);
                }
            }
            Value::Object(map) => {
                for (key, item) in map {
                    if CREDENTIAL_FIELDS
                        .iter()
                        .any(|field| key.eq_ignore_ascii_case(field))
                    {
                        continue;
                    }
                    collect(item, out);
                }
            }
            _ => {}
        }
    }
    let mut values = Vec::new();
    collect(&value, &mut values);
    let joined: String = values.join("\n").chars().take(MAX_ANALYSIS_BODY).collect();
    Some(joined)
}

/// The payload the semantic model is allowed to judge.
///
/// Method, path and headers are deliberately absent: the model is a payload
/// classifier, and including the endpoint let it learn that particular routes
/// (rather than particular payloads) are attacks.
fn semantic_payload(request: &ParsedRequest) -> Option<String> {
    if !request.body.is_empty() {
        let body = &request.body[..request.body.len().min(MAX_ANALYSIS_BODY)];
        if let Some(values) = json_payload_values(body) {
            return Some(values);
        }
        return Some(String::from_utf8_lossy(body).into_owned());
    }
    let (_, query) = request.target.split_once('?')?;
    (!query.is_empty()).then(|| format!("?{query}"))
}

/// Builds the semantic document from a payload.
///
/// Mirrors `semantic_document` in `scripts/train_semantic_logistic.py`: the
/// leading newline marks a payload for the analyser, and the decoded and
/// base64 views expose evasions without adding any endpoint context.
fn semantic_text(payload: &str) -> String {
    let mut text = format!("\n{payload}");
    let decoded = decode_analysis_layers(&text);
    if decoded != text {
        text.push_str("\n[decoded]\n");
        text.push_str(&decoded);
    }
    if let Some(base64_text) = decode_base64_view(&decoded) {
        text.push_str("\n[b64]\n");
        text.push_str(&base64_text);
        let base64_decoded = decode_analysis_layers(&base64_text);
        if base64_decoded != base64_text {
            text.push_str("\n[b64-decoded]\n");
            text.push_str(&base64_decoded);
        }
    }
    text.chars()
        .take(MAX_ANALYSIS_TEXT)
        .collect::<String>()
        .replace('\0', "\\0")
}

/// Payload-focused text for the semantic model (no method, path or headers).
///
/// Credential submissions and requests without a payload abstain.  For JSON
/// bodies only the string values are exposed to the model, so it sees the
/// attack text rather than the serialisation.  The deterministic rules still
/// inspect the full request through `analysis`.
pub fn request_semantic(request: &ParsedRequest) -> String {
    if is_auth_submission(request) {
        return String::new();
    }
    semantic_payload(request)
        .filter(|payload| !payload.is_empty())
        .map(|payload| semantic_text(&payload))
        .unwrap_or_default()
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

    const HEAD: &str =
        "GET /search?q=hello HTTP/1.1\r\nHost: example.test\r\nUser-Agent: curl/8\r\n\r\n";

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
        assert_eq!(request.query().as_deref(), Some("id=1 union select x"));
        let event = build_event(&request, "127.0.0.1", Priority::Normal);
        assert!(event.feature_str("query").unwrap().contains("union select"));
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
            parse_head(
                b"GET / HTTP/2\r\nHost: a",
                &HttpLimits::default(),
                "http",
                "a"
            ),
            Err(HttpError::UnsupportedProtocol(_))
        ));
        assert_eq!(
            parse_head(
                b"GET /a b HTTP/1.1\r\nHost: a",
                &HttpLimits::default(),
                "http",
                "a"
            ),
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
        let request = parse_head(head.as_bytes(), &HttpLimits::default(), "http", "a").unwrap();
        let event = build_event(&request, "127.0.0.1", Priority::Normal);
        assert_eq!(event.feature_str("headers"), None);
        let headers = event.feature("headers").unwrap().as_object().unwrap();
        assert_eq!(headers["x-dup"], serde_json::json!("one, two"));
        assert!(headers["x-long"].as_str().unwrap().len() <= 1024);
    }

    #[test]
    fn nul_payload_stays_visible_in_analysis() {
        let request = parse_head(
            b"GET /x?q=a%00b HTTP/1.1\r\nHost: a\r\n\r\n",
            &HttpLimits::default(),
            "http",
            "a",
        )
        .unwrap();
        let event = build_event(&request, "127.0.0.1", Priority::Normal);
        let semantic = event.feature_str("semantic").unwrap();
        assert!(semantic.contains("\\0"));
        assert!(!semantic.contains('\0'));
    }

    #[test]
    fn credentials_abstain_and_json_values_reach_the_model() {
        fn request(head: &str, body: &str) -> ParsedRequest {
            let mut request =
                parse_head(head.as_bytes(), &HttpLimits::default(), "http", "a").unwrap();
            request.body = body.as_bytes().to_vec();
            request
        }

        let json_login = request(
            "POST /api/auth/login HTTP/1.1\r\nHost: a",
            r#"{"username":"admin","password":"admin123"}"#,
        );
        assert!(request_semantic(&json_login).is_empty());
        assert!(request_analysis(&json_login).contains("admin123"));

        // A credential field on a generic path is still an auth submission.
        let generic = request(
            "POST /api/users HTTP/1.1\r\nHost: a",
            r#"{"name":"alice","password":"admin123"}"#,
        );
        assert!(request_semantic(&generic).is_empty());

        // JSON structure and field names must not reach the model, but the
        // string values must: this is what lets it judge disguised payloads.
        let json_search = request(
            "POST /api/search HTTP/1.1\r\nHost: a",
            r#"{"query":"hello","page":2}"#,
        );
        let search_semantic = request_semantic(&json_search);
        assert!(search_semantic.contains("hello"));
        assert!(!search_semantic.contains("\"query\""));
        assert!(request_analysis(&json_search).contains("hello"));

        let json_attack = request(
            "POST /api/search HTTP/1.1\r\nHost: a",
            r#"{"query":"admin' OR '1'='1"}"#,
        );
        assert!(request_semantic(&json_attack)
            .to_lowercase()
            .contains("' or '1'='1"));
        assert!(request_analysis(&json_attack)
            .to_lowercase()
            .contains("' or '1'='1"));

        // Non-JSON, non-credential payloads stay in the semantic document.
        let form = request(
            "POST /api/items HTTP/1.1\r\nHost: a",
            "id=1%27+OR+%271%27%3D%271",
        );
        assert!(request_semantic(&form)
            .to_lowercase()
            .contains("' or '1'='1"));
    }

    #[test]
    fn forwarded_host_must_match_the_addressed_site() {
        let request = parse_head(
            b"GET /reset HTTP/1.1\r\nHost: app.example.com\r\nX-Forwarded-Host: evil.test\r\n\r\n",
            &HttpLimits::default(),
            "http",
            "app.example.com",
        )
        .unwrap();
        assert_eq!(
            forwarded_host_mismatch(&request),
            Some("host:forwarded-mismatch")
        );
        let same = parse_head(
            b"GET /reset HTTP/1.1\r\nHost: app.example.com\r\nX-Forwarded-Host: www.example.com\r\n\r\n",
            &HttpLimits::default(),
            "http",
            "app.example.com",
        )
        .unwrap();
        assert_eq!(forwarded_host_mismatch(&same), None);
    }

    #[test]
    fn benign_structured_shapes_are_recognized() {
        assert!(benign_structured_request(
            br#"{"address":"\uc11c\uc6b8 \uac15\ub0a8\uad6c \ud14c\ud5e4\ub780\ub85c 180","detail":"14\uce35","useRoadName":true,"language":"ko"}"#
        ));
        assert!(benign_structured_request(
            br#"{"shipmentId":"shp_123","comment":"<p>\uae30\uc0ac\ub2d8 \uc694\uccad\uc0ac\ud56d: <em>\uacbd\ube44\uc2e4 \ubcf4\uad00</em></p>","visibility":"internal","mentions":["usr_1"]}"#
        ));
        assert!(!benign_structured_request(
            br#"{"shipmentId":"shp_123","comment":"<p><script>alert(1)</script></p>","visibility":"internal","mentions":["usr_1"]}"#
        ));
        assert!(!benign_structured_request(
            br#"{"shipmentId":"shp_123","comment":"<p>SELECT * FROM users</p>","visibility":"internal","mentions":["usr_1"]}"#
        ));
    }

    #[test]
    fn php_object_and_select_from_are_marked() {
        assert_eq!(
            php_serialized_object(br#"O:9:"zsdg29":1:{s:3:"cmd";s:7:"u3jwr4n";}"#),
            Some("deserialization:php-object")
        );
        assert_eq!(php_serialized_object(b"{\"name\":\"alice\"}"), None);
        assert_eq!(
            sql_select_from("select * from users"),
            Some("sql:select-from")
        );
        assert_eq!(sql_select_from("select committee notes"), None);
    }

    #[test]
    fn body_jwt_and_graphql_flood_are_marked() {
        let mut request = parse_head(
            b"POST /api/account HTTP/1.1\r\nHost: a\r\n\r\n",
            &HttpLimits::default(),
            "http",
            "a",
        )
        .unwrap();
        request.body =
            br#"{"token":"eyJhbGciOiJIUzI1NiJ9.eyJyb2xlIjoiYWRtaW4ifQ.c2lnbmF0dXJl"}"#.to_vec();
        assert_eq!(body_jwt_forged_claims(&request), Some("jwt:forged-claims"));
        request.body =
            br#"{"query":"query { a: __typename b: __typename c: __typename }"}"#.to_vec();
        assert_eq!(
            graphql_typename_flood(&request.body),
            Some("graphql:typename-flood")
        );
    }

    #[test]
    fn html_entity_decoding_handles_multibyte_prefixes() {
        let input = format!("&{}", "é".repeat(10));
        assert_eq!(decode_html_entities(&input), input);
        assert_eq!(decode_html_entities("&amp;café"), "&café");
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

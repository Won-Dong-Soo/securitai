//! Securitai Security — web protection: HTTP parsing and normalisation.
//!
//! This crate does not decide anything. It turns bytes into a validated
//! [`ParsedRequest`] and from that into a [`SecurityEvent`] the engine already
//! understands, so the same rules, risk and policy code protects HTTP traffic.
//!
//! Two deployment shapes use it (spec §6.2):
//!
//! 1. **reverse proxy** — `securitai-proxy` terminates the connection, inspects
//!    the request and either forwards it or answers 403,
//! 2. **application middleware** — an application calls
//!    [`inspect`] in-process before handling a request.
//!
//! Parsing is defensive: bounded header count/line length, bounded body,
//! no request smuggling via conflicting `Content-Length`/`Transfer-Encoding`,
//! and every offset access is checked. It never trusts attacker-supplied
//! lengths.

pub mod http;
pub mod response;

pub use http::{
    build_event, declared_content_length, decode_component, inspect, parse_head, request_analysis,
    request_semantic, HttpError, HttpLimits, ParsedRequest, DEFAULT_HEADER_LIMIT, DEFAULT_MAX_BODY,
    DEFAULT_MAX_HEADERS,
};
pub use response::{
    build_response_event, decode_for_analysis, parse_response_head, redact_headers, ParsedResponse,
    SENSITIVE_HEADERS,
};

/// Normalised request plus the event built from it.
#[derive(Debug, Clone)]
pub struct Inspection {
    pub request: ParsedRequest,
    pub event: securitai_core::SecurityEvent,
}

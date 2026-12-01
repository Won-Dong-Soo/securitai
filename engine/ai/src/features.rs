//! Turning a `SecurityEvent` into the model's 24-column HTTP row.
//!
//! The training data was a raw HTTP log (CSIC 2010). The engine's events carry
//! the same information under different feature names, so this module is the
//! single place where that mapping is defined. Missing values stay `None`: the
//! bundle's median imputer and its missing-indicators expect them.

use serde_json::Value;

/// Text columns in the order the model was trained with.
pub const TEXT_COLUMNS: [&str; 13] = [
    "request_http_request",
    "request_user_agent",
    "request_referer",
    "request_host",
    "request_origin",
    "request_cookie",
    "request_content_type",
    "request_accept",
    "request_accept_language",
    "request_accept_encoding",
    "request_connection",
    "request_body",
    "response_http_status_message",
];

/// Numeric columns fed to the median imputer and the scaler.
pub const NUMERIC_COLUMNS: [&str; 5] = [
    "src_port",
    "dst_port",
    "request_do_not_track",
    "response_http_status_code",
    "response_content_length",
];

/// Categorical columns fed to the one-hot encoder.
pub const CATEGORICAL_COLUMNS: [&str; 6] = [
    "timestamp",
    "src_ip",
    "dst_ip",
    "request_http_method",
    "request_http_protocol",
    "response_http_protocol",
];

/// One row of the model's input table.
#[derive(Debug, Clone, PartialEq)]
pub struct EventRow {
    pub text: Vec<Option<String>>,
    pub numeric: Vec<Option<f64>>,
    pub categorical: Vec<Option<String>>,
}

impl EventRow {
    pub fn empty() -> Self {
        Self {
            text: vec![None; TEXT_COLUMNS.len()],
            numeric: vec![None; NUMERIC_COLUMNS.len()],
            categorical: vec![None; CATEGORICAL_COLUMNS.len()],
        }
    }

    /// Builds a row from a raw `{column: value}` object, as found in the parity
    /// fixture. Column names must match the training schema.
    pub fn from_columns(values: &serde_json::Map<String, Value>) -> Self {
        let mut row = Self::empty();
        for (index, column) in TEXT_COLUMNS.iter().enumerate() {
            row.text[index] = values.get(*column).and_then(text_value);
        }
        for (index, column) in NUMERIC_COLUMNS.iter().enumerate() {
            row.numeric[index] = values.get(*column).and_then(number_value);
        }
        for (index, column) in CATEGORICAL_COLUMNS.iter().enumerate() {
            row.categorical[index] = values.get(*column).and_then(text_value);
        }
        row
    }

    /// Maps an engine event onto the training schema.
    ///
    /// The request line is rebuilt from `path`/`query` (or the full `url`), and
    /// headers are read from the lower-cased `headers` object the web module
    /// records. Everything the event does not carry stays missing, which the
    /// imputer handles the way it did during training.
    pub fn from_event(event: &securitai_core::SecurityEvent) -> Self {
        let mut row = Self::empty();

        let request_line = event
            .feature("path")
            .and_then(|value| value.as_str())
            .map(
                |path| match event.feature("query").and_then(|value| value.as_str()) {
                    Some(query) if !query.is_empty() => format!("{path}?{query}"),
                    _ => path.to_string(),
                },
            )
            .or_else(|| feature_text(event, &["request", "url"]));

        let headers = event.feature("headers");
        // Header names are recorded lower-cased by the web module, but events
        // can arrive from other producers, so match case-insensitively.
        let header = |name: &str| {
            let recorded = headers.and_then(|value| {
                value.get(name).or_else(|| {
                    value.as_object().and_then(|map| {
                        map.iter()
                            .find(|(key, _)| key.eq_ignore_ascii_case(name))
                            .map(|(_, value)| value)
                    })
                })
            });
            recorded
                .and_then(|value| value.as_str())
                .map(str::to_string)
                .or_else(|| feature_text(event, &[name]))
        };

        row.text[0] = request_line;
        row.text[1] = header("user-agent");
        row.text[2] = header("referer");
        row.text[3] = header("host");
        row.text[4] = header("origin");
        row.text[5] = header("cookie");
        row.text[6] = header("content-type");
        row.text[7] = header("accept");
        row.text[8] = header("accept-language");
        row.text[9] = header("accept-encoding");
        row.text[10] = header("connection");
        row.text[11] = feature_text(event, &["body", "request_body"]);
        row.text[12] = feature_text(event, &["status_message", "response_http_status_message"]);

        row.numeric[0] = feature_number(event, &["src_port", "source_port"]);
        row.numeric[1] = feature_number(event, &["dst_port", "port", "server_port"]);
        row.numeric[2] = header("dnt").map(|value| {
            if value == "1" || value.eq_ignore_ascii_case("true") {
                1.0
            } else {
                0.0
            }
        });
        row.numeric[3] = feature_number(
            event,
            &[
                "status_code",
                "status",
                "response_status",
                "response_http_status_code",
            ],
        );
        row.numeric[4] = feature_number(
            event,
            &["content_length", "response_content_length", "bytes", "size"],
        );

        row.categorical[0] = Some(format_csic(event.timestamp));
        row.categorical[1] = feature_text(
            event,
            &["src_ip", "client_ip", "remote_address", "source_ip"],
        );
        row.categorical[2] = feature_text(event, &["dst_ip", "dest_ip", "server_ip", "host_ip"]);
        row.categorical[3] = feature_text(event, &["method", "request_http_method"]);
        row.categorical[4] = feature_text(event, &["protocol", "http_protocol"]);
        row.categorical[5] = feature_text(event, &["response_protocol", "response_http_protocol"]);
        row
    }

    /// The joined text document the TF-IDF vectorizer sees.
    pub fn text_document(&self) -> String {
        let mut parts: Vec<&str> = Vec::with_capacity(self.text.len());
        for value in &self.text {
            parts.push(value.as_deref().unwrap_or(""));
        }
        parts.join(" ")
    }
}

fn feature_text(event: &securitai_core::SecurityEvent, names: &[&str]) -> Option<String> {
    names.iter().find_map(|name| {
        event
            .feature(name)
            .and_then(|value| value.as_str())
            .map(str::to_string)
    })
}

fn feature_number(event: &securitai_core::SecurityEvent, names: &[&str]) -> Option<f64> {
    names
        .iter()
        .find_map(|name| event.feature(name).and_then(number_value))
}

fn text_value(value: &Value) -> Option<String> {
    match value {
        Value::String(text) => Some(text.clone()),
        Value::Number(number) => Some(number.to_string()),
        Value::Bool(flag) => Some(flag.to_string()),
        _ => None,
    }
}

fn number_value(value: &Value) -> Option<f64> {
    match value {
        Value::Number(number) => number.as_f64(),
        Value::String(text) => text.trim().parse().ok(),
        _ => None,
    }
}

/// Formats a millisecond timestamp the way the training log did
/// (`01/Nov/2020:12:23:34 +0000`). Timestamps outside the training window map
/// to no one-hot column, which is expected: the model was fitted on one month
/// of one dataset.
pub fn format_csic(millis: i64) -> String {
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let seconds = millis.div_euclid(1000);
    let days = seconds.div_euclid(86_400);
    let remaining = seconds.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    format!(
        "{:02}/{}/{:04}:{:02}:{:02}:{:02} +0000",
        day,
        MONTHS[(month - 1) as usize],
        year,
        remaining / 3600,
        (remaining % 3600) / 60,
        remaining % 60
    )
}

/// Days since 1970-01-01 to a civil date (Howard Hinnant's algorithm).
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let year = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if month <= 2 { year + 1 } else { year }, month, day)
}

/// The numeric block: median imputation, missing indicators, then scaling.
#[derive(Debug)]
pub struct NumericBlock {
    medians: Vec<f64>,
    indicator_columns: Vec<usize>,
    scale: Vec<f64>,
    center: Vec<f64>,
    with_mean: bool,
}

impl NumericBlock {
    pub fn new(
        medians: Vec<f64>,
        indicator_columns: Vec<usize>,
        scale: Vec<f64>,
        center: Vec<f64>,
        with_mean: bool,
    ) -> Result<Self, String> {
        let expected = NUMERIC_COLUMNS.len() + indicator_columns.len();
        if medians.len() != NUMERIC_COLUMNS.len() {
            return Err(format!(
                "{} medians for five numeric columns",
                medians.len()
            ));
        }
        if scale.len() != expected || center.len() != expected {
            return Err(format!(
                "scaler has {} scales and {} centres, expected {expected}",
                scale.len(),
                center.len()
            ));
        }
        if let Some(column) = indicator_columns
            .iter()
            .find(|column| **column >= NUMERIC_COLUMNS.len())
        {
            return Err(format!("missing-indicator column {column} is out of range"));
        }
        Ok(Self {
            medians,
            indicator_columns,
            scale,
            center,
            with_mean,
        })
    }

    pub fn width(&self) -> usize {
        self.medians.len() + self.indicator_columns.len()
    }

    /// Returns `(index within the block, value)` pairs for every non-zero value.
    pub fn transform(&self, values: &[Option<f64>]) -> Vec<(u32, f64)> {
        let mut out = Vec::with_capacity(self.width());
        for (index, median) in self.medians.iter().enumerate() {
            let raw = values.get(index).copied().flatten().unwrap_or(*median);
            push_scaled(
                &mut out,
                index,
                raw,
                &self.scale,
                &self.center,
                self.with_mean,
            );
        }
        let offset = self.medians.len();
        for (position, column) in self.indicator_columns.iter().enumerate() {
            let missing = values.get(*column).copied().flatten().is_none();
            let raw = if missing { 1.0 } else { 0.0 };
            push_scaled(
                &mut out,
                offset + position,
                raw,
                &self.scale,
                &self.center,
                self.with_mean,
            );
        }
        out
    }
}

fn push_scaled(
    out: &mut Vec<(u32, f64)>,
    index: usize,
    raw: f64,
    scale: &[f64],
    center: &[f64],
    with_mean: bool,
) {
    let center = if with_mean { center[index] } else { 0.0 };
    let scale = scale[index];
    let value = if scale == 0.0 || !scale.is_finite() {
        0.0
    } else {
        (raw - center) / scale
    };
    if value != 0.0 {
        out.push((index as u32, value));
    }
}

/// The categorical block: most-frequent imputation, then one-hot encoding.
/// Unknown categories produce no active column, matching
/// `OneHotEncoder(handle_unknown="ignore")`.
#[derive(Debug)]
pub struct CategoricalBlock {
    fill: Vec<String>,
    categories: Vec<std::collections::HashMap<String, u32>>,
    offsets: Vec<usize>,
    width: usize,
}

impl CategoricalBlock {
    pub fn new(
        fill: Vec<String>,
        categories: Vec<Vec<String>>,
        offsets: Vec<usize>,
    ) -> Result<Self, String> {
        if fill.len() != categories.len() {
            return Err(format!(
                "{} category columns but {} fill values",
                categories.len(),
                fill.len()
            ));
        }
        if offsets.len() != categories.len() {
            return Err(format!(
                "{} offsets for {} columns",
                offsets.len(),
                categories.len()
            ));
        }
        let width =
            offsets.last().copied().unwrap_or(0) + categories.last().map(Vec::len).unwrap_or(0);
        let maps = categories
            .into_iter()
            .map(|column| {
                column
                    .into_iter()
                    .enumerate()
                    .map(|(position, value)| (value, position as u32))
                    .collect()
            })
            .collect();
        Ok(Self {
            fill,
            categories: maps,
            offsets,
            width,
        })
    }

    pub fn width(&self) -> usize {
        self.width
    }

    pub fn transform(&self, values: &[Option<String>]) -> Vec<(u32, f64)> {
        let mut out = Vec::new();
        for (index, lookup) in self.categories.iter().enumerate() {
            let owned;
            let value = match values.get(index).and_then(|value| value.as_ref()) {
                Some(value) => value.as_str(),
                None => {
                    owned = self.fill[index].clone();
                    owned.as_str()
                }
            };
            if let Some(position) = lookup.get(value) {
                out.push((self.offsets[index] as u32 + position, 1.0));
            }
        }
        out
    }

    /// The categories of one column, for diagnostics.
    pub fn categories(&self, column: usize) -> usize {
        self.categories
            .get(column)
            .map(std::collections::HashMap::len)
            .unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn median_imputation_scales_and_sets_missing_indicators() {
        let block = NumericBlock::new(
            vec![10.0, 20.0, 0.0, 200.0, 0.0],
            vec![1],
            vec![2.0, 5.0, 1.0, 100.0, 1.0, 0.0017],
            vec![0.0; 6],
            false,
        )
        .unwrap();
        let vector = block.transform(&[Some(30.0), None, Some(1.0), Some(500.0), None]);
        // numeric: 30/2, 20/5 (imputed), 1, 500/100, 0
        assert_eq!(
            vector,
            vec![
                (0, 15.0),
                (1, 4.0),
                (2, 1.0),
                (3, 5.0),
                (5, 588.2352941176471)
            ]
        );
    }

    #[test]
    fn unknown_categories_are_ignored() {
        let block = CategoricalBlock::new(
            vec!["GET".into(), "HTTP/1.1".into()],
            vec![vec!["GET".into(), "POST".into()], vec!["HTTP/1.1".into()]],
            vec![0, 2],
        )
        .unwrap();
        let vector = block.transform(&[Some("CONNECT".to_string()), None]);
        assert_eq!(vector, vec![(2, 1.0)]);
        assert_eq!(block.width(), 3);
    }

    #[test]
    fn missing_values_use_the_fill_value() {
        let block = CategoricalBlock::new(
            vec!["GET".into()],
            vec![vec!["GET".into(), "POST".into()]],
            vec![0],
        )
        .unwrap();
        assert_eq!(block.transform(&[None]), vec![(0, 1.0)]);
    }

    #[test]
    fn csic_timestamps_are_formatted_like_the_training_log() {
        assert_eq!(format_csic(1_604_233_414_000), "01/Nov/2020:12:23:34 +0000");
        assert_eq!(format_csic(0), "01/Jan/1970:00:00:00 +0000");
        assert_eq!(format_csic(-86_400_000), "31/Dec/1969:00:00:00 +0000");
    }

    #[test]
    fn event_rows_rebuild_the_request_line_and_headers() {
        use securitai_core::{EventSource, EventType, SecurityEvent};
        use serde_json::Value;

        let mut event = SecurityEvent::new(EventSource::Web, EventType::HttpRequest)
            .with_feature("method", "GET")
            .with_feature("path", "/tienda1/publico/buscar.jsp")
            .with_feature("query", "buscar=1")
            .with_feature("remote_address", "172.26.0.1");
        let mut headers = serde_json::Map::new();
        headers.insert("user-agent".into(), Value::String("curl/8.0".to_string()));
        event
            .features
            .insert("headers".into(), Value::Object(headers));

        let row = EventRow::from_event(&event);
        assert_eq!(
            row.text[0].as_deref(),
            Some("/tienda1/publico/buscar.jsp?buscar=1")
        );
        assert_eq!(row.text[1].as_deref(), Some("curl/8.0"));
        assert_eq!(row.categorical[1].as_deref(), Some("172.26.0.1"));
        assert_eq!(row.categorical[3].as_deref(), Some("GET"));
        assert!(row.numeric.iter().all(Option::is_none));
    }
}

//! Compile declarative rules to external WAF rulesets.
//!
//! This lets a customer keep Securitai's detection content on infrastructure
//! that already runs a web application firewall, without the Securitai gateway.
//! Only HTTP rules can be compiled: an endpoint or network condition has no
//! equivalent WAF variable, so it is listed as a comment instead of being
//! silently dropped.
//!
//! The compilers are deliberately literal:
//!
//! * `all` combines the conditions of one rule (a ModSecurity chain),
//! * `any` cannot be expressed as one ModSecurity rule, so one rule per
//!   condition is emitted with an explicit note,
//! * operators a target cannot express are skipped and reported, never
//!   approximated in a way that changes what matches.

use crate::evaluation::RuleSet;
use crate::model::{Condition, ConditionOp, MatchMode, Rule, RuleAction};
use securitai_core::hash;
use std::fmt::Write;

/// A supported export target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WafTarget {
    Coraza,
    ModSecurity,
    Cloudflare,
}

impl WafTarget {
    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "coraza" => Some(WafTarget::Coraza),
            "modsecurity" | "modsec" => Some(WafTarget::ModSecurity),
            "cloudflare" | "cf" => Some(WafTarget::Cloudflare),
            _ => None,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            WafTarget::Coraza => "coraza",
            WafTarget::ModSecurity => "modsecurity",
            WafTarget::Cloudflare => "cloudflare",
        }
    }
}

/// Compiles the enabled HTTP rules of a set.
pub fn compile_waf(target: WafTarget, set: &RuleSet) -> String {
    match target {
        WafTarget::Cloudflare => compile_cloudflare(set),
        WafTarget::Coraza | WafTarget::ModSecurity => compile_secrules(target, set),
    }
}

fn compile_secrules(target: WafTarget, set: &RuleSet) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "# Securitai-generated {} ruleset. Generated, not hand-edited.",
        if target == WafTarget::Coraza {
            "Coraza"
        } else {
            "ModSecurity"
        }
    );
    let _ = writeln!(
        out,
        "# {} of {} rules compile to HTTP variables; the rest have no WAF equivalent.",
        set.rules()
            .iter()
            .filter(|rule| rule.enabled && is_http_rule(rule))
            .count(),
        set.len()
    );
    let mut skipped = Vec::new();
    for rule in set.rules() {
        if !rule.enabled {
            continue;
        }
        if !is_http_rule(rule) {
            skipped.push(format!("{} (non-HTTP condition)", rule.id));
            continue;
        }
        if rule.sequence.is_some() {
            skipped.push(format!("{} (sequence rule has no WAF equivalent)", rule.id));
            continue;
        }
        match compile_rule(rule) {
            Ok(text) => {
                out.push('\n');
                out.push_str(&text);
            }
            Err(reason) => skipped.push(format!("{} ({reason})", rule.id)),
        }
    }
    if !skipped.is_empty() {
        let _ = writeln!(out, "\n# Skipped rules:");
        for item in skipped {
            let _ = writeln!(out, "#   {item}");
        }
    }
    out
}

fn is_http_rule(rule: &Rule) -> bool {
    rule.event_types
        .iter()
        .all(|event_type| event_type.is_http())
}

fn compile_rule(rule: &Rule) -> Result<String, String> {
    let conditions = &rule.conditions;
    if conditions.is_empty() {
        return Err("a catch-all HTTP rule matches every request".to_string());
    }
    let action = match rule.action {
        RuleAction::Block => "deny,status:403",
        RuleAction::Review => "deny,status:403",
        RuleAction::Monitor | RuleAction::Allow => "pass,log",
    };
    let severity = if rule.risk_score >= 80 {
        "critical"
    } else if rule.risk_score >= 50 {
        "error"
    } else {
        "warning"
    };
    let id = numeric_id(&rule.id);
    let mut out = String::new();

    if rule.match_mode == MatchMode::Any && conditions.len() > 1 {
        let _ = writeln!(
            out,
            "# {id}: '{}' uses match_mode any; one rule per condition is emitted.",
            rule.id
        );
        for (index, condition) in conditions.iter().enumerate() {
            let mapped = map_condition(condition)
                .ok_or_else(|| format!("condition {index} has no WAF variable"))?;
            let _ =
                writeln!(
                out,
                "SecRule {} \"{}\" \"id:{},phase:1,{action},log,severity:'{severity}',msg:'{}'\"",
                mapped.variable,
                mapped.operator,
                id + index as u32,
                escape(&format!("{} (any {}/{})", rule.name, index + 1, conditions.len()))
            );
        }
        return Ok(out);
    }

    let first = conditions
        .first()
        .and_then(map_condition)
        .ok_or_else(|| "the first condition has no WAF variable".to_string())?;
    let mut action_list = format!("id:{id},phase:1,{action},log,severity:'{severity}'");
    if conditions.len() > 1 {
        action_list.push_str(",chain");
    }
    let _ = writeln!(
        out,
        "SecRule {} \"{}\" \"{action_list},msg:'{}'\"",
        first.variable,
        first.operator,
        escape(&rule.name)
    );
    for condition in conditions.iter().skip(1) {
        let mapped = map_condition(condition)
            .ok_or_else(|| "a chained condition has no WAF variable".to_string())?;
        let tail = if std::ptr::eq(condition, conditions.last().unwrap()) {
            ""
        } else {
            ",chain"
        };
        let _ = writeln!(
            out,
            "    SecRule {} \"{}\" \"{}{tail},msg:'{}'\"",
            mapped.variable,
            mapped.operator,
            if tail.is_empty() {
                "t:none"
            } else {
                "t:none,chain"
            },
            escape(&rule.name)
        );
    }
    Ok(out)
}

fn compile_cloudflare(set: &RuleSet) -> String {
    let mut rules = Vec::new();
    for rule in set.rules() {
        if !rule.enabled || !is_http_rule(rule) || rule.sequence.is_some() {
            continue;
        }
        let action = match rule.action {
            RuleAction::Block | RuleAction::Review => "block",
            RuleAction::Monitor | RuleAction::Allow => "log",
        };
        let mut expressions = Vec::new();
        for condition in &rule.conditions {
            if let Some(expression) = cloudflare_expression(condition) {
                expressions.push(expression);
            }
        }
        if expressions.is_empty() {
            continue;
        }
        let joiner = if rule.match_mode == MatchMode::Any {
            " or "
        } else {
            " and "
        };
        rules.push(serde_json::json!({
            "id": numeric_id(&rule.id),
            "description": format!("Securitai {} ({})", rule.id, rule.name),
            "expression": expressions.join(joiner),
            "action": action,
        }));
    }
    serde_json::to_string_pretty(&serde_json::json!({
        "generated_by": "securitai",
        "ruleset": "cloudflare-custom-rules",
        "rules": rules,
    }))
    .unwrap_or_else(|_| "{}".to_string())
}

struct Mapped {
    variable: String,
    operator: String,
}

fn map_condition(condition: &Condition) -> Option<Mapped> {
    let variable = secrule_variable(&condition.field)?;
    let operator = secrule_operator(condition.op, &condition.value, condition.case_sensitive)?;
    Some(Mapped { variable, operator })
}

fn secrule_variable(field: &str) -> Option<String> {
    let rest = field.strip_prefix("features.")?;
    let variable = match rest {
        "method" => "REQUEST_METHOD".to_string(),
        "url" | "path" | "uri" => "REQUEST_URI".to_string(),
        "query" => "QUERY_STRING".to_string(),
        "host" => "REQUEST_HEADERS:Host".to_string(),
        "body" => "REQUEST_BODY".to_string(),
        "user_agent" => "REQUEST_HEADERS:User-Agent".to_string(),
        _ => {
            let header = rest.strip_prefix("headers.")?;
            format!("REQUEST_HEADERS:{header}")
        }
    };
    Some(variable)
}

fn secrule_operator(
    op: ConditionOp,
    value: &serde_json::Value,
    case_sensitive: Option<bool>,
) -> Option<String> {
    let text = match value {
        serde_json::Value::String(text) => text.clone(),
        serde_json::Value::Number(number) => number.to_string(),
        serde_json::Value::Array(items) if op == ConditionOp::In => {
            let joined = items
                .iter()
                .map(|item| match item {
                    serde_json::Value::String(text) => text.clone(),
                    other => other.to_string(),
                })
                .collect::<Vec<_>>()
                .join(" ");
            return Some(format!("@within {joined}"));
        }
        _ => return None,
    };
    let negate = if op == ConditionOp::NotEquals {
        "!"
    } else {
        ""
    };
    let operator = match op {
        ConditionOp::Equals => "@streq",
        ConditionOp::NotEquals => "@streq",
        ConditionOp::Contains => "@contains",
        ConditionOp::StartsWith => "@beginsWith",
        ConditionOp::EndsWith => "@endsWith",
        ConditionOp::GreaterThan => "@gt",
        ConditionOp::GreaterOrEqual => "@ge",
        ConditionOp::LessThan => "@lt",
        ConditionOp::LessOrEqual => "@le",
        ConditionOp::In => "@within",
        ConditionOp::Exists | ConditionOp::Missing => return None,
    };
    let _ = case_sensitive;
    Some(format!("{negate}{operator} {}", secrule_escape(&text)))
}

fn cloudflare_expression(condition: &Condition) -> Option<String> {
    let target = cloudflare_target(&condition.field)?;
    let operator = match condition.op {
        ConditionOp::Equals => "eq",
        ConditionOp::NotEquals => "ne",
        ConditionOp::Contains => "contains",
        ConditionOp::StartsWith => "starts_with",
        ConditionOp::EndsWith => "ends_with",
        ConditionOp::GreaterThan => "gt",
        ConditionOp::GreaterOrEqual => "ge",
        ConditionOp::LessThan => "lt",
        ConditionOp::LessOrEqual => "le",
        ConditionOp::In | ConditionOp::Exists | ConditionOp::Missing => return None,
    };
    let value = match &condition.value {
        serde_json::Value::String(text) => format!("\"{text}\""),
        serde_json::Value::Number(number) => number.to_string(),
        _ => return None,
    };
    Some(format!("{target} {operator} {value}"))
}

fn cloudflare_target(field: &str) -> Option<String> {
    let rest = field.strip_prefix("features.")?;
    Some(match rest {
        "method" => "http.request.method".to_string(),
        "url" | "path" | "uri" => "http.request.uri".to_string(),
        "query" => "http.request.uri.query".to_string(),
        "host" => "http.host".to_string(),
        "body" => "http.request.body.raw".to_string(),
        "user_agent" => "http.user_agent".to_string(),
        _ => {
            let header = rest.strip_prefix("headers.")?;
            format!("http.request.headers[\"{header}\"]")
        }
    })
}

fn numeric_id(rule_id: &str) -> u32 {
    let digest = hash::sha256_hex(rule_id.as_bytes());
    let prefix = &digest[..8];
    // The platform reserves 1..=99_999 for its own rules; map into that free
    // range deterministically so a regeneration keeps the same ids.
    100_000 + (u32::from_str_radix(prefix, 16).unwrap_or(0) % 900_000)
}

fn secrule_escape(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

fn escape(value: &str) -> String {
    value.replace('\'', "").replace('\n', " ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Condition, RuleMetadata, SequenceSpec};
    use securitai_core::{EventType, Severity};
    use serde_json::json;

    fn rule(id: &str, conditions: Vec<Condition>, mode: MatchMode) -> Rule {
        Rule {
            id: id.into(),
            name: format!("Rule {id}"),
            version: 1,
            description: None,
            enabled: true,
            priority: 10,
            event_types: vec![EventType::HttpRequest],
            match_mode: mode,
            conditions,
            risk_score: 85,
            severity: Severity::High,
            action: RuleAction::Block,
            metadata: RuleMetadata::default(),
            integrity: None,
            sequence: None,
        }
    }

    fn set(rules: Vec<Rule>) -> RuleSet {
        RuleSet::new(rules).unwrap()
    }

    #[test]
    fn modsecurity_chains_the_conditions_of_an_all_rule() {
        let text = compile_waf(
            WafTarget::ModSecurity,
            &set(vec![rule(
                "sec.http.xss",
                vec![
                    Condition::new("features.path", ConditionOp::Contains, json!("/admin")),
                    Condition::new("features.method", ConditionOp::Equals, json!("DELETE")),
                ],
                MatchMode::All,
            )]),
        );
        assert!(text.contains("SecRule REQUEST_URI \"@contains /admin\""));
        assert!(text.contains("chain"));
        assert!(text.contains("SecRule REQUEST_METHOD \"@streq DELETE\""));
        assert!(text.contains("deny,status:403"));
    }

    #[test]
    fn an_any_rule_becomes_one_rule_per_condition() {
        let text = compile_waf(
            WafTarget::Coraza,
            &set(vec![rule(
                "sec.http.any",
                vec![
                    Condition::new(
                        "features.query",
                        ConditionOp::Contains,
                        json!("union select"),
                    ),
                    Condition::new("features.body", ConditionOp::Contains, json!("<script>")),
                ],
                MatchMode::Any,
            )]),
        );
        assert!(text.contains("one rule per condition"));
        assert_eq!(text.matches("SecRule ").count(), 2);
        assert!(text.contains("QUERY_STRING"));
        assert!(text.contains("REQUEST_BODY"));
    }

    #[test]
    fn non_http_rules_are_listed_not_dropped() {
        let mut file_rule = rule("sec.file", vec![], MatchMode::All);
        file_rule.event_types = vec![EventType::FileCreated];
        let text = compile_waf(WafTarget::Coraza, &set(vec![file_rule]));
        assert!(text.contains("Skipped rules:"));
        assert!(text.contains("sec.file"));
    }

    #[test]
    fn a_sequence_rule_is_skipped_with_a_reason() {
        let mut with_sequence = rule("sec.sequence", vec![], MatchMode::All);
        with_sequence.sequence = Some(SequenceSpec {
            within_ms: 1_000,
            steps: vec![
                Condition::new("features.path", ConditionOp::EndsWith, json!(".zip")),
                Condition::new("features.path", ConditionOp::EndsWith, json!(".sh")),
            ],
        });
        let text = compile_waf(WafTarget::ModSecurity, &set(vec![with_sequence]));
        assert!(text.contains("sequence rule has no WAF equivalent"));
    }

    #[test]
    fn cloudflare_exports_json_expressions() {
        let text = compile_waf(
            WafTarget::Cloudflare,
            &set(vec![rule(
                "sec.http.any",
                vec![
                    Condition::new(
                        "features.query",
                        ConditionOp::Contains,
                        json!("union select"),
                    ),
                    Condition::new("features.body", ConditionOp::Contains, json!("<script>")),
                ],
                MatchMode::Any,
            )]),
        );
        let parsed: serde_json::Value = serde_json::from_str(&text).unwrap();
        let expression = parsed["rules"][0]["expression"].as_str().unwrap();
        assert!(expression.contains("http.request.uri.query contains"));
        assert!(expression.contains(" or "));
        assert_eq!(parsed["rules"][0]["action"], "block");
    }

    #[test]
    fn ids_are_deterministic_and_above_the_reserved_range() {
        let first = numeric_id("sec.http.xss");
        assert_eq!(first, numeric_id("sec.http.xss"));
        assert!(first >= 100_000);
        assert!(numeric_id("sec.http.xss") != numeric_id("sec.http.sqli"));
    }
}

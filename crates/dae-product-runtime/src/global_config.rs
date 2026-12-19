mod directives;
mod fields;
mod render;

use directives::{
    global_text_needs_config_parser, parse_global_directives,
    parse_global_directives_with_config_parser,
};
use fields::{normalize_directives, normalize_json};
pub use render::{display_global_config_text, render_global_config_text};
use serde_json::{Value, json};

pub fn parse_boolish(value: &str) -> Option<bool> {
    match value.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "on" | "yes" => Some(true),
        "0" | "false" | "off" | "no" => Some(false),
        _ => None,
    }
}

pub struct GlobalNormalizeResult {
    pub value: Value,
    pub parse_status: &'static str,
    pub parse_error: Option<String>,
}
pub fn normalize_global_value(raw: Option<&str>) -> Value {
    normalize_global_result(raw).value
}

pub fn normalize_global_result(raw: Option<&str>) -> GlobalNormalizeResult {
    let Some(raw) = raw.map(str::trim).filter(|raw| !raw.is_empty()) else {
        return GlobalNormalizeResult::ok(json!({}));
    };
    if let Ok(parsed) = serde_json::from_str::<Value>(raw) {
        return GlobalNormalizeResult::ok(normalize_json(&parsed));
    }
    if global_text_needs_config_parser(raw) {
        return match parse_global_directives_with_config_parser(raw) {
            Ok(directives) => GlobalNormalizeResult::ok(normalize_directives(&directives)),
            Err(err) => GlobalNormalizeResult::fallback(
                normalize_directives(&parse_global_directives(raw)),
                err,
            ),
        };
    }
    GlobalNormalizeResult::ok(normalize_directives(&parse_global_directives(raw)))
}

impl GlobalNormalizeResult {
    fn ok(value: Value) -> Self {
        Self {
            value,
            parse_status: "ok",
            parse_error: None,
        }
    }

    fn fallback(value: Value, parse_error: String) -> Self {
        Self {
            value,
            parse_status: "fallback",
            parse_error: Some(parse_error),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_json_global_values() {
        let normalized = normalize_global_value(Some(r#"{"tproxyPort":12345,"mptcp":true}"#));
        assert_eq!(normalized["tproxyPort"], 12345);
        assert_eq!(normalized["mptcp"], true);
    }

    #[test]
    fn normalizes_config_global_values() {
        let normalized = normalize_global_value(Some("global { log_level:'debug' }"));
        assert_eq!(normalized["logLevel"], "debug");
    }

    #[test]
    fn renders_normalized_global_values() {
        let rendered = display_global_config_text(r#"{"logLevel":"debug"}"#);
        assert!(rendered.starts_with("global {\n"));
        assert!(rendered.contains("log_level:'debug'"));
    }

    #[test]
    fn explicit_scalar_defaults_and_alias_priority_survive_rendering() {
        let source = json!({
            "tproxy_port": 1234, "tproxyPort": 0,
            "allowInsecure": false, "allow_insecure": true,
            "tcp_check_url": ["  first  ", "", "second"], "logLevel": null, "log_level": "debug",
            "mptcp":"invalid", "http_queue": -2,
        });
        assert_eq!(
            render_global_config_text(&source),
            "global {\n  tproxy_port:'0'\n  tcp_check_url:'first,second'\n  allow_insecure:'false'\n  mptcp:'false'\n  http_queue:'0'\n}\n"
        );
    }

    #[test]
    fn every_global_field_round_trips_through_both_spellings_and_config_text() {
        use fields::{FIELDS, Kind};
        let mut input = json!({});
        let mut expected = json!({});
        for field in FIELDS {
            let value = match field.kind {
                Kind::Text => json!("example"),
                Kind::List => json!(["a", "b"]),
                Kind::Bool => json!(true),
                Kind::Number => json!(42),
            };
            input[field.config_key] = value.clone();
            expected[field.json_key] = value;
        }
        assert_eq!(input.as_object().unwrap().len(), FIELDS.len());
        assert_eq!(expected.as_object().unwrap().len(), FIELDS.len());
        let text = render_global_config_text(&input);
        assert_eq!(text, render_global_config_text(&expected));
        assert_eq!(normalize_global_value(Some(&text)), expected);
    }
}

mod directives;
mod method_migration;
pub use method_migration::{migrate_check_methods, upgrade_check_method};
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
#[path = "../tests/unit/global_config.rs"]
mod tests;

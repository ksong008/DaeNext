use super::fields::{FIELDS, Kind, normalize_json};
use crate::rendering::dae_string_literal;
use serde_json::Value;

pub fn display_global_config_text(raw: &str) -> String {
    let raw = raw.trim();
    if raw.is_empty() {
        return "global {}\n".to_owned();
    }
    match serde_json::from_str::<Value>(raw) {
        Ok(Value::Object(map)) => render_global_config_text(&Value::Object(map)),
        _ => raw.to_owned(),
    }
}

pub fn render_global_config_text(source: &Value) -> String {
    if let Some(raw) = source.as_str() {
        return display_global_config_text(raw);
    }
    let normalized = normalize_json(source);
    let mut out = String::new();
    for field in FIELDS {
        let value = &normalized[field.json_key];
        let text = match field.kind {
            Kind::Text => value.as_str().map(str::to_owned),
            Kind::List => value.as_array().map(|items| {
                items
                    .iter()
                    .filter_map(Value::as_str)
                    .collect::<Vec<_>>()
                    .join(",")
            }),
            // Explicit false and zero are significant, including the existing
            // fallback for a present but malformed scalar.
            Kind::Bool => field
                .source_value(source)
                .map(|_| value.as_bool().unwrap_or(false).to_string()),
            Kind::Number => field
                .source_value(source)
                .map(|_| value.as_u64().unwrap_or(0).to_string()),
        };
        if let Some(text) = text {
            out.push_str("  ");
            out.push_str(field.config_key);
            out.push(':');
            out.push_str(&dae_string_literal(&text));
            out.push('\n');
        }
    }
    if out.is_empty() {
        "global {}\n".to_owned()
    } else {
        format!("global {{\n{out}}}\n")
    }
}

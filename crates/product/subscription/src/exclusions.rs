use std::io;

use serde_json::Value;

/// Omission preserves the saved rule on PATCH/PUT. Null and blank clear it.
pub fn parse_exclude_keywords(body: &Value) -> io::Result<Option<&str>> {
    match body.get("excludeKeywords") {
        None => Ok(None),
        Some(Value::Null) => Ok(Some("")),
        Some(Value::String(raw)) if raw.chars().count() <= 512 => Ok(Some(raw.trim())),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "excludeKeywords must be a string of at most 512 characters",
        )),
    }
}

pub(super) struct Exclusions(Vec<String>);

impl Exclusions {
    pub(super) fn new(raw: &str) -> Self {
        Self(
            raw.split([',', '，', '\r', '\n'])
                .map(str::trim)
                .filter(|word| !word.is_empty())
                .map(str::to_lowercase)
                .collect(),
        )
    }

    pub(super) fn matches(&self, name: &str) -> bool {
        if self.0.is_empty() {
            return false;
        }
        let name = name.to_lowercase();
        self.0.iter().any(|word| name.contains(word))
    }
}

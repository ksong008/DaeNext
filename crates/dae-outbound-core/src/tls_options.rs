use std::borrow::Cow;

pub const ALLOW_INSECURE_ALIASES: &[&str] = &[
    "allowInsecure",
    "allow_insecure",
    "allowinsecure",
    "insecure",
    "skipVerify",
];

/// Preserve absence so that an explicit false can override a global true.
pub fn parse_allow_insecure(
    query: &[(Cow<'_, str>, Cow<'_, str>)],
) -> Result<Option<bool>, &'static str> {
    let mut configured = None;
    for (key, value) in query {
        if !ALLOW_INSECURE_ALIASES.contains(&key.as_ref()) || value.is_empty() {
            continue;
        }
        let value = parse_bool(value).ok_or("invalid certificate verification boolean")?;
        if configured.is_some_and(|previous| previous != value) {
            return Err("conflicting certificate verification parameters");
        }
        configured = Some(value);
    }
    Ok(configured)
}

pub fn parse_bool(value: &str) -> Option<bool> {
    match value {
        "1" | "t" | "T" | "TRUE" | "true" | "True" => Some(true),
        "0" | "f" | "F" | "FALSE" | "false" | "False" => Some(false),
        _ => None,
    }
}

#[cfg(test)]
#[path = "../tests/unit/tls_options/tests.rs"]
mod tests;

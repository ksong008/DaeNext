use super::*;

// Suppress entire untrusted values. A partial replacement can leave credentials
// behind when a URL is quoted, escaped, or followed by another header.
fn sensitive(value: &str) -> bool {
    let lowered = value.to_ascii_lowercase();
    [
        "authorization",
        "bearer ",
        "basic ",
        "password",
        "passwd",
        "access_token",
        "token",
        "api_key",
        "apikey",
        "api-key",
        "private_key",
        "privatekey",
        "secret",
        "cookie",
        "credential",
        "auth=",
        "auth:",
        "signature=",
        "key=",
        "pwd=",
        "graphid",
        "graphidentityhash",
        "graphlinkhash",
        "://",
        ":\\/\\/",
        "%3a%2f",
        "?",
        "@",
    ]
    .iter()
    .any(|s| lowered.contains(s))
}
fn private_field(key: &str) -> bool {
    sensitive(key)
        || resident_product_log_field_hidden(key)
        || matches!(
            key.to_ascii_lowercase().as_str(),
            "auth"
                | "passwd"
                | "pwd"
                | "pass"
                | "key"
                | "psk"
                | "authorization"
                | "link"
                | "headers"
                | "url"
                | "uri"
                | "raw"
                | "config"
                | "body"
        )
}
pub(super) fn redact(
    message: &str,
    mut fields: BTreeMap<String, String>,
) -> (String, BTreeMap<String, String>) {
    let mut truncated = message.len() > MAX_LOG_LINE_BYTES;
    fields.retain(|k, v| {
        if private_field(k) {
            return false;
        }
        if k.len() > 128 {
            truncated = true;
            return false;
        }
        let name = k.to_ascii_lowercase();
        if sensitive(v)
            || name.ends_with("_error")
            || matches!(
                name.as_str(),
                "error"
                    | "err"
                    | "error_message"
                    | "errormessage"
                    | "exception"
                    | "stacktrace"
                    | "send_error"
                    | "cleanup_error"
                    | "control_cleanup_error"
                    | "detail"
                    | "stack"
                    | "stderr"
            )
        {
            *v = "[redacted]".into();
        }
        let max = if matches!(
            k.as_str(),
            "event" | "category" | "stage" | "op_id" | "outcome" | "error_code" | "retain_on_boot"
        ) {
            96
        } else {
            MAX_LOG_FIELD_VALUE_LEN
        };
        if v.len() > max {
            *v = trim_log_string(v, max);
            truncated = true;
        }
        true
    });
    if truncated {
        fields.insert("truncated".into(), "true".into());
    }
    let message = if sensitive(message) {
        "[redacted]".into()
    } else {
        trim_log_string(message, MAX_LOG_LINE_BYTES)
    };
    (message, fields)
}

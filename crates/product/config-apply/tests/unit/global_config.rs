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
            Kind::Text if field.json_key == "tcpCheckHttpMethod" => json!("GET"),
            Kind::Text if field.json_key == "tcpCheckHttpStatus" => json!("200,302"),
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

#[test]
fn fallback_resolver_round_trip_keeps_empty_and_pre_upgrade_values() {
    for endpoint in ["", "8.8.8.8:53", "tcp+udp://223.5.5.5:53"] {
        let input = json!({"fallbackResolver":endpoint});
        let text = render_global_config_text(&input);
        assert_eq!(normalize_global_value(Some(&text)), input);
        assert_eq!(normalize_global_value(Some(&input.to_string())), input);
    }
    assert_eq!(normalize_global_value(Some("global {}")), json!({}));
}

#[test]
fn old_check_methods_load_as_head_in_both_formats() {
    for method in [
        "OPTIONS", "TRACE", "CONNECT", "POST", "PATCH", "DELETE", "PUT", "HEAD", "GET",
    ] {
        let expected = if method == "GET" { "GET" } else { "HEAD" };
        for raw in [
            format!("global {{ tcp_check_http_method: '{method}' }}"),
            format!(r#"{{"tcpCheckHttpMethod":"{method}"}}"#),
        ] {
            let value = crate::normalize_global_value(Some(&raw));
            assert_eq!(value["tcpCheckHttpMethod"], expected);
            assert!(
                crate::render_global_config_text(&value)
                    .contains(&format!("tcp_check_http_method:'{expected}'"))
            );
        }
    }
}

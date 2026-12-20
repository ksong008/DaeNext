use super::*;

fn options_with_host_override(host: &str) -> HttpConnectOptions {
    let mut options = HttpConnectOptions::connect("proxy.example:443");
    options.host_override = host.to_owned();
    options
}

#[test]
fn connect_request_rejects_crlf_injected_host_override() {
    // A malicious subscription can percent-decode %0d%0a into the host
    // query parameter; the request builder must refuse it instead of
    // writing an injected header onto the wire.
    let options = options_with_host_override("front.example\r\nX-Injected: yes");
    assert!(connect_request(&options).is_err());
}

#[test]
fn connect_request_rejects_control_characters_in_target() {
    let mut options = HttpConnectOptions::connect("proxy.example:443");
    options.target = "proxy.example:443\nInjected".to_owned();
    assert!(connect_request(&options).is_err());
}

#[test]
fn transport_put_request_rejects_crlf_injected_host() {
    let mut options = HttpConnectOptions::connect("proxy.example:443");
    options.transport.enabled = true;
    options.host_override = "front.example\r\nX: y".to_owned();
    assert!(connect_request(&options).is_err());
}

#[test]
fn connect_request_accepts_plain_authority() {
    let options = options_with_host_override("front.example");
    let request = connect_request(&options).unwrap();
    let text = String::from_utf8(request).unwrap();
    assert!(text.starts_with("CONNECT front.example HTTP/1.1\r\n"));
}

#[test]
fn forward_http_request_rebuilds_valid_request() {
    let raw = b"GET / HTTP/1.1\r\nHost: origin.example\r\nX-A: 1\r\n\r\n";
    let request = forward_http_request(raw).unwrap();
    let text = String::from_utf8(request).unwrap();
    assert!(text.contains("Host: origin.example"));
}

#[test]
fn forward_http_request_preserves_client_user_agent_without_inventing_one() {
    for header in [
        "",
        "User-Agent: client/2.0\r\n",
        "uSeR-aGeNt: client/2.0\r\n",
        "User-Agent: \r\n",
    ] {
        let raw = format!(
            "GET /sub HTTP/1.1\r\nHost: origin.example\r\n{header}Proxy-Connection: keep-alive\r\n\r\n"
        );
        let forwarded = String::from_utf8(forward_http_request(raw.as_bytes()).unwrap()).unwrap();
        let user_agents = forwarded
            .lines()
            .filter(|line| line.to_ascii_lowercase().starts_with("user-agent:"))
            .collect::<Vec<_>>();
        assert_eq!(user_agents, header.lines().collect::<Vec<_>>());
        assert!(!forwarded.to_ascii_lowercase().contains("proxy-connection:"));
    }
}

#[test]
fn forward_http_request_rejects_control_bytes_in_host_value() {
    // A stray 0x01 (or any C0 byte) inside the Host value must be
    // rejected instead of reaching the rebuilt request line.
    let raw = b"GET / HTTP/1.1\r\nHost: origin.example\x01X-Evil\r\n\r\n";
    assert!(forward_http_request(raw).is_err());
}

#[test]
fn forward_http_request_rejects_c1_control_character_in_header_value() {
    let raw = "GET / HTTP/1.1\r\nHost: origin.example\r\nX-A: b\u{0085}c\r\n\r\n";
    assert!(forward_http_request(raw.as_bytes()).is_err());
}

#[test]
fn forward_http_request_accepts_visible_unicode_header_value() {
    let raw = "GET / HTTP/1.1\r\nHost: origin.example\r\nX-Price: 10 \u{20ac}\r\n\r\n";
    let request = forward_http_request(raw.as_bytes()).unwrap();
    let text = String::from_utf8(request).unwrap();
    assert!(text.contains("X-Price: 10 \u{20ac}\r\n"));
}

#[test]
fn forward_http_request_rejects_non_token_header_name() {
    let raw = b"GET / HTTP/1.1\r\nHost: origin.example\r\nBad Name: x\r\n\r\n";
    assert!(forward_http_request(raw).is_err());
}

#[test]
fn forward_http_request_rejects_control_characters_in_header_value() {
    let raw = b"GET / HTTP/1.1\r\nHost: origin.example\r\nX-Test: a\x01b\r\n\r\n";
    assert!(forward_http_request(raw).is_err());
}

#[test]
fn forward_http_request_rejects_non_token_method() {
    // \x01 is not whitespace, so it stays inside the method token and
    // must be rejected by the token check.
    let raw = b"GET\x01 / HTTP/1.1\r\nHost: origin.example\r\n\r\n";
    assert!(forward_http_request(raw).is_err());
}

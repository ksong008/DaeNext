use super::*;

#[test]
fn format_domain_target_ignores_smuggled_port_in_domain() {
    // A client-controlled ":port" in the sniffed host must not override
    // the real destination port.
    assert_eq!(
        format_domain_target("evil.com:6666", 443),
        ("evil.com:443".to_owned(), false)
    );
    assert_eq!(
        format_domain_target("[::1]:6666", 443),
        ("[::1]:443".to_owned(), true)
    );
    assert_eq!(
        format_domain_target("1.2.3.4:6666", 443),
        ("1.2.3.4:443".to_owned(), true)
    );
}

#[test]
fn format_domain_target_preserves_plain_hosts_and_ip_literals() {
    assert_eq!(
        format_domain_target("example.com", 443),
        ("example.com:443".to_owned(), false)
    );
    // Dotted quads and bracketed/bracketless IPv6 are IP literals, not
    // "host:port" pairs, and keep the IP-dial flag.
    assert_eq!(
        format_domain_target("127.0.0.1", 443),
        ("127.0.0.1:443".to_owned(), true)
    );
    assert_eq!(
        format_domain_target("::1", 443),
        ("[::1]:443".to_owned(), true)
    );
    assert_eq!(
        format_domain_target("[2606:4700:20::681a:d1f]", 443),
        ("[2606:4700:20::681a:d1f]:443".to_owned(), true)
    );
}

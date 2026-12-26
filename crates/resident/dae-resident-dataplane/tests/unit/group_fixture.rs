use dae_config::Config;

pub(super) fn parse_test_config(input: &str) -> Config {
    let sections = dae_config::parser::parse_config(input).unwrap();
    dae_config::schema::build_config(&sections).unwrap()
}

pub(super) fn proxy_group(policy: &str, first: &str, second: Option<&str>) -> Config {
    let (extra_node, filter) = match second {
        Some(host) => (
            format!("node_b: 'socks5://{host}:1081#node_b'"),
            "node_a, node_b",
        ),
        None => (String::new(), "node_a"),
    };
    parse_test_config(&format!(
        r#"
        global {{
            lan_interface: daerust0
        }}
        node {{
            node_a: 'socks5://{first}:1080#node_a'
            {extra_node}
        }}
        group {{
            proxy {{
                filter: name({filter})
                policy: {policy}
            }}
        }}
        routing {{
            l4proto(tcp) -> proxy
            fallback: direct
        }}
        "#
    ))
}

pub(super) fn loopback_pair(policy: &str) -> Config {
    proxy_group(policy, "127.0.0.1", Some("127.0.0.1"))
}

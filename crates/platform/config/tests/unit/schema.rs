use super::*;
use crate::fixtures::SCHEMA_DEFAULT_PATCH;
use crate::parser::parse_config;
use serde_json::{Value, json};

#[test]
fn builds_schema_default_patch_golden_cases() {
    let fixture = golden::load_json(SCHEMA_DEFAULT_PATCH).unwrap();
    for case in fixture["cases"].as_array().unwrap() {
        let input = case["input"].as_str().unwrap();
        let parsed = parse_config(input);
        if case["phase"].as_str() == Some("parse") {
            assert!(parsed.is_err(), "{}", case["name"]);
            continue;
        }
        let sections = parsed.unwrap();
        let got = build_config(&sections);
        assert_eq!(
            got.is_ok(),
            case["ok"].as_bool().unwrap(),
            "{}",
            case["name"]
        );
        if let Ok(config) = got {
            assert_eq!(project_config(&config), case["config"], "{}", case["name"]);
        } else {
            let error = got.unwrap_err().to_string();
            assert!(
                error.contains(case["error"].as_str().unwrap()),
                "{}: {error}",
                case["name"]
            );
        }
    }
}

#[test]
fn borrowed_and_owned_schema_entry_points_are_equivalent() {
    let cases = [
        include_str!("../../../../../example.dae"),
        "global { log_level: \"错误\\中\" }\nrouting { fallback: direct }\n",
        "global { tproxy_port: invalid }\nrouting { fallback: direct }\n",
        "global {}\n",
        "routing {}\n",
        "global { log_level: info }\nglobal { log_level: error }\nrouting {}\n",
        "global {}\nrouting {}\nunknown {}\n",
    ];

    for input in cases {
        let sections = parse_config(input).unwrap();
        assert_eq!(
            build_config(&sections),
            build_config_owned(sections),
            "entry points diverged for {input:?}"
        );
    }
}

fn project_config(config: &Config) -> Value {
    json!({
        "global": project_global(&config.global),
        "subscription": config.subscription,
        "node": config.node,
        "group": config.group.iter().map(project_group).collect::<Vec<_>>(),
        "routing": {
            "rules": project_rules(&config.routing.rules),
            "fallback": project_dynamic(&config.routing.fallback),
        },
        "dns": project_dns(&config.dns),
    })
}

fn project_global(global: &Global) -> Value {
    json!({
        "tproxy_port": global.tproxy_port,
        "tproxy_port_protect": global.tproxy_port_protect,
        "so_mark_from_dae": global.so_mark_from_dae,
        "log_level": global.log_level,
        "tcp_check_url": global.tcp_check_url,
        "tcp_check_http_method": global.tcp_check_http_method,
        "udp_check_dns": global.udp_check_dns,
        "check_interval": global.check_interval.to_string(),
        "check_tolerance": global.check_tolerance.to_string(),
        "udp_endpoint_pool_size": global.udp_endpoint_pool_size,
        "lan_interface": global.lan_interface,
        "wan_interface": global.wan_interface,
        "allow_insecure": global.allow_insecure,
        "dial_mode": global.dial_mode,
        "disable_waiting_network": global.disable_waiting_network,
        "enable_local_tcp_fast_redirect": global.enable_local_tcp_fast_redirect,
        "auto_config_kernel_parameter": global.auto_config_kernel_parameter,
        "auto_config_firewall_rule": global.auto_config_firewall_rule,
        "sniffing_timeout": global.sniffing_timeout.to_string(),
        "tls_implementation": global.tls_implementation,
        "utls_imitate": global.utls_imitate,
        "tls_fragment": global.tls_fragment,
        "tls_fragment_length": global.tls_fragment_length,
        "tls_fragment_interval": global.tls_fragment_interval,
        "pprof_port": global.pprof_port,
        "mptcp": global.mptcp,
        "fallback_resolver": global.fallback_resolver,
        "bandwidth_max_tx": global.bandwidth_max_tx,
        "bandwidth_max_rx": global.bandwidth_max_rx,
        "udphop_interval": global.udphop_interval.to_string(),
    })
}

#[test]
fn global_resource_limits_are_optional_and_parse_when_configured() {
    let sections = parse_config(
        r#"
global {
  resident_udp_session_limit: "128"
  resident_udp_session_queue_depth: "64"
  resident_tcp_flow_stack_bytes: "1048576"
  resident_tcp_runtime_workers: "3"
  resident_tcp_connection_limit: "768"
  resident_dns_upstream_refresh_seconds: "45"
  resident_event_queue_depth: "8192"
  resident_manual_probe_concurrency: "16"
  resident_tcp_probe_timeout_ms: "2500"
  resident_health_check_concurrency: "4"
  http_queue: "512"
  http_workers: "6"
  http_worker_stack_bytes: "1048576"
  allocator_idle_reclaim_enabled: "true"
  allocator_idle_reclaim_sample_interval: "2m"
  allocator_idle_reclaim_min_interval: "10m"
  allocator_idle_reclaim_low_traffic_duration: "5m"
  allocator_idle_reclaim_pressure_threshold_bytes: "67108864"
  allocator_idle_reclaim_max_traffic_rate_bytes_per_second: "65536"
}
routing {
  fallback: direct
}
"#,
    )
    .unwrap();
    let config = build_config(&sections).unwrap();
    let global = config.global;

    assert_eq!(global.resident_udp_session_limit, Some(128));
    assert_eq!(global.resident_udp_session_queue_depth, Some(64));
    assert_eq!(global.resident_tcp_flow_stack_bytes, Some(1_048_576));
    assert_eq!(global.resident_tcp_runtime_workers, Some(3));
    assert_eq!(global.resident_tcp_connection_limit, Some(768));
    assert_eq!(global.resident_dns_upstream_refresh_seconds, Some(45));
    assert_eq!(global.resident_event_queue_depth, Some(8192));
    assert_eq!(global.resident_manual_probe_concurrency, Some(16));
    assert_eq!(global.resident_tcp_probe_timeout_ms, Some(2500));
    assert_eq!(global.resident_health_check_concurrency, Some(4));
    assert_eq!(global.http_queue, Some(512));
    assert_eq!(global.http_workers, Some(6));
    assert_eq!(global.http_worker_stack_bytes, Some(1_048_576));
    assert_eq!(global.allocator_idle_reclaim_enabled, Some(true));
    assert_eq!(
        global
            .allocator_idle_reclaim_sample_interval
            .map(|duration| duration.to_string()),
        Some("2m0s".to_owned())
    );
    assert_eq!(
        global
            .allocator_idle_reclaim_min_interval
            .map(|duration| duration.to_string()),
        Some("10m0s".to_owned())
    );
    assert_eq!(
        global
            .allocator_idle_reclaim_low_traffic_duration
            .map(|duration| duration.to_string()),
        Some("5m0s".to_owned())
    );
    assert_eq!(
        global.allocator_idle_reclaim_pressure_threshold_bytes,
        Some(67_108_864)
    );
    assert_eq!(
        global.allocator_idle_reclaim_max_traffic_rate_bytes_per_second,
        Some(65_536)
    );
}

fn project_group(group: &Group) -> Value {
    json!({
        "name": group.name,
        "filter": group.filter.iter().map(|functions| project_functions(functions)).collect::<Vec<_>>(),
        "filter_annotation": group.filter_annotation.iter().map(|params| {
            params.as_ref().map(|params| project_params(params))
        }).collect::<Vec<_>>(),
        "policy": project_dynamic(&group.policy),
        "tcp_check_url": group.tcp_check_url,
        "tcp_check_http_method": group.tcp_check_http_method,
        "udp_check_dns": group.udp_check_dns,
        "check_interval": group.check_interval.to_string(),
        "check_tolerance": group.check_tolerance.to_string(),
    })
}

fn project_dns(dns: &Dns) -> Value {
    json!({
        "ipversion_prefer": dns.ipversion_prefer,
        "fixed_domain_ttl": dns.fixed_domain_ttl,
        "upstream": dns.upstream,
        "routing": {
            "request": {
                "rules": project_rules(&dns.routing.request.rules),
                "fallback": project_dynamic(&dns.routing.request.fallback),
            },
            "response": {
                "rules": project_rules(&dns.routing.response.rules),
                "fallback": project_dynamic(&dns.routing.response.fallback),
            },
        },
        "bind": dns.bind,
    })
}

fn project_dynamic(value: &DynamicFunctionValue) -> Value {
    match value {
        DynamicFunctionValue::Nil => json!({"kind": "nil"}),
        DynamicFunctionValue::String(value) => json!({"kind": "string", "string": value}),
        DynamicFunctionValue::Function(function) => {
            json!({"kind": "function", "function": project_function(function)})
        }
        DynamicFunctionValue::FunctionList(functions) => {
            json!({"kind": "function_list", "functions": project_functions(functions)})
        }
    }
}

fn project_rules(rules: &[RoutingRule]) -> Vec<Value> {
    rules
        .iter()
        .map(|rule| {
            json!({
                "and_functions": project_functions(&rule.and_functions),
                "outbound": project_function(&rule.outbound),
            })
        })
        .collect()
}

fn project_functions(functions: &[Function]) -> Vec<Value> {
    functions.iter().map(project_function).collect()
}

fn project_function(function: &Function) -> Value {
    json!({
        "name": function.name,
        "not": function.not,
        "params": project_params(&function.params),
    })
}

fn project_params(params: &[Param]) -> Vec<Value> {
    params
        .iter()
        .map(|param| {
            json!({
                "key": param.key,
                "val": param.val,
            })
        })
        .collect()
}

#[test]
fn dns_cache_durations_default_to_zero_and_round_trip() {
    let read = |text| build_config(&parse_config(text).unwrap()).unwrap();
    let defaults = read("global {}\nrouting {}\n");
    assert_eq!(
        (defaults.dns.cache_ttl, defaults.dns.stale_retention),
        (0, 0)
    );
    let set = read("global {}\nrouting {}\ndns { cache_ttl: 300 stale_retention: 30 }\n");
    assert_eq!((set.dns.cache_ttl, set.dns.stale_retention), (300, 30));
    assert_eq!(
        read(&crate::marshal::marshal_config(&set, 4).unwrap()).dns,
        set.dns
    );
}

#[test]
fn runtime_profile_is_canonical_and_validated() {
    for (input, expected) in [
        ("low-memory", "low-memory"),
        ("auto", "auto"),
        ("balance", "balanced"),
        ("balanced", "balanced"),
        ("high-performance", "high-performance"),
    ] {
        let sections = parse_config(&format!(
            "global {{ resident_runtime_profile: '{input}' }}\nrouting {{ fallback: direct }}"
        ))
        .unwrap();
        let config = build_config(&sections).unwrap();
        assert_eq!(build_config_owned(sections).unwrap(), config);
        assert_eq!(config.global.resident_runtime_profile(), expected);
        let text = crate::marshal::marshal_config(&config, 2).unwrap();
        assert!(text.contains("resident_runtime_profile"));
        assert_eq!(
            build_config(&parse_config(&text).unwrap())
                .unwrap()
                .global
                .resident_runtime_profile(),
            expected
        );
    }
    let invalid =
        parse_config("global { resident_runtime_profile: turbo }\nrouting { fallback: direct }")
            .unwrap();
    assert!(
        build_config(&invalid)
            .unwrap_err()
            .to_string()
            .contains("resident_runtime_profile")
    );
}

#[test]
fn bootstrap_round_trips_with_both_config_builders() {
    for resolver in ["223.5.5.5:53", "[2400:3200::1]:5353"] {
        let text = format!(
            "dns {{ bootstrap: '{resolver}' upstream {{ doh: 'https://dns.example/dns-query' }} }}"
        );
        let config = crate::parse_config_sections(None, Some(&text), None).unwrap();
        assert_eq!(config.dns.bootstrap, Some(resolver.parse().unwrap()));
        config.dns.require_bootstrap().unwrap();
        let rendered = crate::marshal::marshal_dns_section(&config.dns, 2).unwrap();
        let sections = parse_config(&format!("global {{}} routing {{}} {rendered}")).unwrap();
        assert_eq!(build_config(&sections).unwrap(), config);
    }
}

#[test]
fn bootstrap_is_required_on_new_writes_only_for_hostname_targets() {
    for host in [
        "resolver.test",
        "localhost:853",
        "dns.example:443/dns-query",
    ] {
        for scheme in [
            "udp", "tcp", "tcp+udp", "udp+tcp", "https", "tls", "quic", "h3", "http3",
        ] {
            let raw = format!("dns {{ upstream {{ a: 'udp://1.1.1.1' b: '{scheme}://{host}' }} }}");
            let config = crate::parse_config_sections(None, Some(&raw), None).unwrap();
            assert_eq!(config.dns.bootstrap, None);
            assert!(
                !crate::marshal::marshal_dns_section(&config.dns, 2)
                    .unwrap()
                    .contains("bootstrap")
            );
            assert!(
                config
                    .dns
                    .require_bootstrap()
                    .unwrap_err()
                    .contains("dns.bootstrap")
            );
        }
    }
    for host in [
        "1.1.1.1",
        "1.1.1.1:443/path",
        "[::1]",
        "[::1]:443/path",
        "2001:db8::1",
    ] {
        let raw = format!("dns {{ upstream {{ a: 'https://{host}' }} }}");
        let config = crate::parse_config_sections(None, Some(&raw), None).unwrap();
        config.dns.require_bootstrap().unwrap();
    }
}

#[test]
fn bootstrap_rejects_invalid_endpoints_duplicates_and_self_reference() {
    for value in [
        "",
        "example.com:53",
        "https://1.1.1.1",
        "1.1.1.1",
        "1.1.1.1:0",
        "[::]:53",
        "0.0.0.0:53",
        "224.0.0.1:53",
        "[::1]:65536",
        "[ff02::1]:53",
    ] {
        let raw = format!("dns {{ bootstrap: '{value}' }}");
        assert!(
            crate::parse_config_sections(None, Some(&raw), None).is_err(),
            "{value}"
        );
    }
    for other in [
        "bind: 'udp://127.0.0.1:53'",
        "bind: 'tcp+udp://0.0.0.0:53'",
        "bootstrap: '8.8.8.8:53'",
        "bind: '[::]:53'",
    ] {
        let raw = format!("dns {{ bootstrap: '127.0.0.1:53' {other} }}");
        assert!(
            crate::parse_config_sections(None, Some(&raw), None).is_err(),
            "{other}"
        );
    }
    crate::parse_config_sections(
        None,
        Some("dns { bootstrap: 127.0.0.1:53 bind: 'tcp://127.0.0.1:53' }"),
        None,
    )
    .unwrap();
}

#[test]
fn subscription_dns_annotations_round_trip_without_changing_links() {
    let text = r#"
        global {}
        subscription {
            home: 'https://a.invalid/feed' [fetch_dns: '192.0.2.1:53', node_dns: '[::1]:5353']
        }
        node {
            work: 'socks5://node.invalid:1080' [node_dns: '127.0.0.1:53']
        }
        routing { fallback: direct }
    "#;
    let config = build_config(&parse_config(text).unwrap()).unwrap();
    assert_eq!(config.subscription, ["home:https://a.invalid/feed"]);
    assert_eq!(
        config.link_dns.subscriptions["home"].node_dns,
        Some("[::1]:5353".parse().unwrap())
    );
    assert_eq!(
        config.link_dns.subscriptions["home"].fetch_dns,
        Some("192.0.2.1:53".parse().unwrap())
    );
    assert_eq!(
        config.link_dns.nodes["work"],
        "127.0.0.1:53".parse().unwrap()
    );
    let out = crate::marshal::marshal_config(&config, 4).unwrap();
    let rebuilt = build_config_owned(parse_config(&out).unwrap()).unwrap();
    assert_eq!(rebuilt.link_dns, config.link_dns);
    let invalid = text.replace("192.0.2.1:53", "host.invalid:53");
    assert!(build_config(&parse_config(&invalid).unwrap()).is_err());
}

#[test]
fn subscription_dns_protocols_round_trip_and_require_bootstrap_only_for_names() {
    let base = r#"
        global {}
        dns { bootstrap: '192.0.2.53:53' }
        subscription {
            sub: 'https://feed.invalid/list' [fetch_dns: 'https://dns.example/custom/query', node_dns: 'quic://resolver.example:8853']
        }
        node {
            n: 'socks5://server.invalid:1080' [node_dns: 'tls://dns.example']
        }
        routing {fallback: direct}
    "#;
    let parsed = build_config(&parse_config(base).unwrap()).unwrap();
    let sub = &parsed.link_dns.subscriptions["sub"];
    let fetch = sub.fetch_dns.as_ref().unwrap();
    assert_eq!(fetch.endpoint(), "https://dns.example/custom/query");
    assert_eq!(fetch.bootstrap(), Some("192.0.2.53:53".parse().unwrap()));
    assert_eq!(
        sub.node_dns.as_ref().unwrap().endpoint(),
        "quic://resolver.example:8853"
    );
    assert_eq!(parsed.link_dns.nodes["n"].endpoint(), "tls://dns.example");
    let text = crate::marshal::marshal_config(&parsed, 4).unwrap();
    assert_eq!(
        build_config_owned(parse_config(&text).unwrap())
            .unwrap()
            .link_dns,
        parsed.link_dns
    );
    let missing = base.replace("bootstrap: '192.0.2.53:53'", "");
    assert!(
        build_config(&parse_config(&missing).unwrap())
            .unwrap_err()
            .to_string()
            .contains("bootstrap")
    );
    for valid in [
        "udp://1.1.1.1",
        "tcp://[::1]:5353",
        "udp+tcp://1.0.0.1",
        "dot://[::1]",
        "doq://127.0.0.1",
        "doh://127.0.0.1/dns-query",
        "h3://127.0.0.1/custom",
    ] {
        assert!(valid.parse::<DedicatedDns>().unwrap().bind(None).is_ok());
    }
    for bad in [
        "http://dns.example",
        "tls://user@dns.example",
        "quic://localhost:0",
        "tls://a..test",
        "tcp://[ff02::1]:53",
        "https://bad:65536",
        "https://localhost/path'",
        "tls://dns.example/fake",
        "https://127.0.0.999",
    ] {
        assert!(bad.parse::<DedicatedDns>().is_err(), "{bad}");
    }
}

#[test]
fn migrates_probe_verbs_without_changing_get_or_empty_group_inheritance() {
    for method in [
        "OPTIONS", "TRACE", "CONNECT", "POST", "PATCH", "DELETE", "PUT", "INVALID", "HEAD", "GET",
    ] {
        let input = format!(
            "global {{ tcp_check_http_method: {method}\n tcp_check_http_status: '200,302'\n}}\ngroup {{ g {{ policy: min\n tcp_check_http_method: {method}\n }} }}\nrouting {{ fallback: direct }}"
        );
        let cfg = build_config(&parse_config(&input).unwrap()).unwrap();
        let expected = if method == "GET" { "GET" } else { "HEAD" };
        assert_eq!(cfg.global.tcp_check_http_method, expected);
        assert_eq!(cfg.group[0].tcp_check_http_method, expected);
        assert_eq!(cfg.global.tcp_check_http_status, "200,302");
        let output = crate::marshal::marshal_config(&cfg, 2).unwrap();
        assert!(output.contains("tcp_check_http_status"));
    }
    for codes in ["200,", "abc", "199", "600", "0200"] {
        let input = format!(
            "global {{ tcp_check_http_status: '{codes}' }}\nrouting {{ fallback: direct }}"
        );
        assert!(build_config(&parse_config(&input).unwrap()).is_err());
    }
}

#[test]
fn dns_cache_size_is_bounded_optional_and_round_trips() {
    for size in [0, 256, 16385, 262144] {
        let source = format!("global {{}}\nrouting {{}}\ndns {{ cache_size: {size} }}");
        let config = build_config(&parse_config(&source).unwrap()).unwrap();
        assert_eq!(config.dns.cache_size, size);
        let text = crate::marshal::marshal_config(&config, 2).unwrap();
        assert_eq!(text.contains("cache_size:"), size != 0);
        assert_eq!(
            build_config(&parse_config(&text).unwrap()).unwrap().dns,
            config.dns
        );
    }
    for raw in ["1", "255", "262145", "512s", "512.0", "0 cache_size: 256"] {
        let source = format!("global {{}}\nrouting {{}}\ndns {{ cache_size: {raw} }}");
        assert!(
            !parse_config(&source).is_ok_and(|s| build_config(&s).is_ok()),
            "{raw}"
        );
    }
}

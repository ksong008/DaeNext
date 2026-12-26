use super::*;
use crate::{DEFAULT_LOG_LEVEL, DynamicFunctionValue};

#[test]
fn config_api_matches_golden_fixture() {
    let fixture = dae_golden::load_json("engine/config_api/empty_parse.json").unwrap();
    let empty_fixture = &fixture["empty_config"];
    let empty = empty_config().unwrap();
    assert_eq!(empty.global.log_level, DEFAULT_LOG_LEVEL);
    assert_eq!(
        empty.global.fallback_resolver,
        empty_fixture["fallback_resolver"].as_str().unwrap()
    );
    assert_eq!(
        empty.global.udp_endpoint_pool_size,
        empty_fixture["udp_endpoint_pool_size"].as_i64().unwrap() as i32
    );

    let parse_fixture = &fixture["parse_config"];
    let parsed = parse_config_sections(
        Some(parse_fixture["global_input"].as_str().unwrap()),
        None,
        Some(parse_fixture["routing_input"].as_str().unwrap()),
    )
    .unwrap();
    assert_eq!(
        parsed.global.log_level,
        parse_fixture["log_level"].as_str().unwrap()
    );
    assert_eq!(
        necessary_outbounds(&parsed.routing),
        parse_fixture["necessary_outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .map(|value| value.as_str().unwrap().to_owned())
            .collect::<Vec<_>>()
    );
    match &parsed.routing.fallback {
        DynamicFunctionValue::Function(function) => {
            assert_eq!(
                function.name,
                parse_fixture["fallback"]["name"].as_str().unwrap()
            );
            assert_eq!(function.params[0].val, "must");
        }
        other => panic!("fallback should be a function, got {other:?}"),
    }
}

#[test]
fn fallback_resolver_distinguishes_emergency_legacy_and_explicit_empty() {
    let parse = |value: &str| {
        parse_config_sections(
            Some(&format!("global {{ fallback_resolver: '{value}' }}")),
            None,
            None,
        )
    };
    let addr = "223.5.5.5:53".parse().unwrap();
    let new = crate::Global::default();
    assert!(new.fallback_resolver.is_empty());
    assert_eq!(new.emergency_resolver(), None);
    assert_eq!(new.legacy_resolver(), None);
    let omitted = parse_config_sections(Some("global {}"), None, None)
        .unwrap()
        .global;
    assert_eq!(
        omitted.legacy_resolver(),
        Some("8.8.8.8:53".parse().unwrap())
    );
    assert_eq!(omitted.emergency_resolver(), None);
    let active = parse("tcp+udp://223.5.5.5:53").unwrap().global;
    assert_eq!(active.emergency_resolver(), Some(addr));
    assert_eq!(active.legacy_resolver(), None);
    let legacy = parse("223.5.5.5:53").unwrap().global;
    assert_eq!(legacy.legacy_resolver(), Some(addr));
    assert_eq!(legacy.emergency_resolver(), None);
    let disabled = parse("").unwrap().global;
    assert_eq!(disabled.legacy_resolver(), None);
    assert_eq!(disabled.emergency_resolver(), None);
    assert!(parse("tcp+udp://resolver.example:53").is_err());
    assert!(parse("tcp+udp://127.0.0.1:0").is_err());
    assert!(parse("tcp+udp://224.0.0.1:53").is_err());
    assert!(parse("tcp+udp://[2001:db8::1]:53").is_ok());
    let global = Some("global { fallback_resolver: 'tcp+udp://127.0.0.1:5353' }");
    assert!(
        parse_config_sections(global, Some("dns { bind: 'tcp://127.0.0.1:5353' }"), None).is_err()
    );
    assert!(
        parse_config_sections(
            global,
            Some("dns { upstream { secure: 'tls://dns.example' } }"),
            None
        )
        .is_err()
    );
}

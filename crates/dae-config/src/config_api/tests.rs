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

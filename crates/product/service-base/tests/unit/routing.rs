use super::product_preferred_group_names_from_routing;

#[test]
fn must_routing_destinations_reference_only_the_underlying_groups() {
    let text = r#"routing {
        # domain(geosite:inactive) -> must_inactive
        dport(100) -> must_block
        dport(101) -> must_direct
        dport(102) -> must_rules
        dport(103) -> must_stream
        dport(104) -> must_proxy
        fallback: must_proxy
    }"#;
    assert_eq!(
        product_preferred_group_names_from_routing(text).unwrap(),
        ["proxy", "stream"]
    );
}

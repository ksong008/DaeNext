use super::*;
use serde_json::Value;

#[test]
fn outbound_indices_match_golden_fixture() {
    let fixture = dae_golden::load_json("abi/consts/reserved_indices.json").unwrap();
    let outbound = &fixture["outbound"];

    assert_index(OutboundIndex::DIRECT, &outbound["direct"]);
    assert_index(OutboundIndex::BLOCK, &outbound["block"]);
    assert_index(OutboundIndex::MUST_RULES, &outbound["must_rules"]);
    assert_index(
        OutboundIndex::CONTROL_PLANE_ROUTING,
        &outbound["control_plane_routing"],
    );
    assert_index(OutboundIndex::LOGICAL_OR, &outbound["logical_or"]);
    assert_index(OutboundIndex::LOGICAL_AND, &outbound["logical_and"]);
    assert_eq!(
        OutboundIndex::USER_DEFINED_MIN.value(),
        outbound["user_defined_min"].as_u64().unwrap() as u8
    );
    assert_eq!(
        OutboundIndex::USER_DEFINED_MAX.value(),
        outbound["user_defined_max"].as_u64().unwrap() as u8
    );
    assert_eq!(
        OutboundIndex::LOGICAL_MASK.value(),
        outbound["logical_mask"]["value"].as_u64().unwrap() as u8
    );

    let user_defined = OutboundIndex(2);
    assert_eq!(
        user_defined.to_string(),
        outbound["example_user_defined"]["string"].as_str().unwrap()
    );
    assert_eq!(
        user_defined.is_reserved(),
        outbound["example_user_defined"]["reserved"]
            .as_bool()
            .unwrap()
    );
}

fn assert_index(index: OutboundIndex, fixture: &Value) {
    assert_eq!(index.value(), fixture["value"].as_u64().unwrap() as u8);
    assert_eq!(index.to_string(), fixture["string"].as_str().unwrap());
    assert_eq!(index.is_reserved(), fixture["reserved"].as_bool().unwrap());
}

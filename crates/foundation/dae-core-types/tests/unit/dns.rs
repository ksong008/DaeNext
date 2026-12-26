use super::*;
use serde_json::Value;

#[test]
fn dns_request_indices_match_golden_fixture() {
    let fixture = dae_golden::load_json("abi/consts/reserved_indices.json").unwrap();
    let request = &fixture["dns_request"];

    assert_request_index(DnsRequestOutboundIndex::REJECT, &request["reject"]);
    assert_request_index(DnsRequestOutboundIndex::ASIS, &request["asis"]);
    assert_request_index(DnsRequestOutboundIndex::LOGICAL_OR, &request["logical_or"]);
    assert_request_index(
        DnsRequestOutboundIndex::LOGICAL_AND,
        &request["logical_and"],
    );
    assert_eq!(
        DnsRequestOutboundIndex::LOGICAL_MASK.value(),
        request["logical_mask"]["value"].as_u64().unwrap() as u8
    );
    assert_eq!(
        DnsRequestOutboundIndex::USER_DEFINED_MAX.value(),
        request["user_defined_max"].as_u64().unwrap() as u8
    );
    assert_eq!(
        DnsRequestOutboundIndex(2).to_string(),
        request["example_user_defined"]["string"].as_str().unwrap()
    );
    assert!(!DnsRequestOutboundIndex(2).is_reserved());
}

#[test]
fn dns_response_indices_match_golden_fixture() {
    let fixture = dae_golden::load_json("abi/consts/reserved_indices.json").unwrap();
    let response = &fixture["dns_response"];

    assert_response_index(DnsResponseOutboundIndex::ACCEPT, &response["accept"]);
    assert_response_index(DnsResponseOutboundIndex::REJECT, &response["reject"]);
    assert_response_index(
        DnsResponseOutboundIndex::LOGICAL_OR,
        &response["logical_or"],
    );
    assert_response_index(
        DnsResponseOutboundIndex::LOGICAL_AND,
        &response["logical_and"],
    );
    assert_eq!(
        DnsResponseOutboundIndex::LOGICAL_MASK.value(),
        response["logical_mask"]["value"].as_u64().unwrap() as u8
    );
    assert_eq!(
        DnsResponseOutboundIndex::USER_DEFINED_MAX.value(),
        response["user_defined_max"].as_u64().unwrap() as u8
    );
    let user_defined = DnsResponseOutboundIndex(2);
    assert_eq!(
        user_defined.to_string(),
        response["example_user_defined"]["string"].as_str().unwrap()
    );
    assert_eq!(
        user_defined.is_reserved(),
        response["example_user_defined"]["reserved"]
            .as_bool()
            .unwrap()
    );
}

#[test]
fn dns_user_defined_indices_enforce_the_byte_range() {
    assert_eq!(
        DnsRequestOutboundIndex::try_from(0_usize).unwrap(),
        DnsRequestOutboundIndex::USER_DEFINED_MIN
    );
    assert_eq!(
        DnsRequestOutboundIndex::try_from(251_usize).unwrap(),
        DnsRequestOutboundIndex::USER_DEFINED_MAX
    );
    assert!(DnsRequestOutboundIndex::try_from(252_usize).is_err());
    assert_eq!(
        DnsResponseOutboundIndex::try_from(251_usize).unwrap(),
        DnsResponseOutboundIndex::USER_DEFINED_MAX
    );
    assert!(DnsResponseOutboundIndex::try_from(252_usize).is_err());
    assert!(DnsResponseOutboundIndex::try_from(usize::MAX).is_err());
}

fn assert_request_index(index: DnsRequestOutboundIndex, fixture: &Value) {
    assert_eq!(index.value(), fixture["value"].as_u64().unwrap() as u8);
    assert_eq!(index.to_string(), fixture["string"].as_str().unwrap());
}

fn assert_response_index(index: DnsResponseOutboundIndex, fixture: &Value) {
    assert_eq!(index.value(), fixture["value"].as_u64().unwrap() as u8);
    assert_eq!(index.to_string(), fixture["string"].as_str().unwrap());
    assert_eq!(index.is_reserved(), fixture["reserved"].as_bool().unwrap());
}

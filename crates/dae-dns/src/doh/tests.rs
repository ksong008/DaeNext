use super::*;
use crate::message::{decode_hex, encode_hex};

#[test]
fn doh_get_post_and_validation_match_golden_fixture() {
    let fixture = dae_golden::load_json("dns/doh/get_post_validation.json").unwrap();
    assert_eq!(
        DOH_GET_MAX_ENCODED_QUERY_BYTES as u64,
        fixture["get_max_encoded_query_bytes"].as_u64().unwrap()
    );

    let get = &fixture["get_small_payload"];
    let req = build_doh_request(
        get["target"].as_str().unwrap(),
        get["hostname"].as_str().unwrap(),
        get["path"].as_str().unwrap(),
        &decode_hex(get["input_hex"].as_str().unwrap()).unwrap(),
    )
    .unwrap();
    assert_eq!(req.method, get["method"].as_str().unwrap());
    assert_eq!(req.accept, get["accept"].as_str().unwrap());
    assert_eq!(req.content_type, get["content_type"].as_str().unwrap());
    assert_eq!(req.host, get["host"].as_str().unwrap());
    assert_eq!(req.dns_query.as_deref(), get["dns_query"].as_str());
    assert_eq!(req.url, get["url"].as_str().unwrap());
    assert_eq!(
        encode_hex(&crate::message::dns_data_with_zero_id(
            &decode_hex(get["input_hex"].as_str().unwrap()).unwrap()
        )),
        get["zero_id_hex"].as_str().unwrap()
    );

    let post = &fixture["post_large_payload"];
    let input = {
        let mut bytes = vec![0x12, 0x34];
        bytes.extend(std::iter::repeat_n(0xab, 1024));
        bytes
    };
    let req = build_doh_request("1.1.1.1:443", "dns.example.com", "/dns-query", &input).unwrap();
    assert_eq!(req.method, post["method"].as_str().unwrap());
    assert_eq!(req.accept, post["accept"].as_str().unwrap());
    assert_eq!(req.content_type, post["content_type"].as_str().unwrap());
    assert_eq!(
        req.dns_query.is_some(),
        post["query_has_dns"].as_bool().unwrap()
    );
    assert_eq!(req.body.len(), post["body_len"].as_u64().unwrap() as usize);
    assert_eq!(
        &encode_hex(&req.body[..4]),
        post["zero_id_prefix"].as_str().unwrap()
    );

    for case in fixture["validation"].as_array().unwrap() {
        let status = case["status"].as_str().unwrap();
        let status_code = status.split_once(' ').unwrap().0.parse::<u16>().unwrap();
        let content_type = if let Some(hex) = case["content_type_hex"].as_str() {
            decode_hex(hex).unwrap()
        } else {
            case["content_type"].as_str().unwrap().as_bytes().to_vec()
        };
        let got = validate_doh_response(status_code, status, &content_type);
        assert_eq!(
            got.is_ok(),
            case["ok"].as_bool().unwrap(),
            "{}",
            case["name"].as_str().unwrap()
        );
        if let Err(err) = got {
            if let Some(want) = case["error"].as_str() {
                assert_eq!(err.to_string(), want);
            }
            if let Some(want) = case["error_contains"].as_str() {
                assert!(err.to_string().contains(want), "{err}");
            }
        }
    }
}

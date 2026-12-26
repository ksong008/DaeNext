use super::*;

#[test]
fn hostile_header_counts_do_not_drive_large_preallocation() {
    let packet = [0, 1, 0, 0, 0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0];
    assert!(matches!(
        parse_message(&packet),
        Err(DnsError::UnexpectedEof)
    ));
}

#[test]
fn packed_response_and_validation_match_golden_fixture() {
    let fixture = dae_golden::load_json("dns/packed_response/basic.json").unwrap();
    let restore = &fixture["restore_request_id"];
    let packed = decode_hex(restore["packed_zero_id_hex"].as_str().unwrap()).unwrap();
    let request_id = u16::try_from(restore["request_id"].as_u64().unwrap()).unwrap();
    let restored = restore_packed_response_request_id(&packed, request_id).unwrap();
    assert_eq!(
        encode_hex(&restored),
        restore["restored_hex"].as_str().unwrap()
    );
    assert_eq!(
        &encode_hex(&restored[..2]),
        restore["restored_prefix"].as_str().unwrap()
    );

    let cname = &fixture["cname_restore"];
    let msg = parse_message(&decode_hex(cname["packed_hex"].as_str().unwrap()).unwrap())
        .expect("parse cname packed response");
    let kinds: Vec<&str> = msg.answers.iter().map(DnsAnswer::kind).collect();
    let want_kinds: Vec<&str> = cname["answer_types"]
        .as_array()
        .unwrap()
        .iter()
        .map(|value| value.as_str().unwrap())
        .collect();
    assert_eq!(kinds, want_kinds);
    assert!(msg.answers.iter().any(|answer| {
        answer.ip().map(|ip| ip.to_string())
            == Some(cname["target_ip"].as_str().unwrap().to_owned())
    }));
}

#[test]
fn dns_response_validation_matches_golden_fixture() {
    let fixture = dae_golden::load_json("dns/validation/question_and_id.json").unwrap();
    let req_json = &fixture["request"];
    let req = DnsMessage::new(
        u16::try_from(req_json["id"].as_u64().unwrap()).unwrap(),
        false,
        vec![question_from_json(req_json)],
    );

    for case in fixture["cases"].as_array().unwrap() {
        let questions = case["questions"]
            .as_array()
            .unwrap()
            .iter()
            .map(question_from_json)
            .collect();
        let resp = DnsMessage::new(
            u16::try_from(case["response_id"].as_u64().unwrap()).unwrap(),
            true,
            questions,
        );
        let got = validate_dns_response_for_request(
            &req,
            Some(&resp),
            case["require_id"].as_bool().unwrap(),
        );
        assert_eq!(
            got.is_ok(),
            case["ok"].as_bool().unwrap(),
            "{}",
            case["name"].as_str().unwrap()
        );
        if let Err(err) = got {
            assert_eq!(err.to_string(), case["error"].as_str().unwrap());
        }
    }
}

fn question_from_json(value: &serde_json::Value) -> DnsQuestion {
    DnsQuestion::new(
        value["qname"].as_str().unwrap(),
        u16::try_from(value["qtype"].as_u64().unwrap()).unwrap(),
        u16::try_from(value["qclass"].as_u64().unwrap()).unwrap(),
    )
}

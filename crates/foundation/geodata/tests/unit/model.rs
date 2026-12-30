use super::*;
use std::io::Cursor;

use crate::{
    country_code_view, decode_entry_range, decode_entry_reader, decode_entry_view_bytes, decode_hex,
};

#[test]
fn streaming_geodata_matches_golden_fixture() {
    let fixture = golden::load_json("geodata/streaming/basic.json").unwrap();
    let geoip = decode_hex(fixture["geoip_hex"].as_str().unwrap()).unwrap();
    let geosite = decode_hex(fixture["geosite_hex"].as_str().unwrap()).unwrap();
    let corrupt_geoip = decode_hex(fixture["corrupt_geoip_prefix_hex"].as_str().unwrap()).unwrap();

    for case in fixture["cases"].as_array().unwrap() {
        let kind = case["kind"].as_str().unwrap();
        let code = case["code"].as_str().unwrap();
        let name = case["name"].as_str().unwrap();
        let data = match (kind, name.contains("corrupt")) {
            ("geoip", true) => corrupt_geoip.as_slice(),
            ("geoip", false) => geoip.as_slice(),
            ("geosite", _) => geosite.as_slice(),
            _ => panic!("unexpected geodata fixture kind: {kind}"),
        };

        let decode = decode_entry_bytes(data, code);
        let decode_view = decode_entry_view_bytes(data, code);
        let decode_range = decode_entry_range(data, code);
        assert_eq!(
            decode.is_ok(),
            case["decode_ok"].as_bool().unwrap(),
            "{name}"
        );
        assert_eq!(decode_view.is_ok(), decode.is_ok(), "{name}");
        assert_eq!(decode_range.is_ok(), decode.is_ok(), "{name}");
        if let (Ok(owned), Ok(view), Ok(range)) = (&decode, decode_view, decode_range) {
            assert_eq!(view, owned.as_slice(), "{name}");
            assert_eq!(&data[range], view, "{name}");
            assert_eq!(
                country_code_view(view).unwrap(),
                case["country_code"].as_str().unwrap_or(""),
                "{name}"
            );
        }
        if let Err(err) = decode {
            assert_eq!(
                err.to_string(),
                case["decode_error"].as_str().unwrap(),
                "{name}"
            );
        }

        assert_eq!(
            decode_entry_reader(Cursor::new(data), code)
                .as_ref()
                .map(Vec::len),
            decode_entry_bytes(data, code).as_ref().map(Vec::len),
            "{name}"
        );

        match kind {
            "geoip" => assert_geoip_case(case, data, code, name),
            "geosite" => assert_geosite_case(case, data, code, name),
            _ => unreachable!(),
        }
    }
}

fn assert_geoip_case(case: &serde_json::Value, data: &[u8], code: &str, name: &str) {
    let loaded = load_geoip_bytes(data, code);
    assert_eq!(loaded.is_ok(), case["ok"].as_bool().unwrap(), "{name}");
    let Ok(loaded) = loaded else {
        return;
    };

    assert_eq!(
        loaded.decode_ok,
        case["decode_ok"].as_bool().unwrap(),
        "{name}"
    );
    assert_eq!(
        loaded.fallback_ok,
        case["fallback_ok"].as_bool().unwrap(),
        "{name}"
    );
    assert_eq!(
        loaded.value.country_code,
        case["country_code"].as_str().unwrap(),
        "{name}"
    );
    assert_eq!(loaded.value.cidrs, string_array(&case["cidrs"]), "{name}");
}

fn assert_geosite_case(case: &serde_json::Value, data: &[u8], code: &str, name: &str) {
    let loaded = load_geosite_bytes(data, code);
    assert_eq!(loaded.is_ok(), case["ok"].as_bool().unwrap(), "{name}");
    let Ok(loaded) = loaded else {
        return;
    };

    assert_eq!(
        loaded.decode_ok,
        case["decode_ok"].as_bool().unwrap(),
        "{name}"
    );
    assert_eq!(
        loaded.fallback_ok,
        case["fallback_ok"].as_bool().unwrap(),
        "{name}"
    );
    assert_eq!(
        loaded.value.country_code,
        case["country_code"].as_str().unwrap(),
        "{name}"
    );

    let got: Vec<_> = loaded
        .value
        .domains
        .iter()
        .map(|domain| {
            (
                domain.domain_type.wire_name().to_owned(),
                domain.value.clone(),
            )
        })
        .collect();
    let want: Vec<_> = case["domains"]
        .as_array()
        .unwrap()
        .iter()
        .map(|domain| {
            (
                domain["type"].as_str().unwrap().to_owned(),
                domain["value"].as_str().unwrap().to_owned(),
            )
        })
        .collect();
    assert_eq!(got, want, "{name}");
}

fn string_array(value: &serde_json::Value) -> Vec<String> {
    value
        .as_array()
        .unwrap()
        .iter()
        .map(|value| value.as_str().unwrap().to_owned())
        .collect()
}

#[test]
fn summarizes_geosite_categories_and_rules_from_entries() {
    let entry_a = message([
        field_string(1, "geosite:alpha"),
        field_message(
            2,
            message([field_varint(1, 2), field_string(2, "example.com")]),
        ),
        field_message(
            2,
            message([field_varint(1, 3), field_string(2, "example.org")]),
        ),
    ]);
    let entry_b = message([
        field_string(1, "geosite:beta"),
        field_message(
            2,
            message([field_varint(1, 2), field_string(2, "example.net")]),
        ),
    ]);
    let data = message([field_message(1, entry_a), field_message(1, entry_b)]);

    assert_eq!(
        summarize_geosite_bytes(&data).unwrap(),
        GeoDataSummary {
            category_count: 2,
            item_count: 3,
        }
    );
}

#[test]
fn summarizes_geoip_categories_and_cidrs_from_entries() {
    let entry_a = message([
        field_string(1, "geoip:alpha"),
        field_message(
            2,
            message([field_bytes(1, &[10, 0, 0, 0]), field_varint(2, 8)]),
        ),
        field_message(
            2,
            message([field_bytes(1, &[192, 168, 0, 0]), field_varint(2, 16)]),
        ),
    ]);
    let entry_b = message([
        field_string(1, "geoip:beta"),
        field_message(
            2,
            message([
                field_bytes(
                    1,
                    &[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
                ),
                field_varint(2, 32),
            ]),
        ),
    ]);
    let data = message([field_message(1, entry_a), field_message(1, entry_b)]);

    assert_eq!(
        summarize_geoip_bytes(&data).unwrap(),
        GeoDataSummary {
            category_count: 2,
            item_count: 3,
        }
    );
}

fn message(fields: impl IntoIterator<Item = Vec<u8>>) -> Vec<u8> {
    fields.into_iter().flatten().collect()
}

fn field_string(field: u64, value: &str) -> Vec<u8> {
    field_bytes(field, value.as_bytes())
}

fn field_message(field: u64, value: Vec<u8>) -> Vec<u8> {
    field_bytes(field, &value)
}

fn field_bytes(field: u64, value: &[u8]) -> Vec<u8> {
    let mut out = encode_varint((field << 3) | 2);
    out.extend(encode_varint(value.len() as u64));
    out.extend_from_slice(value);
    out
}

fn field_varint(field: u64, value: u64) -> Vec<u8> {
    let mut out = encode_varint(field << 3);
    out.extend(encode_varint(value));
    out
}

fn encode_varint(mut value: u64) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let mut byte = (value & 0x7f) as u8;
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if value == 0 {
            break;
        }
    }
    out
}

#[test]
fn downloaded_geodata_rejects_swapped_lists_and_bad_prefixes() {
    let fixture = golden::load_json("geodata/streaming/basic.json").unwrap();
    let decode = |k: &str| decode_hex(fixture[k].as_str().unwrap()).unwrap();
    let ip = decode("geoip_hex");
    let site = decode("geosite_hex");
    assert!(validate_geoip_bytes(&ip).is_ok());
    assert!(validate_geosite_bytes(&site).is_ok());
    assert!(validate_geoip_bytes(&site).is_err());
    assert!(validate_geosite_bytes(&ip).is_err());
    // "corrupt_geoip_prefix_hex" only adds an unknown top-level protobuf
    // field. Use actual out-of-range network prefixes here.
    let bad_v4 = decode_hex("0a0e0a02434e12080a04cb0071001021").unwrap();
    let bad_v6 = decode_hex("0a1b0a02434e12150a1020010db8000000000000000000000000108101").unwrap();
    assert!(matches!(
        validate_geoip_bytes(&bad_v4),
        Err(GeoDataError::InvalidCidrPrefix(33))
    ));
    assert!(matches!(
        validate_geoip_bytes(&bad_v6),
        Err(GeoDataError::InvalidCidrPrefix(129))
    ));
}

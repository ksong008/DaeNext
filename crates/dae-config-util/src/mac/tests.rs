use super::*;

#[test]
fn parse_mac_matches_golden_fixture() {
    let fixture = dae_golden::load_json("config/parse/basic.json").unwrap();

    for case in fixture["macs"].as_array().unwrap() {
        let input = case["input"].as_str().unwrap();
        let got = parse_mac(input);
        assert_eq!(got.is_ok(), case["ok"].as_bool().unwrap(), "{input}");
        if let Ok(addr) = got {
            assert_eq!(hex_encode(&addr), case["want_hex"].as_str().unwrap());
        } else {
            assert_eq!(
                got.unwrap_err().to_string(),
                case["error"].as_str().unwrap()
            );
        }
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

use super::*;

#[test]
fn parse_port_range_matches_golden_fixture() {
    let fixture = dae_golden::load_json("config/parse/basic.json").unwrap();

    for case in fixture["port_ranges"].as_array().unwrap() {
        let input = case["input"].as_str().unwrap();
        let got = parse_port_range(input);
        assert_eq!(got.is_ok(), case["ok"].as_bool().unwrap(), "{input}");
        if let Ok(range) = got {
            let want = case["want"].as_array().unwrap();
            assert_eq!(range[0], want[0].as_u64().unwrap() as u16);
            assert_eq!(range[1], want[1].as_u64().unwrap() as u16);
        } else {
            assert_eq!(
                got.unwrap_err().to_string(),
                case["error"].as_str().unwrap()
            );
        }
    }
}

use super::*;

#[test]
fn route_aware_target_matches_golden_fixture() {
    let fixture = dae_golden::load_json("engine/route_aware/target.json").unwrap();
    for case in fixture["cases"].as_array().unwrap() {
        let got = route_aware_dial_target(
            case["host"].as_str().unwrap(),
            case["port"].as_str().unwrap(),
        );
        if case["ok"].as_bool().unwrap() {
            let got = got.unwrap();
            assert_eq!(got.domain, case["domain"].as_str().unwrap());
            assert_eq!(got.dest.to_string(), case["dest"].as_str().unwrap());
            assert_eq!(
                got.dest_is_unspecified(),
                case["dest_is_unspecified"].as_bool().unwrap()
            );
        } else {
            assert_eq!(
                got.unwrap_err().to_string(),
                case["error"].as_str().unwrap()
            );
        }
    }
}

use super::*;

#[test]
fn app_name_matches_golden_fixture() {
    let fixture = golden::load_json("abi/consts/dial_mode_policy.json").unwrap();

    assert_eq!(APP_NAME, fixture["app_name"].as_str().unwrap());
}

use super::*;

#[test]
fn network_dimensions_match_golden_fixture() {
    let fixture = dae_golden::load_json("abi/consts/dial_mode_policy.json").unwrap();
    let dimensions = &fixture["network_dimensions"];

    assert_eq!(
        L4ProtoStr::Tcp.to_string(),
        dimensions["l4_proto"]["tcp"].as_str().unwrap()
    );
    assert_eq!(
        L4ProtoStr::Udp.to_string(),
        dimensions["l4_proto"]["udp"].as_str().unwrap()
    );
    assert_eq!(
        IpVersionStr::V4.to_string(),
        dimensions["ip_version"]["ipv4"].as_str().unwrap()
    );
    assert_eq!(
        IpVersionStr::V6.to_string(),
        dimensions["ip_version"]["ipv6"].as_str().unwrap()
    );
}

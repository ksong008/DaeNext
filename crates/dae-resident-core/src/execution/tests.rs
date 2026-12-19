use super::*;

#[test]
fn udp_execution_descriptor_classifies_vless_standard_udp_over_stream() {
    let descriptor = udp_execution_descriptor("vless-udp-over-stream").to_value();

    assert_eq!(descriptor["executor"], "udp-over-stream");
    assert_eq!(descriptor["capability"], "packet-transport");
    assert_eq!(descriptor["network"], "udp");
    assert_eq!(descriptor["packetSemantics"], "udp-over-stream");
    assert_eq!(descriptor["transportUnderlay"], "tcp");
    assert_eq!(descriptor["routeAction"], "proxy");
}

use super::*;

#[test]
fn resident_udp_socket_buffer_defaults_are_bounded() {
    let value = resident_udp_socket_buffer_bytes();
    assert!(value >= RESIDENT_UDP_SOCKET_BUFFER_BYTES_MIN);
    assert!(value <= RESIDENT_UDP_SOCKET_BUFFER_BYTES_MAX);
}

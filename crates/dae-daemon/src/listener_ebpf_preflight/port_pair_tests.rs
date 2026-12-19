use super::*;

#[test]
fn loopback_pair_retries_a_udp_port_collision() {
    let mut attempts = 0;
    let (tcp, udp) = bind_loopback_listener_pair(|addr| {
        attempts += 1;
        if attempts == 1 {
            let occupied = UdpSocket::bind(addr)?;
            let result = UdpSocket::bind(addr);
            drop(occupied);
            return result;
        }
        UdpSocket::bind(addr)
    })
    .unwrap();
    assert!(attempts >= 2);
    assert_eq!(tcp.local_addr().unwrap(), udp.local_addr().unwrap());
}

#[test]
fn loopback_pair_retries_are_bounded_and_only_for_collisions() {
    for (kind, expected) in [
        (std::io::ErrorKind::AddrInUse, 16),
        (std::io::ErrorKind::PermissionDenied, 1),
    ] {
        let mut attempts = 0;
        assert!(
            bind_loopback_listener_pair(|_| {
                attempts += 1;
                Err(std::io::Error::from(kind))
            })
            .is_err()
        );
        assert_eq!(attempts, expected);
    }
}

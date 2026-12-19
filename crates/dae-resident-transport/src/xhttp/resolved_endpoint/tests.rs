use super::*;

#[test]
fn resolved_identity_is_order_independent_but_family_sensitive() {
    let ipv4: SocketAddr = "192.0.2.1:443".parse().unwrap();
    let ipv6: SocketAddr = "[2001:db8::1]:443".parse().unwrap();

    assert_eq!(
        XhttpResolvedEndpointIdentity::from_candidates(&[ipv4, ipv6]),
        XhttpResolvedEndpointIdentity::from_candidates(&[ipv6, ipv4, ipv4])
    );
    assert_ne!(
        XhttpResolvedEndpointIdentity::from_candidates(&[ipv4]),
        XhttpResolvedEndpointIdentity::from_candidates(&[ipv6])
    );
}

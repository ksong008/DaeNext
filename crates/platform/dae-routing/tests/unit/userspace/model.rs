use super::*;

#[test]
fn flow_query_keeps_endpoints_and_process_identity() {
    for peer in ["192.0.2.1:9000", "[2001:db8::1]:9000"] {
        let peer: std::net::SocketAddr = peer.parse().unwrap();
        for query in [
            Query::tcp(peer.ip(), 443, "host"),
            Query::udp(peer.ip(), 443, "host"),
        ] {
            let q = query.with_flow(peer, b"local\0abcdefghij", 9, [42; 6]);
            assert_eq!(q.process_name.as_deref(), Some("local"));
            assert_eq!(q.source, Some(peer.ip()));
            assert_eq!(q.source_port, Some(9000));
            assert_eq!(q.dest_port, 443);
            assert_eq!(
                q.ip_version,
                Some(if peer.is_ipv4() {
                    IP_VERSION_4
                } else {
                    IP_VERSION_6
                })
            );
            assert_eq!(q.dscp, Some(9));
            assert_eq!(q.mac, Some([42; 6]));
        }
    }
}

use super::*;

use super::super::tests::{QUERY, dns_query_for_test};
use std::time::Duration;

#[test]
fn dns_bind_tcp_rejects_a_duplicate_outstanding_request_id_until_release() {
    let outstanding_ids = Arc::new(Mutex::new(BTreeSet::new()));
    let query = dns_query_for_test(0x5151, "duplicate.example");
    let first = ResidentDnsTcpRequestIdGuard::claim(&query, Arc::clone(&outstanding_ids))
        .unwrap()
        .unwrap();
    let error = ResidentDnsTcpRequestIdGuard::claim(&query, Arc::clone(&outstanding_ids))
        .err()
        .expect("duplicate outstanding DNS TCP request ID was admitted");
    assert!(error.contains(&format!("reused outstanding request ID {}", 0x5151_u16)));

    drop(first);
    assert!(
        ResidentDnsTcpRequestIdGuard::claim(&query, outstanding_ids)
            .unwrap()
            .is_some()
    );
}

#[tokio::test]
async fn dns_bind_tcp_read_timeout_closes_slow_client() {
    let (_client, mut server) = tokio::io::duplex(64);

    let mut frame_reader = DnsTcpFrameReader::default();
    let err = read_dns_tcp_payload_with_timeout_async(
        &mut frame_reader,
        &mut server,
        Duration::from_millis(1),
    )
    .await
    .unwrap_err();

    assert!(err.contains("read timeout"));
}

#[tokio::test]
async fn dns_bind_tcp_write_timeout_closes_slow_client() {
    let (mut client, _server) = tokio::io::duplex(1);

    let err =
        write_dns_tcp_payload_with_timeout_async(&mut client, QUERY, Duration::from_millis(1))
            .await
            .unwrap_err();

    assert!(err.contains("write timeout"));
}

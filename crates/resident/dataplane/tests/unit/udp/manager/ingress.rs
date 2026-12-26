use super::*;

#[tokio::test]
async fn ingress_batch_obeys_its_drain_budget_without_losing_packets() {
    let receiver = UdpSocket::bind("127.0.0.1:0").unwrap();
    receiver.set_nonblocking(true).unwrap();
    let target = receiver.local_addr().unwrap();
    let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
    for value in [1_u8, 2, 3] {
        sender.send_to(&[value], target).unwrap();
    }
    let socket = register_socket(receiver).unwrap();
    let pool = UdpPayloadPool::new(4, 1);
    let mut batch_receiver = UdpBatchReceiver::new(2);
    let mut packets = Vec::new();

    let first = recv_udp_batch_with_original_dst_async(
        &socket,
        &pool,
        &mut batch_receiver,
        2,
        &mut packets,
    )
    .await
    .unwrap();
    assert_eq!(packets.len(), 2);
    assert!(first.budget_hit);
    if !cfg!(feature = "test-scalar-udp-recv") {
        assert_eq!(first.syscall_count, 1);
        assert_eq!(first.batch_syscalls, 1);
        assert_eq!(first.batch_datagrams, 2);
    }
    let second = recv_udp_batch_with_original_dst_async(
        &socket,
        &pool,
        &mut batch_receiver,
        2,
        &mut packets,
    )
    .await
    .unwrap();
    assert_eq!(packets.len(), 1);
    assert!(!second.budget_hit);
    assert_eq!(second.truncated, 0);
}

#[tokio::test]
async fn ingress_batch_preserves_zero_length_and_large_datagrams() {
    let receiver = UdpSocket::bind("127.0.0.1:0").unwrap();
    receiver.set_nonblocking(true).unwrap();
    let target = receiver.local_addr().unwrap();
    let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
    sender.send_to(&[], target).unwrap();
    sender.send_to(&vec![0x5a; 16 * 1024], target).unwrap();
    let socket = register_socket(receiver).unwrap();
    let pool = UdpPayloadPool::new(4, 1);
    let mut batch_receiver = UdpBatchReceiver::new(8);
    let mut packets = Vec::new();

    let _batch = recv_udp_batch_with_original_dst_async(
        &socket,
        &pool,
        &mut batch_receiver,
        8,
        &mut packets,
    )
    .await
    .unwrap();
    assert_eq!(packets.len(), 2);
    assert_eq!(packets[0].payload.len(), 0);
    assert_eq!(packets[1].payload.len(), 16 * 1024);
    assert!(packets[1].payload.iter().all(|byte| *byte == 0x5a));
}

#[cfg(not(feature = "test-scalar-udp-recv"))]
#[tokio::test]
async fn ingress_falls_back_to_scalar_for_socket_lifetime() {
    let receiver = UdpSocket::bind("127.0.0.1:0").unwrap();
    receiver.set_nonblocking(true).unwrap();
    let target = receiver.local_addr().unwrap();
    let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
    sender.send_to(b"fallback", target).unwrap();
    let socket = register_socket(receiver).unwrap();
    let pool = UdpPayloadPool::new(4, 1);
    let mut batch_receiver = UdpBatchReceiver::new(8);
    batch_receiver.force_next_errno(libc::ENOSYS);
    let mut packets = Vec::new();

    let batch = recv_udp_batch_with_original_dst_async(
        &socket,
        &pool,
        &mut batch_receiver,
        8,
        &mut packets,
    )
    .await
    .unwrap();
    assert_eq!(packets.len(), 1);
    assert!(batch.fallback_activated.is_some());
    assert!(!batch_receiver.is_enabled());
}

#[cfg(not(feature = "test-scalar-udp-recv"))]
#[tokio::test]
async fn ingress_retries_interrupted_recvmmsg_without_losing_the_datagram() {
    let receiver = UdpSocket::bind("127.0.0.1:0").unwrap();
    receiver.set_nonblocking(true).unwrap();
    let target = receiver.local_addr().unwrap();
    let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
    sender.send_to(b"retry-eintr", target).unwrap();
    let socket = register_socket(receiver).unwrap();
    let pool = UdpPayloadPool::new(4, 1);
    let mut batch_receiver = UdpBatchReceiver::new(8);
    batch_receiver.force_next_errno(libc::EINTR);
    let mut packets = Vec::new();

    let batch = recv_udp_batch_with_original_dst_async(
        &socket,
        &pool,
        &mut batch_receiver,
        8,
        &mut packets,
    )
    .await
    .unwrap();
    assert_eq!(packets.len(), 1);
    assert_eq!(&*packets[0].payload, b"retry-eintr");
    assert!(batch.fallback_activated.is_none());
    assert!(batch_receiver.is_enabled());
}

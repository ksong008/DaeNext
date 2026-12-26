use super::*;
use quinn::Runtime;

#[test]
fn profiles_preserve_gro_capacity_outside_low_memory() {
    for (profile, expected) in [
        (ResidentRuntimeProfile::LowMemory, 1),
        (ResidentRuntimeProfile::Balanced, 64),
        (ResidentRuntimeProfile::HighPerformance, 64),
    ] {
        assert_eq!(segments_for_profile(profile), expected, "{profile:?}");
    }
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn replacement_sockets_receive_the_complete_payload_at_every_tier() {
    for segments in [1, 64] {
        let runtime = ReceiveTierRuntime {
            inner: quinn::default_runtime().unwrap(),
            segments,
        };
        for _ in 0..3 {
            let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
            socket.set_nonblocking(true).unwrap();
            let wrapped = runtime.wrap_udp_socket(socket).unwrap();
            assert!(wrapped.max_receive_segments() <= segments);
            let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
            sender
                .send_to(&[21; 1200], wrapped.local_addr().unwrap())
                .unwrap();
            let mut data = [0; 1472];
            let mut meta = [quinn::udp::RecvMeta::default()];
            let n = tokio::time::timeout(
                std::time::Duration::from_secs(2),
                std::future::poll_fn(|cx| {
                    wrapped.poll_recv(cx, &mut [IoSliceMut::new(&mut data)], &mut meta)
                }),
            )
            .await
            .unwrap()
            .unwrap();
            assert_eq!(n, 1);
            assert_eq!(meta[0].addr, sender.local_addr().unwrap());
            assert_eq!(meta[0].len, 1200);
            assert_eq!(&data[..1200], &[21; 1200]);
        }
    }
}

#[test]
fn gro_train_preserves_datagram_boundaries_across_polls() {
    let mut train = PendingGro::default();
    train.packet.stride = 1000;
    train.packet.len = 63620;
    train.packet.addr = "127.0.0.1:8853".parse().unwrap();
    for (i, p) in train.data.chunks_mut(1000).enumerate() {
        p.fill(i as u8);
    }
    let mut seen = 0;
    while train.offset < train.packet.len {
        let mut slots = [[0; 1472]; 7];
        let mut bufs = slots
            .iter_mut()
            .map(|b| IoSliceMut::new(b))
            .collect::<Vec<_>>();
        let mut meta = [quinn::udp::RecvMeta::default(); 7];
        let n = train.split(&mut bufs, &mut meta);
        assert!(n > 0);
        for i in 0..n {
            let len = if seen == 63 { 620 } else { 1000 };
            assert_eq!((meta[i].len, meta[i].stride), (len, len));
            assert_eq!(meta[i].addr, train.packet.addr);
            assert!(bufs[i][..len].iter().all(|v| *v == seen));
            seen += 1;
        }
    }
    assert_eq!(seen, 64);
}

#[test]
fn oversized_segments_are_not_truncated_or_joined() {
    let mut train = PendingGro::default();
    train.packet.stride = 1700;
    train.packet.len = 1800;
    train.data[1700..1800].fill(31);
    let mut bytes = [0; 1472];
    let mut meta = [quinn::udp::RecvMeta::default()];
    assert_eq!(
        train.split(&mut [IoSliceMut::new(&mut bytes)], &mut meta),
        1
    );
    assert_eq!(meta[0].len, 100);
    assert_eq!(&bytes[..100], &[31; 100]);
}

#[test]
fn socket_requests_follow_the_profile_without_expanding_the_send_queue() {
    use ResidentRuntimeProfile::*;
    assert_eq!(receive_bytes_for(LowMemory), 512 * 1024);
    assert_eq!(receive_bytes_for(Balanced), 1024 * 1024);
    assert_eq!(receive_bytes_for(HighPerformance), 2 * 1024 * 1024);
    assert_eq!(super::super::QUIC_UDP_SOCKET_BUFFER_BYTES, 256 * 1024);
}

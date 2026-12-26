use super::juicity::juicity_udp_response_result;
use super::*;

fn juicity_binding(mark: u32, generation: u64) -> ResidentProxyBinding {
    let mut proxy = crate::udp::tests::test_udp_proxy(ResidentProxyProtocolPlan::JuicityQuicTcp {
        uuid: "8c1d2c79-59b1-4c9d-94fb-38b4e66f7d91".to_owned(),
        password: "test-password".to_owned(),
        allow_insecure: true,
        congestion: dae_outbound_quic::juicity::JuicityCongestionController::Bbr,
        pinned_certchain_sha256: String::new(),
    });
    proxy.mark = mark;
    proxy.materialize_execution();
    let mut binding = ResidentProxyBinding::configuration(Arc::new(proxy)).unwrap();
    binding
        .bind_resident_generation(dae_runtime_control::OwnerGeneration::new(generation))
        .unwrap();
    binding
}

#[tokio::test]
async fn juicity_invalid_datagrams_do_not_bind_target_or_acquire_owner() {
    let binding = juicity_binding(0, 1);
    let mut session = JuicityQuicStreamPacketSession::new(binding.clone(), None);
    for target in ["127.0.0.1:0", "[::1]:0"] {
        let err = session
            .exchange(&binding, target.parse().unwrap(), b"first")
            .await
            .unwrap_err();
        assert!(err.contains("target port 0"), "{err}");
        assert!(session.fixed_target.source().is_none());
        assert!(session.transport.is_none());
        assert!(session.wire_target.is_empty());
    }
    let target = "127.0.0.1:5300".parse().unwrap();
    let err = session
        .exchange(&binding, target, &vec![0; 65536])
        .await
        .unwrap_err();
    assert!(err.contains("u16 wire length"), "{err}");
    assert!(session.fixed_target.source().is_none());
    // A valid packet reaches the normal stream owner, proving invalid input
    // neither poisoned the binding nor selected an alternate raw socket.
    let err = session
        .exchange(&binding, target, b"valid")
        .await
        .unwrap_err();
    assert!(err.contains("owner registry is unavailable"), "{err}");
    assert_eq!(session.fixed_target.source(), Some(target));
}

#[tokio::test]
async fn juicity_session_cannot_cross_owner_generation_or_mark() {
    let binding = juicity_binding(0, 1);
    let mut session = JuicityQuicStreamPacketSession::new(binding, None);
    for changed in [juicity_binding(0, 2), juicity_binding(256, 1)] {
        let err = session
            .exchange(&changed, "127.0.0.1:5300".parse().unwrap(), b"x")
            .await
            .unwrap_err();
        assert!(err.contains("proxy identity changed"), "{err}");
        assert!(session.fixed_target.source().is_none());
    }
}

#[test]
fn quic_datagram_pending_results_do_not_forward_empty_reply() {
    let hysteria2 = Hysteria2QuicDatagramSession::new_for_test().pending_response_result();
    assert!(!hysteria2.reply_forwarded);
    assert!(hysteria2.payload_for_test().is_empty());
    assert_eq!(hysteria2.execution_label, "quic-udp-datagram");
    assert_eq!(hysteria2.quic_underlay, Some("quinn-h3"));
    assert_eq!(
        hysteria2.underlay_reuse,
        Some("quic-endpoint-and-connection-reused")
    );

    let tuic = TuicQuicPacketSession::new_for_test().pending_response_result();
    assert!(!tuic.reply_forwarded);
    assert!(tuic.payload_for_test().is_empty());
    assert_eq!(tuic.execution_label, "quic-udp-datagram");
    assert_eq!(tuic.quic_underlay, Some("quinn"));
    assert_eq!(
        tuic.underlay_reuse,
        Some("quic-endpoint-and-connection-reused")
    );
}

#[test]
fn hysteria2_rejects_cross_session_and_wrong_target_before_reassembly() {
    let target: SocketAddr = "192.0.2.10:53".parse().unwrap();
    let other: SocketAddr = "192.0.2.11:53".parse().unwrap();
    let mut session = Hysteria2QuicDatagramSession::new_for_test();
    session.session_id = 7;
    session
        .fixed_target
        .bind(target, "Hysteria2 UDP session")
        .unwrap();

    for (message, reason) in [
        (
            Hysteria2UdpMessage::new(8, target.to_string(), b"cross-session").unwrap(),
            UdpResponseDropReason::CrossSessionIdentity,
        ),
        (
            Hysteria2UdpMessage::new(7, other.to_string(), b"wrong-target").unwrap(),
            UdpResponseDropReason::UnexpectedWireSource,
        ),
    ] {
        let mut response = session.decode_response(message).unwrap().unwrap();
        let expectation = response.fixed_target_expectation(target);
        assert_eq!(
            response.take_fixed_target_payload(expectation).validation(),
            UdpFixedTargetValidation::Dropped(reason)
        );
        assert_eq!(session.fragments.snapshot().pending_packets, 0);
        assert_eq!(session.fragments.snapshot().pending_bytes, 0);
    }

    let message = Hysteria2UdpMessage::new(7, target.to_string(), b"response").unwrap();
    let mut response = session.decode_response(message).unwrap().unwrap();
    let expectation = response.fixed_target_expectation(target);
    assert_eq!(
        response.take_fixed_target_payload(expectation).validation(),
        UdpFixedTargetValidation::Validated
    );
}

#[test]
fn hysteria2_validates_every_fragment_identity_before_buffering() {
    let target: SocketAddr = "[2001:db8::10]:5353".parse().unwrap();
    let other: SocketAddr = "[2001:db8::11]:5353".parse().unwrap();
    let mut session = Hysteria2QuicDatagramSession::new_for_test();
    session.session_id = 9;
    session
        .fixed_target
        .bind(target, "Hysteria2 UDP session")
        .unwrap();

    let wrong = Hysteria2UdpMessage::new(9, other.to_string(), vec![1; 1_500]).unwrap();
    let wrong_fragment = fragment_hysteria2_udp_message(&wrong, 1, 1_200).unwrap();
    let mut response = session
        .decode_response(wrong_fragment[0].clone())
        .unwrap()
        .unwrap();
    let expectation = response.fixed_target_expectation(target);
    assert_eq!(
        response.take_fixed_target_payload(expectation).validation(),
        UdpFixedTargetValidation::Dropped(UdpResponseDropReason::UnexpectedWireSource)
    );
    assert_eq!(session.fragments.snapshot().pending_packets, 0);

    let message = Hysteria2UdpMessage::new(9, target.to_string(), vec![5; 1_500]).unwrap();
    let fragments = fragment_hysteria2_udp_message(&message, 2, 1_200).unwrap();
    assert!(
        session
            .decode_response(fragments[1].clone())
            .unwrap()
            .is_none()
    );
    let mut response = session
        .decode_response(fragments[0].clone())
        .unwrap()
        .unwrap();
    let expectation = response.fixed_target_expectation(target);
    assert_eq!(
        response.take_fixed_target_payload(expectation).validation(),
        UdpFixedTargetValidation::Validated
    );
    assert_eq!(session.fragments.snapshot().pending_bytes, 0);
}

#[test]
fn hysteria2_reassembles_the_largest_valid_wire_message() {
    let target: SocketAddr = "127.0.0.1:39452".parse().unwrap();
    let target_text = target.to_string();
    let payload_capacity = hysteria2_udp_payload_capacity(&target_text).unwrap();
    assert_eq!(payload_capacity, 4_072);
    let payload = vec![0x5a; payload_capacity];
    let message = Hysteria2UdpMessage::new(11, &target_text, &payload).unwrap();
    let fragments = fragment_hysteria2_udp_message(&message, 19, 1_200).unwrap();
    assert!(fragments.len() > 1);
    assert!(
        fragments
            .iter()
            .all(|fragment| { encode_hysteria2_udp_message(fragment).unwrap().len() <= 1_200 })
    );

    let mut session = Hysteria2QuicDatagramSession::new_for_test();
    session.session_id = 11;
    session
        .fixed_target
        .bind(target, "Hysteria2 UDP session")
        .unwrap();
    for fragment in &fragments[..fragments.len() - 1] {
        assert!(session.decode_response(fragment.clone()).unwrap().is_none());
    }
    let mut response = session
        .decode_response(fragments.last().unwrap().clone())
        .unwrap()
        .unwrap();
    let expectation = response.fixed_target_expectation(target);
    let validated = response.take_fixed_target_payload(expectation);
    assert_eq!(validated.validation(), UdpFixedTargetValidation::Validated);
    assert_eq!(validated.into_payload().unwrap(), payload);
    let snapshot = session.fragments.snapshot();
    assert_eq!(snapshot.pending_packets, 0);
    assert_eq!(snapshot.pending_bytes, 0);
    assert_eq!(snapshot.quarantined_packets, 1);
}

#[test]
fn hysteria2_packet_limit_cannot_expand_across_equivalent_target_text() {
    let short_target = "[2001:db8::1]:5353";
    let long_target = "[2001:0db8:0000:0000:0000:0000:0000:0001]:5353";
    let target: SocketAddr = short_target.parse().unwrap();
    assert_eq!(long_target.parse::<SocketAddr>().unwrap(), target);
    let short_capacity = hysteria2_udp_payload_capacity(short_target).unwrap();
    let long_capacity = hysteria2_udp_payload_capacity(long_target).unwrap();
    assert!(short_capacity > long_capacity);

    let fragment_payload = long_capacity / 3 + 1;
    let max_wire_size = HYSTERIA2_MAX_UDP_MESSAGE_LENGTH - short_capacity + fragment_payload;
    let short = Hysteria2UdpMessage::new(13, short_target, vec![1; short_capacity]).unwrap();
    let long = Hysteria2UdpMessage::new(13, long_target, vec![2; long_capacity]).unwrap();
    let short_fragments = fragment_hysteria2_udp_message(&short, 23, max_wire_size).unwrap();
    let long_fragments = fragment_hysteria2_udp_message(&long, 23, max_wire_size).unwrap();
    assert_eq!(short_fragments.len(), 4);
    assert_eq!(long_fragments.len(), 4);
    assert!(
        short_fragments[..3]
            .iter()
            .map(|fragment| fragment.payload().len())
            .sum::<usize>()
            > long_capacity
    );

    let mut session = Hysteria2QuicDatagramSession::new_for_test();
    session.session_id = 13;
    session
        .fixed_target
        .bind(target, "Hysteria2 UDP session")
        .unwrap();
    for fragment in &short_fragments[..3] {
        assert!(session.decode_response(fragment.clone()).unwrap().is_none());
    }
    let error = session
        .decode_response(long_fragments[3].clone())
        .unwrap_err();
    assert!(error.contains("decreased below buffered payload"));
    let snapshot = session.fragments.snapshot();
    assert_eq!(snapshot.pending_packets, 0);
    assert_eq!(snapshot.pending_bytes, 0);
    assert_eq!(snapshot.quarantined_packets, 1);
    assert_eq!(snapshot.rejected_fragments, 1);
}

#[test]
fn tuic_rejects_cross_association_and_wrong_target_before_reassembly() {
    let target: SocketAddr = "192.0.2.1:53".parse().unwrap();
    let other: SocketAddr = "192.0.2.2:53".parse().unwrap();
    let mut session = TuicQuicPacketSession::new_for_test();
    session.assoc_id = 7;
    session
        .fixed_target
        .bind(target, "TUIC UDP association")
        .unwrap();

    for (packet, reason) in [
        (
            TuicUdpPacket::new(8, 1, target.to_string(), b"cross-session").unwrap(),
            UdpResponseDropReason::CrossSessionIdentity,
        ),
        (
            TuicUdpPacket::new(7, 2, other.to_string(), b"wrong-target").unwrap(),
            UdpResponseDropReason::UnexpectedWireSource,
        ),
    ] {
        let mut response = session.decode_response(packet).unwrap().unwrap();
        let expectation = response.fixed_target_expectation(target);
        assert_eq!(
            response.take_fixed_target_payload(expectation).validation(),
            UdpFixedTargetValidation::Dropped(reason)
        );
    }

    let packet = TuicUdpPacket::new(7, 3, target.to_string(), b"response").unwrap();
    let mut response = session.decode_response(packet).unwrap().unwrap();
    let expectation = response.fixed_target_expectation(target);
    assert_eq!(
        response.take_fixed_target_payload(expectation).validation(),
        UdpFixedTargetValidation::Validated
    );
}

#[test]
fn tuic_reassembles_out_of_order_fragments_with_first_fragment_source() {
    let target: SocketAddr = "[2001:db8::20]:5353".parse().unwrap();
    let other: SocketAddr = "[2001:db8::21]:5353".parse().unwrap();
    let mut session = TuicQuicPacketSession::new_for_test();
    session.assoc_id = 7;
    session
        .fixed_target
        .bind(target, "TUIC UDP association")
        .unwrap();

    let wrong = TuicUdpPacket::new(7, 1, other.to_string(), vec![1; 1_500]).unwrap();
    let wrong_fragments = fragment_tuic_udp_packet(&wrong, 2, 1_000).unwrap();
    let mut rejected = session
        .decode_response(wrong_fragments[0].clone())
        .unwrap()
        .unwrap();
    let expectation = rejected.fixed_target_expectation(target);
    assert_eq!(
        rejected.take_fixed_target_payload(expectation).validation(),
        UdpFixedTargetValidation::Dropped(UdpResponseDropReason::UnexpectedWireSource)
    );
    assert_eq!(session.fragments.snapshot().pending_packets, 0);

    let payload = vec![5; 1_500];
    let packet = TuicUdpPacket::new(7, 3, target.to_string(), &payload).unwrap();
    let fragments = fragment_tuic_udp_packet(&packet, 4, 1_000).unwrap();
    assert!(
        session
            .decode_response(fragments[1].clone())
            .unwrap()
            .is_none()
    );
    assert!(session.fragment_sources.is_empty());

    let mut response = session
        .decode_response(fragments[0].clone())
        .unwrap()
        .unwrap();
    let expectation = response.fixed_target_expectation(target);
    let validated = response.take_fixed_target_payload(expectation);
    assert_eq!(validated.validation(), UdpFixedTargetValidation::Validated);
    assert_eq!(validated.into_payload().unwrap(), payload);
    assert!(session.fragment_sources.is_empty());
    assert_eq!(session.fragments.snapshot().pending_bytes, 0);
}

#[test]
fn juicity_stream_packet_response_source_is_verified() {
    let expected: SocketAddr = "192.0.2.1:53".parse().unwrap();
    let other: SocketAddr = "192.0.2.2:53".parse().unwrap();
    let frame = seal_stream_packet_frame(&other.to_string(), b"response").unwrap();
    let parsed = decode_stream_packet_frame(&frame.encoded).unwrap();
    let payload = parsed.payload().to_vec();
    let mut response = juicity_udp_response_result(parsed.target, payload);
    let expectation = response.fixed_target_expectation(expected);
    assert_eq!(
        response.take_fixed_target_payload(expectation).validation(),
        UdpFixedTargetValidation::Dropped(UdpResponseDropReason::UnexpectedWireSource)
    );
}

impl Hysteria2QuicDatagramSession {
    pub(super) fn new_for_test() -> Self {
        let resources = QuicUdpDatagramResourceProfile::selected();
        Self {
            binding: None,
            owner_registry: None,
            owner_deadline: None,
            udp_session: None,
            session_id: 0,
            response_identity: ProtocolIdentityCache::default(),
            fragments: QuicUdpFragmentBuffer::new(resources, HYSTERIA2_MAX_UDP_PAYLOAD_LENGTH),
            packet_ids: Arc::new(tokio::sync::Mutex::new(QuicUdpPacketIdAllocator::new(
                resources,
            ))),
            resources,
            fixed_target: UdpSessionFixedTarget::default(),
            wire_target: String::new(),
            execution_stage: "idle",
        }
    }
}

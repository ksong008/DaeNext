use super::*;
use dae_resident_core::ResidentRuntimeProfile;

#[tokio::test]
async fn saturated_send_waits_and_can_be_cancelled_without_eviction() {
    super::super::datagram_tests::assert_send_backpressure(|mut connection, bytes| async move {
        TuicUdpDatagramSender::send_datagram(&mut connection, bytes)
            .await
            .map_err(|error| format!("{error:?}"))
    })
    .await;
}

struct GrowingMtuSender {
    reads: std::cell::Cell<usize>,
    sent: Vec<Bytes>,
}
impl TuicUdpDatagramSender for GrowingMtuSender {
    fn max_datagram_size(&self) -> Option<usize> {
        let read = self.reads.get();
        self.reads.set(read + 1);
        Some(if read == 0 { 100 } else { 1400 })
    }
    async fn send_datagram(&mut self, bytes: Bytes) -> Result<(), TuicUdpDatagramSendFailure> {
        assert!(bytes.len() <= 1400);
        self.sent.push(bytes);
        Ok(())
    }
}
#[tokio::test]
async fn recovered_mtu_sends_one_complete_datagram() {
    let mut sender = GrowingMtuSender {
        reads: std::cell::Cell::new(0),
        sent: Vec::new(),
    };
    let payload = vec![7; 1000];
    let packet = TuicUdpPacket::new(1, 1, "192.0.2.1:53", &payload).unwrap();
    let report = send_tuic_udp_packet_with(&mut sender, &packet, &mut packet_ids(), resources())
        .await
        .unwrap();
    assert_eq!(
        decode_tuic_udp_packet(&sender.sent[0]).unwrap().payload(),
        payload
    );
    assert!(report.whole_datagram_sent);
    assert_eq!(sender.sent.len(), 1);
}
struct SizeBoundedSender {
    max_wire_size: usize,
    attempts: Vec<Vec<u8>>,
    successful: Vec<Vec<u8>>,
    shrink_after_success: Option<(usize, usize)>,
    forced_too_large_attempt: Option<usize>,
}

impl SizeBoundedSender {
    fn new(max_wire_size: usize) -> Self {
        Self {
            max_wire_size,
            attempts: Vec::new(),
            successful: Vec::new(),
            shrink_after_success: None,
            forced_too_large_attempt: None,
        }
    }
}

impl TuicUdpDatagramSender for SizeBoundedSender {
    fn max_datagram_size(&self) -> Option<usize> {
        Some(self.max_wire_size)
    }

    async fn send_datagram(&mut self, datagram: Bytes) -> Result<(), TuicUdpDatagramSendFailure> {
        self.attempts.push(datagram.to_vec());
        if self.forced_too_large_attempt == Some(self.attempts.len())
            || datagram.len() > self.max_wire_size
        {
            return Err(TuicUdpDatagramSendFailure::TooLarge);
        }
        self.successful.push(datagram.to_vec());
        if let Some((successful_count, reduced)) = self.shrink_after_success
            && self.successful.len() == successful_count
        {
            self.max_wire_size = reduced;
        }
        Ok(())
    }
}

fn resources() -> QuicUdpDatagramResourceProfile {
    QuicUdpDatagramResourceProfile::from_runtime_profile(ResidentRuntimeProfile::LowMemory)
}

fn packet_ids() -> QuicUdpPacketIdAllocator {
    QuicUdpPacketIdAllocator::new(resources())
}

#[tokio::test]
async fn payload_matrix_uses_canonical_fragment_shape() {
    for target in ["192.0.2.1:53", "[2001:db8::1]:53"] {
        for payload_len in [1_400, 1_500, 4_096] {
            let payload = vec![payload_len as u8; payload_len];
            let packet = TuicUdpPacket::new(7, 1, target, &payload).unwrap();
            let mut sender = SizeBoundedSender::new(1_200);
            let report =
                send_tuic_udp_packet_with(&mut sender, &packet, &mut packet_ids(), resources())
                    .await
                    .unwrap();
            assert!(!report.whole_datagram_sent);
            assert!(sender.attempts.iter().all(|packet| packet.len() <= 1_200));
            assert_eq!(report.fragment_layouts, 1);
            let decoded = sender
                .successful
                .iter()
                .map(|datagram| decode_tuic_udp_packet(datagram).unwrap())
                .collect::<Vec<_>>();
            assert_eq!(decoded[0].target(), Some(target));
            assert!(
                decoded
                    .iter()
                    .skip(1)
                    .all(|fragment| fragment.target().is_none())
            );
            let reassembled = decoded
                .iter()
                .flat_map(|fragment| fragment.payload().iter().copied())
                .collect::<Vec<_>>();
            assert_eq!(reassembled, payload);
        }
    }
}

#[tokio::test]
async fn lower_pmtu_restarts_with_a_new_packet_id() {
    let packet = TuicUdpPacket::new(8, 1, "192.0.2.2:5353", vec![5; 4_096]).unwrap();
    let mut sender = SizeBoundedSender::new(1_250);
    sender.shrink_after_success = Some((1, 900));
    let report = send_tuic_udp_packet_with(&mut sender, &packet, &mut packet_ids(), resources())
        .await
        .unwrap();
    assert_eq!(report.fragment_layouts, 2);
    assert_eq!(report.final_max_wire_size, Some(900));
    let decoded = sender
        .successful
        .iter()
        .map(|datagram| decode_tuic_udp_packet(datagram).unwrap())
        .collect::<Vec<_>>();
    assert_ne!(decoded[0].packet_id(), decoded.last().unwrap().packet_id());
}

#[tokio::test]
async fn repeated_too_large_without_a_lower_limit_fails_closed() {
    let packet = TuicUdpPacket::new(9, 1, "192.0.2.3:53", vec![3; 4_096]).unwrap();
    let mut sender = SizeBoundedSender::new(1_250);
    sender.forced_too_large_attempt = Some(3);
    let err = send_tuic_udp_packet_with(&mut sender, &packet, &mut packet_ids(), resources())
        .await
        .unwrap_err();
    assert!(err.contains("did not decrease"));
}

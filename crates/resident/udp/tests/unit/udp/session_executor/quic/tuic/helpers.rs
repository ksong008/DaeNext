use super::*;

impl TuicQuicPacketSession {
    pub(in super::super) fn new_for_test() -> Self {
        let resources = QuicUdpDatagramResourceProfile::selected();
        Self {
            binding: None,
            owner_registry: None,
            owner_deadline: None,
            udp_association: None,
            assoc_id: 0,
            response_identity: ProtocolIdentityCache::default(),
            fragments: QuicUdpFragmentBuffer::new(resources, u16::MAX as usize),
            fragment_sources: std::collections::BTreeMap::new(),
            packet_ids: Arc::new(tokio::sync::Mutex::new(QuicUdpPacketIdAllocator::new(
                resources,
            ))),
            resources,
            fixed_target: UdpSessionFixedTarget::default(),
            udp_relay_mode: TuicUdpRelayMode::Native,
            wire_target: None,
            execution_stage: "idle",
        }
    }
}

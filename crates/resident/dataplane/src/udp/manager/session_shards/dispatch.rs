use super::*;

impl ResidentUdpSessionShardHandle {
    pub(in super::super) fn submit(&self, packet: UdpOriginalDstPacket) {
        // No routing result, mark, lane or publication number participates
        // in physical ownership. These still distinguish logical sessions.
        let index = stable_udp_shard_index(&(packet.peer, packet.original_dst), self.senders.len());
        let request = ResidentUdpShardPacket {
            packet,
            _work: ResidentUdpWorkGuard::new(self.metrics.clone(), ResidentUdpWorkStage::Dispatch),
        };
        let rejected = if self.closing.load(Ordering::Acquire) {
            (request, "resident UDP sessions are closing")
        } else {
            match self.senders[index].try_send(request) {
                Ok(()) => return,
                Err(mpsc::error::TrySendError::Full(packet)) => {
                    self.metrics.udp_session_dispatch_queue_full();
                    (packet, UDP_ROUTE_REASON_DISPATCH_QUEUE_FULL)
                }
                Err(mpsc::error::TrySendError::Closed(packet)) => {
                    (packet, "resident UDP session shard stopped")
                }
            }
        };
        let (request, reason) = rejected;
        append_event_with_metadata(
            &self.event_file,
            &self.event_lock,
            ResidentEventMetadata::new(ResidentEventKind::UdpPacketSkipped),
            || {
                json!({"event":"udp_packet_skipped", "peer":resident_socket_addr_display(request.packet.peer),
                "original_dst":request.packet.original_dst, "reason":reason})
            },
        );
    }
}

use super::*;

pub(super) async fn send_tuic_udp_packet_with<S>(
    sender: &mut S,
    packet: &TuicUdpPacket,
    packet_ids: &mut QuicUdpPacketIdAllocator,
    resources: QuicUdpDatagramResourceProfile,
) -> Result<TuicUdpSendReport, String>
where
    S: TuicUdpDatagramSender,
{
    let target = packet
        .target()
        .ok_or_else(|| "complete TUIC UDP packet is missing its target".to_owned())?;
    send_tuic_udp_payload_with(
        sender,
        packet.association_id(),
        packet.packet_id(),
        &TuicUdpTarget::new(target.to_owned()).map_err(|e| e.to_string())?,
        packet.payload(),
        packet_ids,
        resources,
    )
    .await
}

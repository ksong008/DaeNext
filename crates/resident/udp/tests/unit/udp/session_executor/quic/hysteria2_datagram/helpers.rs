use super::*;

pub(super) async fn send_hysteria2_udp_message_with<S>(
    sender: &mut S,
    message: &Hysteria2UdpMessage,
    packet_ids: &mut QuicUdpPacketIdAllocator,
    resources: QuicUdpDatagramResourceProfile,
) -> Result<Hysteria2UdpSendReport, String>
where
    S: Hysteria2UdpDatagramSender,
{
    send_hysteria2_udp_payload_with(
        sender,
        message.session_id(),
        message.target(),
        message.payload(),
        packet_ids,
        resources,
    )
    .await
}

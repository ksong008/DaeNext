use super::*;

#[derive(Debug)]
enum TuicUdpDatagramSendFailure {
    TooLarge,
    Fatal(String),
}

trait TuicUdpDatagramSender {
    fn max_datagram_size(&self) -> Option<usize>;

    fn send_datagram(
        &mut self,
        datagram: Bytes,
    ) -> impl std::future::Future<Output = Result<(), TuicUdpDatagramSendFailure>> + Send;
}

impl TuicUdpDatagramSender for quinn::Connection {
    fn max_datagram_size(&self) -> Option<usize> {
        quinn::Connection::max_datagram_size(self)
    }

    async fn send_datagram(&mut self, datagram: Bytes) -> Result<(), TuicUdpDatagramSendFailure> {
        // Waiting preserves already queued packets instead of silently evicting them.
        // The session actor bounds this await by its execution deadline and stop signal.
        quinn::Connection::send_datagram_wait(self, datagram)
            .await
            .map_err(|err| match err {
                quinn::SendDatagramError::TooLarge => TuicUdpDatagramSendFailure::TooLarge,
                other => TuicUdpDatagramSendFailure::Fatal(other.to_string()),
            })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct TuicUdpSendReport {
    pub(super) whole_datagram_sent: bool,
    pub(super) datagrams_sent: usize,
    pub(super) fragment_layouts: usize,
    pub(super) final_max_wire_size: Option<usize>,
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn send_tuic_udp_payload(
    connection: &quinn::Connection,
    association_id: u16,
    packet_id: u16,
    target: &TuicUdpTarget,
    payload: &[u8],
    packet_ids: &mut QuicUdpPacketIdAllocator,
    resources: QuicUdpDatagramResourceProfile,
) -> Result<TuicUdpSendReport, String> {
    let mut connection = connection.clone();
    send_tuic_udp_payload_with(
        &mut connection,
        association_id,
        packet_id,
        target,
        payload,
        packet_ids,
        resources,
    )
    .await
}

#[cfg(test)]
async fn send_tuic_udp_packet_with<S>(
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

#[allow(clippy::too_many_arguments)]
async fn send_tuic_udp_payload_with<S>(
    sender: &mut S,
    association_id: u16,
    packet_id: u16,
    target: &TuicUdpTarget,
    payload: &[u8],
    packet_ids: &mut QuicUdpPacketIdAllocator,
    resources: QuicUdpDatagramResourceProfile,
) -> Result<TuicUdpSendReport, String>
where
    S: TuicUdpDatagramSender,
{
    let wire_len = target.wire_len(payload).map_err(|e| e.to_string())?;
    let mut initial_max_wire_size = sender.max_datagram_size();
    let known_oversize = initial_max_wire_size.is_some_and(|limit| wire_len > limit);
    if known_oversize {
        // Recheck PMTU before allocating a fragment lease.
        initial_max_wire_size = sender.max_datagram_size();
    }
    if !known_oversize || initial_max_wire_size.is_some_and(|limit| wire_len <= limit) {
        let whole = target
            .encode(association_id, packet_id, payload)
            .map_err(|err| format!("encode complete TUIC UDP datagram: {err}"))?;
        match sender.send_datagram(Bytes::from(whole)).await {
            Ok(()) => {
                return Ok(TuicUdpSendReport {
                    whole_datagram_sent: true,
                    datagrams_sent: 1,
                    fragment_layouts: 0,
                    final_max_wire_size: initial_max_wire_size,
                });
            }
            Err(TuicUdpDatagramSendFailure::TooLarge) => {}
            Err(TuicUdpDatagramSendFailure::Fatal(err)) => {
                return Err(format!("send complete TUIC UDP datagram: {err}"));
            }
        }
    }

    let packet = TuicUdpPacket::new(association_id, packet_id, target.as_str(), payload)
        .map_err(|err| format!("build oversized TUIC UDP packet: {err}"))?;

    let mut max_wire_size = sender.max_datagram_size().ok_or_else(|| {
        "TUIC peer disabled QUIC datagrams after reporting an oversized datagram".to_owned()
    })?;
    let mut datagrams_sent = 0_usize;
    for fragment_layout in 1..=resources.pmtu_retries() {
        let packet_id = packet_ids.allocate()?;
        let fragments =
            fragment_tuic_udp_packet(&packet, packet_id, max_wire_size).map_err(|err| {
                format!("fragment TUIC UDP datagram for {max_wire_size}-byte QUIC limit: {err}")
            })?;
        let mut restart_max_wire_size = None;
        for fragment in fragments {
            let encoded = encode_tuic_udp_packet(&fragment)
                .map_err(|err| format!("encode TUIC UDP fragment: {err}"))?;
            match sender.send_datagram(Bytes::from(encoded)).await {
                Ok(()) => datagrams_sent = datagrams_sent.saturating_add(1),
                Err(TuicUdpDatagramSendFailure::Fatal(err)) => {
                    return Err(format!("send TUIC UDP fragment: {err}"));
                }
                Err(TuicUdpDatagramSendFailure::TooLarge) => {
                    let reduced = sender.max_datagram_size().ok_or_else(|| {
                        "TUIC peer disabled QUIC datagrams during PMTU retry".to_owned()
                    })?;
                    if reduced >= max_wire_size {
                        return Err(format!(
                            "TUIC QUIC datagram limit did not decrease after TooLarge: {max_wire_size} -> {reduced}"
                        ));
                    }
                    restart_max_wire_size = Some(reduced);
                    break;
                }
            }
        }
        let Some(reduced) = restart_max_wire_size else {
            return Ok(TuicUdpSendReport {
                whole_datagram_sent: false,
                datagrams_sent,
                fragment_layouts: fragment_layout,
                final_max_wire_size: Some(max_wire_size),
            });
        };
        max_wire_size = reduced;
    }
    Err(format!(
        "TUIC UDP PMTU retry budget exhausted after {} fragment layouts",
        resources.pmtu_retries()
    ))
}

#[cfg(test)]
#[path = "../../../../tests/unit/udp/session_executor/quic/tuic_datagram/tests.rs"]
mod tests;

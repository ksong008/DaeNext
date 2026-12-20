use super::*;

#[derive(Debug)]
enum Hysteria2UdpDatagramSendFailure {
    TooLarge,
    Fatal(String),
}

trait Hysteria2UdpDatagramSender {
    fn max_datagram_size(&self) -> Option<usize>;

    fn send_datagram(
        &mut self,
        datagram: Bytes,
    ) -> impl std::future::Future<Output = Result<(), Hysteria2UdpDatagramSendFailure>> + Send;
}

impl Hysteria2UdpDatagramSender for quinn::Connection {
    fn max_datagram_size(&self) -> Option<usize> {
        quinn::Connection::max_datagram_size(self)
    }

    async fn send_datagram(
        &mut self,
        datagram: Bytes,
    ) -> Result<(), Hysteria2UdpDatagramSendFailure> {
        // Waiting preserves already queued packets instead of silently evicting them.
        // The session actor bounds this await by its execution deadline and stop signal.
        quinn::Connection::send_datagram_wait(self, datagram)
            .await
            .map_err(|err| match err {
                quinn::SendDatagramError::TooLarge => Hysteria2UdpDatagramSendFailure::TooLarge,
                other => Hysteria2UdpDatagramSendFailure::Fatal(other.to_string()),
            })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Hysteria2UdpSendReport {
    pub(super) whole_datagram_sent: bool,
    pub(super) datagrams_sent: usize,
    pub(super) fragment_layouts: usize,
    pub(super) final_max_wire_size: Option<usize>,
}

pub(super) async fn send_hysteria2_udp_payload(
    connection: &quinn::Connection,
    session_id: u32,
    target: &str,
    payload: &[u8],
    packet_ids: &mut QuicUdpPacketIdAllocator,
    resources: QuicUdpDatagramResourceProfile,
) -> Result<Hysteria2UdpSendReport, String> {
    let mut connection = connection.clone();
    send_hysteria2_udp_payload_with(
        &mut connection,
        session_id,
        target,
        payload,
        packet_ids,
        resources,
    )
    .await
}

#[cfg(test)]
async fn send_hysteria2_udp_message_with<S>(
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

async fn send_hysteria2_udp_payload_with<S>(
    sender: &mut S,
    session_id: u32,
    target: &str,
    payload: &[u8],
    packet_ids: &mut QuicUdpPacketIdAllocator,
    resources: QuicUdpDatagramResourceProfile,
) -> Result<Hysteria2UdpSendReport, String>
where
    S: Hysteria2UdpDatagramSender,
{
    let wire_len =
        dae_outbound_quic::hysteria2::hysteria2_udp_payload_wire_len(target, payload.len())
            .map_err(|err| format!("size complete Hysteria2 UDP datagram: {err}"))?;
    let mut initial_max_wire_size = sender.max_datagram_size();
    let known_oversize = initial_max_wire_size.is_some_and(|limit| wire_len > limit);
    if known_oversize {
        initial_max_wire_size = sender.max_datagram_size();
    }
    // Recheck only on the oversized path: a recovering PMTU may already
    // permit the original packet. A send-time TooLarge still falls through.
    if !known_oversize || initial_max_wire_size.is_some_and(|limit| wire_len <= limit) {
        let whole = encode_hysteria2_udp_payload(session_id, 0, 0, 1, target, payload)
            .map_err(|err| format!("encode complete Hysteria2 UDP datagram: {err}"))?;
        match sender.send_datagram(Bytes::from(whole)).await {
            Ok(()) => {
                return Ok(Hysteria2UdpSendReport {
                    whole_datagram_sent: true,
                    datagrams_sent: 1,
                    fragment_layouts: 0,
                    final_max_wire_size: initial_max_wire_size,
                });
            }
            Err(Hysteria2UdpDatagramSendFailure::TooLarge) => {}
            Err(Hysteria2UdpDatagramSendFailure::Fatal(err)) => {
                return Err(format!("send complete Hysteria2 UDP datagram: {err}"));
            }
        }
    }

    let message = Hysteria2UdpMessage::new(session_id, target, payload)
        .map_err(|err| format!("build oversized Hysteria2 UDP datagram: {err}"))?;

    let mut max_wire_size = sender.max_datagram_size().ok_or_else(|| {
        "Hysteria2 peer disabled QUIC datagrams after reporting an oversized datagram".to_owned()
    })?;
    let mut datagrams_sent = 0_usize;
    for fragment_layout in 1..=resources.pmtu_retries() {
        let packet_id = packet_ids.allocate()?;
        let fragments = fragment_hysteria2_udp_message(&message, packet_id, max_wire_size)
            .map_err(|err| {
                format!(
                    "fragment Hysteria2 UDP datagram for {max_wire_size}-byte QUIC limit: {err}"
                )
            })?;
        let mut restart_max_wire_size = None;
        for fragment in fragments {
            let encoded = encode_hysteria2_udp_message(&fragment)
                .map_err(|err| format!("encode Hysteria2 UDP fragment: {err}"))?;
            match sender.send_datagram(Bytes::from(encoded)).await {
                Ok(()) => datagrams_sent = datagrams_sent.saturating_add(1),
                Err(Hysteria2UdpDatagramSendFailure::Fatal(err)) => {
                    return Err(format!("send Hysteria2 UDP fragment: {err}"));
                }
                Err(Hysteria2UdpDatagramSendFailure::TooLarge) => {
                    let reduced = sender.max_datagram_size().ok_or_else(|| {
                        "Hysteria2 peer disabled QUIC datagrams during PMTU retry".to_owned()
                    })?;
                    if reduced >= max_wire_size {
                        return Err(format!(
                            "Hysteria2 QUIC datagram limit did not decrease after TooLarge: {max_wire_size} -> {reduced}"
                        ));
                    }
                    restart_max_wire_size = Some(reduced);
                    break;
                }
            }
        }
        let Some(reduced) = restart_max_wire_size else {
            return Ok(Hysteria2UdpSendReport {
                whole_datagram_sent: false,
                datagrams_sent,
                fragment_layouts: fragment_layout,
                final_max_wire_size: Some(max_wire_size),
            });
        };
        max_wire_size = reduced;
    }
    Err(format!(
        "Hysteria2 UDP PMTU retry budget exhausted after {} fragment layouts",
        resources.pmtu_retries()
    ))
}

#[cfg(test)]
#[path = "../../../../tests/unit/udp/session_executor/quic/hysteria2_datagram/tests.rs"]
mod tests;

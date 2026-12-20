use super::*;

mod carrier;
use self::carrier::{TrojanUdpCarrier, TrojanUdpCarrierKind};

const TROJAN_UDP_RESPONSE_BUFFER_CAPACITY: usize = UDP_DATAGRAM_RESPONSE_CAPACITY * 2;

pub(in crate::udp) struct TrojanUdpStreamSession {
    password: String,
    carrier_kind: TrojanUdpCarrierKind,
    carrier: Option<TrojanUdpCarrier>,
    request: Vec<u8>,
    response_plaintext: Vec<u8>,
    response_plaintext_cursor: usize,
}

impl TrojanUdpStreamSession {
    pub(super) fn tls(password: String) -> Self {
        Self::new(password, TrojanUdpCarrierKind::Tls)
    }

    pub(super) fn websocket(password: String) -> Self {
        Self::new(password, TrojanUdpCarrierKind::WebSocket)
    }

    pub(super) fn httpupgrade(password: String) -> Self {
        Self::new(password, TrojanUdpCarrierKind::HttpUpgrade)
    }

    pub(super) fn grpc(password: String) -> Self {
        Self::new(password, TrojanUdpCarrierKind::Grpc)
    }

    fn new(password: String, carrier_kind: TrojanUdpCarrierKind) -> Self {
        Self {
            password,
            carrier_kind,
            carrier: None,
            request: Vec::new(),
            response_plaintext: Vec::new(),
            response_plaintext_cursor: 0,
        }
    }

    pub(super) fn begin_dns_send(
        &mut self,
        target: SocketAddr,
        payload: &[u8],
    ) -> Result<Option<ProxyDnsUdpSend>, String> {
        let Some(carrier) = self.carrier.as_mut() else {
            return Ok(None);
        };
        let target = dae_outbound_core::socks5::Socks5Address::from(target);
        trojan_packet::udp_packet_into(&target, payload, &mut self.request)
            .map_err(|error| format!("build Trojan UDP packet: {error}"))?;
        carrier
            .begin_dns_send(std::mem::take(&mut self.request))
            .map(Some)
    }

    pub(super) fn restore_dns_send_buffer(&mut self, buffer: Vec<u8>) {
        self.request = buffer;
    }

    pub(super) async fn exchange(
        &mut self,
        binding: &ResidentProxyBinding,
        original_dst: SocketAddr,
        payload: &[u8],
    ) -> Result<UdpExchangeResult, String> {
        let target = dae_outbound_core::socks5::Socks5Address::from(original_dst);
        trojan_packet::udp_packet_into(&target, payload, &mut self.request)
            .map_err(|err| format!("build Trojan UDP packet: {err}"))?;
        let result = if let Some(carrier) = self.carrier.as_mut() {
            carrier.write_packet(&self.request).await
        } else {
            let request = trojan_packet::tcp_request_header(
                &self.password,
                "udp",
                &target.authority(),
                &self.request,
            )
            .map_err(|err| format!("build Trojan UDP-over-stream request: {err}"))?;
            self.carrier =
                Some(TrojanUdpCarrier::open(self.carrier_kind, binding, &request).await?);
            Ok(())
        };
        if let Err(err) = result {
            self.shutdown().await;
            return Err(err);
        }
        if let Some(response) = self.poll_response().await? {
            return Ok(response);
        }
        Ok(self.pending_response_result())
    }

    pub(super) async fn poll_response(&mut self) -> Result<Option<UdpExchangeResult>, String> {
        self.read_response(UdpStreamReadMode::ReadyOnly).await
    }

    pub(super) async fn wait_response(&mut self) -> Result<Option<UdpExchangeResult>, String> {
        self.read_response(UdpStreamReadMode::Wait).await
    }

    async fn read_response(
        &mut self,
        mode: UdpStreamReadMode,
    ) -> Result<Option<UdpExchangeResult>, String> {
        if let Some(packet) = self.try_pop_response_packet()? {
            return Ok(Some(self.response_result(packet)));
        }
        if self.carrier.is_none() && mode.waits_for_readiness() {
            return std::future::pending().await;
        }
        let Some(carrier) = self.carrier.as_mut() else {
            return Ok(None);
        };
        compact_trojan_response_buffer(
            &mut self.response_plaintext,
            &mut self.response_plaintext_cursor,
        );
        match carrier.read_chunk(mode, &mut self.response_plaintext).await {
            Ok(true) => {}
            Ok(false) => return Ok(None),
            Err(error) => {
                self.shutdown().await;
                return Err(error);
            }
        }
        self.try_pop_response_packet()
            .map(|packet| packet.map(|packet| self.response_result(packet)))
    }

    fn try_pop_response_packet(
        &mut self,
    ) -> Result<Option<dae_outbound_stream::trojan::TrojanUdpPacketPayload>, String> {
        let Some((packet, consumed)) =
            dae_outbound_stream::trojan::decode_udp_packet_payload_prefix(
                &self.response_plaintext[self.response_plaintext_cursor..],
            )
            .map_err(|err| format!("decode Trojan UDP session response: {err}"))?
        else {
            return Ok(None);
        };
        self.response_plaintext_cursor += consumed;
        compact_trojan_response_buffer(
            &mut self.response_plaintext,
            &mut self.response_plaintext_cursor,
        );
        Ok(Some(packet))
    }

    fn response_result(
        &self,
        packet: dae_outbound_stream::trojan::TrojanUdpPacketPayload,
    ) -> UdpExchangeResult {
        let (session_executor, underlay_reuse, tls_underlay) = self.evidence_fields();
        let result = UdpExchangeResult::new(packet.payload, "tls-udp-over-tcp")
            .with_tls_underlay(tls_underlay)
            .with_session_executor(session_executor)
            .with_underlay_reuse(underlay_reuse);
        match packet.target.socket_addr() {
            Some(source) => result.with_decoded_response_identity(Some(source), None),
            None => {
                result.with_rejected_response_identity(UdpResponseDropReason::MalformedIdentity)
            }
        }
    }

    fn pending_response_result(&self) -> UdpExchangeResult {
        let (session_executor, underlay_reuse, tls_underlay) = self.evidence_fields();
        UdpExchangeResult::pending_response("tls-udp-over-tcp")
            .with_tls_underlay(tls_underlay)
            .with_session_executor(session_executor)
            .with_underlay_reuse(underlay_reuse)
    }

    fn evidence_fields(&self) -> (&'static str, &'static str, &'static str) {
        self.carrier
            .as_ref()
            .map(TrojanUdpCarrier::evidence_fields)
            .unwrap_or_else(|| self.carrier_kind.evidence_fields())
    }

    pub(super) async fn shutdown(&mut self) {
        if let Some(mut carrier) = self.carrier.take() {
            carrier.shutdown().await;
        }
        self.response_plaintext.clear();
        self.response_plaintext_cursor = 0;
    }
}

fn compact_trojan_response_buffer(buffer: &mut Vec<u8>, cursor: &mut usize) {
    if *cursor == 0 {
        return;
    }
    if *cursor >= buffer.len() {
        buffer.clear();
        *cursor = 0;
        return;
    }
    if *cursor >= 8192 && cursor.saturating_mul(2) >= buffer.len() {
        buffer.drain(..*cursor);
        *cursor = 0;
    }
}

#[cfg(test)]
#[path = "../../../tests/unit/udp/session_executor/trojan/tests.rs"]
mod tests;

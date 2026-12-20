use super::*;
use dae_outbound_core::socks5::Socks5Address;
use dae_outbound_stream::shadowsocks::aead::AeadUdpCodec;

const SHADOWSOCKS_2022_CLIENT_SESSION_IDENTITY_DOMAIN: &[u8] = b"shadowsocks-2022-client-session";

const WIRE_RANDOM_POOL_REFILL_BYTES: usize = 512;

// SOCKS/SS carries IP bytes and a port, never an interface scope or flow label.
// In particular, do not stringify scoped IPv6 into a bogus domain address.
fn shadowsocks_udp_target(original_dst: SocketAddr) -> Socks5Address {
    original_dst.into()
}

pub(in crate::udp) struct ShadowsocksAeadDatagramSession {
    codec: Result<AeadUdpCodec, String>,
    salt_len: usize,
    request: Vec<u8>,
    pub(super) relay: DatagramRelay,
    // See `Shadowsocks2022DatagramSession`: UDP salts are wire-visible and
    // feed the AEAD subkey derivation, so they must come from a CSPRNG.
    random_pool: dae_resident_core::WireRandomPool<WIRE_RANDOM_POOL_REFILL_BYTES>,
}

impl ShadowsocksAeadDatagramSession {
    pub(super) fn new(cipher: String, password: String, salt_len: usize) -> Self {
        Self {
            codec: AeadUdpCodec::new(&cipher, &password).map_err(|error| error.to_string()),
            salt_len,
            request: Vec::new(),
            relay: DatagramRelay::default(),
            random_pool: dae_resident_core::WireRandomPool::default(),
        }
    }

    pub(super) fn begin_dns_send(
        &mut self,
        original_dst: SocketAddr,
        payload: &[u8],
    ) -> Result<Option<ProxyDnsUdpSend>, String> {
        if !self.relay.is_open() {
            return Ok(None);
        }
        let codec = self.codec.as_ref().map_err(Clone::clone)?;
        if codec.salt_len() != self.salt_len || self.salt_len > 32 {
            return Err("invalid Shadowsocks UDP session salt length".to_owned());
        }
        let mut salt_buffer = [0_u8; 32];
        let salt = &mut salt_buffer[..self.salt_len];
        self.random_pool
            .fill(salt)
            .map_err(|error| format!("generate Shadowsocks UDP wire randomness: {error}"))?;
        let target = shadowsocks_udp_target(original_dst);
        codec
            .encode_packet_into(salt, &target, payload, &mut self.request)
            .map_err(|err| format!("encode Shadowsocks UDP packet: {err}"))?;
        Ok(self
            .relay
            .begin_dns_send(std::mem::take(&mut self.request), true))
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
        let codec = self.codec.as_ref().map_err(Clone::clone)?;
        if codec.salt_len() != self.salt_len || self.salt_len > 32 {
            return Err("invalid Shadowsocks UDP session salt length".to_owned());
        }
        let mut salt_buffer = [0_u8; 32];
        let salt = &mut salt_buffer[..self.salt_len];
        self.random_pool
            .fill(salt)
            .map_err(|error| format!("generate Shadowsocks UDP wire randomness: {error}"))?;
        let target = shadowsocks_udp_target(original_dst);
        codec
            .encode_packet_into(salt, &target, payload, &mut self.request)
            .map_err(|err| format!("encode Shadowsocks UDP packet: {err}"))?;
        self.relay
            .send(binding, &self.request, "Shadowsocks")
            .await?;
        if self.relay.batch.is_some() {
            return Ok(self.pending_response_result());
        }
        if let Some(response) = self.poll_response()? {
            return Ok(response);
        }
        Ok(self.pending_response_result())
    }

    pub(super) fn poll_response(&mut self) -> Result<Option<UdpExchangeResult>, String> {
        let codec = self.codec.as_ref().map_err(Clone::clone)?;
        self.relay.poll_response_with("Shadowsocks", |response| {
            decode_aead_response(codec, response)
        })
    }

    pub(super) async fn wait_response(&mut self) -> Result<UdpExchangeResult, String> {
        let codec = self.codec.as_ref().map_err(Clone::clone)?;
        self.relay
            .wait_response_with("Shadowsocks", |response| {
                decode_aead_response(codec, response)
            })
            .await
    }

    pub(super) fn response_buffer_reclaim_deadline(
        &self,
        timeout: Duration,
    ) -> Option<time::Instant> {
        self.relay.response_buffer_reclaim_deadline(timeout)
    }

    pub(super) fn has_response_buffer(&self) -> bool {
        self.relay.has_response_buffer()
    }

    pub(super) fn reclaim_response_buffer(&mut self) -> bool {
        self.relay.reclaim_response_buffer()
    }

    #[cfg(test)]
    fn decode_response(&self, response: &[u8]) -> Result<UdpExchangeResult, String> {
        decode_aead_response(self.codec.as_ref().map_err(Clone::clone)?, response)
    }

    pub(super) fn pending_response_result(&self) -> UdpExchangeResult {
        UdpExchangeResult::pending_response("udp-datagram-aead")
            .with_session_executor("tokio-datagram-relay")
            .with_underlay_reuse("udp-socket-reused")
    }
}

pub(in crate::udp) struct Shadowsocks2022DatagramSession {
    cipher: String,
    password: String,
    packet_nonce_len: usize,
    codec: Option<Ss2022UdpCodec>,
    request: Vec<u8>,
    response_identity: ProtocolIdentityCache<8>,
    pub(super) relay: DatagramRelay,
    runtime_metrics: Option<Arc<ResidentDataplaneMetrics>>,
    replay_metrics: Ss2022UdpReplayMetricsSnapshot,
    // CSPRNG pool for wire-visible salt/session-id/nonce material; see
    // `WireRandomPool`.
    random_pool: dae_resident_core::WireRandomPool<WIRE_RANDOM_POOL_REFILL_BYTES>,
}

impl Shadowsocks2022DatagramSession {
    pub(super) fn new(cipher: String, password: String, packet_nonce_len: usize) -> Self {
        Self {
            cipher,
            password,
            packet_nonce_len,
            codec: None,
            request: Vec::new(),
            response_identity: ProtocolIdentityCache::default(),
            relay: DatagramRelay::default(),
            runtime_metrics: None,
            replay_metrics: Ss2022UdpReplayMetricsSnapshot::default(),
            random_pool: dae_resident_core::WireRandomPool::default(),
        }
    }

    pub(super) fn set_runtime_metrics(&mut self, metrics: Arc<ResidentDataplaneMetrics>) {
        if self.runtime_metrics.is_some() {
            return;
        }
        metrics.observe_ss2022_replay(
            Ss2022UdpReplayMetricsSnapshot::default(),
            self.replay_metrics,
        );
        self.runtime_metrics = Some(metrics);
    }

    pub(super) fn begin_dns_send(
        &mut self,
        original_dst: SocketAddr,
        payload: &[u8],
    ) -> Result<Option<ProxyDnsUdpSend>, String> {
        if !self.relay.is_open() {
            return Ok(None);
        }
        if self.codec.is_none() {
            let mut session_id = [0_u8; 8];
            self.random_pool
                .fill(&mut session_id)
                .map_err(|error| format!("generate Shadowsocks UDP wire randomness: {error}"))?;
            self.codec = Some(
                Ss2022UdpCodec::new(&self.cipher, &self.password, session_id)
                    .map_err(|err| format!("create Shadowsocks 2022 UDP codec: {err}"))?,
            );
        }
        let codec = self
            .codec
            .as_mut()
            .ok_or_else(|| "Shadowsocks 2022 UDP codec is not initialized".to_owned())?;
        if self.packet_nonce_len > 32 {
            return Err(format!(
                "Shadowsocks 2022 UDP packet nonce length {} exceeds the stack nonce capacity",
                self.packet_nonce_len
            ));
        }
        let mut packet_nonce = [0_u8; 32];
        if self.packet_nonce_len > 0 {
            self.random_pool
                .fill(&mut packet_nonce[..self.packet_nonce_len])
                .map_err(|error| format!("generate Shadowsocks UDP wire randomness: {error}"))?;
        }
        let request = codec
            .encode_client_wire(
                &shadowsocks_udp_target(original_dst),
                payload,
                ss2022_udp_unix_timestamp_now(),
                if self.packet_nonce_len > 0 {
                    Some(&packet_nonce[..self.packet_nonce_len])
                } else {
                    None
                },
            )
            .map_err(|err| format!("encode Shadowsocks 2022 UDP packet: {err}"))?;
        Ok(self.relay.begin_dns_send(request, false))
    }

    pub(super) async fn exchange(
        &mut self,
        binding: &ResidentProxyBinding,
        original_dst: SocketAddr,
        payload: &[u8],
    ) -> Result<UdpExchangeResult, String> {
        if self.codec.is_none() {
            let mut session_id = [0_u8; 8];
            self.random_pool
                .fill(&mut session_id)
                .map_err(|error| format!("generate Shadowsocks UDP wire randomness: {error}"))?;
            self.codec = Some(
                Ss2022UdpCodec::new(&self.cipher, &self.password, session_id)
                    .map_err(|err| format!("create Shadowsocks 2022 UDP codec: {err}"))?,
            );
        }
        let codec = self
            .codec
            .as_mut()
            .ok_or_else(|| "Shadowsocks 2022 UDP codec is not initialized".to_owned())?;
        if self.packet_nonce_len > 32 {
            return Err(format!(
                "Shadowsocks 2022 UDP packet nonce length {} exceeds the stack nonce capacity",
                self.packet_nonce_len
            ));
        }
        let mut packet_nonce = [0_u8; 32];
        if self.packet_nonce_len > 0 {
            self.random_pool
                .fill(&mut packet_nonce[..self.packet_nonce_len])
                .map_err(|error| format!("generate Shadowsocks UDP wire randomness: {error}"))?;
        }
        codec
            .encode_client_wire_into(
                &shadowsocks_udp_target(original_dst),
                payload,
                ss2022_udp_unix_timestamp_now(),
                if self.packet_nonce_len > 0 {
                    Some(&packet_nonce[..self.packet_nonce_len])
                } else {
                    None
                },
                &mut self.request,
            )
            .map_err(|err| format!("encode Shadowsocks 2022 UDP packet: {err}"))?;
        self.relay
            .send(binding, &self.request, "Shadowsocks 2022")
            .await?;
        if self.relay.batch.is_some() {
            return Ok(self.pending_response_result());
        }
        if let Some(response) = self.poll_response()? {
            return Ok(response);
        }
        Ok(self.pending_response_result())
    }

    pub(super) fn poll_response(&mut self) -> Result<Option<UdpExchangeResult>, String> {
        let codec = &mut self.codec;
        let response_identity = &mut self.response_identity;
        let Some((decoded, replay_metrics)) =
            self.relay
                .poll_response_with("Shadowsocks 2022", |response| {
                    let codec = codec.as_mut().ok_or_else(|| {
                        "Shadowsocks 2022 UDP codec is not initialized".to_owned()
                    })?;
                    Ok(decode_ss2022_response(codec, response_identity, response))
                })?
        else {
            return Ok(None);
        };
        self.observe_replay_metrics(replay_metrics);
        decoded.map(Some)
    }

    pub(super) async fn wait_response(&mut self) -> Result<UdpExchangeResult, String> {
        let codec = &mut self.codec;
        let response_identity = &mut self.response_identity;
        let (decoded, replay_metrics) = self
            .relay
            .wait_response_with("Shadowsocks 2022", |response| {
                let codec = codec
                    .as_mut()
                    .ok_or_else(|| "Shadowsocks 2022 UDP codec is not initialized".to_owned())?;
                Ok(decode_ss2022_response(codec, response_identity, response))
            })
            .await?;
        self.observe_replay_metrics(replay_metrics);
        decoded
    }

    pub(super) fn response_buffer_reclaim_deadline(
        &self,
        timeout: Duration,
    ) -> Option<time::Instant> {
        self.relay.response_buffer_reclaim_deadline(timeout)
    }

    pub(super) fn has_response_buffer(&self) -> bool {
        self.relay.has_response_buffer()
    }

    pub(super) fn reclaim_response_buffer(&mut self) -> bool {
        self.relay.reclaim_response_buffer()
    }

    #[cfg(test)]
    fn decode_response(&mut self, response: &[u8]) -> Result<UdpExchangeResult, String> {
        let codec = self
            .codec
            .as_mut()
            .ok_or_else(|| "Shadowsocks 2022 UDP codec is not initialized".to_owned())?;
        let (decoded, replay_metrics) =
            decode_ss2022_response(codec, &mut self.response_identity, response);
        self.observe_replay_metrics(replay_metrics);
        decoded
    }

    pub(super) fn pending_response_result(&self) -> UdpExchangeResult {
        UdpExchangeResult::pending_response("udp-datagram-aead-2022")
            .with_session_executor("tokio-datagram-relay")
            .with_underlay_reuse("udp-socket-and-codec-session-reused")
    }

    fn observe_replay_metrics(&mut self, current: Ss2022UdpReplayMetricsSnapshot) {
        if let Some(metrics) = self.runtime_metrics.as_ref() {
            metrics.observe_ss2022_replay(self.replay_metrics, current);
        }
        self.replay_metrics = current;
    }
}

fn decode_aead_response(
    codec: &AeadUdpCodec,
    response: &[u8],
) -> Result<UdpExchangeResult, String> {
    let decoded = codec
        .decode_packet(response)
        .map_err(|err| format!("decode Shadowsocks UDP packet: {err}"))?;
    let result = UdpExchangeResult::new(decoded.payload, "udp-datagram-aead")
        .with_session_executor("tokio-datagram-relay")
        .with_underlay_reuse("udp-socket-reused");
    Ok(response_with_source_identity(result, &decoded.target))
}

fn decode_ss2022_response(
    codec: &mut Ss2022UdpCodec,
    response_identity: &mut ProtocolIdentityCache<8>,
    response: &[u8],
) -> (
    Result<UdpExchangeResult, String>,
    Ss2022UdpReplayMetricsSnapshot,
) {
    let decoded = codec
        .decode_server_packet(response, ss2022_udp_unix_timestamp_now())
        .map_err(|err| format!("decode Shadowsocks 2022 UDP packet: {err}"))
        .map(|decoded| {
            let observed_identity = decoded.client_session_id.and_then(|session_id| {
                response_identity.token(SHADOWSOCKS_2022_CLIENT_SESSION_IDENTITY_DOMAIN, session_id)
            });
            let result = UdpExchangeResult::new(decoded.payload, "udp-datagram-aead-2022")
                .with_session_executor("tokio-datagram-relay")
                .with_underlay_reuse("udp-socket-and-codec-session-reused");
            response_with_source_and_protocol_identity(result, &decoded.target, observed_identity)
        });
    (decoded, codec.replay_metrics_snapshot())
}

impl Drop for Shadowsocks2022DatagramSession {
    fn drop(&mut self) {
        if let Some(metrics) = self.runtime_metrics.as_ref() {
            metrics.observe_ss2022_replay(
                self.replay_metrics,
                Ss2022UdpReplayMetricsSnapshot::default(),
            );
        }
        self.replay_metrics = Ss2022UdpReplayMetricsSnapshot::default();
    }
}

fn response_with_source_identity(result: UdpExchangeResult, target: &str) -> UdpExchangeResult {
    response_with_source_and_protocol_identity(result, target, None)
}

fn response_with_source_and_protocol_identity(
    result: UdpExchangeResult,
    target: &str,
    observed_identity: Option<UdpResponseIdentityToken>,
) -> UdpExchangeResult {
    match target.parse::<SocketAddr>() {
        Ok(source) => match observed_identity {
            Some(identity) => result.with_session_bound_response_identity(source, Some(identity)),
            None => result.with_decoded_response_identity(Some(source), None),
        },
        Err(_) => result.with_rejected_response_identity(UdpResponseDropReason::MalformedIdentity),
    }
}

#[cfg(test)]
#[path = "../../../tests/unit/udp/session_executor/shadowsocks_tests.rs"]
mod tests;

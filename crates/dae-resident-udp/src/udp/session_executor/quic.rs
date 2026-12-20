use super::*;
use dae_outbound_quic::tuic::wire::TuicUdpTarget;

use dae_resident_core::QuicUdpDatagramResourceProfile;

mod fragment_buffer;
mod hysteria2_datagram;
mod packet_id;
mod tuic_datagram;
mod tuic_stream;
use self::fragment_buffer::{QuicUdpFragmentBuffer, QuicUdpFragmentOutcome};
use self::hysteria2_datagram::send_hysteria2_udp_payload;
use self::packet_id::QuicUdpPacketIdAllocator;
use self::tuic_datagram::send_tuic_udp_payload;
use self::tuic_stream::send_tuic_udp_stream_payload;

mod juicity;
mod tuic;

const TUIC_ASSOCIATION_IDENTITY_DOMAIN: &[u8] = b"tuic-v5-association";
const HYSTERIA2_SESSION_IDENTITY_DOMAIN: &[u8] = b"hysteria2-udp-session";

fn earliest_expiration(left: Option<Instant>, right: Option<Instant>) -> Option<Instant> {
    match (left, right) {
        (Some(left), Some(right)) => Some(left.min(right)),
        (Some(expiration), None) | (None, Some(expiration)) => Some(expiration),
        (None, None) => None,
    }
}

pub(in crate::udp) struct Hysteria2QuicDatagramSession {
    binding: Option<ResidentProxyBinding>,
    owner_registry: Option<Hysteria2OwnerRegistryHandle>,
    owner_deadline: Option<dae_runtime_control::AbsoluteDeadline>,
    udp_session: Option<Hysteria2UdpSessionLease>,
    session_id: u32,
    response_identity: ProtocolIdentityCache<4>,
    fragments: QuicUdpFragmentBuffer,
    packet_ids: Arc<tokio::sync::Mutex<QuicUdpPacketIdAllocator>>,
    resources: QuicUdpDatagramResourceProfile,
    fixed_target: UdpSessionFixedTarget,
    wire_target: String,
    pub(super) execution_stage: &'static str,
}

impl Hysteria2QuicDatagramSession {
    pub(super) fn new(
        binding: ResidentProxyBinding,
        owner_registry: Option<Hysteria2OwnerRegistryHandle>,
    ) -> Self {
        let resources = QuicUdpDatagramResourceProfile::selected();
        Self {
            binding: Some(binding),
            owner_registry,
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

    #[cfg(test)]
    fn new_for_test() -> Self {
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

    pub(super) fn set_owner_deadline(&mut self, deadline: dae_runtime_control::AbsoluteDeadline) {
        if self.udp_session.is_none() {
            self.owner_deadline = Some(deadline);
        }
    }

    pub(super) fn begin_dns_send(
        &mut self,
        payload: &[u8],
    ) -> Result<Option<ProxyDnsUdpSend>, String> {
        let Some(session) = self.udp_session.as_ref() else {
            return Ok(None);
        };
        let connection = session.connection().clone();
        let session_id = self.session_id;
        let target = self.wire_target.clone();
        let ids = Arc::clone(&self.packet_ids);
        let resources = self.resources;
        let payload = payload.to_vec();
        Ok(Some(ProxyDnsUdpSend {
            reset_on_cancel: false,
            future: Box::pin(async move {
                let result = send_hysteria2_udp_payload(
                    &connection,
                    session_id,
                    &target,
                    &payload,
                    &mut *ids.lock().await,
                    resources,
                )
                .await
                .map(|_| ());
                ProxyDnsUdpSendCompletion {
                    reset_session: connection.close_reason().is_some(),
                    result,
                    scratch: None,
                }
            }),
        }))
    }

    pub(super) async fn exchange(
        &mut self,
        _proxy: &ResidentProxyPlan,
        original_dst: SocketAddr,
        payload: &[u8],
    ) -> Result<UdpExchangeResult, String> {
        self.fixed_target
            .bind(original_dst, "Hysteria2 UDP session")?;
        if self.wire_target.is_empty() {
            self.wire_target = original_dst.to_string();
        }
        self.execution_stage = "owner-acquire";
        self.ensure_open().await?;
        let connection = self
            .udp_session
            .as_ref()
            .ok_or_else(|| "Hysteria2 UDP session lease is not initialized".to_owned())?
            .connection()
            .clone();
        self.execution_stage = "datagram-send-backpressure";
        send_hysteria2_udp_payload(
            &connection,
            self.session_id,
            &self.wire_target,
            payload,
            &mut *self.packet_ids.lock().await,
            self.resources,
        )
        .await?;
        self.execution_stage = "response-poll";
        if let Some(response) = self.poll_response().await? {
            return Ok(response);
        }
        Ok(self.pending_response_result())
    }

    pub(super) async fn poll_response(&mut self) -> Result<Option<UdpExchangeResult>, String> {
        self.fragments.expire();
        if let Ok(mut ids) = self.packet_ids.try_lock() {
            ids.expire();
        }
        let response = match self.udp_session.as_mut() {
            Some(session) => session.try_receive()?,
            None => return Ok(None),
        };
        let Some(response) = response else {
            return Ok(None);
        };
        self.decode_response(response)
    }

    pub(super) async fn wait_response(&mut self) -> Result<Option<UdpExchangeResult>, String> {
        let udp_session = self
            .udp_session
            .as_mut()
            .ok_or_else(|| "Hysteria2 UDP session lease is not initialized".to_owned())?;
        let expiration = earliest_expiration(
            self.fragments.next_expiration(),
            self.packet_ids
                .try_lock()
                .ok()
                .and_then(|ids| ids.next_expiration()),
        );
        let Some(response) = udp_session.receive_until(expiration).await? else {
            self.fragments.expire();
            if let Ok(mut ids) = self.packet_ids.try_lock() {
                ids.expire();
            }
            return Ok(None);
        };
        self.decode_response(response)
    }

    fn decode_response(
        &mut self,
        parsed: Hysteria2UdpMessage,
    ) -> Result<Option<UdpExchangeResult>, String> {
        let response = |payload| {
            UdpExchangeResult::new(payload, "quic-udp-datagram")
                .with_quic_underlay("quinn-h3")
                .with_session_executor("tokio-quic-datagram-session")
                .with_underlay_reuse("quic-endpoint-and-connection-reused")
        };
        if parsed.session_id() != self.session_id {
            return Ok(Some(
                response(parsed.into_payload())
                    .with_rejected_response_identity(UdpResponseDropReason::CrossSessionIdentity),
            ));
        }
        let observed_identity = self
            .response_identity
            .token(
                HYSTERIA2_SESSION_IDENTITY_DOMAIN,
                parsed.session_id().to_be_bytes(),
            )
            .ok_or_else(|| "Hysteria2 response identity is empty".to_owned())?;
        let source = match parsed.target().parse::<SocketAddr>() {
            Ok(source) => source,
            Err(_) => {
                return Ok(Some(
                    response(parsed.into_payload())
                        .with_rejected_response_identity(UdpResponseDropReason::MalformedIdentity),
                ));
            }
        };
        if self.fixed_target.source() != Some(source) {
            return Ok(Some(
                response(parsed.into_payload())
                    .with_rejected_response_identity(UdpResponseDropReason::UnexpectedWireSource),
            ));
        }
        let reassembly_limit = hysteria2_udp_payload_capacity(parsed.target())
            .map_err(|err| format!("derive Hysteria2 UDP reassembly limit: {err}"))?;
        let outcome = self.fragments.push_with_reassembly_limit(
            parsed.packet_id(),
            parsed.fragment_id(),
            parsed.fragment_count(),
            parsed.into_payload(),
            reassembly_limit,
            "Hysteria2",
        )?;
        match outcome {
            QuicUdpFragmentOutcome::Pending => Ok(None),
            QuicUdpFragmentOutcome::Complete(payload) => Ok(Some(
                response(payload)
                    .with_session_bound_response_identity(source, Some(observed_identity)),
            )),
            QuicUdpFragmentOutcome::Late(payload) => Ok(Some(
                response(payload)
                    .with_rejected_response_identity(UdpResponseDropReason::LateResponse),
            )),
        }
    }

    fn pending_response_result(&self) -> UdpExchangeResult {
        UdpExchangeResult::pending_response("quic-udp-datagram")
            .with_quic_underlay("quinn-h3")
            .with_session_executor("tokio-quic-datagram-session")
            .with_underlay_reuse("quic-endpoint-and-connection-reused")
    }

    async fn ensure_open(&mut self) -> Result<(), String> {
        if self.udp_session.is_some() {
            return Ok(());
        }
        let owner_registry = self.owner_registry.as_ref().ok_or_else(|| {
            "Hysteria2 transport owner registry is unavailable for UDP session".to_owned()
        })?;
        let binding = self
            .binding
            .as_ref()
            .ok_or_else(|| "Hysteria2 proxy owner identity is unavailable".to_owned())?;
        let deadline = self.owner_deadline.take().unwrap_or_else(|| {
            dae_runtime_control::AbsoluteDeadline::from_now(
                Instant::now(),
                RESIDENT_UDP_RESPONSE_TIMEOUT,
            )
        });
        let transport = owner_registry
            .acquire(binding.clone(), QuicEndpointCallerClass::UdpData, deadline)
            .await?;
        let udp_session = transport.open_udp_session()?;
        self.session_id = udp_session.session_id();
        self.udp_session = Some(udp_session);
        Ok(())
    }

    pub(super) async fn shutdown(&mut self) {
        self.udp_session = None;
        self.session_id = 0;
        self.fragments.clear();
        self.packet_ids.lock().await.clear();
        self.fixed_target.clear();
        self.wire_target.clear();
    }
}

pub(in crate::udp) struct TuicQuicPacketSession {
    binding: Option<ResidentProxyBinding>,
    owner_registry: Option<TuicOwnerRegistryHandle>,
    owner_deadline: Option<dae_runtime_control::AbsoluteDeadline>,
    udp_association: Option<TuicUdpAssociationLease>,
    assoc_id: u16,
    response_identity: ProtocolIdentityCache<2>,
    fragments: QuicUdpFragmentBuffer,
    fragment_sources: std::collections::BTreeMap<u16, SocketAddr>,
    packet_ids: Arc<tokio::sync::Mutex<QuicUdpPacketIdAllocator>>,
    resources: QuicUdpDatagramResourceProfile,
    fixed_target: UdpSessionFixedTarget,
    udp_relay_mode: TuicUdpRelayMode,
    wire_target: Option<Arc<TuicUdpTarget>>,
    pub(super) execution_stage: &'static str,
}

pub(in crate::udp) struct JuicityQuicStreamPacketSession {
    binding: ResidentProxyBinding,
    owner_registry: Option<JuicityOwnerRegistryHandle>,
    owner_deadline: Option<dae_runtime_control::AbsoluteDeadline>,
    transport: Option<JuicityTransportLease>,
    send: Option<quinn::SendStream>,
    recv: Option<quinn::RecvStream>,
    response_buffer: Vec<u8>,
    response_buffer_cursor: usize,
    first_packet: bool,
    fixed_target: UdpSessionFixedTarget,
    wire_target: String,
}

#[cfg(any(test, feature = "test-support"))]
pub async fn exercise_juicity_udp_stream_session(
    binding: ResidentProxyBinding,
    registry: JuicityOwnerRegistryHandle,
    target: SocketAddr,
    payloads: &[&[u8]],
) -> Result<(u64, Vec<Vec<u8>>), String> {
    let exchange_binding = binding.clone();
    let mut session = JuicityQuicStreamPacketSession::new(binding, Some(registry));
    let mut responses = Vec::with_capacity(payloads.len());
    for payload in payloads {
        let response = session.exchange(&exchange_binding, target, payload).await?;
        if response.reply_forwarded {
            return Err(
                "Juicity stream write unexpectedly produced a synchronous reply".to_owned(),
            );
        }
    }
    for _ in payloads {
        let mut response = session
            .wait_response()
            .await?
            .ok_or_else(|| "Juicity stream response reader returned no frame".to_owned())?;
        let expectation = response.fixed_target_expectation(target);
        let payload = response
            .take_fixed_target_payload(expectation)
            .into_payload()
            .map_err(|validation| {
                format!("Juicity test response validation failed: {validation:?}")
            })?;
        responses.push(payload);
    }
    let owner_id = session
        .transport
        .as_ref()
        .map(JuicityTransportLease::physical_owner_id)
        .ok_or_else(|| "Juicity test session did not retain its transport lease".to_owned())?;
    session.shutdown().await;
    Ok((owner_id, responses))
}

#[cfg(test)]
#[path = "../../../tests/unit/udp/session_executor/quic/tests.rs"]
mod tests;

#[cfg(test)]
#[path = "../../../tests/unit/udp/session_executor/quic/datagram_tests.rs"]
mod datagram_tests;

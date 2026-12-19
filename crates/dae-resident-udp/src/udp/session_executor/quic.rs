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

impl TuicQuicPacketSession {
    pub(super) fn new(
        binding: ResidentProxyBinding,
        owner_registry: Option<TuicOwnerRegistryHandle>,
        udp_relay_mode: TuicUdpRelayMode,
    ) -> Self {
        let resources = QuicUdpDatagramResourceProfile::selected();
        Self {
            binding: Some(binding),
            owner_registry,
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
            udp_relay_mode,
            wire_target: None,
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

    pub(super) fn set_owner_deadline(&mut self, deadline: dae_runtime_control::AbsoluteDeadline) {
        if self.udp_association.is_none() {
            self.owner_deadline = Some(deadline);
        }
    }

    pub(super) fn begin_dns_send(
        &mut self,
        payload: &[u8],
    ) -> Result<Option<ProxyDnsUdpSend>, String> {
        let Some(association) = self.udp_association.as_ref() else {
            return Ok(None);
        };
        let connection = association.connection().clone();
        let assoc_id = self.assoc_id;
        let target = self
            .wire_target
            .clone()
            .ok_or_else(|| "missing TUIC UDP target".to_owned())?;
        let ids = Arc::clone(&self.packet_ids);
        let resources = self.resources;
        let mode = self.udp_relay_mode;
        let deadline = self.owner_deadline.take().unwrap_or_else(|| {
            dae_runtime_control::AbsoluteDeadline::from_now(
                Instant::now(),
                RESIDENT_UDP_RESPONSE_TIMEOUT,
            )
        });
        let payload = payload.to_vec();
        Ok(Some(ProxyDnsUdpSend {
            reset_on_cancel: false,
            future: Box::pin(async move {
                let result = match mode {
                    TuicUdpRelayMode::Native => send_tuic_udp_payload(
                        &connection,
                        assoc_id,
                        0,
                        &target,
                        &payload,
                        &mut *ids.lock().await,
                        resources,
                    )
                    .await
                    .map(|_| ()),
                    TuicUdpRelayMode::Quic => {
                        send_tuic_udp_stream_payload(
                            &connection,
                            assoc_id,
                            0,
                            target.as_str(),
                            &payload,
                            deadline,
                        )
                        .await
                    }
                };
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
            .bind(original_dst, "TUIC UDP association")?;
        if self.wire_target.is_none() {
            self.wire_target = Some(Arc::new(
                TuicUdpTarget::new(original_dst.to_string()).map_err(|e| e.to_string())?,
            ));
        }
        let deadline = self.owner_deadline.take().unwrap_or_else(|| {
            dae_runtime_control::AbsoluteDeadline::from_now(
                Instant::now(),
                RESIDENT_UDP_RESPONSE_TIMEOUT,
            )
        });
        self.execution_stage = "owner-acquire";
        self.ensure_open(deadline).await?;
        let connection = self
            .udp_association
            .as_ref()
            .ok_or_else(|| "TUIC UDP association is not initialized".to_owned())?
            .connection();
        // PKT_ID identifies fragments, not request/response pairs. Complete
        // datagrams and uni-stream packets need no reassembly lease; reserve 0
        // for them, just as in HY2. Fragment retries allocate nonzero IDs below.
        let packet_id = 0;
        self.execution_stage = "udp-send-backpressure";
        match self.udp_relay_mode {
            TuicUdpRelayMode::Native => {
                send_tuic_udp_payload(
                    connection,
                    self.assoc_id,
                    packet_id,
                    self.wire_target
                        .as_deref()
                        .ok_or_else(|| "missing TUIC UDP target".to_owned())?,
                    payload,
                    &mut *self.packet_ids.lock().await,
                    self.resources,
                )
                .await?;
            }
            TuicUdpRelayMode::Quic => {
                send_tuic_udp_stream_payload(
                    connection,
                    self.assoc_id,
                    packet_id,
                    self.wire_target
                        .as_deref()
                        .ok_or_else(|| "missing TUIC UDP target".to_owned())?
                        .as_str(),
                    payload,
                    deadline,
                )
                .await?;
            }
        }
        self.execution_stage = "response-poll";
        if let Some(response) = self.poll_response().await? {
            return Ok(response);
        }
        Ok(self.pending_response_result())
    }

    pub(super) async fn poll_response(&mut self) -> Result<Option<UdpExchangeResult>, String> {
        self.fragments.expire();
        self.prune_fragment_sources();
        if let Ok(mut ids) = self.packet_ids.try_lock() {
            ids.expire();
        }
        let response = {
            let association = match self.udp_association.as_mut() {
                Some(association) => association,
                None => return Ok(None),
            };
            association.try_receive()?
        };
        let Some(response) = response else {
            return Ok(None);
        };
        self.decode_response(response)
    }

    pub(super) async fn wait_response(&mut self) -> Result<Option<UdpExchangeResult>, String> {
        let udp_association = self
            .udp_association
            .as_mut()
            .ok_or_else(|| "TUIC UDP association is not initialized".to_owned())?;
        let expiration = earliest_expiration(
            self.fragments.next_expiration(),
            self.packet_ids
                .try_lock()
                .ok()
                .and_then(|ids| ids.next_expiration()),
        );
        let Some(response) = udp_association.receive_until(expiration).await? else {
            self.fragments.expire();
            self.prune_fragment_sources();
            if let Ok(mut ids) = self.packet_ids.try_lock() {
                ids.expire();
            }
            return Ok(None);
        };
        self.decode_response(response)
    }

    fn decode_response(
        &mut self,
        parsed: TuicUdpPacket,
    ) -> Result<Option<UdpExchangeResult>, String> {
        let execution_label = self.execution_label();
        let session_executor = self.session_executor_label();
        let base_response = |payload| {
            UdpExchangeResult::new(payload, execution_label)
                .with_quic_underlay("quinn")
                .with_session_executor(session_executor)
                .with_underlay_reuse("quic-endpoint-and-connection-reused")
        };
        if parsed.association_id() != self.assoc_id {
            return Ok(Some(
                base_response(parsed.into_payload())
                    .with_rejected_response_identity(UdpResponseDropReason::CrossSessionIdentity),
            ));
        }
        let observed_identity = self
            .response_identity
            .token(
                TUIC_ASSOCIATION_IDENTITY_DOMAIN,
                parsed.association_id().to_be_bytes(),
            )
            .ok_or_else(|| "TUIC response identity is empty".to_owned())?;
        let source = match parsed.target() {
            Some(target) => match target.parse::<SocketAddr>() {
                Ok(source) => Some(source),
                Err(_) => {
                    return Ok(Some(
                        base_response(parsed.into_payload()).with_rejected_response_identity(
                            UdpResponseDropReason::MalformedIdentity,
                        ),
                    ));
                }
            },
            None => None,
        };
        if source.is_some_and(|source| self.fixed_target.source() != Some(source)) {
            return Ok(Some(
                base_response(parsed.into_payload())
                    .with_rejected_response_identity(UdpResponseDropReason::UnexpectedWireSource),
            ));
        }
        let packet_id = parsed.packet_id();
        let fragment_count = parsed.fragment_count();
        if fragment_count > 1
            && let Some(source) = source
        {
            self.fragment_sources.insert(packet_id, source);
        }
        let outcome = self.fragments.push(
            packet_id,
            parsed.fragment_id(),
            fragment_count,
            parsed.into_payload(),
            "TUIC",
        );
        if outcome.is_err() {
            self.prune_fragment_sources();
        }
        let outcome = outcome?;
        match outcome {
            QuicUdpFragmentOutcome::Pending => Ok(None),
            QuicUdpFragmentOutcome::Complete(payload) => {
                let source = if fragment_count == 1 {
                    source
                } else {
                    self.fragment_sources.remove(&packet_id)
                };
                let Some(source) = source else {
                    return Ok(Some(
                        base_response(payload).with_rejected_response_identity(
                            UdpResponseDropReason::MalformedIdentity,
                        ),
                    ));
                };
                Ok(Some(
                    base_response(payload)
                        .with_session_bound_response_identity(source, Some(observed_identity)),
                ))
            }
            QuicUdpFragmentOutcome::Late(payload) => {
                self.prune_fragment_sources();
                Ok(Some(
                    base_response(payload)
                        .with_rejected_response_identity(UdpResponseDropReason::LateResponse),
                ))
            }
        }
    }

    fn prune_fragment_sources(&mut self) {
        self.fragment_sources
            .retain(|packet_id, _| self.fragments.contains_pending(*packet_id));
    }

    fn pending_response_result(&self) -> UdpExchangeResult {
        UdpExchangeResult::pending_response(self.execution_label())
            .with_quic_underlay("quinn")
            .with_session_executor(self.session_executor_label())
            .with_underlay_reuse("quic-endpoint-and-connection-reused")
    }

    fn execution_label(&self) -> &'static str {
        match self.udp_relay_mode {
            TuicUdpRelayMode::Native => "quic-udp-datagram",
            TuicUdpRelayMode::Quic => "quic-udp-unidirectional-stream-packet",
        }
    }

    fn session_executor_label(&self) -> &'static str {
        match self.udp_relay_mode {
            TuicUdpRelayMode::Native => "tokio-quic-datagram-session",
            TuicUdpRelayMode::Quic => "tokio-quic-unidirectional-stream-packet-session",
        }
    }

    async fn ensure_open(
        &mut self,
        deadline: dae_runtime_control::AbsoluteDeadline,
    ) -> Result<(), String> {
        if self.udp_association.is_some() {
            return Ok(());
        }
        let owner_registry = self.owner_registry.as_ref().ok_or_else(|| {
            "TUIC transport owner registry is unavailable for UDP association".to_owned()
        })?;
        let binding = self
            .binding
            .as_ref()
            .ok_or_else(|| "TUIC proxy owner identity is unavailable".to_owned())?;
        let transport = owner_registry
            .acquire(binding.clone(), QuicEndpointCallerClass::UdpData, deadline)
            .await?;
        let udp_association = transport.open_udp_association()?;
        if udp_association.udp_relay_mode() != self.udp_relay_mode {
            return Err(
                "TUIC UDP association relay mode does not match the session plan".to_owned(),
            );
        }
        self.assoc_id = udp_association.association_id();
        self.udp_association = Some(udp_association);
        Ok(())
    }

    pub(super) async fn shutdown(&mut self) {
        self.udp_association = None;
        self.assoc_id = 0;
        self.fragments.clear();
        self.fragment_sources.clear();
        self.packet_ids.lock().await.clear();
        self.fixed_target.clear();
        self.wire_target = None;
    }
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

impl JuicityQuicStreamPacketSession {
    pub(super) fn new(
        binding: ResidentProxyBinding,
        owner_registry: Option<JuicityOwnerRegistryHandle>,
    ) -> Self {
        Self {
            binding,
            owner_registry,
            owner_deadline: None,
            transport: None,
            send: None,
            recv: None,
            response_buffer: Vec::new(),
            response_buffer_cursor: 0,
            first_packet: true,
            fixed_target: UdpSessionFixedTarget::default(),
            wire_target: String::new(),
        }
    }

    pub(super) fn set_owner_deadline(&mut self, deadline: dae_runtime_control::AbsoluteDeadline) {
        if self.transport.is_none() {
            self.owner_deadline = Some(deadline);
        }
    }

    pub(super) async fn exchange(
        &mut self,
        binding: &ResidentProxyBinding,
        original_dst: SocketAddr,
        payload: &[u8],
    ) -> Result<UdpExchangeResult, String> {
        if binding.plan().graph_link_hash != self.binding.plan().graph_link_hash
            || binding.runtime_generation() != self.binding.runtime_generation()
            || binding.effective_socket_mark() != self.binding.effective_socket_mark()
        {
            return Err("Juicity UDP session proxy identity changed".to_owned());
        }
        // The official Juicity v0.5.0 server accepts DialAuth for a :0
        // target but forwards it with UDP sendto(:0), which is rejected by
        // the kernel (EINVAL). Refuse this unsupported mode before opening a
        // shared owner so callers do not observe a permanently pending packet.
        if original_dst.port() == 0 {
            return Err(
                "Juicity UDP target port 0 is unsupported by the official server; use stream-packet UDP with a concrete target port"
                    .to_owned(),
            );
        }
        // Reject an unencodable datagram before binding the target or allocating
        // an owner/stream. The wire length is u16; truncating it corrupts framing.
        if payload.len() > u16::MAX as usize {
            return Err("Juicity UDP stream payload exceeds the u16 wire length".to_owned());
        }
        self.fixed_target
            .bind(original_dst, "Juicity UDP stream session")?;
        if self.wire_target.is_empty() {
            self.wire_target = original_dst.to_string();
        }
        let deadline = self.owner_deadline.take().unwrap_or_else(|| {
            dae_runtime_control::AbsoluteDeadline::from_now(
                Instant::now(),
                RESIDENT_UDP_RESPONSE_TIMEOUT,
            )
        });
        self.ensure_open(deadline).await?;
        let request_frame = encode_stream_packet_frame(&self.wire_target, payload)
            .map_err(|err| format!("build Juicity UDP stream packet: {err}"))?;
        let request = if self.first_packet {
            build_juicity_stream_packet_request(&self.wire_target, &request_frame)?
        } else {
            request_frame
        };
        let remaining = deadline
            .remaining_at(Instant::now())
            .ok_or_else(|| "write Juicity UDP stream packet deadline elapsed".to_owned())?;
        let send = self
            .send
            .as_mut()
            .ok_or_else(|| "Juicity UDP stream writer is not initialized".to_owned())?;
        match time::timeout(remaining, send.write_all(&request)).await {
            Ok(Ok(())) => {}
            Ok(Err(err)) => {
                self.reset_stream();
                return Err(format!("write Juicity UDP stream packet: {err}"));
            }
            Err(_) => {
                self.reset_stream();
                return Err("write Juicity UDP stream packet deadline elapsed".to_owned());
            }
        }
        self.first_packet = false;
        Ok(self.pending_response_result())
    }

    pub(super) async fn poll_response(&mut self) -> Result<Option<UdpExchangeResult>, String> {
        self.read_response(UdpStreamReadMode::ReadyOnly).await
    }

    pub(super) async fn wait_response(&mut self) -> Result<Option<UdpExchangeResult>, String> {
        if self.recv.is_none() {
            return Err("Juicity UDP stream reader is not initialized".to_owned());
        }
        self.read_response(UdpStreamReadMode::Wait).await
    }

    async fn read_response(
        &mut self,
        mode: UdpStreamReadMode,
    ) -> Result<Option<UdpExchangeResult>, String> {
        let response = {
            let Some(recv) = self.recv.as_mut() else {
                return Ok(None);
            };
            read_juicity_stream_packet_response(
                recv,
                &mut self.response_buffer,
                &mut self.response_buffer_cursor,
                mode,
            )
            .await
        };
        match response {
            Ok(Some(response)) => Ok(Some(juicity_udp_response_result(
                response.target,
                response.payload,
            ))),
            Ok(None) => Ok(None),
            Err(err) => {
                self.reset_stream();
                Err(err)
            }
        }
    }

    fn pending_response_result(&self) -> UdpExchangeResult {
        UdpExchangeResult::pending_response("quic-udp-stream-packet")
            .with_quic_underlay("quinn-h3")
            .with_session_executor("tokio-quic-stream-packet-session")
            .with_underlay_reuse("quic-endpoint-connection-and-auth-stream-reused")
    }

    async fn ensure_open(
        &mut self,
        deadline: dae_runtime_control::AbsoluteDeadline,
    ) -> Result<(), String> {
        if self.transport.is_some() && self.send.is_some() && self.recv.is_some() {
            return Ok(());
        }
        let registry = self.owner_registry.as_ref().ok_or_else(|| {
            "Juicity transport owner registry is unavailable for UDP session".to_owned()
        })?;
        let transport = registry
            .acquire(
                self.binding.clone(),
                QuicEndpointCallerClass::UdpData,
                deadline,
            )
            .await?;
        let (send, recv) = transport.open_stream(deadline).await?;
        self.transport = Some(transport);
        self.send = Some(send);
        self.recv = Some(recv);
        self.first_packet = true;
        Ok(())
    }

    fn reset_stream(&mut self) {
        // A write may have accepted only a frame prefix. Dropping SendStream
        // finishes it; reset it explicitly so the peer cannot consume a partial
        // frame as a graceful end of the packet stream.
        if let Some(mut send) = self.send.take() {
            let _ = send.reset(0_u32.into());
        }
        if let Some(mut recv) = self.recv.take() {
            let _ = recv.stop(0_u32.into());
        }
        self.transport.take();
        self.response_buffer.clear();
        self.response_buffer_cursor = 0;
        self.first_packet = true;
    }

    pub(super) async fn shutdown(&mut self) {
        if let Some(mut send) = self.send.take() {
            let _ = send.finish();
        }
        self.recv.take();
        self.transport.take();
        self.response_buffer.clear();
        self.response_buffer_cursor = 0;
        self.first_packet = true;
        self.fixed_target.clear();
        self.wire_target.clear();
    }
}

fn juicity_udp_response_result(target: String, payload: Vec<u8>) -> UdpExchangeResult {
    let result = UdpExchangeResult::new(payload, "quic-udp-stream-packet")
        .with_quic_underlay("quinn-h3")
        .with_session_executor("tokio-quic-stream-packet-session")
        .with_underlay_reuse("quic-endpoint-connection-and-auth-stream-reused");
    match target.parse::<SocketAddr>() {
        Ok(source) => result.with_decoded_response_identity(Some(source), None),
        Err(_) => result.with_rejected_response_identity(UdpResponseDropReason::MalformedIdentity),
    }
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
mod tests;

#[cfg(test)]
mod datagram_tests;

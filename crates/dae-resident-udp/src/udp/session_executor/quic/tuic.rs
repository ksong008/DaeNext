use super::*;

impl TuicQuicPacketSession {
    pub(in crate::udp::session_executor) fn new(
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
    pub(super) fn new_for_test() -> Self {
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

    pub(in crate::udp::session_executor) fn set_owner_deadline(
        &mut self,
        deadline: dae_runtime_control::AbsoluteDeadline,
    ) {
        if self.udp_association.is_none() {
            self.owner_deadline = Some(deadline);
        }
    }

    pub(in crate::udp::session_executor) fn begin_dns_send(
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

    pub(in crate::udp::session_executor) async fn exchange(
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

    pub(in crate::udp::session_executor) async fn poll_response(
        &mut self,
    ) -> Result<Option<UdpExchangeResult>, String> {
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

    pub(in crate::udp::session_executor) async fn wait_response(
        &mut self,
    ) -> Result<Option<UdpExchangeResult>, String> {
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

    pub(super) fn decode_response(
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

    pub(super) fn pending_response_result(&self) -> UdpExchangeResult {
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

    pub(super) async fn ensure_open(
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

    pub(in crate::udp::session_executor) async fn shutdown(&mut self) {
        self.udp_association = None;
        self.assoc_id = 0;
        self.fragments.clear();
        self.fragment_sources.clear();
        self.packet_ids.lock().await.clear();
        self.fixed_target.clear();
        self.wire_target = None;
    }
}

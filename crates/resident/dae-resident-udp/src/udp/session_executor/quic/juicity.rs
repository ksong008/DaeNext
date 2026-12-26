use super::*;

impl JuicityQuicStreamPacketSession {
    pub(in crate::udp::session_executor) fn new(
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

    pub(in crate::udp::session_executor) fn set_owner_deadline(
        &mut self,
        deadline: dae_runtime_control::AbsoluteDeadline,
    ) {
        if self.transport.is_none() {
            self.owner_deadline = Some(deadline);
        }
    }

    pub(in crate::udp::session_executor) async fn exchange(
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

    pub(in crate::udp::session_executor) async fn poll_response(
        &mut self,
    ) -> Result<Option<UdpExchangeResult>, String> {
        self.read_response(UdpStreamReadMode::ReadyOnly).await
    }

    pub(in crate::udp::session_executor) async fn wait_response(
        &mut self,
    ) -> Result<Option<UdpExchangeResult>, String> {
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

    pub(super) fn pending_response_result(&self) -> UdpExchangeResult {
        UdpExchangeResult::pending_response("quic-udp-stream-packet")
            .with_quic_underlay("quinn-h3")
            .with_session_executor("tokio-quic-stream-packet-session")
            .with_underlay_reuse("quic-endpoint-connection-and-auth-stream-reused")
    }

    pub(super) async fn ensure_open(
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

    pub(in crate::udp::session_executor) async fn shutdown(&mut self) {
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

pub(super) fn juicity_udp_response_result(target: String, payload: Vec<u8>) -> UdpExchangeResult {
    let result = UdpExchangeResult::new(payload, "quic-udp-stream-packet")
        .with_quic_underlay("quinn-h3")
        .with_session_executor("tokio-quic-stream-packet-session")
        .with_underlay_reuse("quic-endpoint-connection-and-auth-stream-reused");
    match target.parse::<SocketAddr>() {
        Ok(source) => result.with_decoded_response_identity(Some(source), None),
        Err(_) => result.with_rejected_response_identity(UdpResponseDropReason::MalformedIdentity),
    }
}

use super::*;
use bytes::BytesMut;
use dae_outbound_stream::vless::VlessEncryptedStream;
use smallvec::SmallVec;
use tokio::io::AsyncWriteExt;

type VlessXudpEncryptedIo = VlessEncryptedStream<Box<dyn VlessCarrierIo>>;

async fn write_vless_encrypted_xhttp_bytes(
    stream: &mut (impl tokio::io::AsyncWrite + Unpin),
    payload: &[u8],
    label: &str,
) -> Result<(), String> {
    time::timeout(RESIDENT_UDP_RESPONSE_TIMEOUT, async {
        stream
            .write_all(payload)
            .await
            .map_err(|err| format!("{label}: {err}"))?;
        stream
            .flush()
            .await
            .map_err(|err| format!("flush {label}: {err}"))
    })
    .await
    .map_err(|_| format!("{label} timeout"))?
}

#[derive(Default)]
pub(in crate::udp) struct VlessXudpStreamSession {
    client: Option<UdpSharedIo<AsyncResidentTlsClient>>,
    encrypted: Option<UdpSharedIo<VlessXudpEncryptedIo>>,
    shared_mux: Option<UdpSharedIo<VlessMuxLogicalStream>>,
    plain_mux: bool,
    key: Option<[u8; 16]>,
    response_header_seen: bool,
    tls_underlay: Option<&'static str>,
    response_unpadder: Option<VisionUnpadder>,
    response_plaintext: Vec<u8>,
    response_xudp_payload: Vec<u8>,
    response_read_buffer: Vec<u8>,
    fixed_target: UdpSessionFixedTarget,
}

impl VlessXudpStreamSession {
    pub(super) fn bind_target(&mut self, target: SocketAddr) -> Result<(), String> {
        self.fixed_target.bind(target, "VLESS XUDP stream")
    }

    pub(super) fn without_vision() -> Self {
        Self {
            plain_mux: true,
            ..Self::default()
        }
    }

    fn request_frame(&self, frame: Vec<u8>, key: [u8; 16], first: bool) -> Vec<u8> {
        if self.plain_mux {
            frame
        } else {
            let mut uuid_sent = !first;
            vision_padding_block(&frame, VISION_COMMAND_CONTINUE, key, &mut uuid_sent, false)
        }
    }

    pub(super) fn begin_dns_send(
        &mut self,
        payload: &[u8],
    ) -> Result<Option<ProxyDnsUdpSend>, String> {
        if let Some(stream) = self.shared_mux.as_mut() {
            return Ok(Some(ProxyDnsUdpSend::stream(
                stream.share()?,
                vless_mux_datagram_frame(payload)?,
                false,
            )));
        }
        if self.client.is_none() && self.encrypted.is_none() {
            return Ok(None);
        }
        let key = self
            .key
            .ok_or_else(|| "VLESS XUDP key missing".to_owned())?;
        let frame = xudp_keep_frame(payload)?;
        let block = self.request_frame(frame, key, false);
        if let Some(encrypted) = self.encrypted.as_mut() {
            Ok(Some(ProxyDnsUdpSend::stream(
                encrypted.share()?,
                block,
                false,
            )))
        } else {
            Ok(Some(ProxyDnsUdpSend::stream(
                self.client
                    .as_mut()
                    .ok_or_else(|| "VLESS XUDP client missing".to_owned())?
                    .share()?,
                block,
                false,
            )))
        }
    }

    pub(super) async fn exchange(
        &mut self,
        binding: &ResidentProxyBinding,
        original_dst: SocketAddr,
        payload: &[u8],
    ) -> Result<UdpExchangeResult, String> {
        let protocol = binding.execution().protocol;
        if (!self.plain_mux && protocol != ResidentProtocolShape::VlessVision)
            || (self.plain_mux && protocol != ResidentProtocolShape::VlessMux)
        {
            return Err("VLESS XUDP executor received an incompatible execution plan".to_owned());
        }
        let proxy = binding.plan();
        let allow_udp443 = proxy.vless_mux.is_some_and(|mux| {
            mux.udp443 == Some(dae_outbound_core::vless::mux::VlessUdp443Policy::Allow)
        });
        if original_dst.port() == 443
            && !allow_udp443
            && (self.plain_mux
                || proxy.flow == dae_outbound_core::vless::contract::XTLS_RPRX_VISION)
        {
            return Err(if self.plain_mux {
                "VLESS mux rejected UDP/443 by its default XUDP policy"
            } else {
                "VLESS Vision rejected UDP/443 (use xtls-rprx-vision-udp443 to allow it)"
            }
            .to_owned());
        }
        self.bind_target(original_dst)?;
        if proxy.requires_vless_xudp_owner() {
            return self
                .exchange_shared_mux(binding, original_dst, payload)
                .await;
        }
        let key = match self.key {
            Some(key) => key,
            None => {
                let key = proxy.vless_key()?;
                self.key = Some(key);
                key
            }
        };
        // An encrypted session owns the physical TLS/Reality stream in
        // `encrypted` rather than `client`.  Check both branches so every
        // subsequent UDP packet reuses the same VLESS Encryption handshake
        // and record counters instead of renegotiating a new stream.
        if self.client.is_none() && self.encrypted.is_none() {
            let frame = xudp_new_frame(original_dst, payload)?;
            let mut request =
                packet::request_header(&key, &proxy.flow, "tcp", XUDP_MUX_TARGET, true, &[])
                    .map_err(|err| format!("build VLESS Vision XUDP mux request header: {err}"))?;
            // A failed dial or first write leaves no carrier. Include the UUID
            // again when the next datagram tries to open a fresh carrier.
            request.extend_from_slice(&self.request_frame(frame, key, true));
            if let Some(encryption) = proxy.vless_encryption()? {
                let (client, underlay) = open_vless_carrier(binding, proxy.mptcp, None).await?;
                self.tls_underlay = Some(underlay);
                let mut encrypted = VlessEncryptedStream::handshake(client, encryption)
                    .await
                    .map_err(|err| format!("VLESS Encryption XUDP handshake: {err}"))?;
                write_vless_xudp_encrypted_bytes(
                    &mut encrypted,
                    &request,
                    "write VLESS encrypted XUDP session first packet",
                )
                .await?;
                self.encrypted = Some(encrypted.into());
            } else {
                let client =
                    open_async_resident_tls_client_with_binding(binding, proxy.mptcp).await?;
                self.install_plain_carrier(client, &request).await?;
            }
        } else {
            let frame = xudp_keep_frame(payload)?;
            let block = self.request_frame(frame, key, false);
            if let Some(encrypted) = self.encrypted.as_mut() {
                write_vless_xudp_encrypted_bytes(
                    encrypted,
                    &block,
                    "write VLESS encrypted XUDP session packet",
                )
                .await?;
            } else {
                let client = self
                    .client
                    .as_mut()
                    .ok_or_else(|| "VLESS XUDP client is not initialized".to_owned())?;
                write_async_tls_plain_all(client, &block, "write VLESS XUDP session packet")
                    .await?;
            }
            if let Some(response) = self.poll_response().await? {
                return Ok(response);
            }
            return Ok(self.pending_response_result());
        }
        if let Some(response) = self.poll_response().await? {
            Ok(response)
        } else {
            Ok(self.pending_response_result())
        }
    }

    async fn install_plain_carrier(
        &mut self,
        mut client: AsyncResidentTlsClient,
        request: &[u8],
    ) -> Result<(), String> {
        let underlay = async_resident_tls_underlay_name(&client);
        write_async_tls_plain_all(
            &mut client,
            request,
            "write VLESS XUDP session first packet",
        )
        .await?;
        self.tls_underlay = Some(underlay);
        self.client = Some(client.into());
        Ok(())
    }

    async fn exchange_shared_mux(
        &mut self,
        binding: &ResidentProxyBinding,
        target: SocketAddr,
        payload: &[u8],
    ) -> Result<UdpExchangeResult, String> {
        check_vless_mux_datagram_len(payload)?;
        if let Some(stream) = self.shared_mux.as_mut() {
            let packet = vless_udp_length_frame(payload)?;
            write_vless_xudp_encrypted_bytes(stream, &packet, "write VLESS mux datagram").await?;
        } else {
            let deadline = dae_runtime_control::AbsoluteDeadline::from_now(
                std::time::Instant::now(),
                RESIDENT_UDP_RESPONSE_TIMEOUT,
            );
            let stream = acquire_vless_mux_datagram_stream(
                binding.clone(),
                target,
                Bytes::copy_from_slice(payload),
                deadline,
            )
            .await?;
            self.tls_underlay = Some(stream.tls_underlay());
            self.shared_mux = Some(stream.into());
        }
        Ok(self
            .poll_response()
            .await?
            .unwrap_or_else(|| self.pending_response_result()))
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
        if let Some(payload) = self.try_pop_response_payload()? {
            return Ok(Some(self.response_result(payload)));
        }
        if self.client.is_none()
            && self.encrypted.is_none()
            && self.shared_mux.is_none()
            && mode.waits_for_readiness()
        {
            return std::future::pending().await;
        }
        self.response_read_buffer.resize(2048, 0);
        let read_buffer = &mut self.response_read_buffer;
        let read = if let Some(stream) = self.shared_mux.as_mut() {
            read_udp_stream_once(stream, read_buffer, mode, "read VLESS mux datagram").await?
        } else if let Some(encrypted) = self.encrypted.as_mut() {
            read_udp_stream_once(
                encrypted,
                read_buffer,
                mode,
                "read VLESS encrypted XUDP session plaintext",
            )
            .await?
        } else if let Some(client) = self.client.as_mut() {
            read_udp_stream_once(
                client,
                read_buffer,
                mode,
                "read VLESS XUDP session plaintext",
            )
            .await?
        } else {
            return Ok(None);
        };
        match read {
            None => Ok(None),
            Some(read) => {
                self.response_plaintext
                    .extend_from_slice(&read_buffer[..read]);
                self.try_pop_response_payload()
                    .map(|payload| payload.map(|payload| self.response_result(payload)))
            }
        }
    }

    fn try_pop_response_payload(&mut self) -> Result<Option<Vec<u8>>, String> {
        if self.shared_mux.is_some() {
            let Some(head) = self.response_plaintext.first_chunk::<2>() else {
                return Ok(None);
            };
            let length = usize::from(u16::from_be_bytes(*head));
            if self.response_plaintext.len() < length + 2 {
                return Ok(None);
            }
            self.response_plaintext.drain(..2);
            return Ok(Some(self.response_plaintext.drain(..length).collect()));
        }
        let key = match self.key {
            Some(key) => key,
            None => return Ok(None),
        };
        loop {
            if let Some((payload, consumed)) =
                parse_xudp_response_frame(&self.response_xudp_payload)?
            {
                self.response_xudp_payload.drain(..consumed);
                return Ok(Some(payload));
            }
            if !self.response_header_seen {
                if self.response_plaintext.len() < 2 {
                    return Ok(None);
                }
                if self.response_plaintext[0] != VLESS_RESPONSE_VERSION {
                    return Err(format!(
                        "unexpected VLESS response version: {}",
                        self.response_plaintext[0]
                    ));
                }
                let header_len = 2 + self.response_plaintext[1] as usize;
                if self.response_plaintext.len() < header_len {
                    return Ok(None);
                }
                self.response_plaintext.drain(..header_len);
                self.response_header_seen = true;
                continue;
            }
            if self.response_plaintext.is_empty() {
                return Ok(None);
            }
            if self.plain_mux {
                self.response_xudp_payload
                    .append(&mut self.response_plaintext);
            } else {
                let unpadder = self
                    .response_unpadder
                    .get_or_insert_with(|| VisionUnpadder::new(key));
                let payload = unpadder.consume(&self.response_plaintext)?;
                self.response_plaintext.clear();
                self.response_xudp_payload.extend(payload);
            }
        }
    }

    fn response_result(&self, payload: Vec<u8>) -> UdpExchangeResult {
        UdpExchangeResult::new(payload, "vless-xudp")
            .with_tls_underlay(self.tls_underlay.unwrap_or("standard-tls"))
            .with_session_executor("tokio-stream-session")
            .with_underlay_reuse(self.underlay_reuse_label())
            .with_session_fixed_target(self.fixed_target)
    }

    fn pending_response_result(&self) -> UdpExchangeResult {
        UdpExchangeResult::pending_response("vless-xudp")
            .with_tls_underlay(self.tls_underlay.unwrap_or("standard-tls"))
            .with_session_executor("tokio-stream-session")
            .with_underlay_reuse(self.underlay_reuse_label())
    }

    fn underlay_reuse_label(&self) -> &'static str {
        if self.shared_mux.is_some() {
            "shared-mux-carrier"
        } else if self.tls_underlay == Some("none") {
            "tcp-stream-reused"
        } else {
            "tls-stream-reused"
        }
    }

    pub(super) async fn shutdown(&mut self) {
        if let Some(mut stream) = self.shared_mux.take() {
            let _ = stream.shutdown().await;
        }
        if let Some(encrypted) = self.encrypted.as_mut() {
            let _ = encrypted.shutdown().await;
        }
        if let Some(client) = self.client.as_mut() {
            let _ = client.shutdown().await;
        }
        self.client.take();
        self.encrypted.take();
        self.fixed_target.clear();
    }
}

#[cfg(test)]
#[test]
fn xudp_vision_uuid_is_present_on_every_new_carrier() {
    let session = VlessXudpStreamSession::default();
    let key = [0xaa; 16];
    let payload = vec![0x01, 0x02];
    let opening = session.request_frame(payload.clone(), key, true);
    let retry = session.request_frame(payload.clone(), key, true);
    let followup = session.request_frame(payload.clone(), key, false);

    assert_eq!(opening[..16], key);
    assert_eq!(retry[..16], key);
    assert_eq!(followup[0], VISION_COMMAND_CONTINUE);
    assert_eq!(followup[5..7], payload);
}

#[tokio::test]
async fn xudp_vision_first_write_failure_retries_with_a_new_carrier_uuid() {
    use dae_outbound::shared_transport::test_support::{
        self_signed_tls_identity, tls13_server_config,
    };
    use std::os::fd::AsRawFd;
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;

    let key = [0xaa; 16];
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let identity = self_signed_tls_identity(&["localhost"]).unwrap();
    let acceptor = TlsAcceptor::from(tls13_server_config(&identity, &[]).unwrap());
    let mut proxy =
        crate::udp::tests::tests::test_udp_proxy(ResidentProxyProtocolPlan::VlessVisionTcpTls {
            key,
            encryption: None,
        });
    proxy.protocol = "vless";
    proxy.server_host = address.ip().to_string();
    proxy.server_port = address.port();
    proxy.server_name = "localhost".to_owned();
    proxy.flow = dae_outbound_core::vless::contract::XTLS_RPRX_VISION.to_owned();
    proxy.tls = "tls".to_owned();
    proxy.allow_insecure = true;
    proxy.materialize_execution();
    let binding = ResidentProxyBinding::configuration(Arc::new(proxy)).unwrap();
    let target = "192.0.2.10:53".parse().unwrap();
    let header = packet::request_header(
        &key,
        &binding.plan().flow,
        "tcp",
        XUDP_MUX_TARGET,
        true,
        &[],
    )
    .unwrap();
    let header_len = header.len();

    let mut session = VlessXudpStreamSession::default();
    let (client, first_peer) = time::timeout(Duration::from_secs(5), async {
        tokio::join!(
            open_async_resident_tls_client_with_binding(&binding, false),
            async {
                acceptor
                    .accept(listener.accept().await.unwrap().0)
                    .await
                    .unwrap()
            }
        )
    })
    .await
    .unwrap();
    let mut client = client.unwrap();
    let linger = libc::linger {
        l_onoff: 1,
        l_linger: 0,
    };
    // Close the established TCP socket with a reset before writing the opening frame.
    let reset_on_close = unsafe {
        libc::setsockopt(
            first_peer.get_ref().0.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_LINGER,
            std::ptr::from_ref(&linger).cast(),
            std::mem::size_of_val(&linger) as libc::socklen_t,
        )
    };
    assert_eq!(reset_on_close, 0);
    drop(first_peer);
    let mut eof = [0];
    assert_eq!(
        time::timeout(Duration::from_secs(5), client.read(&mut eof))
            .await
            .unwrap()
            .unwrap_err()
            .kind(),
        std::io::ErrorKind::ConnectionReset
    );
    let error = session
        .install_plain_carrier(client, &header)
        .await
        .unwrap_err();
    assert!(error.contains("write VLESS XUDP session first packet"));
    assert!(session.client.is_none());

    time::timeout(Duration::from_secs(5), async {
        let (exchange, ()) = tokio::join!(session.exchange(&binding, target, b"retry"), async {
            let mut stream = acceptor
                .accept(listener.accept().await.unwrap().0)
                .await
                .unwrap();
            let mut request = vec![0; header_len + key.len()];
            stream.read_exact(&mut request).await.unwrap();
            assert_eq!(&request[..header_len], &header);
            assert_eq!(&request[header_len..], &key);
        });
        exchange.unwrap();
    })
    .await
    .unwrap();
}

async fn write_vless_xudp_encrypted_bytes(
    stream: &mut (impl tokio::io::AsyncWrite + Unpin),
    payload: &[u8],
    label: &str,
) -> Result<(), String> {
    time::timeout(RESIDENT_UDP_RESPONSE_TIMEOUT, async {
        stream
            .write_all(payload)
            .await
            .map_err(|err| format!("{label}: {err}"))?;
        stream
            .flush()
            .await
            .map_err(|err| format!("flush {label}: {err}"))
    })
    .await
    .map_err(|_| format!("{label} timeout"))?
}

struct DnsXhttpUpload {
    packet_upload: Option<XhttpUploadClient>,
    pipeline: Option<XhttpPacketUpPipeline>,
    stream_upload: Option<XhttpStreamUploadClient>,
    session_id: Option<String>,
    seq: u64,
}

impl DnsXhttpUpload {
    async fn send(&mut self, packet: Bytes) -> Result<(), String> {
        if let Some(upload) = self.packet_upload.as_mut() {
            self.pipeline
                .as_mut()
                .ok_or_else(|| "DNS xHTTP pipeline missing".to_owned())?
                .send(
                    upload,
                    self.session_id
                        .as_deref()
                        .ok_or_else(|| "DNS xHTTP session id missing".to_owned())?,
                    &mut self.seq,
                    packet,
                )
                .await
        } else if let Some(upload) = self.stream_upload.as_mut() {
            send_xhttp_stream_data(upload, packet, false).await?;
            self.seq = self.seq.saturating_add(1);
            Ok(())
        } else {
            Err("DNS xHTTP upload missing".to_owned())
        }
    }

    async fn wait_completion(shared: &Arc<tokio::sync::Mutex<Self>>) -> Result<(), String> {
        let mut upload = shared.lock().await;
        if let Some(pipeline) = upload.pipeline.as_mut()
            && pipeline.has_in_flight()
        {
            return pipeline.wait_one().await.map(|_| ());
        }
        drop(upload);
        std::future::pending().await
    }

    async fn shutdown(&mut self) {
        self.pipeline.take();
        if let Some(upload) = self.packet_upload.take() {
            close_xhttp_upload_client(upload).await;
        }
        if let Some(upload) = self.stream_upload.take() {
            close_xhttp_stream_upload_client(upload).await;
        }
    }
}

#[derive(Default)]
pub(in crate::udp) struct VlessXhttpH2UdpSession {
    dns_upload: Option<Arc<tokio::sync::Mutex<DnsXhttpUpload>>>,
    packet_upload: Option<XhttpUploadClient>,
    packet_pipeline: Option<XhttpPacketUpPipeline>,
    packet_up_batch: Option<(BytesMut, usize)>,
    packet_up_actor: bool,
    packet_up_submission: Option<(usize, usize)>,
    stream_upload: Option<XhttpStreamUploadClient>,
    download: Option<XhttpDownloadClient>,
    encrypted: Option<UdpSharedIo<VlessEncryptedStream<SpawnedLogicalStream>>>,
    session_id: Option<String>,
    seq: u64,
    response_header_seen: bool,
    response_plaintext: Vec<u8>,
    response_read_buffer: Vec<u8>,
    upload_underlay: Option<&'static str>,
    upload_http_version: Option<ResidentXhttpHttpVersion>,
    xhttp_mode: Option<ResidentXhttpMode>,
    fixed_target: UdpSessionFixedTarget,
}

impl VlessXhttpH2UdpSession {
    pub(super) fn begin_dns_send(
        &mut self,
        payload: &[u8],
    ) -> Result<Option<ProxyDnsUdpSend>, String> {
        if !self.is_open() {
            return Ok(None);
        }
        let packet = vless_udp_length_frame(payload)?;
        if let Some(encrypted) = self.encrypted.as_mut() {
            self.seq = self.seq.saturating_add(1);
            return Ok(Some(ProxyDnsUdpSend::stream(
                encrypted.share()?,
                packet,
                false,
            )));
        }
        let shared = self.dns_upload.get_or_insert_with(|| {
            Arc::new(tokio::sync::Mutex::new(DnsXhttpUpload {
                packet_upload: self.packet_upload.take(),
                pipeline: self.packet_pipeline.take(),
                stream_upload: self.stream_upload.take(),
                session_id: self.session_id.take(),
                seq: self.seq,
            }))
        });
        let shared = Arc::clone(shared);
        Ok(Some(ProxyDnsUdpSend::new(true, async move {
            shared.lock().await.send(Bytes::from(packet)).await
        })))
    }

    pub(super) async fn exchange(
        &mut self,
        binding: &ResidentProxyBinding,
        original_dst: SocketAddr,
        payload: &[u8],
    ) -> Result<UdpExchangeResult, String> {
        if !matches!(
            binding.execution().protocol,
            ResidentProtocolShape::VlessStandard | ResidentProtocolShape::VlessMux
        ) {
            return Err(
                "VLESS xHTTP UDP uses the standard VLESS UDP-over-stream command; flow must be empty"
                    .to_owned(),
            );
        }
        let proxy = binding.plan();
        self.fixed_target
            .bind(original_dst, "VLESS xHTTP UDP session")?;
        if let Some((batch, count)) = self.packet_up_batch.as_mut() {
            let header = vless_udp_frame_length(payload)?;
            batch.extend_from_slice(&header);
            batch.extend_from_slice(payload);
            *count += 1;
            return Ok(self.pending_response_result());
        }

        let key = proxy.vless_key()?;
        let request = if self.seq == 0 {
            packet::first_write_bytes(
                &key,
                &proxy.flow,
                "udp",
                &original_dst.to_string(),
                false,
                payload,
            )
            .map_err(|err| format!("build VLESS xHTTP UDP first packet: {err}"))?
        } else {
            vless_udp_length_frame(payload)?
        };
        let request = Bytes::from(request);
        if self.is_open() {
            self.send_packet(request).await?;
        } else {
            self.open_with_initial_packet(binding, request).await?;
        }
        // The H3 actor drains PacketUp replies independently of its uploads.
        if self.packet_up_actor && self.has_h3_packet_up() {
            return Ok(self.pending_response_result());
        }
        if let Some(response) = self.poll_response().await? {
            Ok(response)
        } else {
            Ok(self.pending_response_result())
        }
    }

    fn is_open(&self) -> bool {
        self.encrypted.is_some()
            || self.dns_upload.is_some()
            || (self.download.is_some()
                && (self.packet_upload.is_some() || self.stream_upload.is_some()))
    }

    async fn open_with_initial_packet(
        &mut self,
        binding: &ResidentProxyBinding,
        initial_packet: Bytes,
    ) -> Result<(), String> {
        let proxy = binding.plan();
        let encryption = proxy.vless_encryption()?;
        match proxy.xhttp_mode {
            ResidentXhttpMode::PacketUp => {
                let parts = open_xhttp_packet_up_parts(binding, proxy.mptcp).await?;
                let upload_underlay = parts.upload_underlay;
                let upload_http_version = parts.upload_http_version;
                self.upload_underlay = Some(upload_underlay);
                self.upload_http_version = Some(upload_http_version);
                self.xhttp_mode = Some(ResidentXhttpMode::PacketUp);
                self.reset_response_state();
                if let Some(encryption) = encryption {
                    let logical = spawn_xhttp_packet_up_payload_stream(parts);
                    let mut encrypted = VlessEncryptedStream::handshake(logical, encryption)
                        .await
                        .map_err(|err| format!("VLESS Encryption xHTTP UDP handshake: {err}"))?;
                    write_vless_encrypted_xhttp_bytes(
                        &mut encrypted,
                        &initial_packet,
                        "write VLESS encrypted xHTTP UDP first packet",
                    )
                    .await?;
                    self.encrypted = Some(encrypted.into());
                    self.seq = 1;
                    Ok(())
                } else {
                    let XhttpPacketUpParts {
                        session_id,
                        upload,
                        download,
                        ..
                    } = parts;
                    self.packet_pipeline = Some(XhttpPacketUpPipeline::for_upload(&upload));
                    self.packet_upload = Some(upload);
                    self.download = Some(download);
                    self.session_id = Some(session_id);
                    self.send_packet(initial_packet).await
                }
            }
            ResidentXhttpMode::StreamUp | ResidentXhttpMode::StreamOne => {
                if let Some(encryption) = encryption {
                    let parts = open_xhttp_stream_parts(binding, proxy.mptcp, Bytes::new()).await?;
                    let upload_underlay = parts.upload_underlay;
                    let upload_http_version = parts.upload_http_version;
                    let logical = spawn_xhttp_stream_payload_stream(parts);
                    let mut encrypted = VlessEncryptedStream::handshake(logical, encryption)
                        .await
                        .map_err(|err| format!("VLESS Encryption xHTTP UDP handshake: {err}"))?;
                    write_vless_encrypted_xhttp_bytes(
                        &mut encrypted,
                        &initial_packet,
                        "write VLESS encrypted xHTTP UDP first packet",
                    )
                    .await?;
                    self.encrypted = Some(encrypted.into());
                    self.upload_underlay = Some(upload_underlay);
                    self.upload_http_version = Some(upload_http_version);
                    self.xhttp_mode = Some(proxy.xhttp_mode);
                    self.reset_response_state();
                    self.seq = 1;
                    Ok(())
                } else {
                    let XhttpStreamParts {
                        session_id,
                        upload,
                        download,
                        upload_underlay,
                        upload_http_version,
                        ..
                    } = open_xhttp_stream_parts(binding, proxy.mptcp, initial_packet).await?;
                    self.stream_upload = Some(upload);
                    self.download = Some(download);
                    self.session_id = session_id;
                    self.upload_underlay = Some(upload_underlay);
                    self.upload_http_version = Some(upload_http_version);
                    self.xhttp_mode = Some(proxy.xhttp_mode);
                    self.reset_response_state();
                    self.seq = 1;
                    Ok(())
                }
            }
        }
    }

    fn reset_response_state(&mut self) {
        self.seq = 0;
        self.response_header_seen = false;
        self.response_plaintext.clear();
    }

    async fn send_packet(&mut self, payload: Bytes) -> Result<(), String> {
        if let Some(encrypted) = self.encrypted.as_mut() {
            write_vless_encrypted_xhttp_bytes(
                encrypted,
                &payload,
                "write VLESS encrypted xHTTP UDP packet",
            )
            .await?;
            self.seq = self.seq.saturating_add(1);
            return Ok(());
        } else if let Some(upload) = self.packet_upload.as_mut() {
            let session_id = self
                .session_id
                .as_deref()
                .ok_or_else(|| "VLESS xHTTP UDP session id is not initialized".to_owned())?;
            let pipeline = self.packet_pipeline.as_mut().ok_or_else(|| {
                "VLESS xHTTP UDP packet-up pipeline is not initialized".to_owned()
            })?;
            if self.packet_up_actor
                && self.upload_http_version == Some(ResidentXhttpHttpVersion::H3)
            {
                let (submitted, _) = self.packet_up_submission.insert((0, payload.len()));
                pipeline
                    .submit(upload, session_id, &mut self.seq, payload, submitted)
                    .await?;
                self.packet_up_submission = None;
            } else {
                pipeline
                    .send(upload, session_id, &mut self.seq, payload)
                    .await?;
            }
            return Ok(());
        } else if let Some(upload) = self.stream_upload.as_mut() {
            send_xhttp_stream_data(upload, payload, false).await?;
        } else {
            return Err("VLESS xHTTP UDP upload client is not initialized".to_owned());
        }
        self.seq = self.seq.saturating_add(1);
        Ok(())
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
        let h3_packet_up = self.packet_up_actor && self.has_h3_packet_up();
        if !h3_packet_up && let Some(pipeline) = self.packet_pipeline.as_mut() {
            pipeline.poll_ready()?;
        }
        if let Some(payload) = self.try_pop_response_payload()? {
            return Ok(Some(self.response_result(payload)));
        }
        if h3_packet_up {
            return self.read_h3_packet_up_response(mode).await;
        }
        if self.encrypted.is_some() {
            self.response_read_buffer.resize(8192, 0);
            let read_buffer = &mut self.response_read_buffer;
            let stream = self
                .encrypted
                .as_mut()
                .ok_or_else(|| "VLESS encrypted xHTTP UDP stream disappeared".to_owned())?;
            let read = read_udp_stream_once(
                stream,
                read_buffer,
                mode,
                "read VLESS encrypted xHTTP UDP response",
            )
            .await?;
            if let Some(read) = read {
                self.response_plaintext
                    .extend_from_slice(&read_buffer[..read]);
                return self
                    .try_pop_response_payload()
                    .map(|payload| payload.map(|payload| self.response_result(payload)));
            }
            return Ok(None);
        }
        if self.download.is_none() && mode.waits_for_readiness() {
            return std::future::pending().await;
        }
        let data = if let Some(shared) = self.dns_upload.as_ref() {
            if mode.waits_for_readiness() {
                loop {
                    let Some(download) = self.download.as_mut() else {
                        return std::future::pending().await;
                    };
                    tokio::select! {
                        completion = DnsXhttpUpload::wait_completion(shared) => { completion?; }
                        data = read_xhttp_download_data(download) => break data?,
                    }
                }
            } else {
                if let Ok(mut upload) = shared.try_lock()
                    && let Some(pipeline) = upload.pipeline.as_mut()
                {
                    pipeline.poll_ready()?;
                }
                let Some(download) = self.download.as_mut() else {
                    return Ok(None);
                };
                poll_xhttp_download_data(download).await?
            }
        } else if mode.waits_for_readiness() {
            loop {
                let completion_in_flight = self
                    .packet_pipeline
                    .as_ref()
                    .is_some_and(XhttpPacketUpPipeline::has_in_flight);
                if !completion_in_flight {
                    let Some(download) = self.download.as_mut() else {
                        return std::future::pending().await;
                    };
                    break read_xhttp_download_data(download).await?;
                }
                let (pipeline, download) = (&mut self.packet_pipeline, &mut self.download);
                let pipeline = pipeline
                    .as_mut()
                    .ok_or_else(|| "VLESS xHTTP UDP packet-up pipeline disappeared".to_owned())?;
                let Some(download) = download.as_mut() else {
                    pipeline.wait_one().await?;
                    continue;
                };
                let data = tokio::select! {
                    completion = pipeline.wait_one() => {
                        completion?;
                        None
                    }
                    data = read_xhttp_download_data(download) => Some(data),
                };
                if let Some(data) = data {
                    break data?;
                }
            }
        } else {
            let Some(download) = self.download.as_mut() else {
                return Ok(None);
            };
            poll_xhttp_download_data(download).await?
        };
        match data {
            Some(bytes) => {
                self.response_plaintext.extend_from_slice(&bytes);
                self.try_pop_response_payload()
                    .map(|payload| payload.map(|payload| self.response_result(payload)))
            }
            None if mode.waits_for_readiness() => {
                Err("VLESS xHTTP UDP download stream closed".to_owned())
            }
            None => Ok(None),
        }
    }

    fn has_h3_packet_up(&self) -> bool {
        self.upload_http_version == Some(ResidentXhttpHttpVersion::H3)
            && self.packet_pipeline.is_some()
    }

    async fn read_h3_packet_up_response(
        &mut self,
        mode: UdpStreamReadMode,
    ) -> Result<Option<UdpExchangeResult>, String> {
        // A rejected POST can arrive while earlier replies are still readable.
        // Deliver those replies before reporting the session-level upload error.
        loop {
            let pipeline = self
                .packet_pipeline
                .as_mut()
                .expect("H3 packet-up pipeline");
            let _ = pipeline.poll_ready();
            let data = if let Some(download) = self.download.as_mut() {
                if pipeline.completion_error().is_some() || !mode.waits_for_readiness() {
                    poll_xhttp_download_data(download).await
                } else {
                    tokio::select! {
                        completion = pipeline.wait_one(), if pipeline.has_in_flight() => {
                            let _ = completion;
                            continue;
                        }
                        data = read_xhttp_download_data(download) => data.and_then(|data| {
                            data.map(Some).ok_or_else(|| "VLESS xHTTP UDP download stream closed".to_owned())
                        }),
                    }
                }
            } else {
                Ok(None)
            };
            match data {
                Ok(Some(data)) => {
                    self.response_plaintext.extend_from_slice(&data);
                    if let Some(payload) = self.try_pop_response_payload()? {
                        return Ok(Some(self.response_result(payload)));
                    }
                }
                outcome => {
                    if let Some(error) = pipeline.completion_error() {
                        return Err(format!("xHTTP H3 UDP POST failed: {error}"));
                    }
                    return outcome.map(|_| None);
                }
            }
        }
    }

    pub(super) async fn shutdown(&mut self) {
        if let Some(shared) = self.dns_upload.take() {
            shared.lock().await.shutdown().await;
        }
        if let Some(mut encrypted) = self.encrypted.take() {
            let _ = encrypted.shutdown().await;
        }
        self.packet_pipeline.take();
        if let Some(download) = self.download.take() {
            close_xhttp_download_client(download).await;
        }
        if let Some(upload) = self.packet_upload.take() {
            close_xhttp_upload_client(upload).await;
        }
        if let Some(upload) = self.stream_upload.take() {
            close_xhttp_stream_upload_client(upload).await;
        }
        self.session_id = None;
        self.fixed_target.clear();
    }

    fn try_pop_response_payload(&mut self) -> Result<Option<Vec<u8>>, String> {
        if !self.response_header_seen {
            if self.response_plaintext.len() < 2 {
                return Ok(None);
            }
            if self.response_plaintext[0] != VLESS_RESPONSE_VERSION {
                return Err(format!(
                    "unexpected VLESS xHTTP UDP response version: {}",
                    self.response_plaintext[0]
                ));
            }
            let header_len = 2 + self.response_plaintext[1] as usize;
            if self.response_plaintext.len() < header_len {
                return Ok(None);
            }
            self.response_plaintext.drain(..header_len);
            self.response_header_seen = true;
        }
        if self.response_plaintext.len() < 2 {
            return Ok(None);
        }
        let payload_len =
            u16::from_be_bytes([self.response_plaintext[0], self.response_plaintext[1]]) as usize;
        if self.response_plaintext.len() < 2 + payload_len {
            return Ok(None);
        }
        self.response_plaintext.drain(..2);
        Ok(Some(self.response_plaintext.drain(..payload_len).collect()))
    }

    fn response_result(&self, payload: Vec<u8>) -> UdpExchangeResult {
        let result = if self.upload_http_version() == ResidentXhttpHttpVersion::H3 {
            UdpExchangeResult::new(payload, "quic-udp-stream-packet")
                .with_session_executor(self.session_executor_label())
                .with_underlay_reuse(self.underlay_reuse_label())
                .with_quic_underlay("quinn-h3")
        } else {
            UdpExchangeResult::new(payload, "tls-udp-over-tcp")
                .with_session_executor(self.session_executor_label())
                .with_underlay_reuse(self.underlay_reuse_label())
                .with_tls_underlay(self.upload_underlay.unwrap_or("standard-tls"))
        };
        result.with_session_fixed_target(self.fixed_target)
    }

    fn pending_response_result(&self) -> UdpExchangeResult {
        if self.upload_http_version() == ResidentXhttpHttpVersion::H3 {
            UdpExchangeResult::pending_response("quic-udp-stream-packet")
                .with_session_executor(self.session_executor_label())
                .with_underlay_reuse(self.underlay_reuse_label())
                .with_quic_underlay("quinn-h3")
        } else {
            UdpExchangeResult::pending_response("tls-udp-over-tcp")
                .with_session_executor(self.session_executor_label())
                .with_underlay_reuse(self.underlay_reuse_label())
                .with_tls_underlay(self.upload_underlay.unwrap_or("standard-tls"))
        }
    }

    fn upload_http_version(&self) -> ResidentXhttpHttpVersion {
        self.upload_http_version
            .unwrap_or(ResidentXhttpHttpVersion::H2)
    }

    fn session_executor_label(&self) -> &'static str {
        match (self.upload_http_version(), self.xhttp_mode()) {
            (ResidentXhttpHttpVersion::H1, ResidentXhttpMode::PacketUp) => {
                "tokio-xhttp-h1-packet-up"
            }
            (ResidentXhttpHttpVersion::H1, ResidentXhttpMode::StreamUp) => {
                "tokio-xhttp-h1-stream-up"
            }
            (ResidentXhttpHttpVersion::H1, ResidentXhttpMode::StreamOne) => {
                "tokio-xhttp-h1-stream-one"
            }
            (ResidentXhttpHttpVersion::H2, ResidentXhttpMode::PacketUp) => {
                "tokio-xhttp-h2-packet-up"
            }
            (ResidentXhttpHttpVersion::H2, ResidentXhttpMode::StreamUp) => {
                "tokio-xhttp-h2-stream-up"
            }
            (ResidentXhttpHttpVersion::H2, ResidentXhttpMode::StreamOne) => {
                "tokio-xhttp-h2-stream-one"
            }
            (ResidentXhttpHttpVersion::H3, ResidentXhttpMode::PacketUp) => {
                "tokio-xhttp-h3-packet-up"
            }
            (ResidentXhttpHttpVersion::H3, ResidentXhttpMode::StreamUp) => {
                "tokio-xhttp-h3-stream-up"
            }
            (ResidentXhttpHttpVersion::H3, ResidentXhttpMode::StreamOne) => {
                "tokio-xhttp-h3-stream-one"
            }
        }
    }

    fn xhttp_mode(&self) -> ResidentXhttpMode {
        self.xhttp_mode.unwrap_or(ResidentXhttpMode::PacketUp)
    }

    fn underlay_reuse_label(&self) -> &'static str {
        match (self.upload_http_version(), self.xhttp_mode()) {
            (ResidentXhttpHttpVersion::H1, ResidentXhttpMode::PacketUp) => {
                "tls-h1-download-stream-with-fresh-packet-up-connections"
            }
            (ResidentXhttpHttpVersion::H1, ResidentXhttpMode::StreamUp)
            | (ResidentXhttpHttpVersion::H1, ResidentXhttpMode::StreamOne) => {
                "tls-h1-stream-reused"
            }
            (ResidentXhttpHttpVersion::H2, ResidentXhttpMode::PacketUp) => "tls-h2-session-reused",
            (ResidentXhttpHttpVersion::H2, ResidentXhttpMode::StreamUp)
            | (ResidentXhttpHttpVersion::H2, ResidentXhttpMode::StreamOne) => {
                "tls-h2-stream-reused"
            }
            (ResidentXhttpHttpVersion::H3, ResidentXhttpMode::PacketUp) => "quic-h3-session-reused",
            (ResidentXhttpHttpVersion::H3, ResidentXhttpMode::StreamUp)
            | (ResidentXhttpHttpVersion::H3, ResidentXhttpMode::StreamOne) => {
                "quic-h3-stream-reused"
            }
        }
    }
}

#[derive(Default)]
pub(in crate::udp) struct VlessXhttpH3UdpSession {
    inner: VlessXhttpH2UdpSession,
}

impl VlessXhttpH3UdpSession {
    pub(super) fn packet_up_submission(&self) -> Option<(usize, usize)> {
        self.inner.packet_up_submission
    }

    pub(super) fn use_actor_packet_up(&mut self) {
        self.inner.packet_up_actor = true;
    }

    pub(super) fn packet_up_post_limit(&self) -> Option<usize> {
        self.inner
            .packet_pipeline
            .as_ref()
            .map(XhttpPacketUpPipeline::max_post_bytes)
    }

    pub(super) fn begin_packet_up_batch(&mut self, limit: usize) -> bool {
        // Batch only an established plain PacketUp stream. Preserve the
        // existing VLESS datagram framing and POST pacing.
        if limit <= 1 || self.packet_up_post_limit().is_none() {
            return false;
        }
        self.inner.packet_up_batch = Some((BytesMut::new(), 0));
        true
    }

    pub(super) async fn flush_packet_up_batch(&mut self) -> SmallVec<[Result<(), String>; 1]> {
        let Some((batch, count)) = self.inner.packet_up_batch.take() else {
            return SmallVec::new();
        };
        if count == 0 {
            return SmallVec::new();
        }
        let limit = self
            .packet_up_post_limit()
            .expect("active packet-up pipeline");
        if batch.len() > limit {
            let error = Err("VLESS xHTTP H3 UDP batch exceeds one POST".to_owned());
            return std::iter::repeat_n(error, count).collect();
        }
        let result = self.inner.send_packet(batch.freeze()).await;
        std::iter::repeat_n(result, count).collect()
    }

    pub(super) fn begin_dns_send(
        &mut self,
        payload: &[u8],
    ) -> Result<Option<ProxyDnsUdpSend>, String> {
        self.inner.begin_dns_send(payload)
    }

    pub(super) async fn exchange(
        &mut self,
        binding: &ResidentProxyBinding,
        original_dst: SocketAddr,
        payload: &[u8],
    ) -> Result<UdpExchangeResult, String> {
        self.inner.exchange(binding, original_dst, payload).await
    }

    pub(super) async fn poll_response(&mut self) -> Result<Option<UdpExchangeResult>, String> {
        self.inner.poll_response().await
    }

    pub(super) async fn wait_response(&mut self) -> Result<Option<UdpExchangeResult>, String> {
        self.inner.wait_response().await
    }

    pub(super) async fn shutdown(&mut self) {
        self.inner.shutdown().await;
    }
}

fn check_vless_mux_datagram_len(payload: &[u8]) -> Result<(), String> {
    if payload.len() > dae_outbound_stream::mux::MUX_MAX_DATAGRAM_BYTES {
        return Err(format!(
            "VLESS mux datagram payload too large: {} bytes",
            payload.len()
        ));
    }
    Ok(())
}

fn vless_mux_datagram_frame(payload: &[u8]) -> Result<Vec<u8>, String> {
    check_vless_mux_datagram_len(payload)?;
    vless_udp_length_frame(payload)
}

pub fn vless_udp_length_frame(payload: &[u8]) -> Result<Vec<u8>, String> {
    let header = vless_udp_frame_length(payload)?;
    let mut out = Vec::with_capacity(2 + payload.len());
    out.extend_from_slice(&header);
    out.extend_from_slice(payload);
    Ok(out)
}

fn vless_udp_frame_length(payload: &[u8]) -> Result<[u8; 2], String> {
    let length = u16::try_from(payload.len())
        .map_err(|_| format!("VLESS UDP payload too large: {} bytes", payload.len()))?;
    Ok(length.to_be_bytes())
}

#[cfg(test)]
mod fixed_target_tests {
    use super::*;

    #[test]
    fn vision_response_parser_keeps_invalid_command_failed_on_executor_retry() {
        let key = [0_u8; 16];
        let mut wire = vec![VLESS_RESPONSE_VERSION, 0];
        wire.extend_from_slice(&key);
        wire.extend_from_slice(&[0xff, 0, 1, 0, 0]);
        let mut session = VlessXudpStreamSession {
            key: Some(key),
            response_plaintext: wire,
            ..Default::default()
        };
        let error = session.try_pop_response_payload().unwrap_err();
        assert_eq!(session.try_pop_response_payload().unwrap_err(), error);
        assert!(session.response_xudp_payload.is_empty());
    }

    fn assert_response_is_bound(mut response: UdpExchangeResult, target: SocketAddr) {
        let expectation = response.fixed_target_expectation(target);
        assert_eq!(
            response.take_fixed_target_payload(expectation).validation(),
            UdpFixedTargetValidation::Validated
        );
    }

    #[test]
    fn xudp_and_xhttp_responses_use_their_bound_targets() {
        let target: SocketAddr = "192.0.2.1:53".parse().unwrap();
        let mut xudp = VlessXudpStreamSession::default();
        xudp.fixed_target
            .bind(target, "VLESS Vision XUDP stream")
            .unwrap();
        assert_response_is_bound(xudp.response_result(b"xudp".to_vec()), target);

        let mut xhttp = VlessXhttpH2UdpSession::default();
        xhttp
            .fixed_target
            .bind(target, "VLESS xHTTP UDP session")
            .unwrap();
        assert_response_is_bound(xhttp.response_result(b"xhttp".to_vec()), target);
    }
}

#[cfg(test)]
#[path = "vless/packet_up_tests.rs"]
mod packet_up_tests;

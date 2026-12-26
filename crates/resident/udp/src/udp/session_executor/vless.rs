use super::*;
use bytes::BytesMut;
use smallvec::SmallVec;
use stream::vless::VlessEncryptedStream;
use tokio::io::AsyncWriteExt;

mod xhttp;

type VlessXudpEncryptedIo = VlessEncryptedStream<Box<dyn VlessCarrierIo>>;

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
    response_plaintext: bytes::BytesMut,
    response_xudp_payload: Vec<u8>,
    response_xudp_pos: usize,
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

    fn request_frame(&self, payload: &[u8], key: [u8; 16]) -> Result<Vec<u8>, String> {
        let mut out = Vec::new();
        append_xudp_frame(&mut out, None, payload, (!self.plain_mux).then_some(key))?;
        Ok(out)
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
        let block = self.request_frame(payload, key)?;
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
        let allow_udp443 = proxy
            .vless_mux
            .is_some_and(|mux| mux.udp443 == Some(dialer::vless::mux::VlessUdp443Policy::Allow));
        if original_dst.port() == 443
            && !allow_udp443
            && (self.plain_mux || proxy.flow == dialer::vless::contract::XTLS_RPRX_VISION)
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
            let mut request =
                packet::request_header(&key, &proxy.flow, "tcp", XUDP_MUX_TARGET, true, &[])
                    .map_err(|err| format!("build VLESS Vision XUDP mux request header: {err}"))?;
            // A failed dial or first write leaves no carrier. Include the UUID
            // again when the next datagram tries to open a fresh carrier.
            append_xudp_frame(
                &mut request,
                Some(original_dst),
                payload,
                (!self.plain_mux).then_some(key),
            )?;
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
            let block = self.request_frame(payload, key)?;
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
            let deadline = runtime_control::AbsoluteDeadline::from_now(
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
            return Ok(super::pop_length_prefixed_packet(
                &mut self.response_plaintext,
            ));
        }
        let key = match self.key {
            Some(key) => key,
            None => return Ok(None),
        };
        loop {
            if let Some((payload, consumed)) =
                parse_xudp_response_frame(&self.response_xudp_payload[self.response_xudp_pos..])?
            {
                self.response_xudp_pos += consumed;
                if self.response_xudp_pos == self.response_xudp_payload.len() {
                    self.response_xudp_pos = 0;
                    self.response_xudp_payload.clear();
                    if self.response_xudp_payload.capacity() > 64 * 1024 {
                        self.response_xudp_payload.shrink_to(4096);
                    }
                }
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
                bytes::Buf::advance(&mut self.response_plaintext, header_len);
                self.response_header_seen = true;
                continue;
            }
            if self.response_plaintext.is_empty() {
                return Ok(None);
            }
            // Compact only when appending. Already buffered responses are
            // consumed by advancing the cursor, even in a long coalesced read.
            let buf = &mut self.response_xudp_payload;
            let pos = self.response_xudp_pos;
            if pos > 0
                && (pos >= buf.len() - pos
                    || buf.capacity() - buf.len() < self.response_plaintext.len())
            {
                buf.copy_within(pos.., 0);
                buf.truncate(buf.len() - pos);
                self.response_xudp_pos = 0;
            }
            if self.plain_mux {
                self.response_xudp_payload
                    .extend_from_slice(&self.response_plaintext);
                self.response_plaintext.clear();
            } else {
                let unpadder = self
                    .response_unpadder
                    .get_or_insert_with(|| VisionUnpadder::new(key));
                unpadder.consume_into(&self.response_plaintext, &mut self.response_xudp_payload)?;
                self.response_plaintext.clear();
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
    response_plaintext: bytes::BytesMut,
    response_read_buffer: Vec<u8>,
    upload_underlay: Option<&'static str>,
    upload_http_version: Option<ResidentXhttpHttpVersion>,
    xhttp_mode: Option<ResidentXhttpMode>,
    fixed_target: UdpSessionFixedTarget,
}

#[derive(Default)]
pub(in crate::udp) struct VlessXhttpH3UdpSession {
    inner: VlessXhttpH2UdpSession,
}

fn check_vless_mux_datagram_len(payload: &[u8]) -> Result<(), String> {
    if payload.len() > stream::mux::MUX_MAX_DATAGRAM_BYTES {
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
    frame_into(payload, Vec::new())
}

// Keep at most one MTU-sized scratch allocation per worker. The Vec is
// owned by the write while it is pending, never borrowed across an await.
const MAX_CACHED_FRAME: usize = 2048;

thread_local! {
    static SEND_FRAME: std::cell::Cell<Vec<u8>> = const { std::cell::Cell::new(Vec::new()) };
}

pub(super) fn take_send_frame(payload: &[u8]) -> Result<Vec<u8>, String> {
    if payload.len() > MAX_CACHED_FRAME - 2 {
        return vless_udp_length_frame(payload);
    }
    frame_into(payload, SEND_FRAME.take())
}

pub(super) fn recycle_send_frame(mut frame: Vec<u8>) {
    if frame.capacity() <= MAX_CACHED_FRAME {
        frame.clear();
        SEND_FRAME.set(frame);
    }
}

fn frame_into(payload: &[u8], mut out: Vec<u8>) -> Result<Vec<u8>, String> {
    let header = vless_udp_frame_length(payload)?;
    out.reserve_exact(2 + payload.len());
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
#[path = "../../../tests/unit/udp/session_executor/vless/fixed_target.rs"]
mod fixed_target_tests;

#[cfg(test)]
#[path = "../../../tests/unit/udp/session_executor/vless/packet_up.rs"]
mod packet_up_tests;

#[cfg(test)]
#[path = "../../../tests/unit/udp/session_executor/vless.rs"]
mod tests;

use std::future::poll_fn;
use std::pin::Pin;
use std::task::Poll;

use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};

use super::*;

mod connect;
use self::connect::open_vmess_underlay;
mod grpc;
use self::grpc::{read_vmess_grpc_payload, start_vmess_grpc_response_reader};
mod framing;
use self::framing::{
    httpupgrade_handshake_async, websocket_handshake_async, write_vmess_stream_bytes,
    write_vmess_websocket_frame, write_vmess_wrapped_bytes,
};

#[derive(Clone, Copy)]
pub(super) enum VmessAeadUdpWrapperKind {
    PlainTcp,
    TlsTcp,
    TcpHttpHeaderPlain,
    TcpHttpHeaderTls,
    WebSocketPlain,
    WebSocketTls,
    HttpUpgradePlain,
    HttpUpgradeTls,
    GrpcTls,
}

pub(super) struct VmessAeadUdpOverTcpSession {
    id: String,
    body_security: vmess::VMessBodySecurity,
    wrapper: VmessAeadUdpWrapperKind,
    underlay: Option<VmessAeadUdpUnderlay>,
    upload: Option<vmess::VMessAeadTcpUploadCodec>,
    upload_buffer: Vec<u8>,
    upload_payload_offset: usize,
    request: Option<vmess::VMessAeadTcpRequest>,
    response: Option<vmess::VMessAeadTcpResponseReader>,
    response_plaintext: Vec<u8>,
    response_plaintext_cursor: usize,
    response_read_buffer: Vec<u8>,
    fixed_target: UdpSessionFixedTarget,
}

impl VmessAeadUdpOverTcpSession {
    pub(super) fn plain(id: String, body_security: vmess::VMessBodySecurity) -> Self {
        Self::new(id, body_security, VmessAeadUdpWrapperKind::PlainTcp)
    }

    pub(super) fn tls(id: String, body_security: vmess::VMessBodySecurity) -> Self {
        Self::new(id, body_security, VmessAeadUdpWrapperKind::TlsTcp)
    }

    pub(super) fn tcp_http_header_plain(
        id: String,
        body_security: vmess::VMessBodySecurity,
    ) -> Self {
        Self::new(
            id,
            body_security,
            VmessAeadUdpWrapperKind::TcpHttpHeaderPlain,
        )
    }

    pub(super) fn tcp_http_header_tls(id: String, body_security: vmess::VMessBodySecurity) -> Self {
        Self::new(id, body_security, VmessAeadUdpWrapperKind::TcpHttpHeaderTls)
    }

    pub(super) fn websocket_plain(id: String, body_security: vmess::VMessBodySecurity) -> Self {
        Self::new(id, body_security, VmessAeadUdpWrapperKind::WebSocketPlain)
    }

    pub(super) fn websocket_tls(id: String, body_security: vmess::VMessBodySecurity) -> Self {
        Self::new(id, body_security, VmessAeadUdpWrapperKind::WebSocketTls)
    }

    pub(super) fn httpupgrade_plain(id: String, body_security: vmess::VMessBodySecurity) -> Self {
        Self::new(id, body_security, VmessAeadUdpWrapperKind::HttpUpgradePlain)
    }

    pub(super) fn httpupgrade_tls(id: String, body_security: vmess::VMessBodySecurity) -> Self {
        Self::new(id, body_security, VmessAeadUdpWrapperKind::HttpUpgradeTls)
    }

    pub(super) fn grpc_tls(id: String, body_security: vmess::VMessBodySecurity) -> Self {
        Self::new(id, body_security, VmessAeadUdpWrapperKind::GrpcTls)
    }

    fn new(
        id: String,
        body_security: vmess::VMessBodySecurity,
        wrapper: VmessAeadUdpWrapperKind,
    ) -> Self {
        Self {
            id,
            body_security,
            wrapper,
            underlay: None,
            upload: None,
            upload_buffer: Vec::new(),
            upload_payload_offset: 0,
            request: None,
            response: None,
            response_plaintext: Vec::new(),
            response_plaintext_cursor: 0,
            response_read_buffer: Vec::new(),
            fixed_target: UdpSessionFixedTarget::default(),
        }
    }

    pub(super) async fn exchange(
        &mut self,
        binding: &ResidentProxyBinding,
        original_dst: SocketAddr,
        payload: &[u8],
    ) -> Result<UdpExchangeResult, String> {
        self.fixed_target
            .bind(original_dst, "VMess AEAD UDP-over-TCP session")?;
        let result = if self.underlay.is_some() {
            self.exchange_next(payload).await
        } else {
            self.exchange_first(binding, original_dst, payload).await
        };
        if result.is_err() {
            self.shutdown().await;
        }
        result
    }

    async fn exchange_first(
        &mut self,
        binding: &ResidentProxyBinding,
        original_dst: SocketAddr,
        payload: &[u8],
    ) -> Result<UdpExchangeResult, String> {
        let start = vmess::aead_udp_over_tcp_client_session_start_with_security(
            &self.id,
            &original_dst.to_string(),
            payload,
            self.body_security,
        )
        .map_err(|err| format!("start VMess AEAD UDP-over-TCP session: {err}"))?;
        let mut underlay = open_vmess_underlay(self.wrapper, binding, &start.first_write).await?;
        if underlay.is_grpc() {
            start_vmess_grpc_response_reader(&mut underlay, start.request.clone())?;
        } else {
            self.response = None;
            self.response_plaintext.clear();
            self.response_plaintext_cursor = 0;
        }
        self.upload_buffer = start.upload.new_owned_chunk_buffer(0);
        self.upload_payload_offset = self.upload_buffer.len();
        self.underlay = Some(underlay);
        self.upload = Some(start.upload);
        self.request = Some(start.request);
        if let Some(response) = self.poll_response().await? {
            return Ok(response);
        }
        Ok(self.pending_response_result())
    }

    pub(super) fn begin_dns_send(
        &mut self,
        payload: &[u8],
    ) -> Result<Option<ProxyDnsUdpSend>, String> {
        let Some(underlay) = self.underlay.as_mut() else {
            return Ok(None);
        };
        // Some carriers consume the owned frame without returning scratch.
        // Recreate its header space before sealing the next packet.
        self.upload_buffer.resize(self.upload_payload_offset, 0);
        self.upload_buffer.extend_from_slice(payload);
        let len = self
            .upload
            .as_mut()
            .ok_or_else(|| "VMess UDP upload codec missing".to_owned())?
            .seal_owned_chunk_in_place(&mut self.upload_buffer, 0, payload.len())
            .map_err(|error| format!("seal VMess UDP packet: {error}"))?;
        self.upload_buffer.truncate(len);
        // Sealing advances the nonce even if the first write would block, so
        // cancellation must invalidate this stream rather than reuse its codec.
        underlay
            .begin_dns_send(std::mem::take(&mut self.upload_buffer))
            .map(Some)
    }

    pub(super) fn restore_dns_send_buffer(&mut self, buffer: Vec<u8>) {
        self.upload_buffer = buffer;
    }

    async fn exchange_next(&mut self, payload: &[u8]) -> Result<UdpExchangeResult, String> {
        self.upload_buffer.truncate(self.upload_payload_offset);
        self.upload_buffer.extend_from_slice(payload);
        let chunk_len = self
            .upload
            .as_mut()
            .ok_or_else(|| "VMess AEAD UDP-over-TCP upload codec is not initialized".to_owned())?
            .seal_owned_chunk_in_place(&mut self.upload_buffer, 0, payload.len())
            .map_err(|err| format!("seal VMess AEAD UDP-over-TCP session packet: {err}"))?;
        {
            let underlay = self
                .underlay
                .as_mut()
                .ok_or_else(|| "VMess AEAD UDP-over-TCP underlay is not initialized".to_owned())?;
            write_vmess_wrapped_bytes(underlay, &self.upload_buffer[..chunk_len]).await?;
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
        if let Some(payload) = self.try_pop_response_payload()? {
            return Ok(Some(self.response_result(payload)));
        }
        if self.underlay.is_none() && mode.waits_for_readiness() {
            return std::future::pending().await;
        }
        let Some(underlay) = self.underlay.as_mut() else {
            return Ok(None);
        };
        if underlay.is_grpc() {
            return read_vmess_grpc_payload(underlay, mode)
                .await
                .map(|payload| payload.map(|payload| self.response_result(payload)));
        }
        self.response_read_buffer.resize(8192, 0);
        let read_buffer = &mut self.response_read_buffer;
        let Some(read) = read_vmess_underlay_plaintext(underlay, read_buffer, mode).await? else {
            return Ok(None);
        };
        compact_vmess_response_buffer(
            &mut self.response_plaintext,
            &mut self.response_plaintext_cursor,
        );
        self.response_plaintext
            .extend_from_slice(&read_buffer[..read]);
        self.try_pop_response_payload()
            .map(|payload| payload.map(|payload| self.response_result(payload)))
    }

    fn try_pop_response_payload(&mut self) -> Result<Option<Vec<u8>>, String> {
        if self.response.is_none() {
            let Some(request) = self.request.as_ref() else {
                return Ok(None);
            };
            match vmess::aead_tcp_response_reader_from_buffer(&mut self.response_plaintext, request)
                .map_err(|err| format!("read VMess wrapped UDP response header: {err}"))?
            {
                Some(response) => self.response = Some(response),
                None => return Ok(None),
            }
        }
        let response = self.response.as_mut().ok_or_else(|| {
            "VMess AEAD UDP-over-TCP response reader is not initialized".to_owned()
        })?;
        let payload = response
            .try_read_chunk_in_place_from_buffer(
                &mut self.response_plaintext,
                &mut self.response_plaintext_cursor,
            )
            .map(|payload| payload.map(<[u8]>::to_vec))
            .map_err(|err| format!("read VMess wrapped UDP session packet: {err}"))?;
        compact_vmess_response_buffer(
            &mut self.response_plaintext,
            &mut self.response_plaintext_cursor,
        );
        Ok(payload)
    }

    fn response_result(&self, payload: Vec<u8>) -> UdpExchangeResult {
        let (session_executor, underlay_reuse, tls_underlay) = self
            .underlay
            .as_ref()
            .map(VmessAeadUdpUnderlay::evidence_fields)
            .unwrap_or(("tokio-stream-session", "stream-reused", None));
        vmess_udp_session_result(
            payload,
            session_executor,
            underlay_reuse,
            tls_underlay,
            self.fixed_target,
        )
    }

    fn pending_response_result(&self) -> UdpExchangeResult {
        let (session_executor, underlay_reuse, tls_underlay) = self
            .underlay
            .as_ref()
            .map(VmessAeadUdpUnderlay::evidence_fields)
            .unwrap_or(("tokio-stream-session", "stream-reused", None));
        vmess_udp_pending_session_result(session_executor, underlay_reuse, tls_underlay)
    }
}

impl VmessAeadUdpOverTcpSession {
    pub(super) async fn shutdown(&mut self) {
        self.upload = None;
        self.upload_buffer.clear();
        self.upload_payload_offset = 0;
        self.request = None;
        self.response = None;
        self.response_plaintext.clear();
        self.response_plaintext_cursor = 0;
        if let Some(mut underlay) = self.underlay.take() {
            underlay.shutdown().await;
        }
        self.fixed_target.clear();
    }
}

async fn read_vmess_underlay_plaintext(
    underlay: &mut VmessAeadUdpUnderlay,
    out: &mut [u8],
    mode: UdpStreamReadMode,
) -> Result<Option<usize>, String> {
    let mut read_buf = ReadBuf::new(out);
    poll_fn(|cx| {
        let poll_result = match underlay {
            VmessAeadUdpUnderlay::PlainTcp { stream } => {
                Pin::new(stream).poll_read(cx, &mut read_buf)
            }
            VmessAeadUdpUnderlay::HttpUpgradePlain { stream } => {
                Pin::new(stream).poll_read(cx, &mut read_buf)
            }
            VmessAeadUdpUnderlay::TlsTcp { client, .. } => {
                Pin::new(client).poll_read(cx, &mut read_buf)
            }
            VmessAeadUdpUnderlay::HttpUpgradeTls { client, .. } => {
                Pin::new(client).poll_read(cx, &mut read_buf)
            }
            VmessAeadUdpUnderlay::TcpHttpHeaderPlain { stream } => {
                Pin::new(stream).poll_read(cx, &mut read_buf)
            }
            VmessAeadUdpUnderlay::TcpHttpHeaderTls { client, .. } => {
                Pin::new(client).poll_read(cx, &mut read_buf)
            }
            VmessAeadUdpUnderlay::WebSocketPlain { stream, state } => {
                let mut reader = AsyncWebSocketPayloadReader::new(stream, state);
                Pin::new(&mut reader).poll_read(cx, &mut read_buf)
            }
            VmessAeadUdpUnderlay::WebSocketTls { client, state, .. } => {
                let mut reader = AsyncWebSocketPayloadReader::new(client, state);
                Pin::new(&mut reader).poll_read(cx, &mut read_buf)
            }
            VmessAeadUdpUnderlay::GrpcTls { .. } => {
                return Poll::Ready(Err(
                    "VMess gRPC UDP responses use the hunk decoder".to_owned()
                ));
            }
        };
        map_udp_stream_read_poll(
            mode,
            poll_result,
            read_buf.filled().len(),
            "read VMess UDP underlay",
        )
    })
    .await
}

enum VmessAeadUdpUnderlay {
    PlainTcp {
        stream: UdpSharedIo<tokio::net::TcpStream>,
    },
    TlsTcp {
        client: UdpSharedIo<AsyncResidentTlsClient>,
        tls_underlay: &'static str,
    },
    TcpHttpHeaderPlain {
        stream: UdpSharedIo<VmessHttpHeaderStream<tokio::net::TcpStream>>,
    },
    TcpHttpHeaderTls {
        client: UdpSharedIo<VmessHttpHeaderStream<AsyncResidentTlsClient>>,
        tls_underlay: &'static str,
    },
    WebSocketPlain {
        stream: UdpSharedIo<tokio::net::TcpStream>,
        state: AsyncWebSocketPayloadState,
    },
    WebSocketTls {
        client: UdpSharedIo<AsyncResidentTlsClient>,
        state: AsyncWebSocketPayloadState,
        tls_underlay: &'static str,
    },
    HttpUpgradePlain {
        stream: UdpSharedIo<AsyncPrefixedStream<tokio::net::TcpStream>>,
    },
    HttpUpgradeTls {
        client: UdpSharedIo<AsyncPrefixedStream<AsyncResidentTlsClient>>,
        tls_underlay: &'static str,
    },
    GrpcTls {
        send_stream: Arc<tokio::sync::Mutex<h2::SendStream<Bytes>>>,
        grpc_mode: GrpcMode,
        response: Option<GrpcH2Response>,
        _carrier_lease: H2CarrierLease,
        response_rx: Option<tokio::sync::mpsc::Receiver<Result<Vec<u8>, String>>>,
        response_reader: Option<tokio::task::JoinHandle<()>>,
        tls_underlay: &'static str,
    },
}

impl VmessAeadUdpUnderlay {
    pub(super) fn begin_dns_send(
        &mut self,
        mut packet: Vec<u8>,
    ) -> Result<ProxyDnsUdpSend, String> {
        Ok(match self {
            Self::PlainTcp { stream, .. } => ProxyDnsUdpSend::stream(stream.share()?, packet, true),
            Self::TlsTcp { client, .. } => ProxyDnsUdpSend::stream(client.share()?, packet, true),
            Self::TcpHttpHeaderPlain { stream, .. } => {
                ProxyDnsUdpSend::stream(stream.share()?, packet, true)
            }
            Self::TcpHttpHeaderTls { client, .. } => {
                ProxyDnsUdpSend::stream(client.share()?, packet, true)
            }
            Self::WebSocketPlain { stream, .. } => {
                packet = websocket_client_binary_frame_with_random_mask(&packet)
                    .map_err(|error| format!("frame DNS UDP WebSocket packet: {error}"))?;
                ProxyDnsUdpSend::stream(stream.share()?, packet, true)
            }
            Self::WebSocketTls { client, .. } => {
                packet = websocket_client_binary_frame_with_random_mask(&packet)
                    .map_err(|error| format!("frame DNS UDP WebSocket packet: {error}"))?;
                ProxyDnsUdpSend::stream(client.share()?, packet, true)
            }
            Self::HttpUpgradePlain { stream, .. } => {
                ProxyDnsUdpSend::stream(stream.share()?, packet, true)
            }
            Self::HttpUpgradeTls { client, .. } => {
                ProxyDnsUdpSend::stream(client.share()?, packet, true)
            }
            Self::GrpcTls {
                send_stream,
                grpc_mode,
                ..
            } => {
                let send_stream = Arc::clone(send_stream);
                let mode = *grpc_mode;
                ProxyDnsUdpSend::new(true, async move {
                    send_grpc_data(&mut *send_stream.lock().await, &packet, false, mode).await
                })
            }
        })
    }

    fn is_grpc(&self) -> bool {
        matches!(self, Self::GrpcTls { .. })
    }

    fn evidence_fields(&self) -> (&'static str, &'static str, Option<&'static str>) {
        match self {
            Self::PlainTcp { .. } => ("tokio-stream-session", "tcp-stream-reused", None),
            Self::TlsTcp { tls_underlay, .. } => (
                "tokio-stream-session",
                "tls-tcp-stream-reused",
                Some(*tls_underlay),
            ),
            Self::TcpHttpHeaderPlain { .. } => (
                "tokio-wrapper-stream-session",
                "tcp-http-header-tunnel-reused",
                None,
            ),
            Self::TcpHttpHeaderTls { tls_underlay, .. } => (
                "tokio-wrapper-stream-session",
                "tls-tcp-http-header-tunnel-reused",
                Some(*tls_underlay),
            ),
            Self::WebSocketPlain { .. } => (
                "tokio-wrapper-stream-session",
                "websocket-tunnel-reused",
                None,
            ),
            Self::WebSocketTls { tls_underlay, .. } => (
                "tokio-wrapper-stream-session",
                "tls-websocket-tunnel-reused",
                Some(*tls_underlay),
            ),
            Self::HttpUpgradePlain { .. } => (
                "tokio-wrapper-stream-session",
                "httpupgrade-tunnel-reused",
                None,
            ),
            Self::HttpUpgradeTls { tls_underlay, .. } => (
                "tokio-wrapper-stream-session",
                "tls-httpupgrade-tunnel-reused",
                Some(*tls_underlay),
            ),
            Self::GrpcTls { tls_underlay, .. } => (
                "tokio-h2-wrapper-stream-session",
                "tls-grpc-h2-stream-reused",
                Some(*tls_underlay),
            ),
        }
    }

    async fn shutdown(&mut self) {
        match self {
            Self::PlainTcp { stream } | Self::WebSocketPlain { stream, .. } => {
                let _ = stream.shutdown().await;
            }
            Self::HttpUpgradePlain { stream } => {
                let _ = stream.shutdown().await;
            }
            Self::TcpHttpHeaderPlain { stream } => {
                let _ = stream.shutdown().await;
            }
            Self::TlsTcp { client, .. } | Self::WebSocketTls { client, .. } => {
                let _ = client.shutdown().await;
            }
            Self::HttpUpgradeTls { client, .. } => {
                let _ = client.shutdown().await;
            }
            Self::TcpHttpHeaderTls { client, .. } => {
                let _ = client.shutdown().await;
            }
            Self::GrpcTls {
                send_stream,
                grpc_mode,
                response_rx,
                response_reader,
                ..
            } => {
                let _ = send_grpc_data(&mut *send_stream.lock().await, &[], true, *grpc_mode).await;
                response_rx.take();
                if let Some(reader) = response_reader.take() {
                    reader.abort();
                    let _ = reader.await;
                }
            }
        }
    }
}

fn compact_vmess_response_buffer(buffer: &mut Vec<u8>, cursor: &mut usize) {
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

fn vmess_udp_session_result(
    payload: Vec<u8>,
    session_executor: &'static str,
    underlay_reuse: &'static str,
    tls_underlay: Option<&'static str>,
    fixed_target: UdpSessionFixedTarget,
) -> UdpExchangeResult {
    let mut result = UdpExchangeResult::new(payload, "aead-udp-over-tcp")
        .with_session_executor(session_executor)
        .with_underlay_reuse(underlay_reuse);
    if let Some(tls_underlay) = tls_underlay {
        result = result.with_tls_underlay(tls_underlay);
    }
    result.with_session_fixed_target(fixed_target)
}

fn vmess_udp_pending_session_result(
    session_executor: &'static str,
    underlay_reuse: &'static str,
    tls_underlay: Option<&'static str>,
) -> UdpExchangeResult {
    let mut result = UdpExchangeResult::pending_response("aead-udp-over-tcp")
        .with_session_executor(session_executor)
        .with_underlay_reuse(underlay_reuse);
    if let Some(tls_underlay) = tls_underlay {
        result = result.with_tls_underlay(tls_underlay);
    }
    result
}

#[cfg(test)]
#[path = "../../tests/unit/udp/vmess_session/fixed_target_tests.rs"]
mod fixed_target_tests;

use super::*;

pub(super) async fn read_vless_standard_stream_underlay<T>(
    underlay: &mut VlessStandardUdpUnderlay,
    mode: UdpStreamReadMode,
    mut consume: impl FnMut(&[u8]) -> T,
) -> Result<Option<T>, String> {
    poll_fn(|cx| {
        // A pending read keeps the waker, not the caller's buffer. Keep the
        // scratch space off the suspended per-session future.
        let mut out = [std::mem::MaybeUninit::uninit(); 8192];
        let mut read_buf = ReadBuf::uninit(&mut out);
        let poll_result = match underlay {
            VlessStandardUdpUnderlay::PlainTcp { stream } => {
                Pin::new(stream).poll_read(cx, &mut read_buf)
            }
            VlessStandardUdpUnderlay::HttpUpgradePlain { stream } => {
                Pin::new(stream).poll_read(cx, &mut read_buf)
            }
            VlessStandardUdpUnderlay::TlsTcp { client, .. } => {
                Pin::new(client).poll_read(cx, &mut read_buf)
            }
            VlessStandardUdpUnderlay::HttpUpgradeTls { client, .. } => {
                Pin::new(client).poll_read(cx, &mut read_buf)
            }
            VlessStandardUdpUnderlay::EncryptedPlainTcp { stream } => {
                Pin::new(stream).poll_read(cx, &mut read_buf)
            }
            VlessStandardUdpUnderlay::EncryptedTlsTcp { client, .. } => {
                Pin::new(client).poll_read(cx, &mut read_buf)
            }
            VlessStandardUdpUnderlay::EncryptedWebSocketPlain { stream } => {
                Pin::new(stream).poll_read(cx, &mut read_buf)
            }
            VlessStandardUdpUnderlay::EncryptedHttpUpgradePlain { stream } => {
                Pin::new(stream).poll_read(cx, &mut read_buf)
            }
            VlessStandardUdpUnderlay::EncryptedWebSocketTls { stream, .. } => {
                Pin::new(stream).poll_read(cx, &mut read_buf)
            }
            VlessStandardUdpUnderlay::EncryptedHttpUpgradeTls { client, .. } => {
                Pin::new(client).poll_read(cx, &mut read_buf)
            }
            VlessStandardUdpUnderlay::EncryptedGrpcTls { stream, .. } => {
                Pin::new(stream).poll_read(cx, &mut read_buf)
            }
            VlessStandardUdpUnderlay::WebSocketPlain { stream, state } => {
                let mut reader = AsyncWebSocketPayloadReader::new(stream, state);
                Pin::new(&mut reader).poll_read(cx, &mut read_buf)
            }
            VlessStandardUdpUnderlay::WebSocketTls { client, state, .. } => {
                let mut reader = AsyncWebSocketPayloadReader::new(client, state);
                Pin::new(&mut reader).poll_read(cx, &mut read_buf)
            }
            VlessStandardUdpUnderlay::GrpcTls { .. } | VlessStandardUdpUnderlay::H2Tls { .. } => {
                return Poll::Ready(Err(
                    "VLESS HTTP/2 UDP responses use HTTP/2 data polling".to_owned()
                ));
            }
        };
        map_udp_stream_read_poll(
            mode,
            poll_result,
            read_buf.filled().len(),
            "read VLESS standard UDP underlay",
        )
        .map_ok(|read| read.map(|_| consume(read_buf.filled())))
    })
    .await
}

pub(super) async fn read_vless_grpc_payload(
    underlay: &mut VlessStandardUdpUnderlay,
    mode: UdpStreamReadMode,
) -> Result<Option<Vec<u8>>, String> {
    let VlessStandardUdpUnderlay::GrpcTls {
        response,
        response_buf,
        ..
    } = underlay
    else {
        return Err("VLESS gRPC payload reader received non-gRPC underlay".to_owned());
    };
    loop {
        if let Some(payload) = response_buf.pop_payload()? {
            if payload.is_empty() {
                continue;
            }
            return Ok(Some(payload));
        }
        let data = if mode.waits_for_readiness() {
            Some(response.next_data().await)
        } else {
            poll_future_once(response.next_data()).await
        };
        match data {
            Some(Ok(Some(bytes))) => {
                response_buf.extend_from_slice(&bytes);
            }
            Some(Err(err)) => return Err(err),
            Some(Ok(None)) => return Err("VLESS gRPC response stream closed".to_owned()),
            None => return Ok(None),
        }
    }
}

pub(super) async fn read_vless_h2_payload(
    recv_stream: &mut h2::RecvStream,
    mode: UdpStreamReadMode,
) -> Result<Option<Bytes>, String> {
    let data = if mode.waits_for_readiness() {
        Some(recv_stream.data().await)
    } else {
        poll_future_once(recv_stream.data()).await
    };
    match data {
        Some(Some(Ok(bytes))) => {
            recv_stream
                .flow_control()
                .release_capacity(bytes.len())
                .map_err(|err| format!("release VLESS H2 UDP response capacity: {err}"))?;
            Ok((!bytes.is_empty()).then_some(bytes))
        }
        Some(Some(Err(err))) => Err(format!("read VLESS H2 UDP response data: {err}")),
        Some(None) => Err("VLESS H2 UDP response stream closed".to_owned()),
        None => Ok(None),
    }
}

pub(super) async fn websocket_handshake_async<S>(
    stream: &mut S,
    host: &str,
    path: &str,
    label: &str,
) -> Result<Vec<u8>, String>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let options = HttpUpgradeOptions::new(host, path);
    let handshake = websocket_client_handshake(&options)
        .map_err(|err| format!("build {label} handshake: {err}"))?;
    write_vless_stream_bytes(
        stream,
        &handshake.request,
        &format!("write {label} handshake"),
    )
    .await?;
    let (response, leftover) =
        read_http_head_from_async(stream, &format!("read {label} handshake")).await?;
    validate_websocket_handshake_response(&response, &handshake.expected_accept)
        .map_err(|err| format!("validate {label} upgrade: {err}"))?;
    Ok(leftover)
}

pub(super) async fn httpupgrade_handshake_async<S>(
    stream: &mut S,
    host: &str,
    path: &str,
    label: &str,
) -> Result<Vec<u8>, String>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let options = HttpUpgradeOptions::new(host, path);
    let request =
        http_upgrade_request(&options).map_err(|err| format!("build {label} handshake: {err}"))?;
    write_vless_stream_bytes(stream, &request, &format!("write {label} handshake")).await?;
    let (response, leftover) =
        read_http_head_from_async(stream, &format!("read {label} handshake")).await?;
    validate_http_status(&response, 101)
        .map_err(|err| format!("validate {label} upgrade: {err}"))?;
    Ok(leftover)
}

impl<T: AsyncRead + AsyncWrite> AsyncReadWrite for T {}

async fn read_http_head_from_async<S>(
    stream: &mut S,
    label: &str,
) -> Result<(Vec<u8>, Vec<u8>), String>
where
    S: AsyncRead + Unpin,
{
    let response = read_http_head(
        stream,
        HttpHeadReadOptions {
            max_bytes: 16 * 1024,
            read_timeout: Some(RESIDENT_UDP_RESPONSE_TIMEOUT),
        },
    )
    .await
    .map_err(|error| format!("{label}: {error}"))?;
    Ok((response.head, response.leftover))
}

pub(super) async fn write_vless_websocket_frame<S>(
    stream: &mut S,
    payload: &[u8],
    label: &str,
) -> Result<(), String>
where
    S: AsyncWrite + Unpin,
{
    let frame = websocket_client_binary_frame_with_random_mask(payload)
        .map_err(|err| format!("{label}: {err}"))?;
    write_vless_stream_bytes(stream, &frame, label).await
}

pub(super) async fn write_vless_stream_bytes<S>(
    stream: &mut S,
    payload: &[u8],
    label: &str,
) -> Result<(), String>
where
    S: AsyncWrite + Unpin,
{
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

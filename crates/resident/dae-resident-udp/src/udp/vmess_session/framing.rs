use super::*;

pub(super) async fn write_vmess_wrapped_bytes(
    underlay: &mut VmessAeadUdpUnderlay,
    payload: &[u8],
) -> Result<(), String> {
    match underlay {
        VmessAeadUdpUnderlay::PlainTcp { stream } => {
            write_vmess_stream_bytes(stream, payload, "write VMess wrapped UDP session packet")
                .await
        }
        VmessAeadUdpUnderlay::HttpUpgradePlain { stream } => {
            write_vmess_stream_bytes(stream, payload, "write VMess wrapped UDP session packet")
                .await
        }
        VmessAeadUdpUnderlay::TlsTcp { client, .. } => {
            write_vmess_stream_bytes(
                client,
                payload,
                "write VMess TLS wrapped UDP session packet",
            )
            .await
        }
        VmessAeadUdpUnderlay::HttpUpgradeTls { client, .. } => {
            write_vmess_stream_bytes(
                client,
                payload,
                "write VMess TLS wrapped UDP session packet",
            )
            .await
        }
        VmessAeadUdpUnderlay::TcpHttpHeaderPlain { stream } => {
            write_vmess_stream_bytes(
                stream,
                payload,
                "write VMess TCP HTTP header UDP session packet",
            )
            .await
        }
        VmessAeadUdpUnderlay::TcpHttpHeaderTls { client, .. } => {
            write_vmess_stream_bytes(
                client,
                payload,
                "write VMess TLS TCP HTTP header UDP session packet",
            )
            .await
        }
        VmessAeadUdpUnderlay::WebSocketPlain { stream, .. } => {
            write_vmess_websocket_frame(stream, payload, "write VMess WebSocket UDP session packet")
                .await
        }
        VmessAeadUdpUnderlay::WebSocketTls { client, .. } => {
            write_vmess_websocket_frame(
                client,
                payload,
                "write VMess TLS WebSocket UDP session packet",
            )
            .await
        }
        VmessAeadUdpUnderlay::GrpcTls {
            send_stream,
            grpc_mode,
            ..
        } => send_grpc_data(&mut *send_stream.lock().await, payload, false, *grpc_mode).await,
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
    write_vmess_stream_bytes(
        stream,
        &handshake.request,
        &format!("write {label} handshake"),
    )
    .await?;
    let response = read_http_head(
        stream,
        HttpHeadReadOptions {
            max_bytes: 16 * 1024,
            read_timeout: Some(RESIDENT_UDP_RESPONSE_TIMEOUT),
        },
    )
    .await
    .map_err(|error| format!("read {label} handshake: {error}"))?;
    validate_websocket_handshake_response(&response.head, &handshake.expected_accept)
        .map_err(|err| format!("validate {label} upgrade: {err}"))?;
    Ok(response.leftover)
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
    write_vmess_stream_bytes(stream, &request, &format!("write {label} handshake")).await?;
    let response = read_http_head(
        stream,
        HttpHeadReadOptions {
            max_bytes: 16 * 1024,
            read_timeout: Some(RESIDENT_UDP_RESPONSE_TIMEOUT),
        },
    )
    .await
    .map_err(|error| format!("read {label} handshake: {error}"))?;
    validate_http_status(&response.head, 101)
        .map_err(|err| format!("validate {label} upgrade: {err}"))?;
    Ok(response.leftover)
}

pub(super) async fn write_vmess_websocket_frame<S>(
    stream: &mut S,
    payload: &[u8],
    label: &str,
) -> Result<(), String>
where
    S: AsyncWrite + Unpin,
{
    let frame = websocket_client_binary_frame_with_random_mask(payload)
        .map_err(|err| format!("{label}: {err}"))?;
    write_vmess_stream_bytes(stream, &frame, label).await
}

pub(super) async fn write_vmess_stream_bytes<S>(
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

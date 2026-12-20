use super::*;

#[derive(Clone, Copy)]
pub struct VmessTransportRelayPolicy {
    pub label: &'static str,
    pub idle_error: &'static str,
    pub flush_upload: bool,
}

#[allow(clippy::too_many_arguments)]
pub async fn relay_tcp_over_vmess_stream_async(
    inbound: &mut (impl AsyncRead + AsyncWrite + Unpin + Send),
    proxy: &mut (impl AsyncRead + AsyncWrite + Unpin + Send),
    stop: SharedResidentStopSignal,
    session: VMessAeadTcpClientSessionStart,
    stats: DirectTcpRelayStats,
    metrics: &ResidentDataplaneMetrics,
    policy: VmessTransportRelayPolicy,
    leftover: Vec<u8>,
) -> Result<DirectTcpRelayStats, String> {
    let VmessTransportRelayPolicy {
        label,
        idle_error,
        flush_upload,
    } = policy;
    let (progress, activity) = resident_duplex_progress();
    if stats.client_to_direct != 0 {
        progress.record_upload(stats.client_to_direct);
    }
    if stats.direct_to_client != 0 {
        progress.record_download(stats.direct_to_client);
    }
    let mut upload_codec = session.upload;
    let mut response = VmessAeadResponseBuffer::new(session.request);
    let (inbound_read, inbound_write) = tokio::io::split(&mut *inbound);
    let (proxy_read, proxy_write) = tokio::io::split(&mut *proxy);
    let upload_progress = progress.clone();
    let upload = async move {
        let mut inbound_read = inbound_read;
        let mut proxy_write = proxy_write;
        let mut buffer = RelayReadBuffer::new(VMESS_AEAD_TCP_UPLOAD_BUFFER_SIZE);
        let payload_range = upload_codec.chunk_payload_range();
        loop {
            let read = match buffer
                .read_with(&mut inbound_read, |bytes| &mut bytes[payload_range.clone()])
                .await
            {
                Ok(0) => {
                    let _ = proxy_write.shutdown().await;
                    return Ok(());
                }
                Ok(read) => read,
                Err(err) if is_graceful_stream_close_error(&err) => {
                    let _ = proxy_write.shutdown().await;
                    return Ok(());
                }
                Err(err) => return Err(format!("read inbound TCP for {label} upload: {err}")),
            };
            let wire_len = upload_codec
                .seal_chunk_in_place(
                    buffer
                        .storage_mut()
                        .try_into()
                        .map_err(|_| "invalid VMess relay buffer size")?,
                    read,
                )
                .map_err(|err| format!("encode {label} upload chunk: {err}"))?;
            proxy_write
                .write_all(buffer.bytes(wire_len))
                .await
                .map_err(|err| format!("write {label} upload chunk: {err}"))?;
            if flush_upload {
                proxy_write
                    .flush()
                    .await
                    .map_err(|err| format!("flush {label} upload chunk: {err}"))?;
            }
            upload_progress.record_upload(read);
            metrics.add_upload(read);
        }
    };
    let download_progress = progress.clone();
    let download = async move {
        let mut inbound_write = inbound_write;
        let mut proxy_read = proxy_read;
        let mut buffer = RelayReadBuffer::new(16 * 1024);
        if !leftover.is_empty() {
            inbound_write
                .write_all(&leftover)
                .await
                .map_err(|err| format!("write {label} leftover to client: {err}"))?;
        }
        loop {
            let read = match buffer.read(&mut proxy_read).await {
                Ok(0) => {
                    response.finish(label)?;
                    let _ = inbound_write.shutdown().await;
                    return Ok(());
                }
                Ok(read) => read,
                Err(err) if is_graceful_tls_plain_close_error(&err) => {
                    response.finish(label)?;
                    let _ = inbound_write.shutdown().await;
                    return Ok(());
                }
                Err(err) => return Err(format!("read {label} response: {err}")),
            };
            response.extend_from_slice(buffer.bytes(read))?;
            while let Some(plain) = response.next_chunk()? {
                if plain.is_empty() {
                    continue;
                }
                inbound_write
                    .write_all(plain)
                    .await
                    .map_err(|err| format!("write {label} response to inbound: {err}"))?;
                download_progress.record_download(plain.len());
                metrics.add_download(plain.len());
            }
        }
    };
    run_resident_duplex_relay(
        Box::pin(upload),
        Box::pin(download),
        stop,
        &progress,
        activity,
        idle_error,
        Some(RESIDENT_TCP_HALF_CLOSE_DRAIN_IDLE_TIMEOUT),
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn relay_tcp_over_vmess_websocket_stream_async(
    inbound: &mut (impl AsyncRead + AsyncWrite + Unpin + Send),
    proxy: &mut (impl AsyncRead + AsyncWrite + Unpin + Send),
    stop: SharedResidentStopSignal,
    session: VMessAeadTcpClientSessionStart,
    stats: DirectTcpRelayStats,
    metrics: &ResidentDataplaneMetrics,
    policy: VmessTransportRelayPolicy,
    leftover: Vec<u8>,
) -> Result<DirectTcpRelayStats, String> {
    let VmessTransportRelayPolicy {
        label, idle_error, ..
    } = policy;
    let (progress, activity) = resident_duplex_progress();
    if stats.client_to_direct != 0 {
        progress.record_upload(stats.client_to_direct);
    }
    if stats.direct_to_client != 0 {
        progress.record_download(stats.direct_to_client);
    }
    let mut upload_codec = session.upload;
    let mut response = VmessAeadResponseBuffer::new(session.request);
    let (control_tx, mut control_rx) = websocket_control_channel();
    let (inbound_read, inbound_write) = tokio::io::split(&mut *inbound);
    let (proxy_read, proxy_write) = tokio::io::split(&mut *proxy);
    let upload_progress = progress.clone();
    let upload = async move {
        let mut inbound_read = inbound_read;
        let mut proxy_write = proxy_write;
        let mut buffer = RelayReadBuffer::new(VMESS_AEAD_TCP_UPLOAD_BUFFER_SIZE);
        let payload_range = upload_codec.chunk_payload_range();
        loop {
            tokio::select! {
                biased;
                control = control_rx.recv() => {
                    let Some(control) = control else {
                        return Ok(());
                    };
                    write_websocket_control_response(&mut proxy_write, control, label).await?;
                }
                read = buffer.read_with(&mut inbound_read, |bytes| {
                    &mut bytes[payload_range.clone()]
                }) => {
                    let read = match read {
                        Ok(0) => {
                            return Ok(());
                        }
                        Ok(read) => read,
                        Err(err) if is_graceful_stream_close_error(&err) => {
                            return Ok(());
                        }
                        Err(err) => return Err(format!("read inbound TCP for {label} upload: {err}")),
                    };
                    let wire_len = upload_codec
                        .seal_chunk_in_place(buffer.storage_mut().try_into().map_err(|_| "invalid VMess relay buffer size")?, read)
                        .map_err(|err| format!("encode {label} upload chunk: {err}"))?;
                    write_websocket_binary_frame_in_place_to_async_stream(
                        &mut proxy_write,
                        &mut buffer.storage_mut()[..wire_len],
                        "write VMess WebSocket upload frame",
                    )
                    .await?;
                    upload_progress.record_upload(read);
                    metrics.add_upload(read);
                }
            }
        }
    };
    let download_progress = progress.clone();
    let download = async move {
        let mut inbound_write = inbound_write;
        let mut proxy_read = proxy_read;
        let mut decoder = WebSocketBinaryFrameDecoder::default();
        if !leftover.is_empty() {
            decoder
                .extend(&leftover)
                .map_err(|err| format!("decode {label} leftover frame: {err}"))?;
        }
        let mut buffer = RelayReadBuffer::new(RESIDENT_WEBSOCKET_RELAY_BUFFER_SIZE);
        loop {
            while let Some(frame) = decoder
                .next_message()
                .map_err(|err| format!("decode {label} response frame: {err}"))?
            {
                response.extend_from_slice(frame)?;
                while let Some(plain) = response.next_chunk()? {
                    if plain.is_empty() {
                        continue;
                    }
                    inbound_write
                        .write_all(plain)
                        .await
                        .map_err(|err| format!("write {label} response to inbound: {err}"))?;
                    download_progress.record_download(plain.len());
                    metrics.add_download(plain.len());
                }
            }
            queue_websocket_control_responses(&mut decoder, &control_tx, label).await?;
            if !decoder.is_closed() {
                let read = match buffer.read(&mut proxy_read).await {
                    Ok(read) => read,
                    Err(err) if is_graceful_tls_plain_close_error(&err) => 0,
                    Err(err) => return Err(format!("read {label} response: {err}")),
                };
                if read != 0 {
                    decoder
                        .extend(buffer.bytes(read))
                        .map_err(|err| format!("decode {label} response frame: {err}"))?;
                    continue;
                }
                if decoder.has_pending_message() {
                    return Err(format!(
                        "{label} closed with an incomplete WebSocket message"
                    ));
                }
            }
            response.finish(label)?;
            let _ = inbound_write.shutdown().await;
            return Ok(());
        }
    };
    run_resident_duplex_relay(
        Box::pin(upload),
        Box::pin(download),
        stop,
        &progress,
        activity,
        idle_error,
        Some(RESIDENT_TCP_HALF_CLOSE_DRAIN_IDLE_TIMEOUT),
    )
    .await
}

#[cfg(test)]
#[path = "../../tests/unit/vmess_relay/transport/tests.rs"]
mod tests;

use super::*;
pub async fn relay_tcp_over_vmess_grpc_h2(
    inbound: &mut (impl AsyncRead + AsyncWrite + Unpin + Send),
    send_stream: &mut h2::SendStream<Bytes>,
    response: &mut GrpcH2Response,
    stop: SharedResidentStopSignal,
    session: VMessAeadTcpClientSessionStart,
    stats: DirectTcpRelayStats,
    metrics: &ResidentDataplaneMetrics,
) -> Result<DirectTcpRelayStats, String> {
    let grpc_mode = response.grpc_mode();
    let mut upload_codec = session.upload;
    let mut vmess_response = VmessAeadResponseBuffer::new(session.request);
    let (progress, activity) = resident_duplex_progress();
    if stats.client_to_direct != 0 {
        progress.record_upload(stats.client_to_direct);
    }
    if stats.direct_to_client != 0 {
        progress.record_download(stats.direct_to_client);
    }
    let (inbound_read, inbound_write) = tokio::io::split(&mut *inbound);
    let upload_progress = progress.clone();
    let upload = async move {
        let mut inbound_read = inbound_read;
        let prefix = dae_resident_transport::GRPC_HUNK_IN_PLACE_PREFIX_BYTES;
        let mut input = RelayReadBuffer::new(prefix + VMESS_AEAD_TCP_UPLOAD_BUFFER_SIZE);
        loop {
            let payload = upload_codec.chunk_payload_range();
            let read = match input
                .read_with(&mut inbound_read, |data| {
                    &mut data[prefix..][payload.clone()]
                })
                .await
            {
                Ok(0) => {
                    send_h2_data(send_stream, Bytes::new(), true).await?;
                    return Ok(());
                }
                Ok(read) => read,
                Err(err) if is_graceful_stream_close_error(&err) => {
                    send_h2_data(send_stream, Bytes::new(), true).await?;
                    return Ok(());
                }
                Err(err) => {
                    return Err(format!("read inbound TCP for VMess gRPC relay: {err}"));
                }
            };
            let mut inbound_buf = input.take_storage();
            let wire_buffer: &mut [u8; VMESS_AEAD_TCP_UPLOAD_BUFFER_SIZE] = (&mut inbound_buf
                [prefix..])
                .try_into()
                .map_err(|_| "VMess upload buffer size mismatch".to_owned())?;
            let wire_len = upload_codec
                .seal_chunk_in_place(wire_buffer, read)
                .map_err(|err| format!("encode VMess gRPC upload chunk: {err}"))?;
            inbound_buf.truncate(prefix + wire_len);
            let frame =
                dae_resident_transport::grpc_hunk_from_prefixed_payload(inbound_buf, prefix)?;
            send_h2_data(send_stream, frame, false).await?;
            upload_progress.record_upload(read);
            metrics.add_upload(read);
        }
    };
    let download_progress = progress.clone();
    let download = async move {
        let mut inbound_write = inbound_write;
        let mut response_buf = GrpcHunkReadBuffer::with_mode(grpc_mode);
        loop {
            let Some(bytes) = response_buf.read_data(response).await? else {
                if !response_buf.is_empty() {
                    return Err("VMess gRPC response stream ended with partial hunk".to_owned());
                }
                if !vmess_response.response_header_received() {
                    return Err("VMess gRPC closed before the response header".to_owned());
                }
                let _ = inbound_write.shutdown().await;
                return Ok(());
            };
            response_buf.extend_from_slice(&bytes);
            while let Some(payload) = response_buf.next_payload()? {
                vmess_response.extend_from_slice(payload)?;
                while let Some(plain) = vmess_response.next_chunk()? {
                    if plain.is_empty() {
                        continue;
                    }
                    inbound_write
                        .write_all(plain)
                        .await
                        .map_err(|err| format!("write VMess gRPC response to inbound: {err}"))?;
                    download_progress.record_download(plain.len());
                    metrics.add_download(plain.len());
                }
            }
        }
    };
    run_resident_duplex_relay(
        Box::pin(upload),
        Box::pin(download),
        stop,
        &progress,
        activity,
        "resident VMess gRPC relay idle timeout",
        None,
    )
    .await
}

#[cfg(test)]
#[path = "../../tests/unit/transport_helpers/vmess_grpc/tests.rs"]
mod tests;

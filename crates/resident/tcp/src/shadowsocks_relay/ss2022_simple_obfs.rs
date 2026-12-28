use super::*;
#[allow(clippy::too_many_arguments)]
pub async fn relay_tcp_over_shadowsocks_2022_simple_obfs_http_async(
    inbound: &mut (impl AsyncRead + AsyncWrite + Unpin),
    proxy: &mut TokioTcpStream,
    stop: SharedResidentStopSignal,
    target: &str,
    cipher: &str,
    password: &str,
    salt_len: usize,
    initial_payload: Vec<u8>,
    metrics: &ResidentDataplaneMetrics,
    host: &str,
    path: &str,
) -> Result<DirectTcpRelayStats, String> {
    let mut client_salt = vec![0_u8; salt_len];
    lifecycle::fill_wire_random(&mut client_salt)
        .map_err(|error| format!("generate Shadowsocks wire randomness: {error}"))?;
    let (mut encoder, initial) = ss2022_tcp_client_stream_encoder(
        cipher,
        password,
        &client_salt,
        target,
        &initial_payload,
        ss2022_tcp_unix_timestamp_now(),
    )
    .map_err(|err| format!("encode Shadowsocks 2022 simple-obfs initial TCP frame: {err}"))?;
    let options = Sip003SimpleObfsHttpOptions::new(host, path);
    let obfs_request = simple_obfs_http_request_with_body(&options, &initial);
    proxy
        .write_all(&obfs_request)
        .await
        .map_err(|err| format!("write Shadowsocks 2022 simple-obfs request: {err}"))?;
    let (progress, activity) = resident_duplex_progress();
    if !initial_payload.is_empty() {
        progress.record_upload(initial_payload.len());
        metrics.add_upload(initial_payload.len());
    }
    drop((initial, obfs_request, initial_payload));
    let (mut inbound_read, mut inbound_write) = tokio::io::split(inbound);
    let (mut proxy_read, mut proxy_write) = proxy.split();
    let up = progress.clone();
    let upload = async move {
        let mut buf = RelayReadBuffer::new(SS2022_TCP_RELAY_UPLOAD_BUFFER_SIZE);
        loop {
            let n = match buf
                .read_with(&mut inbound_read, |bytes| {
                    encoder.chunk_payload_buffer(bytes)
                })
                .await
            {
                Ok(n) => n,
                Err(err) if is_graceful_stream_close_error(&err) => 0,
                Err(err) => {
                    return Err(format!(
                        "read inbound TCP for Shadowsocks 2022 simple-obfs upload: {err}"
                    ));
                }
            };
            if n == 0 {
                let _ = proxy_write.shutdown().await;
                return Ok(());
            }
            let len = encoder
                .encode_chunk_in_place(buf.storage_mut(), n)
                .map_err(|err| {
                    format!("encrypt Shadowsocks 2022 simple-obfs upload chunk: {err}")
                })?;
            proxy_write
                .write_all(buf.bytes(len))
                .await
                .map_err(|err| format!("write Shadowsocks 2022 simple-obfs upload chunk: {err}"))?;
            up.record_upload(n);
            metrics.add_upload(n);
        }
    };
    let down = progress.clone();
    // Keep a single download future alive while uploads make progress. Restarting
    // a partially read header or encrypted record would lose framing.
    let download = async move {
        let prefix = super::simple_obfs_http::response_prefix(&mut proxy_read).await?;
        let mut proxy_reader = AsyncPrefixedStream::new(prefix, &mut proxy_read);
        let mut proxy_reader = ::transport::PooledReader::new(&mut proxy_reader);
        let (mut decoder, start) = ss2022_tcp_server_stream_decoder_async(
            &mut proxy_reader,
            cipher,
            password,
            &client_salt,
        )
        .await
        .map_err(|err| format!("read Shadowsocks 2022 simple-obfs server stream header: {err}"))?;
        if !start.request_salt_echo_validated {
            return Err(
                "Shadowsocks 2022 simple-obfs server response did not echo request salt".to_owned(),
            );
        }
        if !start.payload.is_empty() {
            inbound_write
                .write_all(&start.payload)
                .await
                .map_err(|err| {
                    format!("write Shadowsocks 2022 simple-obfs initial response to inbound: {err}")
                })?;
            down.record_download(start.payload.len());
            metrics.add_download(start.payload.len());
        }

        let mut response_buffer = Vec::with_capacity(SS2022_TCP_RELAY_PAYLOAD_SIZE + 16);
        loop {
            match decoder
                .read_next_chunk_in_place_async(&mut proxy_reader, &mut response_buffer)
                .await
            {
                Ok(n) => {
                    if n != 0 {
                        inbound_write
                            .write_all(&response_buffer[..n])
                            .await
                            .map_err(|err| {
                                format!(
                                    "write Shadowsocks 2022 simple-obfs response to inbound: {err}"
                                )
                            })?;
                        metrics.add_download(n);
                    }
                    down.record_download(n);
                }
                Err(err) => {
                    let message = err.to_string();
                    if is_graceful_shadowsocks_response_message(&message) {
                        let _ = inbound_write.shutdown().await;
                        return Ok(());
                    }
                    return Err(format!(
                        "read Shadowsocks 2022 simple-obfs response chunk: {message}"
                    ));
                }
            }
        }
    };
    tokio::pin!(upload, download);
    crate::duplex_relay::drive_duplex(
        upload,
        download,
        stop,
        &progress,
        activity,
        "resident Shadowsocks 2022 simple-obfs relay idle timeout",
        Some(RESIDENT_TCP_HALF_CLOSE_DRAIN_IDLE_TIMEOUT),
    )
    .await
}

use super::*;
#[allow(clippy::too_many_arguments)]
pub async fn relay_tcp_over_shadowsocks_2022_async(
    inbound: &mut (impl AsyncRead + AsyncWrite + Unpin),
    proxy: &mut TokioTcpStream,
    stop: SharedResidentStopSignal,
    target: &str,
    cipher: &str,
    password: &str,
    salt_len: usize,
    initial_payload: Vec<u8>,
    metrics: &ResidentDataplaneMetrics,
) -> Result<DirectTcpRelayStats, String> {
    let mut client_salt = vec![0_u8; salt_len];
    dae_resident_core::fill_wire_random(&mut client_salt)
        .map_err(|error| format!("generate Shadowsocks wire randomness: {error}"))?;
    let (mut encoder, initial) = ss2022_tcp_client_stream_encoder(
        cipher,
        password,
        &client_salt,
        target,
        &initial_payload,
        ss2022_tcp_unix_timestamp_now(),
    )
    .map_err(|err| format!("encode Shadowsocks 2022 initial TCP frame: {err}"))?;
    proxy
        .write_all(&initial)
        .await
        .map_err(|err| format!("write Shadowsocks 2022 initial TCP frame: {err}"))?;
    let mut stats = DirectTcpRelayStats::default();
    if !initial_payload.is_empty() {
        stats.client_to_direct += initial_payload.len();
        metrics.add_upload(initial_payload.len());
    }
    drop((initial, initial_payload));

    let (mut inbound_reader, mut inbound_writer) = tokio::io::split(inbound);
    let (mut proxy_reader, mut proxy_writer) = tokio::io::split(proxy);
    let mut proxy_reader = dae_resident_transport::PooledReader::new(&mut proxy_reader);
    let upload_stop = Arc::clone(&stop);
    let download_stop = Arc::clone(&stop);
    let upload = relay_shadowsocks_2022_upload_async(
        &mut inbound_reader,
        &mut proxy_writer,
        upload_stop,
        &mut encoder,
        metrics,
    );
    let download = relay_shadowsocks_2022_download_async(
        &mut proxy_reader,
        &mut inbound_writer,
        download_stop,
        cipher,
        password,
        &client_salt,
        metrics,
    );
    tokio::pin!(upload);
    tokio::pin!(download);
    let mut upload_done = false;

    loop {
        tokio::select! {
            upload_result = &mut upload, if !upload_done => {
                stats.client_to_direct += upload_result?;
                upload_done = true;
            }
            download_result = &mut download => {
                stats.direct_to_client += download_result?;
                break;
            }
        }
    }
    Ok(stats)
}

async fn relay_shadowsocks_2022_upload_async<R, W>(
    inbound: &mut R,
    proxy: &mut W,
    stop: SharedResidentStopSignal,
    encoder: &mut Ss2022TcpClientStreamEncoder,
    metrics: &ResidentDataplaneMetrics,
) -> Result<usize, String>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut uploaded = 0_usize;
    let mut inbound_buf = RelayReadBuffer::new(SS2022_TCP_RELAY_UPLOAD_BUFFER_SIZE);
    let mut stop_listener = stop.listener();
    loop {
        tokio::select! {
            _ = stop_listener.cancelled() => {
                let _ = proxy.shutdown().await;
                break;
            }
            inbound_read = inbound_buf.read_with(inbound, |bytes| encoder.chunk_payload_buffer(bytes)) => {
                match inbound_read {
                    Ok(0) => {
                        let _ = proxy.shutdown().await;
                        break;
                    }
                    Ok(read) => {
                        let wire_len = encoder
                            .encode_chunk_in_place(inbound_buf.storage_mut(), read)
                            .map_err(|err| format!("encrypt Shadowsocks 2022 upload chunk: {err}"))?;
                        proxy
                            .write_all(inbound_buf.bytes(wire_len))
                            .await
                            .map_err(|err| format!("write Shadowsocks 2022 upload chunk: {err}"))?;
                        uploaded += read;
                        metrics.add_upload(read);
                    }
                    Err(err) if is_graceful_stream_close_error(&err) => {
                        let _ = proxy.shutdown().await;
                        break;
                    }
                    Err(err) => {
                        return Err(format!(
                            "read inbound TCP for Shadowsocks 2022 upload: {err}"
                        ));
                    }
                }
            }
        }
    }
    Ok(uploaded)
}

async fn relay_shadowsocks_2022_download_async<R, W>(
    proxy: &mut R,
    inbound: &mut W,
    stop: SharedResidentStopSignal,
    cipher: &str,
    password: &str,
    client_salt: &[u8],
    metrics: &ResidentDataplaneMetrics,
) -> Result<usize, String>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut downloaded = 0_usize;
    let mut decoder = None;
    let mut response_buffer = Vec::with_capacity(SS2022_TCP_RELAY_PAYLOAD_SIZE + 16);
    let mut stop_listener = stop.listener();
    let idle_deadline = resident_relay_idle_deadline(RESIDENT_TCP_IDLE_TIMEOUT);
    tokio::pin!(idle_deadline);
    loop {
        let proxy_plain = tokio::select! {
            _ = stop_listener.cancelled() => break,
            result = read_shadowsocks_2022_proxy_plain_async(
                proxy,
                &mut decoder,
                cipher,
                password,
                client_salt,
                &mut response_buffer,
            ) => match result {
                Ok(plain) => plain,
                Err(err) => {
                    let message = err.to_string();
                    if is_graceful_shadowsocks_response_message(&message) {
                        break;
                    }
                    return Err(format!("read Shadowsocks 2022 response chunk: {message}"));
                }
            },
            _ = &mut idle_deadline => {
                return Err("resident Shadowsocks 2022 relay idle timeout".to_owned());
            }
        };
        match proxy_plain {
            Shadowsocks2022ProxyPlain::Initial {
                decoder: next_decoder,
                payload,
            } => {
                decoder = Some(next_decoder);
                if !payload.is_empty() {
                    inbound.write_all(&payload).await.map_err(|err| {
                        format!("write Shadowsocks 2022 initial response to inbound: {err}")
                    })?;
                    downloaded += payload.len();
                    metrics.add_download(payload.len());
                }
            }
            Shadowsocks2022ProxyPlain::Chunk(plain_len) => {
                if plain_len != 0 {
                    inbound
                        .write_all(&response_buffer[..plain_len])
                        .await
                        .map_err(|err| {
                            format!("write Shadowsocks 2022 response to inbound: {err}")
                        })?;
                    downloaded += plain_len;
                    metrics.add_download(plain_len);
                }
            }
        }
        reset_resident_relay_idle_deadline(idle_deadline.as_mut(), RESIDENT_TCP_IDLE_TIMEOUT);
    }
    Ok(downloaded)
}

enum Shadowsocks2022ProxyPlain {
    Initial {
        decoder: Ss2022TcpServerStreamDecoder,
        payload: Vec<u8>,
    },
    Chunk(usize),
}

async fn read_shadowsocks_2022_proxy_plain_async(
    proxy: &mut (impl AsyncRead + Unpin),
    decoder: &mut Option<Ss2022TcpServerStreamDecoder>,
    cipher: &str,
    password: &str,
    client_salt: &[u8],
    response_buffer: &mut Vec<u8>,
) -> Result<Shadowsocks2022ProxyPlain, String> {
    if let Some(decoder) = decoder.as_mut() {
        return decoder
            .read_next_chunk_in_place_async(proxy, response_buffer)
            .await
            .map(Shadowsocks2022ProxyPlain::Chunk)
            .map_err(|err| err.to_string());
    }

    let (decoder, start) =
        ss2022_tcp_server_stream_decoder_async(proxy, cipher, password, client_salt)
            .await
            .map_err(|err| format!("read Shadowsocks 2022 server stream header: {err}"))?;
    if !start.request_salt_echo_validated {
        return Err("Shadowsocks 2022 server response did not echo request salt".to_owned());
    }
    Ok(Shadowsocks2022ProxyPlain::Initial {
        decoder,
        payload: start.payload,
    })
}

#[cfg(test)]
#[path = "../../tests/unit/shadowsocks_relay/ss2022/tests.rs"]
mod tests;

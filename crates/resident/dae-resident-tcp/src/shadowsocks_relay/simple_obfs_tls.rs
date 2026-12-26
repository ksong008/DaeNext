use dae_outbound_stream::shadowsocks::TAG_LEN;

use super::*;

// simple-obfs limits the ciphertext carried by each fake TLS application record.
const SIMPLE_OBFS_TLS_MAX_RECORD_BODY: usize = 16 * 1024;
const SIMPLE_OBFS_TLS_MAX_PLAINTEXT: usize = SIMPLE_OBFS_TLS_MAX_RECORD_BODY - 2 - 2 * TAG_LEN;

#[allow(clippy::too_many_arguments)]
pub async fn relay_tcp_over_shadowsocks_simple_obfs_tls_async(
    inbound: &mut (impl AsyncRead + AsyncWrite + Unpin + Send),
    proxy: &mut TokioTcpStream,
    stop: SharedResidentStopSignal,
    target: &str,
    cipher: &str,
    password: &str,
    salt_len: usize,
    initial_payload: Vec<u8>,
    metrics: &ResidentDataplaneMetrics,
    host: &str,
) -> Result<DirectTcpRelayStats, String> {
    let target_metadata = ShadowsocksMetadata::parse(target)
        .map_err(|err| format!("parse Shadowsocks simple-obfs TLS target: {err}"))?;
    let mut first_plain = target_metadata
        .encode()
        .map_err(|err| format!("encode Shadowsocks simple-obfs TLS target metadata: {err}"))?;
    // Leave room for the salt inside the first record's ciphertext budget.
    let first_payload_len = initial_payload
        .len()
        .min(SIMPLE_OBFS_TLS_MAX_PLAINTEXT - salt_len - first_plain.len());
    first_plain.extend_from_slice(&initial_payload[..first_payload_len]);
    let mut client_salt = vec![0_u8; salt_len];
    dae_resident_core::fill_wire_random(&mut client_salt)
        .map_err(|error| format!("generate Shadowsocks wire randomness: {error}"))?;
    let mut encoder = AeadStreamCodec::new(cipher, password, &client_salt)
        .map_err(|err| format!("create Shadowsocks simple-obfs TLS upload encoder: {err}"))?;
    let mut encrypted_initial = client_salt.clone();
    encrypted_initial.extend(
        encoder
            .encrypt_chunk(&first_plain)
            .map_err(|err| format!("encode Shadowsocks simple-obfs TLS initial frame: {err}"))?,
    );
    let options = Sip003SimpleObfsTlsOptions::new(host);
    let obfs_request = simple_obfs_tls_client_hello_with_body(&options, &encrypted_initial)
        .map_err(|err| format!("build Shadowsocks simple-obfs TLS request: {err}"))?;
    let handshake_deadline = time::Instant::now() + RESIDENT_CONNECT_TIMEOUT;
    time::timeout_at(handshake_deadline, proxy.write_all(&obfs_request))
        .await
        .map_err(|_| "Shadowsocks simple-obfs TLS request timeout".to_owned())?
        .map_err(|err| format!("write Shadowsocks simple-obfs TLS request: {err}"))?;
    drop((first_plain, encrypted_initial, obfs_request));

    let (mut proxy_read, mut proxy_write) = proxy.split();
    let (progress, activity) = resident_duplex_progress();
    if first_payload_len != 0 {
        progress.record_upload(first_payload_len);
        metrics.add_upload(first_payload_len);
    }
    let (inbound_read, inbound_write) = tokio::io::split(&mut *inbound);
    let mut inbound_buf = RelayReadBuffer::new(SIMPLE_OBFS_TLS_MAX_RECORD_BODY);
    let upload_progress = progress.clone();
    let upload = async move {
        let mut inbound_read = inbound_read;
        // Forward all sniffed bytes before reading more from the caller.
        let mut record_buffer = Vec::new();
        for chunk in initial_payload[first_payload_len..].chunks(SIMPLE_OBFS_TLS_MAX_PLAINTEXT) {
            record_buffer.resize(SIMPLE_OBFS_TLS_MAX_RECORD_BODY, 0);
            encoder.chunk_payload_buffer(&mut record_buffer)[..chunk.len()].copy_from_slice(chunk);
            write_simple_obfs_tls_upload_chunk(
                &mut proxy_write,
                &mut encoder,
                &mut record_buffer,
                chunk.len(),
            )
            .await?;
            upload_progress.record_upload(chunk.len());
            metrics.add_upload(chunk.len());
        }
        drop((initial_payload, record_buffer));
        loop {
            let read = match inbound_buf
                .read_with(&mut inbound_read, |bytes| {
                    encoder.chunk_payload_buffer(bytes)
                })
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
                Err(err) => {
                    return Err(format!(
                        "read inbound TCP for Shadowsocks simple-obfs TLS upload: {err}"
                    ));
                }
            };
            write_simple_obfs_tls_upload_chunk(
                &mut proxy_write,
                &mut encoder,
                inbound_buf.storage_mut(),
                read,
            )
            .await?;
            upload_progress.record_upload(read);
            metrics.add_upload(read);
        }
    };
    let download_progress = progress.clone();
    let download = async move {
        let mut inbound_write = inbound_write;
        // The target may wait for the remaining upload before returning its first byte.
        let proxy_read = &mut proxy_read;
        let (mut proxy_reader, server_salt) = time::timeout_at(handshake_deadline, async move {
            let payload =
                read_simple_obfs_tls_response_payload_from_async_stream(proxy_read).await?;
            let mut reader = AsyncSimpleObfsTlsAppDataReader::new(payload, proxy_read);
            let mut salt = vec![0_u8; salt_len];
            reader
                .read_exact(&mut salt)
                .await
                .map_err(|err| format!("read Shadowsocks simple-obfs TLS server salt: {err}"))?;
            Ok::<_, String>((reader, salt))
        })
        .await
        .map_err(|_| "Shadowsocks simple-obfs TLS response timeout".to_owned())??;
        let mut proxy_reader = dae_resident_transport::PooledReader::new(&mut proxy_reader);
        let mut decoder = AeadStreamCodec::new(cipher, password, &server_salt)
            .map_err(|err| format!("create Shadowsocks simple-obfs TLS response decoder: {err}"))?;
        let mut buffer = Box::new([0_u8; SHADOWSOCKS_AEAD_TCP_DOWNLOAD_BUFFER_SIZE]);
        loop {
            match read_encrypted_chunk_in_place_from_async_stream(
                &mut proxy_reader,
                &mut decoder,
                buffer.as_mut(),
            )
            .await
            {
                Ok(plain_len) => {
                    if plain_len != 0 {
                        inbound_write
                            .write_all(&buffer[..plain_len])
                            .await
                            .map_err(|err| {
                                format!("write Shadowsocks simple-obfs TLS response: {err}")
                            })?;
                        metrics.add_download(plain_len);
                    }
                    download_progress.record_download(plain_len);
                }
                Err(err) => {
                    let message = err.to_string();
                    if is_graceful_shadowsocks_response_message(&message) {
                        let _ = inbound_write.shutdown().await;
                        return Ok(());
                    }
                    return Err(format!(
                        "read Shadowsocks simple-obfs TLS response: {message}"
                    ));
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
        "resident Shadowsocks simple-obfs TLS relay idle timeout",
        Some(RESIDENT_TCP_HALF_CLOSE_DRAIN_IDLE_TIMEOUT),
    )
    .await
}

async fn write_simple_obfs_tls_upload_chunk(
    proxy_write: &mut (impl AsyncWrite + Unpin),
    encoder: &mut AeadStreamCodec,
    buffer: &mut [u8],
    plain_len: usize,
) -> Result<(), String> {
    let wire_len = encoder
        .encrypt_chunk_in_place(buffer, plain_len)
        .map_err(|err| format!("encrypt Shadowsocks simple-obfs TLS upload chunk: {err}"))?;
    let header = simple_obfs_tls_application_data_header(wire_len)?;
    write_all_vectored_header_payload(proxy_write, &header, &buffer[..wire_len])
        .await
        .map_err(|err| format!("write Shadowsocks simple-obfs TLS upload chunk: {err}"))
}

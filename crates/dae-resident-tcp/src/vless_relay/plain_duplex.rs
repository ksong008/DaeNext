use super::*;

pub async fn relay_tcp_over_vless_plain_async(
    inbound: &mut TokioTcpStream,
    proxy: &mut (impl AsyncRead + AsyncWrite + Unpin + Send),
    stop: SharedResidentStopSignal,
    initial_payload: Vec<u8>,
    metrics: &ResidentDataplaneMetrics,
) -> Result<RelayStats, RelayError> {
    relay_vless_stream(inbound, proxy, stop, initial_payload, metrics, false).await
}

pub(crate) async fn relay_vless_stream(
    inbound: &mut TokioTcpStream,
    proxy: &mut (impl AsyncRead + AsyncWrite + Unpin + Send),
    stop: SharedResidentStopSignal,
    initial_payload: Vec<u8>,
    metrics: &ResidentDataplaneMetrics,
    gather_ready: bool,
) -> Result<RelayStats, RelayError> {
    let (progress, activity) = resident_duplex_progress();
    if !initial_payload.is_empty() {
        proxy.write_all(&initial_payload).await.map_err(|err| {
            RelayError::new(
                format!("write sniffed client payload to VLESS plain TCP: {err}"),
                &RelayStats::default(),
            )
        })?;
        proxy.flush().await.map_err(|err| {
            RelayError::new(
                format!("flush sniffed client payload to VLESS plain TCP: {err}"),
                &RelayStats::default(),
            )
        })?;
        progress.record_upload(initial_payload.len());
        metrics.add_upload(initial_payload.len());
    }
    drop(initial_payload);

    let mut response = VlessResponseStripper::default();
    let (inbound_read, inbound_write) = inbound.split();
    let (proxy_read, proxy_write) = tokio::io::split(&mut *proxy);
    let upload_progress = progress.clone();
    let upload = async move {
        let mut inbound_read = inbound_read;
        let mut proxy_write = proxy_write;
        let mut buffer = RelayReadBuffer::new(VLESS_RELAY_BUFFER_SIZE);
        let mut started = false;
        loop {
            // Never wait for additional input to complete a batch. read_available
            // returns on Pending and remembers EOF/errors behind accepted bytes.
            let result = if gather_ready && started {
                buffer.read_available(&mut inbound_read).await
            } else {
                buffer.read(&mut inbound_read).await
            };
            let read = match result {
                Ok(0) => {
                    let _ = proxy_write.shutdown().await;
                    return Ok(());
                }
                Ok(read) => read,
                Err(err) if is_graceful_stream_close_error(&err) => {
                    let _ = proxy_write.shutdown().await;
                    return Ok(());
                }
                Err(err) => return Err(format!("read inbound TCP: {err}")),
            };
            proxy_write
                .write_all(buffer.bytes(read))
                .await
                .map_err(|err| format!("write client payload to VLESS plain TCP: {err}"))?;
            proxy_write
                .flush()
                .await
                .map_err(|err| format!("flush client payload to VLESS plain TCP: {err}"))?;
            started = true;
            upload_progress.record_upload(read);
            metrics.add_upload(read);
        }
    };
    let download_progress = progress.clone();
    let stripper = &mut response;
    let download = async move {
        let mut inbound_write = inbound_write;
        let mut proxy_read = proxy_read;
        let mut buffer = RelayReadBuffer::new(VLESS_RELAY_BUFFER_SIZE);
        let mut delivered = false;
        loop {
            // Deliver the first response directly, even if the header spanned
            // several reads. Later records share the existing bounded buffer.
            let read = if gather_ready && delivered {
                buffer.read_available(&mut proxy_read).await
            } else {
                buffer.read(&mut proxy_read).await
            }
            .map_err(|err| format!("read VLESS plain TCP: {err}"))?;
            if read == 0 {
                let _ = inbound_write.shutdown().await;
                return Ok(());
            }
            let payload = stripper.consume(buffer.bytes(read))?;
            if !payload.is_empty() {
                inbound_write
                    .write_all(&payload)
                    .await
                    .map_err(|err| format!("write VLESS plain TCP payload to client: {err}"))?;
                delivered = true;
                download_progress.record_download(payload.len());
                metrics.add_download(payload.len());
            }
        }
    };

    let result = run_resident_duplex_relay(
        Box::pin(upload),
        Box::pin(download),
        stop,
        &progress,
        activity,
        "resident TCP relay idle timeout",
        Some(RESIDENT_TCP_HALF_CLOSE_DRAIN_IDLE_TIMEOUT),
    )
    .await;
    let snapshot = progress.snapshot();
    let stats = RelayStats {
        client_to_proxy: snapshot.client_to_direct,
        proxy_to_client: snapshot.direct_to_client,
        response_header_stripped: response.done,
        ..RelayStats::default()
    };
    result
        .map(|_| stats.clone())
        .map_err(|error| RelayError::new(error, &stats))
}

#[cfg(test)]
#[path = "../../tests/unit/vless_relay/plain_duplex.rs"]
mod tests;

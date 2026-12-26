use super::*;
use bytes::{Bytes, BytesMut};
use futures_util::FutureExt;
use tokio::io::{AsyncReadExt, AsyncWriteExt, BufWriter};

const XHTTP_H3_DOWNLOAD_WRITE_BUFFER: usize = 32 * 1024;

#[allow(clippy::too_many_arguments)]
pub async fn relay_tcp_over_xhttp_packet_up(
    inbound: &mut (impl AsyncRead + AsyncWrite + Unpin + Send),
    upload: &mut XhttpUploadClient,
    download: &mut XhttpDownloadClient,
    session_id: &str,
    mut seq: u64,
    stop: SharedResidentStopSignal,
    stats: DirectTcpRelayStats,
    metrics: &ResidentDataplaneMetrics,
) -> Result<DirectTcpRelayStats, String> {
    let (progress, activity) = resident_duplex_progress();
    if stats.client_to_direct != 0 {
        progress.record_upload(stats.client_to_direct);
    }
    if stats.direct_to_client != 0 {
        progress.record_download(stats.direct_to_client);
    }
    let (inbound_read, inbound_write) = tokio::io::split(&mut *inbound);
    let upload_progress = progress.clone();
    let upload_direction = async move {
        let mut pipeline = XhttpPacketUpPipeline::for_upload(upload);
        let mut inbound = XhttpUploadChunkReader::new(inbound_read);
        loop {
            match inbound.read_chunk(pipeline.max_post_bytes()).await {
                Ok(None) => return finish_xhttp_packet_up_upload(&mut pipeline, upload).await,
                Ok(Some(chunk)) => {
                    let read = pipeline
                        .send_coalescing(upload, session_id, &mut seq, chunk, &mut inbound)
                        .await?;
                    upload_progress.record_upload(read);
                    metrics.add_upload(read);
                }
                Err(err) if is_graceful_stream_close_error(&err) => {
                    return finish_xhttp_packet_up_upload(&mut pipeline, upload).await;
                }
                Err(err) => return Err(format!("read inbound TCP for xHTTP relay: {err}")),
            }
        }
    };
    let download_progress = progress.clone();
    let download_direction = relay_xhttp_download(
        inbound_write,
        download,
        download_progress,
        metrics,
        "write xHTTP response to inbound",
    );
    run_resident_duplex_relay(
        Box::pin(upload_direction),
        Box::pin(download_direction),
        stop,
        &progress,
        activity,
        "resident xHTTP relay idle timeout",
        Some(RESIDENT_TCP_HALF_CLOSE_DRAIN_IDLE_TIMEOUT),
    )
    .await
}

async fn finish_xhttp_packet_up_upload(
    pipeline: &mut XhttpPacketUpPipeline,
    upload: &XhttpUploadClient,
) -> Result<(), String> {
    let result = pipeline.finish().await;
    // All POSTs have completed (or failed). This session will never upload
    // again, even if the independently owned download is still draining.
    if let XhttpUploadClient::H1 { pool, .. } = upload {
        pool.close();
    }
    result
}

#[allow(clippy::too_many_arguments)]
pub async fn relay_tcp_over_xhttp_stream(
    inbound: &mut (impl AsyncRead + AsyncWrite + Unpin + Send),
    upload: &mut XhttpStreamUploadClient,
    download: &mut XhttpDownloadClient,
    stop: SharedResidentStopSignal,
    stats: DirectTcpRelayStats,
    metrics: &ResidentDataplaneMetrics,
) -> Result<DirectTcpRelayStats, String> {
    let (progress, activity) = resident_duplex_progress();
    if stats.client_to_direct != 0 {
        progress.record_upload(stats.client_to_direct);
    }
    if stats.direct_to_client != 0 {
        progress.record_download(stats.direct_to_client);
    }
    let (inbound_read, inbound_write) = tokio::io::split(&mut *inbound);
    let upload_progress = progress.clone();
    let upload_direction = async move {
        let mut inbound_read = inbound_read;
        let mut reader =
            StreamUploadReader::new(matches!(upload, XhttpStreamUploadClient::H2 { .. }));
        loop {
            match reader.read_chunk(&mut inbound_read).await {
                Ok(None) => {
                    send_xhttp_stream_data(upload, Bytes::new(), true).await?;
                    return Ok(());
                }
                Ok(Some(chunk)) => {
                    let read = chunk.len();
                    send_xhttp_stream_data(upload, chunk, false).await?;
                    upload_progress.record_upload(read);
                    metrics.add_upload(read);
                }
                Err(err) if is_graceful_stream_close_error(&err) => {
                    send_xhttp_stream_data(upload, Bytes::new(), true).await?;
                    return Ok(());
                }
                Err(err) => {
                    return Err(format!("read inbound TCP for xHTTP stream relay: {err}"));
                }
            }
        }
    };
    let download_progress = progress.clone();
    let download_direction = relay_xhttp_download(
        inbound_write,
        download,
        download_progress,
        metrics,
        "write xHTTP stream response to inbound",
    );
    run_resident_duplex_relay(
        Box::pin(upload_direction),
        Box::pin(download_direction),
        stop,
        &progress,
        activity,
        "resident xHTTP stream relay idle timeout",
        None,
    )
    .await
}

struct StreamUploadReader {
    reader: XhttpUploadReader,
    buffer: BytesMut,
    next: usize,
    limit: usize,
}

impl StreamUploadReader {
    fn new(h2: bool) -> Self {
        Self {
            reader: XhttpUploadReader::default(),
            buffer: BytesMut::new(),
            next: XHTTP_UPLOAD_READ_CHUNK,
            limit: if h2 {
                crate::tls_download::tls_relay_buffer_limit().min(2 * XHTTP_UPLOAD_READ_CHUNK)
            } else {
                XHTTP_UPLOAD_READ_CHUNK
            },
        }
    }

    async fn read_chunk(
        &mut self,
        inbound: &mut (impl AsyncRead + Unpin),
    ) -> std::io::Result<Option<Bytes>> {
        if self.limit <= XHTTP_UPLOAD_READ_CHUNK {
            return self.reader.read_chunk(inbound, &mut self.buffer).await;
        }
        // One read per chunk. A full read can grow the next one, but a short
        // message never waits for a second read or a batching timer.
        let mut limited = inbound.take(self.next as u64);
        let n = self
            .reader
            .read(&mut limited, &mut self.buffer, self.next)
            .await?;
        if n == 0 {
            return Ok(None);
        }
        self.next = if n == self.next {
            self.limit
        } else {
            XHTTP_UPLOAD_READ_CHUNK
        };
        Ok(Some(if n == self.buffer.capacity() {
            // No spare tail to keep. Avoid splitting into two shared owners.
            std::mem::take(&mut self.buffer).freeze()
        } else {
            self.buffer.split().freeze()
        }))
    }
}

struct DownloadBatch<'a> {
    progress: ResidentDuplexProgress,
    metrics: &'a ResidentDataplaneMetrics,
    pending: usize,
}

impl DownloadBatch<'_> {
    fn publish(&mut self) {
        if self.pending != 0 {
            let bytes = std::mem::take(&mut self.pending);
            self.progress.record_download(bytes);
            self.metrics.add_download(bytes);
        }
    }

    async fn write<W: AsyncWrite + Unpin>(
        &mut self,
        writer: &mut BufWriter<W>,
        payload: &[u8],
        context: &str,
    ) -> Result<(), String> {
        // Only H3 buffers bytes. Account for the previous batch before a
        // capacity flush can block, fail or be cancelled.
        if self.pending != 0
            && writer.buffer().len() + payload.len() > XHTTP_H3_DOWNLOAD_WRITE_BUFFER
        {
            self.publish();
        }
        writer
            .write_all(payload)
            .await
            .map_err(|e| format!("{context}: {e}"))
    }
}

async fn relay_xhttp_download<W: AsyncWrite + Unpin>(
    writer: W,
    download: &mut XhttpDownloadClient,
    progress: ResidentDuplexProgress,
    metrics: &ResidentDataplaneMetrics,
    context: &'static str,
) -> Result<(), String> {
    // On smaller executors the extra poll costs more than the saved write.
    // Decide once per stream, without querying CPU affinity in the data path.
    let pair_frames = matches!(download, XhttpDownloadClient::H2 { .. })
        && writer.is_write_vectored()
        && tokio::runtime::Handle::try_current()
            .is_ok_and(|runtime| runtime.metrics().num_workers() >= 4);
    let mut writer = xhttp_download_writer(writer, download);
    let mut stripper = VlessResponseStripper::default();
    let mut delivered = false;
    let mut batch = DownloadBatch {
        progress,
        metrics,
        pending: 0,
    };
    loop {
        let Some(bytes) =
            read_download_flushing_pending(read_xhttp_download_data(download), &mut writer, || {
                batch.publish()
            })
            .await?
        else {
            let _ = writer.shutdown().await;
            return Ok(());
        };
        let payload = stripper.consume(&bytes)?;
        if payload.is_empty() {
            continue;
        }
        // Only a resolved H2 body is safe to poll for a second DATA frame.
        // Never delay the first response, wait for coalescing, or read again
        // while a downstream write is pending. H2's writer has no buffer.
        let mut terminal = None;
        let size = if pair_frames && delivered && payload.len() <= 16 * 1024 {
            let next = read_xhttp_download_data(download).now_or_never();
            let (size, end) = write_h2_pair(writer.get_mut(), &payload, next).await?;
            terminal = end;
            size
        } else {
            batch.write(&mut writer, &payload, context).await?;
            payload.len()
        };
        batch.pending += size;
        if !delivered || writer.buffer().is_empty() {
            batch.publish();
        }
        delivered = true;
        if let Some(end) = terminal {
            end?;
            let _ = writer.shutdown().await;
            return Ok(());
        }
    }
}

async fn write_h2_pair<W: AsyncWrite + Unpin>(
    writer: &mut W,
    first: &[u8],
    ready: Option<Result<Option<Bytes>, String>>,
) -> Result<(usize, Option<Result<(), String>>), String> {
    match ready {
        Some(Ok(Some(second))) if !second.is_empty() => {
            write_all_vectored_header_payload(writer, first, &second)
                .await
                .map_err(|e| format!("write xHTTP H2 response pair: {e}"))?;
            Ok((first.len() + second.len(), None))
        }
        other => {
            writer
                .write_all(first)
                .await
                .map_err(|e| format!("write xHTTP H2 response: {e}"))?;
            let end = match other {
                Some(Err(err)) => Some(Err(err)),
                Some(Ok(None)) => Some(Ok(())),
                _ => None,
            };
            Ok((first.len(), end))
        }
    }
}

fn xhttp_download_writer<W: AsyncWrite>(writer: W, download: &XhttpDownloadClient) -> BufWriter<W> {
    // h3-quinn exposes individual QUIC chunks (often ~1.4 KiB). Sending each
    // straight to TCP repeats the socket/eBPF path for every small fragment.
    // Only H3 needs this fixed buffer; capacity zero keeps H1/H2 unbuffered.
    let capacity = if matches!(
        download,
        XhttpDownloadClient::H3 { .. } | XhttpDownloadClient::H3StreamOne { .. }
    ) {
        XHTTP_H3_DOWNLOAD_WRITE_BUFFER
    } else {
        0
    };
    BufWriter::with_capacity(capacity, writer)
}

async fn read_download_flushing_pending<W: AsyncWrite + Unpin>(
    read: impl std::future::Future<Output = Result<Option<Bytes>, String>>,
    writer: &mut BufWriter<W>,
    before_flush: impl FnOnce(),
) -> Result<Option<Bytes>, String> {
    // There is nothing to flush on an empty buffer. This also preserves the
    // ordinary single-await read path for the zero-capacity H1/H2 writer.
    if writer.buffer().is_empty() {
        return read.await;
    }
    tokio::pin!(read);
    let ready = read.as_mut().now_or_never();
    if let Some(Ok(Some(chunk))) = ready {
        return Ok(Some(chunk));
    }
    // Publish buffered bytes before yielding to the writer or the next read.
    // A pending read stays pinned and is resumed, never recreated.
    before_flush();
    writer
        .flush()
        .await
        .map_err(|err| format!("flush xHTTP download to inbound: {err}"))?;
    match ready {
        Some(result) => result,
        None => read.await,
    }
}

struct XhttpUploadChunkReader<R> {
    inbound: R,
    buffer: BytesMut,
    reader: XhttpUploadReader,
    terminal_error: Option<std::io::Error>,
    eof: bool,
}

impl<R: AsyncRead + Unpin> AsyncRead for XhttpUploadChunkReader<R> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        if out.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if !this.buffer.is_empty() {
            let len = out.remaining().min(this.buffer.len());
            out.put_slice(&this.buffer.split_to(len));
            return Poll::Ready(Ok(()));
        }
        if let Some(error) = this.terminal_error.take() {
            return Poll::Ready(Err(error));
        }
        if this.eof {
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.inbound).poll_read(cx, out)
    }
}

impl<R> XhttpUploadChunkReader<R>
where
    R: AsyncRead + Unpin,
{
    fn new(inbound: R) -> Self {
        Self {
            inbound,
            buffer: BytesMut::new(),
            reader: XhttpUploadReader::default(),
            terminal_error: None,
            eof: false,
        }
    }

    async fn read_chunk(&mut self, max_chunk_bytes: usize) -> std::io::Result<Option<Bytes>> {
        let max_chunk_bytes = max_chunk_bytes.max(1);
        if self.buffer.is_empty() {
            if let Some(error) = self.terminal_error.take() {
                return Err(error);
            }
            if self.eof {
                return Ok(None);
            }
            let read = self
                .reader
                .read(
                    &mut self.inbound,
                    &mut self.buffer,
                    max_chunk_bytes.min(XHTTP_UPLOAD_READ_CHUNK),
                )
                .await?;
            if read == 0 {
                self.eof = true;
                return Ok(None);
            }
        }

        self.coalesce_ready_data(max_chunk_bytes);
        let take = self.buffer.len().min(max_chunk_bytes);
        Ok(Some(self.buffer.split_to(take).freeze()))
    }

    fn coalesce_ready_data(&mut self, max_chunk_bytes: usize) {
        while self.buffer.len() < max_chunk_bytes && self.terminal_error.is_none() && !self.eof {
            self.reserve_read_capacity(max_chunk_bytes);
            match self.inbound.read_buf(&mut self.buffer).now_or_never() {
                Some(Ok(0)) => self.eof = true,
                Some(Ok(_)) => {}
                Some(Err(error)) => self.terminal_error = Some(error),
                None => break,
            }
        }
    }

    fn reserve_read_capacity(&mut self, max_chunk_bytes: usize) {
        let remaining = max_chunk_bytes.saturating_sub(self.buffer.len());
        self.buffer
            .reserve(remaining.clamp(1, XHTTP_UPLOAD_READ_CHUNK));
    }
}

#[cfg(test)]
#[path = "../tests/unit/xhttp_relay.rs"]
mod tests;

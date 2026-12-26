use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use super::*;

#[cfg(target_os = "linux")]
mod splice;

const RAW_TCP_RELAY_BUFFER_SIZE: usize = 64 * 1024;
const RAW_TCP_RELAY_INITIAL_BUFFER_SIZE: usize = 16 * 1024;
const RAW_TCP_RELAY_COOPERATIVE_BUDGET: usize = 32;

// A worker handles only one synchronous poll at a time. Borrow scratch space
// for a read and its first write, then return it before suspension. Only data
// the destination did not accept belongs to the connection.
thread_local! {
    static READ_SCRATCH: std::cell::Cell<Vec<u8>> = const { std::cell::Cell::new(Vec::new()) };
}

#[derive(Default)]
struct RawTcpRelayDirection {
    pending: Vec<u8>,
    written: usize,
    delivered_bytes: usize,
    read_size: usize,
    full_reads: u8,
    source_closed: bool,
    sink_shutdown: bool,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct RawTcpDirectionPoll {
    progressed: bool,
    complete: bool,
}

fn poll_send(
    cx: &mut Context<'_>,
    sink: &mut TokioTcpStream,
    bytes: &[u8],
    error: &'static str,
) -> Result<usize, String> {
    match Pin::new(sink).poll_write(cx, bytes) {
        Poll::Ready(Ok(0)) => Err(format!(
            "{error}: {}",
            io::Error::from(io::ErrorKind::WriteZero)
        )),
        Poll::Ready(Ok(n)) => Ok(n),
        Poll::Ready(Err(e)) => Err(format!("{error}: {e}")),
        Poll::Pending => Ok(0),
    }
}

impl RawTcpRelayDirection {
    fn record_read(&mut self, read: usize, limit: usize) {
        if read < self.read_size {
            self.full_reads = 0;
        } else if self.read_size < limit {
            self.full_reads += 1;
            if self.full_reads == 2 {
                self.read_size = self.read_size.saturating_mul(2).min(limit);
                self.full_reads = 0;
            }
        }
    }

    fn poll(
        &mut self,
        cx: &mut Context<'_>,
        source: &mut TokioTcpStream,
        sink: &mut TokioTcpStream,
        buffer_size: usize,
        read_error: &'static str,
        write_error: &'static str,
    ) -> Poll<Result<RawTcpDirectionPoll, String>> {
        let mut state = RawTcpDirectionPoll::default();

        if !self.pending.is_empty() {
            let n = poll_send(cx, sink, &self.pending[self.written..], write_error)?;
            if n == 0 {
                return Poll::Pending;
            }
            self.delivered_bytes += n;
            self.written += n;
            state.progressed = true;
            if self.written < self.pending.len() {
                return Poll::Ready(Ok(state));
            }
            self.pending = Vec::new();
            self.written = 0;
        }

        if !self.source_closed {
            if self.read_size == 0 {
                self.read_size = RAW_TCP_RELAY_INITIAL_BUFFER_SIZE.min(buffer_size);
            }
            // Stay on the ordinary path for small requests and 16 KiB profiles.
            #[cfg(target_os = "linux")]
            if self.read_size > RAW_TCP_RELAY_INITIAL_BUFFER_SIZE {
                if source.poll_read_ready(cx).is_pending() {
                    return if state.progressed {
                        Poll::Ready(Ok(state))
                    } else {
                        Poll::Pending
                    };
                }
                if splice::try_transfer(self, source, sink, buffer_size, read_error, write_error)? {
                    state.progressed = true;
                    return Poll::Ready(Ok(state));
                }
            }
            let mut scratch = READ_SCRATCH.with(|slot| slot.take());
            if scratch.len() < self.read_size {
                scratch.resize(self.read_size, 0);
            }
            let mut buf = ReadBuf::new(&mut scratch[..self.read_size]);
            match Pin::new(source).poll_read(cx, &mut buf) {
                Poll::Ready(Ok(())) => {
                    let data = buf.filled();
                    state.progressed = true;
                    if data.is_empty() {
                        self.source_closed = true;
                    } else {
                        self.record_read(data.len(), buffer_size);
                        let n = poll_send(cx, sink, data, write_error)?;
                        self.delivered_bytes += n;
                        if n < data.len() {
                            self.pending = data[n..].to_vec();
                        }
                    }
                }
                Poll::Ready(Err(error)) if is_graceful_stream_close_error(&error) => {
                    self.source_closed = true;
                    state.progressed = true;
                }
                Poll::Ready(Err(error)) => {
                    return Poll::Ready(Err(format!("{read_error}: {error}")));
                }
                Poll::Pending => {}
            }
            READ_SCRATCH.with(|slot| slot.set(scratch));
        }

        if self.source_closed && !self.sink_shutdown {
            match Pin::new(sink).poll_shutdown(cx) {
                Poll::Ready(Ok(())) => {
                    self.sink_shutdown = true;
                    state.progressed = true;
                }
                Poll::Ready(Err(error)) if is_graceful_stream_close_error(&error) => {
                    self.sink_shutdown = true;
                    state.progressed = true;
                }
                Poll::Ready(Err(error)) => {
                    return Poll::Ready(Err(format!("shutdown after {write_error}: {error}")));
                }
                Poll::Pending => {}
            }
        }

        state.complete = self.source_closed && self.sink_shutdown;
        if state.progressed || state.complete {
            Poll::Ready(Ok(state))
        } else {
            Poll::Pending
        }
    }
}

struct RawTcpRelayDriver {
    upload: RawTcpRelayDirection,
    download: RawTcpRelayDirection,
    stats: DirectTcpRelayStats,
    buffer_size: usize,
}

impl RawTcpRelayDriver {
    fn with_buffer_size(stats: DirectTcpRelayStats, buffer_size: usize) -> Self {
        Self {
            upload: RawTcpRelayDirection::default(),
            download: RawTcpRelayDirection::default(),
            stats,
            buffer_size: buffer_size.clamp(1, RAW_TCP_RELAY_BUFFER_SIZE),
        }
    }

    fn poll_cycle(
        &mut self,
        cx: &mut Context<'_>,
        inbound: &mut TokioTcpStream,
        direct: &mut TokioTcpStream,
        metrics: &ResidentDataplaneMetrics,
    ) -> Poll<Result<bool, String>> {
        let result = self.poll_directions(cx, inbound, direct);
        // Keep bytes accepted by either sink even if another operation in the poll fails.
        let uploaded = std::mem::take(&mut self.upload.delivered_bytes);
        let downloaded = std::mem::take(&mut self.download.delivered_bytes);
        if uploaded > 0 {
            self.stats.client_to_direct = self.stats.client_to_direct.saturating_add(uploaded);
            metrics.add_upload(uploaded);
        }
        if downloaded > 0 {
            self.stats.direct_to_client = self.stats.direct_to_client.saturating_add(downloaded);
            metrics.add_download(downloaded);
        }
        result
    }

    fn poll_directions(
        &mut self,
        cx: &mut Context<'_>,
        inbound: &mut TokioTcpStream,
        direct: &mut TokioTcpStream,
    ) -> Poll<Result<bool, String>> {
        let upload = match self.upload.poll(
            cx,
            inbound,
            direct,
            self.buffer_size,
            "read inbound TCP for direct relay",
            "write client payload to direct TCP",
        ) {
            Poll::Ready(Ok(state)) => Some(state),
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            Poll::Pending => None,
        };
        let download = match self.download.poll(
            cx,
            direct,
            inbound,
            self.buffer_size,
            "read direct TCP",
            "write direct TCP payload to client",
        ) {
            Poll::Ready(Ok(state)) => Some(state),
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            Poll::Pending => None,
        };

        if download.is_some_and(|state| state.complete) {
            return Poll::Ready(Ok(true));
        }
        if upload.is_some_and(|state| state.progressed)
            || download.is_some_and(|state| state.progressed)
        {
            Poll::Ready(Ok(false))
        } else {
            Poll::Pending
        }
    }
}

pub async fn relay_raw_tcp_streams(
    inbound: &mut TokioTcpStream,
    direct: &mut TokioTcpStream,
    stop: SharedResidentStopSignal,
    stats: DirectTcpRelayStats,
    metrics: &ResidentDataplaneMetrics,
) -> Result<DirectTcpRelayStats, String> {
    relay_raw_tcp_streams_with_buffer_size(
        inbound,
        direct,
        stop,
        stats,
        metrics,
        RAW_TCP_RELAY_BUFFER_SIZE,
    )
    .await
}

pub async fn relay_raw_tcp_streams_with_buffer_size(
    inbound: &mut TokioTcpStream,
    direct: &mut TokioTcpStream,
    stop: SharedResidentStopSignal,
    stats: DirectTcpRelayStats,
    metrics: &ResidentDataplaneMetrics,
    buffer_size: usize,
) -> Result<DirectTcpRelayStats, String> {
    let mut driver = RawTcpRelayDriver::with_buffer_size(stats, buffer_size);
    let mut stop_listener = stop.listener();
    let idle_deadline = resident_relay_idle_deadline(RESIDENT_TCP_IDLE_TIMEOUT);
    tokio::pin!(idle_deadline);
    let mut last_activity = time::Instant::now();
    let mut progress_without_yield = 0_usize;

    loop {
        if time::Instant::now() >= last_activity + RESIDENT_TCP_IDLE_TIMEOUT {
            return Err("resident direct TCP relay idle timeout".to_owned());
        }
        let complete = tokio::select! {
            biased;
            _ = stop_listener.cancelled() => return Ok(driver.stats),
            result = std::future::poll_fn(|cx| driver.poll_cycle(cx, inbound, direct, metrics)) => {
                result?
            }
            _ = &mut idle_deadline => {
                if time::Instant::now() < last_activity + RESIDENT_TCP_IDLE_TIMEOUT {
                    idle_deadline.as_mut().reset(last_activity + RESIDENT_TCP_IDLE_TIMEOUT);
                    continue;
                }
                return Err("resident direct TCP relay idle timeout".to_owned());
            }
        };
        if complete {
            return Ok(driver.stats);
        }
        last_activity = time::Instant::now();
        progress_without_yield += 1;
        if progress_without_yield >= RAW_TCP_RELAY_COOPERATIVE_BUDGET {
            progress_without_yield = 0;
            tokio::task::yield_now().await;
        }
    }
}

#[cfg(test)]
#[path = "../../tests/unit/duplex_relay/raw_tcp/reclaim.rs"]
mod reclaim_tests;

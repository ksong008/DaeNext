use super::*;
use std::sync::atomic::AtomicU8;
const READING: u8 = 0;
const WRITING: u8 = 1;
const FINISHED: u8 = 2;

fn relay_phase(phase: &AtomicU8) -> &'static str {
    match phase.load(Ordering::Relaxed) {
        WRITING => "write",
        FINISHED => "finished",
        _ => "read",
    }
}

#[derive(Default)]
struct IdleSamples {
    last: DirectTcpRelayStats,
    unchanged: u8,
}

impl IdleSamples {
    // One sample per quiet period, even if a legitimate idle stream lives for hours.
    fn observe(&mut self, current: DirectTcpRelayStats) -> bool {
        if self.last != current {
            self.last = current;
            self.unchanged = 0;
            return false;
        }
        self.unchanged = self.unchanged.saturating_add(1);
        self.unchanged == 2
    }
}

const QUIC_STREAM_RELAY_BUFFER_SIZE: usize = 16 * 1024;

pub async fn relay_tcp_over_quic_stream_async(
    inbound: &mut TokioTcpStream,
    send: &mut quinn::SendStream,
    recv: &mut quinn::RecvStream,
    stop: SharedResidentStopSignal,
    metrics: &ResidentDataplaneMetrics,
) -> Result<DirectTcpRelayStats, String> {
    relay_with_idle_observer(inbound, send, recv, stop, metrics, None).await
}

pub(super) type IdleObserver<'a> = &'a (dyn Fn(&DirectTcpRelayStats, &str, &str) + Sync);
pub(super) async fn relay_with_idle_observer(
    inbound: &mut TokioTcpStream,
    send: &mut quinn::SendStream,
    recv: &mut quinn::RecvStream,
    stop: SharedResidentStopSignal,
    metrics: &ResidentDataplaneMetrics,
    observe: Option<IdleObserver<'_>>,
) -> Result<DirectTcpRelayStats, String> {
    let upload_phase = AtomicU8::new(READING);
    let download_phase = AtomicU8::new(READING);
    let (progress, activity) = resident_duplex_progress();
    let (inbound_read, inbound_write) = inbound.split();
    let upload = relay_quic_stream_upload(
        inbound_read,
        send,
        progress.clone(),
        metrics,
        observe.map(|_| &upload_phase),
    );
    let download = relay_quic_stream_download(
        recv,
        inbound_write,
        progress.clone(),
        metrics,
        observe.map(|_| &download_phase),
    );
    let relay = run_resident_duplex_relay(
        Box::pin(upload),
        Box::pin(download),
        stop,
        &progress,
        activity,
        "resident QUIC stream relay idle timeout",
        None,
    );
    let Some(observe) = observe else {
        return relay.await;
    };
    tokio::pin!(relay);
    let mut samples = IdleSamples::default();
    loop {
        tokio::select! {
            result=&mut relay=>return result,
            _=tokio::time::sleep(Duration::from_secs(5))=>{
                if samples.observe(progress.snapshot()) {
                    observe(&samples.last,relay_phase(&upload_phase),relay_phase(&download_phase));
                }
            }
        }
    }
}

async fn relay_quic_stream_upload(
    mut inbound: tokio::net::tcp::ReadHalf<'_>,
    send: &mut quinn::SendStream,
    progress: ResidentDuplexProgress,
    metrics: &ResidentDataplaneMetrics,
    phase: Option<&AtomicU8>,
) -> Result<(), String> {
    let mut buffer = RelayReadBuffer::new(QUIC_STREAM_RELAY_BUFFER_SIZE);
    loop {
        let read = match buffer.read(&mut inbound).await {
            Ok(0) => {
                let _ = send.finish();
                if let Some(p) = phase {
                    p.store(FINISHED, Ordering::Relaxed);
                }
                return Ok(());
            }
            Ok(read) => read,
            Err(err) if is_graceful_stream_close_error(&err) => {
                let _ = send.finish();
                if let Some(p) = phase {
                    p.store(FINISHED, Ordering::Relaxed);
                }
                return Ok(());
            }
            Err(err) => return Err(format!("read inbound TCP for QUIC stream relay: {err}")),
        };
        if let Some(p) = phase {
            p.store(WRITING, Ordering::Relaxed);
        }
        send.write_all(buffer.bytes(read))
            .await
            .map_err(|err| format!("write client payload to QUIC stream: {err}"))?;
        if let Some(p) = phase {
            p.store(READING, Ordering::Relaxed);
        }
        progress.record_upload(read);
        metrics.add_upload(read);
    }
}

async fn relay_quic_stream_download(
    recv: &mut quinn::RecvStream,
    mut inbound: tokio::net::tcp::WriteHalf<'_>,
    progress: ResidentDuplexProgress,
    metrics: &ResidentDataplaneMetrics,
    phase: Option<&AtomicU8>,
) -> Result<(), String> {
    let mut buffer = RelayReadBuffer::new(QUIC_STREAM_RELAY_BUFFER_SIZE);
    loop {
        let read = buffer
            .read(recv)
            .await
            .map_err(|err| format!("read QUIC stream payload: {err}"))?;
        if read == 0 {
            let _ = inbound.shutdown().await;
            if let Some(p) = phase {
                p.store(FINISHED, Ordering::Relaxed);
            }
            return Ok(());
        }
        if let Some(p) = phase {
            p.store(WRITING, Ordering::Relaxed);
        }
        if let Err(err) = inbound.write_all(buffer.bytes(read)).await {
            if is_graceful_stream_close_error(&err) {
                if let Some(p) = phase {
                    p.store(FINISHED, Ordering::Relaxed);
                }
                return Ok(());
            }
            return Err(format!("write QUIC stream payload to client: {err}"));
        }
        if let Some(p) = phase {
            p.store(READING, Ordering::Relaxed);
        }
        progress.record_download(read);
        metrics.add_download(read);
    }
}

#[cfg(test)]
#[path = "../../tests/unit/proxy_dispatch/stream_relay.rs"]
mod tests;

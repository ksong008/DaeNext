use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use tokio::time::Instant as RelayInstant;

use super::*;

mod raw_tcp;
pub use self::raw_tcp::*;

pub type ResidentDuplexDirectionFuture<'a> =
    Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>>;
pub type ResidentDuplexDirection<'a> =
    Pin<&'a mut (dyn Future<Output = Result<(), String>> + Send + 'a)>;

#[derive(Clone)]
pub struct ResidentDuplexProgress {
    inner: Arc<ResidentDuplexProgressInner>,
}

pub struct ResidentDuplexActivity {
    started: RelayInstant,
}

struct ResidentDuplexProgressInner {
    upload_bytes: AtomicUsize,
    download_bytes: AtomicUsize,
    started: RelayInstant,
    last_activity_ns: AtomicU64,
}

pub fn resident_duplex_progress() -> (ResidentDuplexProgress, ResidentDuplexActivity) {
    let started = RelayInstant::now();
    (
        ResidentDuplexProgress {
            inner: Arc::new(ResidentDuplexProgressInner {
                upload_bytes: AtomicUsize::new(0),
                download_bytes: AtomicUsize::new(0),
                started,
                last_activity_ns: AtomicU64::new(0),
            }),
        },
        ResidentDuplexActivity { started },
    )
}

impl ResidentDuplexProgress {
    pub fn record_upload(&self, bytes: usize) {
        self.inner.upload_bytes.fetch_add(bytes, Ordering::Relaxed);
        self.note_activity();
    }

    pub fn record_download(&self, bytes: usize) {
        self.inner
            .download_bytes
            .fetch_add(bytes, Ordering::Relaxed);
        self.note_activity();
    }

    pub fn snapshot(&self) -> DirectTcpRelayStats {
        DirectTcpRelayStats {
            client_to_direct: self.inner.upload_bytes.load(Ordering::Relaxed),
            direct_to_client: self.inner.download_bytes.load(Ordering::Relaxed),
        }
    }

    // Both directions already run in the relay task. A timestamp lets its
    // timer check for progress lazily without notifying the task from itself.
    fn note_activity(&self) {
        let elapsed = self.inner.started.elapsed().as_nanos() as u64;
        self.inner
            .last_activity_ns
            .fetch_max(elapsed, Ordering::Relaxed);
    }
}

impl ResidentDuplexActivity {
    fn last_activity(&self, progress: &ResidentDuplexProgress) -> RelayInstant {
        self.started
            + std::time::Duration::from_nanos(
                progress.inner.last_activity_ns.load(Ordering::Relaxed),
            )
    }
}

pub async fn run_resident_duplex_relay(
    mut upload: ResidentDuplexDirectionFuture<'_>,
    mut download: ResidentDuplexDirectionFuture<'_>,
    stop: SharedResidentStopSignal,
    progress: &ResidentDuplexProgress,
    activity: ResidentDuplexActivity,
    idle_error: &'static str,
    half_close_drain_timeout: Option<std::time::Duration>,
) -> Result<DirectTcpRelayStats, String> {
    run_resident_duplex_relay_borrowed(
        upload.as_mut(),
        download.as_mut(),
        stop,
        progress,
        activity,
        idle_error,
        half_close_drain_timeout,
    )
    .await
}

pub async fn run_resident_duplex_relay_borrowed(
    upload: ResidentDuplexDirection<'_>,
    download: ResidentDuplexDirection<'_>,
    stop: SharedResidentStopSignal,
    progress: &ResidentDuplexProgress,
    activity: ResidentDuplexActivity,
    idle_error: &'static str,
    half_close_drain_timeout: Option<std::time::Duration>,
) -> Result<DirectTcpRelayStats, String> {
    drive_duplex(
        upload,
        download,
        stop,
        progress,
        activity,
        idle_error,
        half_close_drain_timeout,
    )
    .await
}

// The public entry points keep their Send bounds. Relays borrowing a local
// stream can drive both directions in the same task without spawning.
pub(super) async fn drive_duplex<U, D>(
    mut upload: Pin<&mut U>,
    mut download: Pin<&mut D>,
    stop: SharedResidentStopSignal,
    progress: &ResidentDuplexProgress,
    activity: ResidentDuplexActivity,
    idle_error: &'static str,
    half_close_drain_timeout: Option<std::time::Duration>,
) -> Result<DirectTcpRelayStats, String>
where
    U: Future<Output = Result<(), String>> + ?Sized,
    D: Future<Output = Result<(), String>> + ?Sized,
{
    let mut upload_done = false;
    let mut stop_listener = stop.listener();
    let mut timeout = RESIDENT_TCP_IDLE_TIMEOUT;
    let mut since = RelayInstant::now();
    let idle_deadline = tokio::time::sleep_until(since + timeout);
    tokio::pin!(idle_deadline);
    loop {
        tokio::select! {
            _ = stop_listener.cancelled() => return Ok(progress.snapshot()),
            result = &mut upload, if !upload_done => {
                result?;
                upload_done = true;
                if let Some(drain) = half_close_drain_timeout {
                    timeout = timeout.min(drain);
                }
                since = RelayInstant::now();
                idle_deadline.as_mut().reset(since + timeout);
            }
            result = &mut download => {
                result?;
                return Ok(progress.snapshot());
            }
            _ = &mut idle_deadline => {
                let deadline = since.max(activity.last_activity(progress)) + timeout;
                if deadline > RelayInstant::now() {
                    idle_deadline.as_mut().reset(deadline);
                    continue;
                }
                if upload_done && half_close_drain_timeout.is_some_and(|t| t <= RESIDENT_TCP_IDLE_TIMEOUT) {
                    return Ok(progress.snapshot());
                }
                return Err(idle_error.to_owned());
            }
        }
    }
}

#[cfg(test)]
#[path = "../tests/unit/duplex_relay.rs"]
mod tests;

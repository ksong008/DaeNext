//! Process-wide DNS admission, including overlapping reload generations.
use super::*;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::time::Duration;
use tokio::sync::Notify;

const SLOT: u64 = 1 << 32;
const KIB: u64 = 1024;
const FIRST_WAIT: Duration = Duration::from_millis(250);
static GLOBAL: Budget = Budget::new();

struct Budget {
    // One CAS admits both a slot (high word) and its buffer estimate.
    usage: AtomicU64,
    released: Notify,
    denied: AtomicU64,
    queued: AtomicU64,
    expired: AtomicU64,
    handoffs: AtomicU64,
    peak: AtomicU64,
    peak_bytes: AtomicU64,
}

#[derive(Copy, Clone)]
pub(super) struct Request {
    budget: &'static Budget,
    slots: u64,
    bytes: u64,
    pub background: bool,
}

pub(crate) struct Lease(Request);
tokio::task_local! {static CURRENT: Arc<Lease>;}

impl Budget {
    const fn new() -> Self {
        Self {
            usage: AtomicU64::new(0),
            released: Notify::const_new(),
            denied: AtomicU64::new(0),
            queued: AtomicU64::new(0),
            expired: AtomicU64::new(0),
            handoffs: AtomicU64::new(0),
            peak: AtomicU64::new(0),
            peak_bytes: AtomicU64::new(0),
        }
    }
}

impl Request {
    pub(super) fn new(
        profile: ResidentDnsResourceProfile,
        length: usize,
        background: bool,
    ) -> Self {
        // One maximum DNS response plus request/framing copies. Connection
        // pools and persistent actor buffers have separate resource limits.
        Self {
            budget: &GLOBAL,
            slots: profile.upstream_inflight_limit() as u64,
            bytes: 64 * KIB + 2 * length.min(u16::MAX as usize) as u64,
            background,
        }
    }

    fn fits(self, usage: u64, quarters: u64) -> bool {
        usage / SLOT < self.slots * quarters / 4
            && usage % SLOT + self.bytes <= self.slots * 80 * KIB * quarters / 4
    }

    fn take(self, quarters: u64) -> Option<Arc<Lease>> {
        let b = self.budget;
        let cost = SLOT + self.bytes;
        let prev = b
            .usage
            .try_update(Relaxed, Relaxed, |n| {
                self.fits(n, quarters).then_some(n + cost)
            })
            .ok()?;
        b.peak.fetch_max((prev + cost) / SLOT, Relaxed);
        b.peak_bytes.fetch_max((prev + cost) % SLOT, Relaxed);
        Some(Arc::new(Lease(self)))
    }

    pub(super) fn extra(self) -> Option<Arc<Lease>> {
        if self.background || dae_resident_core::resident_memory_pressure() {
            return None;
        }
        let lease = self.take(3);
        if lease.is_none() {
            self.budget.denied.fetch_add(1, Relaxed);
        }
        lease
    }

    pub(super) async fn first(self, deadline: time::Instant) -> Result<Arc<Lease>, String> {
        if self.background {
            return (!dae_resident_core::resident_memory_pressure())
                .then(|| self.take(2))
                .flatten()
                .ok_or_else(|| "DNS prefetch budget unavailable".to_owned());
        }
        let end = deadline.min(time::Instant::now() + FIRST_WAIT);
        if let Some(lease) = self.take(4) {
            return Ok(lease);
        }
        self.budget.queued.fetch_add(1, Relaxed);
        loop {
            let ready = self.budget.released.notified();
            tokio::pin!(ready);
            ready.as_mut().enable();
            if let Some(lease) = self.take(4) {
                return Ok(lease);
            }
            if time::timeout_at(end, ready).await.is_err() || time::Instant::now() >= end {
                self.budget.expired.fetch_add(1, Relaxed);
                return Err("DNS upstream admission deadline expired".into());
            }
        }
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        self.0.budget.usage.fetch_sub(SLOT + self.0.bytes, Relaxed);
        self.0.budget.released.notify_one();
    }
}

pub(super) fn handoff() {
    GLOBAL.handoffs.fetch_add(1, Relaxed);
}

pub(super) fn prefetch_available(profile: ResidentDnsResourceProfile) -> bool {
    !dae_resident_core::resident_memory_pressure()
        && Request::new(profile, 512, true).fits(GLOBAL.usage.load(Relaxed), 2)
}

pub(super) fn background() -> bool {
    CURRENT.try_with(|l| l.0.background).unwrap_or(false)
}
pub(crate) fn current() -> Option<Arc<Lease>> {
    CURRENT.try_with(Arc::clone).ok()
}

pub(crate) fn nested() -> Result<Option<Arc<Lease>>, ()> {
    CURRENT
        .try_with(|l| l.0.extra().map(Some).ok_or(()))
        .unwrap_or(Ok(None))
}

pub(crate) async fn scoped<F: std::future::Future>(slot: Option<Arc<Lease>>, task: F) -> F::Output {
    if let Some(lease) = slot {
        CURRENT.scope(lease, task).await
    } else {
        task.await
    }
}

pub(crate) fn metrics() -> Value {
    let n = GLOBAL.usage.load(Relaxed);
    let slots = ResidentDnsResourceProfile::selected().upstream_inflight_limit();
    serde_json::json!({"active":n/SLOT,"estimatedBytes":n%SLOT,"limit":slots,"byteLimit":slots*80*1024,
        "peak":GLOBAL.peak.load(Relaxed),"peakBytes":GLOBAL.peak_bytes.load(Relaxed),
        "extraDenied":GLOBAL.denied.load(Relaxed),"queued":GLOBAL.queued.load(Relaxed),
        "queueExpired":GLOBAL.expired.load(Relaxed),"handoffs":GLOBAL.handoffs.load(Relaxed)})
}

pub(crate) fn handshake(context: ProxyDnsRequestContext) -> ProxyDnsRequestContext {
    ProxyDnsRequestContext::from_deadline(
        context
            .deadline()
            .min(time::Instant::now() + Duration::from_secs(4)),
    )
}

#[cfg(test)]
#[path = "../../tests/unit/runtime/budget.rs"]
mod tests;

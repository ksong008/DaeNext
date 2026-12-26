use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::Waker;
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use super::{ProductUiReclaimHooks, ProductUiRuntime};
use crate::ProductHttpMetrics;

const PRODUCT_UI_RECLAIM_ACK_TIMEOUT: Duration = Duration::from_secs(1);
const PRODUCT_UI_RECLAIM_FLUSH_RETRY: Duration = Duration::from_millis(200);
const PRODUCT_UI_RECLAIM_MAX_FLUSH_ATTEMPTS: u8 = 3;

#[derive(Debug)]
pub(super) struct ProductUiReclaim {
    hooks: Arc<dyn ProductUiReclaimHooks>,
    desired_epoch: AtomicU64,
    completed_epoch: AtomicU64,
    active_workers: AtomicU64,
    expected_workers: AtomicU64,
    acknowledged_workers: AtomicU64,
    flush_failures: AtomicU64,
    flush_attempt_failures_total: AtomicU64,
    requested_total: AtomicU64,
    completed_total: AtomicU64,
    partial_total: AtomicU64,
    partial_epoch: AtomicU64,
    owner_retry: AtomicBool,
    state: Mutex<ProductUiReclaimState>,
}

#[derive(Debug, Default)]
struct ProductUiReclaimState {
    requested_at: Option<Instant>,
    wakers: Vec<(Waker, usize)>,
    last_result: Option<Value>,
}

impl ProductUiReclaim {
    pub(super) fn new(hooks: Arc<dyn ProductUiReclaimHooks>) -> Self {
        Self {
            hooks,
            desired_epoch: AtomicU64::new(0),
            completed_epoch: AtomicU64::new(0),
            active_workers: AtomicU64::new(0),
            expected_workers: AtomicU64::new(0),
            acknowledged_workers: AtomicU64::new(0),
            flush_failures: AtomicU64::new(0),
            flush_attempt_failures_total: AtomicU64::new(0),
            requested_total: AtomicU64::new(0),
            completed_total: AtomicU64::new(0),
            partial_total: AtomicU64::new(0),
            partial_epoch: AtomicU64::new(0),
            owner_retry: AtomicBool::new(false),
            state: Mutex::new(ProductUiReclaimState::default()),
        }
    }

    pub(super) fn request(&self) -> bool {
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        let desired = self.desired_epoch.load(Ordering::Acquire);
        if desired != self.completed_epoch.load(Ordering::Acquire) {
            return false;
        }
        let epoch = desired.saturating_add(1);
        self.acknowledged_workers.store(0, Ordering::Relaxed);
        self.flush_failures.store(0, Ordering::Relaxed);
        self.expected_workers.store(
            self.active_workers.load(Ordering::Acquire),
            Ordering::Relaxed,
        );
        self.partial_epoch.store(0, Ordering::Relaxed);
        self.owner_retry.store(false, Ordering::Relaxed);
        state.requested_at = Some(Instant::now());
        self.requested_total.fetch_add(1, Ordering::Relaxed);
        self.desired_epoch.store(epoch, Ordering::Release);
        // Workers sharing an HTTP queue share a single broadcast. Never
        // invoke a wake callback with the reclaim state locked.
        let wakers = state
            .wakers
            .iter()
            .map(|(w, _)| w.clone())
            .collect::<Vec<_>>();
        drop(state);
        for waker in wakers {
            waker.wake();
        }
        true
    }

    pub(super) fn register(self: &Arc<Self>) -> ProductUiReclaimWorker {
        let binding = self.hooks.bind_control_plane_thread();
        let _state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        let last_epoch = self.desired_epoch.load(Ordering::Acquire);
        self.active_workers.fetch_add(1, Ordering::AcqRel);
        ProductUiReclaimWorker {
            reclaim: Arc::clone(self),
            last_epoch,
            waker: None,
            binding,
            flush_attempts: 0,
            next_flush_attempt: None,
        }
    }

    fn acknowledge(
        &self,
        runtime: &ProductUiRuntime,
        metrics: &ProductHttpMetrics,
        epoch: u64,
        flush_failed: bool,
    ) {
        if flush_failed {
            self.flush_failures.fetch_add(1, Ordering::Relaxed);
        }
        self.acknowledged_workers.fetch_add(1, Ordering::AcqRel);
        self.finish_if_ready(runtime, metrics, epoch);
    }

    pub(super) fn observe(&self, runtime: &ProductUiRuntime, metrics: &ProductHttpMetrics) {
        let epoch = self.desired_epoch.load(Ordering::Acquire);
        if epoch == self.completed_epoch.load(Ordering::Acquire) {
            return;
        }
        self.finish_if_ready(runtime, metrics, epoch);
        if epoch == self.completed_epoch.load(Ordering::Acquire)
            || self.partial_epoch.load(Ordering::Acquire) == epoch
        {
            return;
        }
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        if epoch == self.desired_epoch.load(Ordering::Acquire)
            && epoch != self.completed_epoch.load(Ordering::Acquire)
            && state
                .requested_at
                .is_some_and(|at| at.elapsed() >= PRODUCT_UI_RECLAIM_ACK_TIMEOUT)
            && self
                .partial_epoch
                .compare_exchange(0, epoch, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
        {
            self.partial_total.fetch_add(1, Ordering::Relaxed);
            state.last_result = Some(json!({
                "epoch": epoch,
                "status": "partial",
                "reason": "worker_ack_timeout",
                "expectedWorkers": self.expected_workers.load(Ordering::Relaxed),
                "acknowledgedWorkers": self.acknowledged_workers.load(Ordering::Relaxed),
                "flushFailures": self.flush_failures.load(Ordering::Relaxed),
            }));
        }
    }

    fn finish_if_ready(
        &self,
        runtime: &ProductUiRuntime,
        metrics: &ProductHttpMetrics,
        epoch: u64,
    ) {
        let expected = self.expected_workers.load(Ordering::Acquire);
        let acknowledged = self.acknowledged_workers.load(Ordering::Acquire);
        if acknowledged < expected {
            return;
        }
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        if epoch != self.desired_epoch.load(Ordering::Acquire)
            || epoch == self.completed_epoch.load(Ordering::Acquire)
        {
            return;
        }
        let expected = self.expected_workers.load(Ordering::Acquire);
        let acknowledged = self.acknowledged_workers.load(Ordering::Acquire);
        let flush_failures = self.flush_failures.load(Ordering::Relaxed);
        let owner_drained = runtime.owner_drained(metrics);
        if owner_drained {
            self.hooks.release_idle_caches();
        }
        let (status, detail) = if owner_drained && flush_failures == 0 {
            let request = self.hooks.request_control_plane_reclaim();
            let status = if request.get("status").and_then(Value::as_str) == Some("requested") {
                "requested"
            } else {
                "fail"
            };
            (status, request)
        } else if !owner_drained {
            self.owner_retry.store(true, Ordering::Release);
            (
                "cancelled",
                json!({
                    "operation": "control_plane_arena_purge",
                    "reason": "owner_became_active",
                }),
            )
        } else {
            if self.partial_epoch.swap(epoch, Ordering::Relaxed) != epoch {
                self.partial_total.fetch_add(1, Ordering::Relaxed);
            }
            (
                "partial",
                json!({
                    "operation": "control_plane_arena_purge",
                    "reason": "worker_tcache_flush_failed",
                    "flushFailures": flush_failures,
                }),
            )
        };
        state.last_result = Some(json!({
            "epoch": epoch,
            "status": status,
            "expectedWorkers": expected,
            "acknowledgedWorkers": acknowledged,
            "flushFailures": flush_failures,
            "ownerDrained": owner_drained,
            "detail": detail,
        }));
        self.completed_total.fetch_add(1, Ordering::Relaxed);
        self.completed_epoch.store(epoch, Ordering::Release);
        drop(state);
        runtime.wake_maintenance();
    }

    pub(super) fn pending_deadline(&self) -> Option<Option<Instant>> {
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let epoch = self.desired_epoch.load(Ordering::Acquire);
        if epoch == self.completed_epoch.load(Ordering::Acquire) {
            return None;
        }
        if epoch == self.partial_epoch.load(Ordering::Acquire) {
            return Some(None);
        }
        Some(
            state
                .requested_at
                .map(|at| at + PRODUCT_UI_RECLAIM_ACK_TIMEOUT),
        )
    }

    pub(super) fn owner_retry_pending(&self) -> bool {
        self.owner_retry.load(Ordering::Acquire)
    }

    pub(super) fn snapshot(&self) -> Value {
        let last_result = self
            .state
            .lock()
            .ok()
            .and_then(|state| state.last_result.clone());
        json!({
            "epoch": self.desired_epoch.load(Ordering::Relaxed),
            "completedEpoch": self.completed_epoch.load(Ordering::Relaxed),
            "requestedTotal": self.requested_total.load(Ordering::Relaxed),
            "completedTotal": self.completed_total.load(Ordering::Relaxed),
            "partialTotal": self.partial_total.load(Ordering::Relaxed),
            "flushAttemptFailuresTotal": self.flush_attempt_failures_total.load(Ordering::Relaxed),
            "activeWorkers": self.active_workers.load(Ordering::Relaxed),
            "expectedWorkers": self.expected_workers.load(Ordering::Relaxed),
            "acknowledgedWorkers": self.acknowledged_workers.load(Ordering::Relaxed),
            "last": last_result,
        })
    }
}

pub struct ProductUiReclaimWorker {
    reclaim: Arc<ProductUiReclaim>,
    last_epoch: u64,
    waker: Option<Waker>,
    binding: Result<Option<u32>, String>,
    flush_attempts: u8,
    next_flush_attempt: Option<Instant>,
}

impl ProductUiReclaimWorker {
    pub fn set_waker(&mut self, waker: Waker) {
        let mut state = self.reclaim.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(old) = self.waker.take() {
            state.remove_waker(&old);
        }
        if let Some((_, count)) = state.wakers.iter_mut().find(|(w, _)| w.will_wake(&waker)) {
            *count += 1;
        } else {
            state.wakers.push((waker.clone(), 1));
        }
        self.waker = Some(waker);
    }

    /// Check the published epoch again immediately before sleeping. Retry
    /// deadlines override pending work, otherwise a failing flush spins.
    pub fn next_poll(&self) -> Option<Instant> {
        self.next_flush_attempt.or_else(|| {
            (self.reclaim.desired_epoch.load(Ordering::Acquire) > self.last_epoch)
                .then(Instant::now)
        })
    }

    pub fn poll(&mut self, runtime: &ProductUiRuntime, metrics: &ProductHttpMetrics) {
        self.poll_at(runtime, metrics, Instant::now());
    }

    pub(super) fn poll_at(
        &mut self,
        runtime: &ProductUiRuntime,
        metrics: &ProductHttpMetrics,
        now: Instant,
    ) {
        let epoch = self.reclaim.desired_epoch.load(Ordering::Acquire);
        if epoch > self.last_epoch && self.next_flush_attempt.is_none_or(|next| now >= next) {
            if self.binding.is_err() {
                self.binding = self.reclaim.hooks.bind_control_plane_thread();
            }
            let flush_failed =
                self.binding.is_err() || self.reclaim.hooks.flush_current_thread_cache().is_err();
            self.flush_attempts += 1;
            if flush_failed {
                self.reclaim
                    .flush_attempt_failures_total
                    .fetch_add(1, Ordering::Relaxed);
                if self.flush_attempts < PRODUCT_UI_RECLAIM_MAX_FLUSH_ATTEMPTS {
                    self.next_flush_attempt = Some(now + PRODUCT_UI_RECLAIM_FLUSH_RETRY);
                    self.reclaim.observe(runtime, metrics);
                    return;
                }
            }
            self.next_flush_attempt = None;
            self.flush_attempts = 0;
            self.last_epoch = epoch;
            self.reclaim
                .acknowledge(runtime, metrics, epoch, flush_failed);
        }
        self.reclaim.observe(runtime, metrics);
    }
}

impl ProductUiReclaimState {
    fn remove_waker(&mut self, waker: &Waker) {
        self.wakers.retain_mut(|(w, n)| {
            if w.will_wake(waker) {
                *n -= 1;
            }
            *n != 0
        });
    }
}

impl Drop for ProductUiReclaimWorker {
    fn drop(&mut self) {
        let mut state = self
            .reclaim
            .state
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if let Some(waker) = self.waker.take() {
            state.remove_waker(&waker);
        }
        let desired = self.reclaim.desired_epoch.load(Ordering::Acquire);
        if desired > self.last_epoch {
            let _ = self.reclaim.expected_workers.try_update(
                Ordering::AcqRel,
                Ordering::Acquire,
                |expected| Some(expected.saturating_sub(1)),
            );
        }
        self.reclaim.active_workers.fetch_sub(1, Ordering::AcqRel);
        if desired > self.last_epoch {
            let remaining = state.wakers.first().map(|(w, _)| w.clone());
            drop(state);
            if let Some(waker) = remaining {
                waker.wake();
            }
        }
    }
}

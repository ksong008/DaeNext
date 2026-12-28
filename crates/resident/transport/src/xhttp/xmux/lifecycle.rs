use std::sync::atomic::AtomicI32;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use super::{XhttpXmuxStateSignal, XhttpXmuxStateWait};

static NEXT_XHTTP_XMUX_MANAGER_GENERATION: AtomicU64 = AtomicU64::new(1);

pub struct XhttpXmuxManagerLifecycle {
    generation: u64,
    closing: AtomicBool,
    opening: AtomicUsize,
    pending: Mutex<Vec<Arc<AtomicI32>>>,
    state_signal: XhttpXmuxStateSignal,
}

pub struct XhttpXmuxOpeningLease {
    pub(super) pending: Option<Arc<AtomicI32>>,
    lifecycle: Arc<XhttpXmuxManagerLifecycle>,
    generation: u64,
}

pub struct XhttpXmuxManagerHandle<M> {
    pub manager: Arc<tokio::sync::Mutex<M>>,
    pub lifecycle: Arc<XhttpXmuxManagerLifecycle>,
}

impl XhttpXmuxManagerLifecycle {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            generation: NEXT_XHTTP_XMUX_MANAGER_GENERATION.fetch_add(1, Ordering::Relaxed),
            closing: AtomicBool::new(false),
            opening: AtomicUsize::new(0),
            pending: Mutex::default(),
            state_signal: XhttpXmuxStateSignal::new(),
        })
    }

    pub(super) fn least_pending(&self) -> Option<Arc<AtomicI32>> {
        self.pending
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .min_by_key(|slot| slot.load(Ordering::Acquire))
            .cloned()
    }

    pub(super) fn reserve_dial(self: &Arc<Self>, track: bool) -> Option<XhttpXmuxOpeningLease> {
        if self.is_closing() {
            return None;
        }
        self.opening.fetch_add(1, Ordering::AcqRel);
        if self.is_closing() {
            self.release_opening();
            return None;
        }
        let pending = track.then(|| {
            let count = Arc::new(AtomicI32::new(0));
            self.pending
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push(Arc::clone(&count));
            count
        });
        self.state_signal.notify();
        Some(XhttpXmuxOpeningLease {
            pending,
            lifecycle: Arc::clone(self),
            generation: self.generation,
        })
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    pub fn opening(&self) -> usize {
        self.opening.load(Ordering::Acquire)
    }

    pub fn is_closing(&self) -> bool {
        self.closing.load(Ordering::Acquire)
    }

    pub fn close(&self) {
        self.closing.store(true, Ordering::Release);
        self.state_signal.notify();
    }

    pub fn notify(&self) {
        self.state_signal.notify();
    }

    pub fn waiter(&self, deadline: Option<Instant>) -> XhttpXmuxStateWait {
        self.state_signal.waiter(deadline)
    }

    pub fn signal(&self) -> XhttpXmuxStateSignal {
        self.state_signal.clone()
    }

    fn release_opening(&self) {
        let previous = self.opening.fetch_sub(1, Ordering::AcqRel);
        debug_assert!(previous > 0, "xHTTP xmux opening lease underflow");
        self.state_signal.notify();
    }
}

impl XhttpXmuxOpeningLease {
    pub fn is_current(&self) -> bool {
        self.generation == self.lifecycle.generation && !self.lifecycle.is_closing()
    }
}

impl Drop for XhttpXmuxOpeningLease {
    fn drop(&mut self) {
        if let Some(count) = &self.pending {
            self.lifecycle
                .pending
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .retain(|slot| !Arc::ptr_eq(count, slot));
        }
        self.lifecycle.release_opening();
    }
}

impl<M> XhttpXmuxManagerHandle<M> {
    pub fn new(build: impl FnOnce(Arc<XhttpXmuxManagerLifecycle>) -> M) -> Self {
        let lifecycle = XhttpXmuxManagerLifecycle::new();
        let manager = Arc::new(tokio::sync::Mutex::new(build(Arc::clone(&lifecycle))));
        Self { manager, lifecycle }
    }
}

impl<M> Clone for XhttpXmuxManagerHandle<M> {
    fn clone(&self) -> Self {
        Self {
            manager: Arc::clone(&self.manager),
            lifecycle: Arc::clone(&self.lifecycle),
        }
    }
}

#[cfg(test)]
#[path = "../../../tests/unit/xhttp/xmux/lifecycle.rs"]
mod tests;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::Instant;

use super::{XhttpXmuxStateSignal, XhttpXmuxStateWait};

static NEXT_XHTTP_XMUX_MANAGER_GENERATION: AtomicU64 = AtomicU64::new(1);

pub struct XhttpXmuxManagerLifecycle {
    generation: u64,
    closing: AtomicBool,
    opening: AtomicUsize,
    state_signal: XhttpXmuxStateSignal,
}

pub struct XhttpXmuxOpeningLease {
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
            state_signal: XhttpXmuxStateSignal::new(),
        })
    }

    pub fn reserve_opening(self: &Arc<Self>) -> Option<XhttpXmuxOpeningLease> {
        if self.is_closing() {
            return None;
        }
        self.opening.fetch_add(1, Ordering::AcqRel);
        if self.is_closing() {
            self.release_opening();
            return None;
        }
        self.state_signal.notify();
        Some(XhttpXmuxOpeningLease {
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

    #[cfg(test)]
    pub fn generation(&self) -> u64 {
        self.generation
    }
}

impl Drop for XhttpXmuxOpeningLease {
    fn drop(&mut self) {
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
#[path = "../../../tests/unit/xhttp/xmux/lifecycle/tests.rs"]
mod tests;

use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

pub trait ProductShutdownWakeHook: Send + Sync {
    fn wake(&self);
}

#[derive(Default)]
pub struct NoopProductShutdownWakeHook;

impl ProductShutdownWakeHook for NoopProductShutdownWakeHook {
    fn wake(&self) {}
}

pub struct ProductShutdown {
    requested: AtomicBool,
    ready: AtomicBool,
    signal: AtomicI32,
    wake_lock: Mutex<()>,
    wake: Condvar,
    hooks: Mutex<Vec<Arc<dyn ProductShutdownWakeHook>>>,
}

impl std::fmt::Debug for ProductShutdown {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ProductShutdown")
            .field("requested", &self.requested.load(Ordering::Relaxed))
            .field("ready", &self.ready.load(Ordering::Relaxed))
            .field("signal", &self.signal.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

impl Default for ProductShutdown {
    fn default() -> Self {
        Self::with_wake_hook(Arc::new(NoopProductShutdownWakeHook))
    }
}

impl ProductShutdown {
    pub fn with_wake_hook(hook: Arc<dyn ProductShutdownWakeHook>) -> Self {
        Self {
            requested: AtomicBool::new(false),
            ready: AtomicBool::new(false),
            signal: AtomicI32::new(0),
            wake_lock: Mutex::new(()),
            wake: Condvar::new(),
            hooks: Mutex::new(vec![hook]),
        }
    }

    pub fn register_wake_hook(&self, hook: Arc<dyn ProductShutdownWakeHook>) {
        let mut hooks = self
            .hooks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if self.is_requested() {
            drop(hooks);
            hook.wake();
        } else {
            hooks.push(hook);
        }
    }

    pub fn request(&self, signal: i32) -> bool {
        let guard = self
            .wake_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if self.requested.load(Ordering::Acquire) {
            return false;
        }
        self.signal.store(signal, Ordering::Release);
        self.ready.store(false, Ordering::Release);
        self.requested.store(true, Ordering::Release);
        drop(guard);
        self.wake.notify_all();
        let hooks = std::mem::take(
            &mut *self
                .hooks
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        );
        for hook in hooks {
            hook.wake();
        }
        true
    }

    pub fn is_requested(&self) -> bool {
        self.requested.load(Ordering::Acquire)
    }

    pub fn mark_ready(&self) -> bool {
        if self.is_requested() {
            return false;
        }
        self.ready.store(true, Ordering::Release);
        true
    }

    pub fn is_ready(&self) -> bool {
        self.ready.load(Ordering::Acquire) && !self.is_requested()
    }

    pub fn signal(&self) -> Option<i32> {
        self.is_requested()
            .then(|| self.signal.load(Ordering::Acquire))
            .filter(|signal| *signal != 0)
    }

    pub fn wait_timeout(&self, timeout: Duration) -> bool {
        if self.is_requested() {
            return true;
        }
        let guard = self
            .wake_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let _ = self
            .wake
            .wait_timeout_while(guard, timeout, |_| !self.is_requested())
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.is_requested()
    }
}

#[cfg(test)]
#[path = "../tests/unit/shutdown/tests.rs"]
mod tests;

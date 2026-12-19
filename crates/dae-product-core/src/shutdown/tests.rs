use super::*;
use std::sync::atomic::AtomicU64;
use std::thread;

struct CountingWakeHook(AtomicU64);

impl ProductShutdownWakeHook for CountingWakeHook {
    fn wake(&self) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

#[test]
fn shutdown_request_is_idempotent_and_wakes_waiters() {
    let hook = Arc::new(CountingWakeHook(AtomicU64::new(0)));
    let shutdown = Arc::new(ProductShutdown::with_wake_hook(hook.clone()));
    let waiter = Arc::clone(&shutdown);
    let joined = thread::spawn(move || waiter.wait_timeout(Duration::from_secs(2)));
    thread::sleep(Duration::from_millis(10));
    assert!(shutdown.request(15));
    assert!(!shutdown.request(2));
    assert!(joined.join().unwrap());
    assert_eq!(shutdown.signal(), Some(15));
    assert_eq!(hook.0.load(Ordering::Relaxed), 1);
}

#[test]
fn registered_hooks_wake_once_even_after_shutdown_was_requested() {
    let shutdown = ProductShutdown::default();
    let early = Arc::new(CountingWakeHook(AtomicU64::new(0)));
    shutdown.register_wake_hook(early.clone());
    assert!(shutdown.request(15));
    let late = Arc::new(CountingWakeHook(AtomicU64::new(0)));
    shutdown.register_wake_hook(late.clone());
    assert!(!shutdown.request(15));
    assert_eq!(early.0.load(Ordering::Relaxed), 1);
    assert_eq!(late.0.load(Ordering::Relaxed), 1);
}

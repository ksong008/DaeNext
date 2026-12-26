use super::*;

#[test]
fn dynamic_interface_polling_is_fast_only_while_recovery_is_pending() {
    assert_eq!(interval(false, true, false), Duration::from_secs(2));
    assert_eq!(interval(true, false, false), Duration::from_millis(250));
    assert_eq!(interval(true, true, false), Duration::from_secs(1));
    assert_eq!(interval(true, true, true), Duration::from_millis(250));
}

#[test]
fn stop_unparks_interface_monitor_before_poll_deadline() {
    let stop = std::sync::Arc::new(AtomicBool::new(false));
    let worker_stop = stop.clone();
    let (ready, started) = std::sync::mpsc::channel();
    let worker = thread::spawn(move || {
        ready.send(()).unwrap();
        sleep_interruptibly(&worker_stop, Duration::from_secs(10));
    });
    started.recv().unwrap();
    let stopping = Instant::now();
    stop.store(true, Ordering::Relaxed);
    worker.thread().unpark();
    worker.join().unwrap();
    assert!(stopping.elapsed() < Duration::from_millis(200));
}

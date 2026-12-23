use super::*;
use std::sync::mpsc;

#[test]
fn stop_epoch_supersedes_an_apply_that_was_already_waiting() {
    let coordinator = Arc::new(RuntimeApplyCoordinator::new());
    let first = coordinator
        .begin_apply(RuntimeApplyIntent::ApiReload)
        .unwrap();
    let (waiting_tx, waiting_rx) = mpsc::channel();
    let (resume_tx, resume_rx) = mpsc::channel();
    let waiting_coordinator = Arc::clone(&coordinator);
    let waiting = thread::spawn(move || {
        // The first check is before admission. The second is inside the
        // contended gate, after begin_apply_until captured the stop epoch.
        let checked = std::cell::Cell::new(false);
        waiting_coordinator
            .begin_apply_until(RuntimeApplyIntent::LocalControlReload, || {
                if checked.replace(true) {
                    waiting_tx.send(()).unwrap();
                    resume_rx.recv_timeout(APPLY_GATE_WAIT_TIMEOUT).unwrap();
                }
                None
            })
            .map(|permit| permit.finish("succeeded"))
    });
    waiting_rx.recv_timeout(APPLY_GATE_WAIT_TIMEOUT).unwrap();
    first.finish("succeeded");
    coordinator.begin_stop().unwrap().finish("stopped");
    // The waiter must reject the changed epoch even after stop_pending clears.
    resume_tx.send(()).unwrap();
    assert_eq!(
        waiting.join().unwrap().unwrap_err().to_string(),
        "runtime apply intent was superseded by stop"
    );
    assert_eq!(coordinator.summary()["lastResult"], json!("stopped"));
}

#[test]
fn pending_stop_waits_for_active_apply_and_rejects_new_apply() {
    let coordinator = Arc::new(RuntimeApplyCoordinator::with_gate_wait_timeout(
        Duration::from_millis(50),
    ));
    let active = coordinator
        .begin_apply(RuntimeApplyIntent::ApiReload)
        .unwrap();
    let stop_coordinator = Arc::clone(&coordinator);
    let stop = thread::spawn(move || {
        let permit = stop_coordinator.begin_stop()?;
        permit.finish("stopped");
        Ok::<(), String>(())
    });
    while coordinator.stop_pending.load(Ordering::Acquire) == 0 {
        thread::yield_now();
    }

    let started_at = Instant::now();
    let rejected = coordinator.begin_apply(RuntimeApplyIntent::LocalControlReload);
    assert!(matches!(
        rejected,
        Err(ref error) if error == "runtime apply intent was superseded by stop"
    ));
    assert!(started_at.elapsed() < Duration::from_millis(50));
    thread::sleep(Duration::from_millis(100));
    assert_eq!(coordinator.summary()["stopPending"], json!(1));

    active.finish("succeeded");
    stop.join().unwrap().unwrap();
    assert_eq!(coordinator.summary()["stopPending"], json!(0));
    let later = coordinator
        .begin_apply(RuntimeApplyIntent::LocalControlReload)
        .unwrap();
    later.finish("succeeded");
}

#[test]
fn begin_apply_rejects_after_gate_wait_timeout() {
    let coordinator = Arc::new(RuntimeApplyCoordinator::with_gate_wait_timeout(
        Duration::from_millis(150),
    ));
    let first = coordinator
        .begin_apply(RuntimeApplyIntent::ApiReload)
        .unwrap();
    let started_at = Instant::now();
    let rejected = coordinator.begin_apply(RuntimeApplyIntent::LocalControlReload);
    let elapsed = started_at.elapsed();
    let message = match rejected {
        Err(message) => message,
        Ok(_) => panic!("begin_apply should be rejected while the gate is busy"),
    };
    assert!(message.contains("gate busy") && message.contains("intent rejected"));
    assert!(elapsed >= Duration::from_millis(150));
    first.finish("succeeded");
    let later = coordinator
        .begin_apply(RuntimeApplyIntent::LocalControlReload)
        .unwrap();
    later.finish("succeeded");
    assert_eq!(coordinator.summary()["lastResult"], json!("succeeded"));
}

impl RuntimeApplyCoordinator {
    pub(super) fn with_gate_wait_timeout(timeout: Duration) -> Self {
        let mut coordinator = Self::new();
        coordinator.gate_wait_timeout = timeout;
        coordinator
    }
}

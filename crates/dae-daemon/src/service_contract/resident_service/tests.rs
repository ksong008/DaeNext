use super::{
    ResidentReloadWorker, ResidentWorkerCommand, try_acquire_reload_claim, wait_for_reload_progress,
};
use dae_core_types::reload::{RELOAD_DONE, RELOAD_ERROR, RELOAD_PROCESSING};
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::Duration;

fn test_root() -> PathBuf {
    // Unique per call: tests run in parallel and each one removes its
    // own tree, so a shared path would race between tests.
    static COUNTER: AtomicUsize = AtomicUsize::new(0);
    let unique = COUNTER.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!(
        "dae-daemon-reload-progress-test-{}-{unique}",
        std::process::id()
    ))
}

#[test]
fn reload_progress_read_failure_times_out_with_context_instead_of_ok() {
    let root = test_root();
    fs::create_dir_all(&root).unwrap();
    // A directory cannot be read as a progress file, so every read
    // attempt fails. This must surface as an error with context, not as
    // a fake "OK\n" success.
    let progress_dir = root.join("progress-as-directory");
    fs::create_dir_all(&progress_dir).unwrap();
    let err = wait_for_reload_progress(&progress_dir, Some(Duration::from_millis(50))).unwrap_err();
    assert!(err.contains("reload progress timed out"), "err: {err}");
    assert!(err.contains("failed to read"), "err: {err}");
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn reload_claim_serializes_the_full_progress_transaction() {
    let root = test_root();
    fs::create_dir_all(&root).unwrap();
    let progress_file = root.join("progress");
    let first = try_acquire_reload_claim(&progress_file)
        .unwrap()
        .expect("first reload must acquire the claim");
    assert!(try_acquire_reload_claim(&progress_file).unwrap().is_none());
    drop(first);
    assert!(try_acquire_reload_claim(&progress_file).unwrap().is_some());
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn resident_reload_worker_coalesces_to_one_pending_request() {
    let (command, receiver) = mpsc::sync_channel(1);
    let worker = ResidentReloadWorker {
        command,
        stopping: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        failure: Arc::new(Mutex::new(None)),
        join: None,
    };

    worker.request_reload().unwrap();
    worker.request_reload().unwrap();
    assert!(matches!(
        receiver.try_recv(),
        Ok(ResidentWorkerCommand::Reload)
    ));
    assert!(matches!(
        receiver.try_recv(),
        Err(mpsc::TryRecvError::Empty)
    ));
}

#[test]
fn reload_progress_recovers_from_transient_read_failure() {
    let root = test_root();
    fs::create_dir_all(&root).unwrap();
    // The daemon replaces the progress file; early reads fail while it
    // is not yet in place. The poller must keep waiting instead of
    // aborting or reporting success.
    let progress_file = root.join("progress.late");
    let writer_file = progress_file.clone();
    let writer = thread::spawn(move || {
        thread::sleep(Duration::from_millis(150));
        fs::write(&writer_file, [RELOAD_DONE, b'\n', b'O', b'K']).unwrap();
    });
    let result = wait_for_reload_progress(&progress_file, Some(Duration::from_secs(5))).unwrap();
    assert_eq!(result, "OK\n");
    writer.join().unwrap();
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn reload_progress_returns_done_or_error_content() {
    let root = test_root();
    fs::create_dir_all(&root).unwrap();
    let done_file = root.join("progress.done");
    fs::write(&done_file, [RELOAD_DONE, b'\n', b'O', b'K']).unwrap();
    assert_eq!(
        wait_for_reload_progress(&done_file, Some(Duration::from_secs(2))).unwrap(),
        "OK\n"
    );
    let error_file = root.join("progress.error");
    let mut error_bytes = vec![RELOAD_ERROR, b'\n'];
    error_bytes.extend_from_slice(b"boom");
    fs::write(&error_file, error_bytes).unwrap();
    let error = wait_for_reload_progress(&error_file, Some(Duration::from_secs(2))).unwrap_err();
    assert!(error.contains("boom"), "error = {error}");
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn reload_progress_times_out_while_still_processing() {
    let root = test_root();
    fs::create_dir_all(&root).unwrap();
    let progress_file = root.join("progress.processing");
    fs::write(&progress_file, [RELOAD_PROCESSING, b'\n']).unwrap();
    let err =
        wait_for_reload_progress(&progress_file, Some(Duration::from_millis(50))).unwrap_err();
    assert!(err.contains("reload progress timed out"), "err: {err}");
    // Reads succeeded here, so the timeout error must not carry a
    // read-failure context.
    assert!(!err.contains("failed to read"), "err: {err}");
    let _ = fs::remove_dir_all(&root);
}

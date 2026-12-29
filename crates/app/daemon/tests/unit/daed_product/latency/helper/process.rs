use super::*;

#[test]
fn stdout_reader_rejects_oversized_lines_without_unbounded_growth() {
    let (sender, receiver) = std::sync::mpsc::sync_channel(1);
    let reader = spawn_bounded_stdout_reader(io::Cursor::new(vec![b'x'; 33]), sender, 32);
    let message = receiver.recv_timeout(Duration::from_secs(1)).unwrap();
    assert!(message.unwrap_err().contains("exceeds 32 bytes"));
    reader.join().unwrap();
}

#[test]
fn stderr_reader_truncates_to_its_configured_limit() {
    let reader = spawn_bounded_stderr_reader(io::Cursor::new(vec![b'x'; 33]), 32);
    let output = reader.join().unwrap();
    assert!(output.starts_with(&"x".repeat(32)));
    assert!(output.ends_with("[stderr truncated]"));
}

#[test]
fn process_guard_reaps_an_unfinished_child() {
    let child = Command::new("sleep")
        .arg("30")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let pid = child.id();
    drop(LatencyProbeHelperProcess::new(child));
    let result = unsafe { libc::kill(pid as libc::pid_t, 0) };
    assert_eq!(result, -1);
    assert_eq!(io::Error::last_os_error().raw_os_error(), Some(libc::ESRCH));
}

#[test]
fn cancellation_escalates_and_reaps_while_caller_is_blocked() {
    use control_api::subscription::{LatencyAdmission, LatencyRequest};
    let dir = std::env::temp_dir().join(format!("probe-watchdog-{}", fastrand::u64(..)));
    let state = dir.join("fixture.db");
    ensure_state_schema(&state).unwrap();
    let conn = open_state_connection(&state).unwrap();
    conn.execute_batch("INSERT INTO nodes(id,link,name,address,protocol) VALUES(1,'socks://127.0.0.1:1','one','127.0.0.1','socks')").unwrap();
    let jobs = LatencyJobManager::default();
    let request =
        LatencyRequest::parse(br#"{"scope":"all","client_request_id":"watchdog"}"#).unwrap();
    let LatencyAdmission::Start(job, _) = jobs.admit(&state, 1, request).unwrap() else {
        panic!()
    };
    let mut child = Command::new("sh")
        .args(["-c", "trap '' TERM; printf x; exec sleep 30"])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let pid = child.id();
    child.stdout.take().unwrap().read_exact(&mut [0]).unwrap();
    let guard = LatencyProbeHelperProcess::new(child);
    let cancel = job.cancellation();
    let monitor = thread::spawn(move || guard.supervise(&cancel, Duration::from_secs(12)));
    conn.execute_batch("BEGIN IMMEDIATE").unwrap();
    let start = Instant::now();
    jobs.request_cancel(job.id()).unwrap();
    assert!(monitor.join().unwrap().is_err());
    assert!((Duration::from_secs(1)..Duration::from_secs(4)).contains(&start.elapsed()));
    assert_eq!(unsafe { libc::kill(pid as libc::pid_t, 0) }, -1);
    assert_eq!(io::Error::last_os_error().raw_os_error(), Some(libc::ESRCH));
    conn.execute_batch("ROLLBACK").unwrap();
    jobs.finish(job.id(), &state, None);
    let v = jobs.current_value();
    assert_eq!(v["status"], "cancelled");
    assert_eq!(v["forced"], true);
    assert_eq!(v["unfinished"], 1);
    fs::remove_dir_all(dir).unwrap();
}

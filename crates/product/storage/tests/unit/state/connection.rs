use super::*;

fn snapshot_fixture() -> (PathBuf, PathBuf, PathBuf) {
    let dir = std::env::temp_dir().join(format!(
        "daed-snapshot-{}-{}",
        std::process::id(),
        fastrand::u64(..)
    ));
    fs::create_dir(&dir).unwrap();
    let source = dir.join("state.db");
    let destination = dir.join("copy.db");
    fs::write(&source, b"snapshot").unwrap();
    (dir, source, destination)
}

#[test]
fn snapshot_retries_commit_burst_and_removes_stale_wal_after_checkpoint() {
    let (dir, source, destination) = snapshot_fixture();
    let wal = state_sidecar_path(&source, "-wal");
    let mut attempts = 0;
    copy_stable_snapshot(&source, &destination, |src, dst| {
        copy_database_files(src, dst)?;
        attempts += 1;
        match attempts {
            1 | 2 => fs::write(&wal, vec![1; attempts])?,
            3 => {
                fs::write(src, b"after checkpoint")?;
                fs::remove_file(&wal)?;
            }
            _ => {}
        }
        Ok(())
    })
    .unwrap();
    assert_eq!(attempts, 4);
    assert_eq!(fs::read(&destination).unwrap(), b"after checkpoint");
    assert!(!state_sidecar_path(&destination, "-wal").exists());
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn snapshot_gives_up_on_continuous_changes_and_never_retries_io_failures() {
    let (dir, source, destination) = snapshot_fixture();
    let mut attempts = 0;
    let error = copy_stable_snapshot(&source, &destination, |src, dst| {
        copy_database_files(src, dst)?;
        attempts += 1;
        fs::write(src, vec![1; attempts])
    })
    .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
    assert_eq!(attempts, 7);

    let mut failures = 0;
    let error = copy_stable_snapshot(&source, &destination, |_, _| {
        failures += 1;
        Err(io::ErrorKind::PermissionDenied.into())
    })
    .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    assert_eq!(failures, 1);
    fs::remove_dir_all(dir).unwrap();
}

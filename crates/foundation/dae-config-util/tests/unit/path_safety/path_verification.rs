use super::open_verified_in_sub_dir;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_TEST_ROOT: AtomicU64 = AtomicU64::new(0);

fn test_root() -> PathBuf {
    let root = std::env::temp_dir().join(format!(
        "dae-config-util-path-verification-{}-{}",
        std::process::id(),
        NEXT_TEST_ROOT.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).unwrap();
    root
}

#[test]
fn open_verified_accepts_in_scope_file() {
    let root = test_root();
    let dir = root.join("config");
    fs::create_dir_all(&dir).unwrap();
    let file = dir.join("good.dae");
    fs::write(&file, b"content").unwrap();
    let mut opened = open_verified_in_sub_dir(&file, &dir).unwrap();
    use std::io::Read;
    let mut text = String::new();
    opened.read_to_string(&mut text).unwrap();
    assert_eq!(text, "content");
    let _ = fs::remove_dir_all(&root);
}

#[cfg(unix)]
#[test]
fn open_verified_rejects_symlink_escape() {
    let root = test_root();
    let dir = root.join("config");
    fs::create_dir_all(&dir).unwrap();
    let secret = root.join("secret.dae");
    fs::write(&secret, b"secret").unwrap();
    let link = dir.join("evil.dae");
    std::os::unix::fs::symlink(&secret, &link).unwrap();
    assert!(
        open_verified_in_sub_dir(&link, &dir).is_err(),
        "symlink escape must be rejected"
    );
    let _ = fs::remove_dir_all(&root);
}

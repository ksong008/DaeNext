use super::*;

#[test]
fn private_staging_paths_are_unique_and_mode_0600() {
    let dir = std::env::temp_dir().join(format!(
        "daed-subscription-helper-staging-{}",
        fastrand::u64(..)
    ));
    let first = reserve_private_staging_path(&dir, 7, "response").unwrap();
    let second = reserve_private_staging_path(&dir, 7, "response").unwrap();
    assert_ne!(first, second);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&first).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    fs::remove_dir_all(dir).unwrap();
}

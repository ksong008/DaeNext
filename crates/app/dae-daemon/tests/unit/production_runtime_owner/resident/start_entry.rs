use super::*;

#[test]
fn resident_runtime_artifact_dir_uses_run_daed() {
    assert_eq!(
        resident_runtime_artifact_dir(42),
        PathBuf::from("/run/daed/runtime/42")
    );
}

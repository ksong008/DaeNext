use super::*;

#[test]
fn search_order_preserves_override_extra_system_and_xdg_precedence() {
    let dirs = asset_dirs_with_env("daed", [PathBuf::from("/config")], |key| match key {
        "DAE_LOCATION_ASSET" => Some("/assets".into()),
        "XDG_DATA_HOME" => Some("/data".into()),
        "XDG_DATA_DIRS" => Some("/shared::/usr/share".into()),
        _ => None,
    });
    assert_eq!(
        dirs,
        [
            "/assets",
            "/config",
            "/etc/daed",
            "/usr/local/share/daed",
            "/usr/share/daed",
            "/data/daed",
            "/shared/daed"
        ]
        .map(PathBuf::from)
    );
}

#[test]
fn empty_override_is_ignored_and_home_is_the_xdg_fallback() {
    let dirs = asset_dirs_with_env("daed", [], |key| match key {
        "DAE_LOCATION_ASSET" => Some("".into()),
        "HOME" => Some("/home/test".into()),
        _ => None,
    });
    assert_eq!(dirs.first().unwrap(), Path::new("/etc/daed"));
    assert_eq!(
        dirs.last().unwrap(),
        Path::new("/home/test/.local/share/daed")
    );
}

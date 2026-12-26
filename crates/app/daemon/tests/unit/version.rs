use super::*;

#[test]
fn compiled_product_identity_is_available() {
    let version = compile_time_version().unwrap_or("unknown");
    assert_ne!(version, "unknown");
    assert!(version.contains("daed rust-native product"), "{version}");
}

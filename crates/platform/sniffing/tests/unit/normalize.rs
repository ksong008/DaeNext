use super::*;
use std::borrow::Cow;

#[test]
fn normalize_domain_matches_normalization_edges() {
    assert_eq!(normalize_domain(" Example.COM:443 "), "example.com");
    assert_eq!(normalize_domain("example.com."), "example.com");
    assert_eq!(
        normalize_domain("[2606:4700:20::681a:d1f]"),
        "2606:4700:20::681a:d1f"
    );
    assert_eq!(normalize_domain("2001:db8::1"), "2001:db8::1");
    assert!(matches!(
        normalize_domain_cow("example.com"),
        Cow::Borrowed("example.com")
    ));
}

use super::*;

#[test]
fn insecure_override_survives_link_roundtrip() {
    for (query, expected) in [
        ("", None),
        ("insecure=", None),
        ("insecure=0", Some(false)),
        ("insecure=false", Some(false)),
        ("insecure=F", Some(false)),
        ("insecure=FALSE", Some(false)),
        ("insecure=False", Some(false)),
        ("insecure=1", Some(true)),
        ("insecure=true", Some(true)),
        ("insecure=T", Some(true)),
        ("insecure=TRUE", Some(true)),
        ("insecure=True", Some(true)),
    ] {
        let link = Hysteria2Link::parse(&format!("hy2://auth@example.com:443?{query}")).unwrap();
        assert_eq!(link.insecure, expected, "{query}");
        let exported = link.export_url();
        assert_eq!(exported.contains("insecure="), expected.is_some());
        assert_eq!(Hysteria2Link::parse(&exported).unwrap(), link);
    }
    assert!(Hysteria2Link::parse("hy2://auth@example.com:443?insecure=invalid").is_err());
}

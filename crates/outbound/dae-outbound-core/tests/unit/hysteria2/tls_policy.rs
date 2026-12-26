use super::*;

const PIN: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

#[test]
fn effective_policy_preserves_trust_and_pin_as_independent_dimensions() {
    let secure = Hysteria2TlsPolicy::from_node_and_global(Some(false), false, "").unwrap();
    let secure_pin = Hysteria2TlsPolicy::from_node_and_global(Some(false), false, PIN).unwrap();
    let insecure = Hysteria2TlsPolicy::from_node_and_global(Some(true), false, "").unwrap();
    let inherited_insecure_pin = Hysteria2TlsPolicy::from_node_and_global(None, true, PIN).unwrap();

    assert_eq!(secure.verification_label(), "webpki");
    assert_eq!(
        secure_pin.verification_label(),
        "webpki-and-pinned-raw-cert-sha256"
    );
    assert_eq!(insecure.verification_label(), "explicit-insecure");
    assert_eq!(
        inherited_insecure_pin.verification_label(),
        "pinned-raw-cert-sha256"
    );
}

#[test]
fn equivalent_pin_spellings_produce_the_same_effective_identity() {
    let colon_separated = PIN
        .as_bytes()
        .chunks(2)
        .map(|chunk| std::str::from_utf8(chunk).unwrap())
        .collect::<Vec<_>>()
        .join(":")
        .to_ascii_uppercase();
    let canonical =
        Hysteria2TlsIdentity::from_node_and_global("fixture.invalid", Some(false), false, PIN)
            .unwrap();
    let alternate = Hysteria2TlsIdentity::from_node_and_global(
        "fixture.invalid",
        Some(false),
        false,
        &colon_separated,
    )
    .unwrap();
    assert_eq!(canonical, alternate);
    assert_eq!(
        canonical.effective_identity_sha256(),
        alternate.effective_identity_sha256()
    );
}

#[test]
fn effective_identity_tracks_policy_and_pin_without_source_provenance() {
    let secure =
        Hysteria2TlsIdentity::from_node_and_global("fixture.invalid", Some(false), true, "")
            .unwrap();
    let same_secure =
        Hysteria2TlsIdentity::from_node_and_global("fixture.invalid", None, false, "").unwrap();
    let secure_pin =
        Hysteria2TlsIdentity::from_node_and_global("fixture.invalid", Some(false), true, PIN)
            .unwrap();
    let insecure =
        Hysteria2TlsIdentity::from_node_and_global("fixture.invalid", None, true, "").unwrap();

    assert_eq!(
        secure.effective_identity_sha256(),
        same_secure.effective_identity_sha256()
    );
    assert_ne!(
        secure.effective_identity_sha256(),
        secure_pin.effective_identity_sha256()
    );
    assert_ne!(
        secure.effective_identity_sha256(),
        insecure.effective_identity_sha256()
    );
}

#[test]
fn malformed_pin_is_rejected_before_transport_construction() {
    for pin in ["00", "not-a-hash", "--::"] {
        assert!(Hysteria2TlsPolicy::from_node_and_global(Some(false), false, pin).is_err());
    }
}

#[test]
fn invalid_server_name_is_rejected_before_transport_construction() {
    assert!(
        Hysteria2TlsIdentity::from_node_and_global("bad name", Some(false), false, "").is_err()
    );
}

#[test]
fn debug_output_redacts_the_configured_pin() {
    let policy = Hysteria2TlsPolicy::from_node_and_global(Some(false), false, PIN).unwrap();
    let rendered = format!("{policy:?}");
    assert!(rendered.contains("leaf_certificate_pin_configured: true"));
    assert!(!rendered.contains(PIN));
}

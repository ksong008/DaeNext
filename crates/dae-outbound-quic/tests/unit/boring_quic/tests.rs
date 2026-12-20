use foreign_types::ForeignTypeRef;
use std::io::Write;

use super::*;

#[test]
fn policy_rejects_empty_alpn_without_provider_fallback() {
    assert!(BoringQuicClientPolicy::new(Vec::<Vec<u8>>::new()).is_err());
}

#[test]
fn policy_keeps_verification_and_zero_rtt_explicit() {
    let policy = BoringQuicClientPolicy::new([b"h3".as_slice()])
        .unwrap()
        .allow_insecure(true)
        .zero_rtt(true);
    assert_eq!(
        policy.verification,
        BoringQuicVerificationPolicy::ExplicitInsecure
    );
    assert!(policy.zero_rtt);
    assert_eq!(policy.client_hello, BoringQuicClientHelloProfile::Generic);
}

#[test]
fn factory_builds_quinn_config_with_boring_crypto() {
    let policy = BoringQuicClientPolicy::new([b"h3".as_slice()]).unwrap();
    let system_ca = system_ca_snapshot().unwrap();
    let expected_store = system_ca.boring_store();
    let mut crypto = build_boring_quic_client_crypto(&policy).unwrap();

    assert_eq!(
        crypto.ctx_mut().cert_store().as_ptr(),
        expected_store.as_ptr()
    );
}

#[test]
fn cache_namespace_separates_verification_alpn_early_data_and_profile() {
    let base = BoringQuicClientPolicy::new([b"h3".as_slice()]).unwrap();
    let insecure = base.clone().allow_insecure(true);
    let other_alpn = BoringQuicClientPolicy::new([b"hysteria".as_slice()]).unwrap();
    let early = base.clone().zero_rtt(true);
    let chrome = base
        .clone()
        .client_hello_profile(BoringQuicClientHelloProfile::Chrome);
    let hybrid = base
        .clone()
        .client_hello_profile(BoringQuicClientHelloProfile::ChromeHybrid);

    let base_key = session_cache_namespace(&base, None);
    assert_ne!(
        session_cache_namespace(&chrome, None),
        session_cache_namespace(&hybrid, None),
    );
    for other in [insecure, other_alpn, early, chrome, hybrid] {
        assert_ne!(base_key, session_cache_namespace(&other, None));
    }
}

#[test]
fn webpki_policies_require_system_roots() {
    use BoringQuicVerificationPolicy::*;
    let pinned = |require_webpki| PinnedLeafSha256 {
        digest: [7; 32],
        require_webpki,
    };
    for policy in [SystemRoots, pinned(true)] {
        assert!(verification_requires_system_roots(&policy));
    }
    for policy in [
        ExplicitInsecure,
        PinnedCertChainSha256("pin".to_owned()),
        pinned(false),
    ] {
        assert!(!verification_requires_system_roots(&policy));
    }
}

fn compressed_certificate(plaintext: &[u8]) -> Vec<u8> {
    let mut compressed = Vec::new();
    {
        let mut writer = brotli::CompressorWriter::new(&mut compressed, 4096, 5, 22);
        writer.write_all(plaintext).unwrap();
        writer.flush().unwrap();
    }
    compressed
}

fn assert_rejected_certificate(compressed: &[u8], declared: usize) {
    let mut out = std::ptr::null_mut();
    let result = unsafe {
        decompress_brotli_certificate(
            std::ptr::null_mut(),
            &mut out,
            declared,
            compressed.as_ptr(),
            compressed.len(),
        )
    };
    assert_eq!(result, 0);
    assert!(out.is_null());
}

#[test]
fn brotli_certificate_decompression_rejects_declared_length_beyond_the_cap() {
    // uncompressed_len is peer-controlled; it must be rejected before any
    // decompression work happens (zip-bomb defence).
    let result = unsafe {
        decompress_brotli_certificate(
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            BORING_QUIC_MAX_DECOMPRESSED_CERTIFICATE_BYTES + 1,
            std::ptr::null(),
            0,
        )
    };
    assert_eq!(result, 0);
}

#[test]
fn brotli_certificate_decompression_rejects_expansion_beyond_the_cap() {
    // A stream that decompresses beyond the cap must fail even when the
    // declared length lies within it. 20 MiB of zeros compresses to a few
    // KB, so this is a true decompression bomb.
    let plaintext = vec![0_u8; 20 * 1024 * 1024];
    let compressed = compressed_certificate(&plaintext);
    assert!(
        compressed.len() < 64 * 1024,
        "fixture should be a real bomb"
    );
    assert_rejected_certificate(&compressed, BORING_QUIC_MAX_DECOMPRESSED_CERTIFICATE_BYTES);
}

#[test]
fn brotli_certificate_decompression_rejects_mismatched_length() {
    let plaintext = b"hello cert chain";
    assert_rejected_certificate(&compressed_certificate(plaintext), plaintext.len() + 1);
}

#[test]
fn cache_namespace_separates_system_ca_snapshots() {
    let policy = BoringQuicClientPolicy::new([b"h3".as_slice()]).unwrap();
    let first = SystemCaIdentity {
        path: "/etc/ssl/first.pem".into(),
        sha256: "11".repeat(32),
        trust_metadata_sha256: None,
        certificate_count: 1,
    };
    let second = SystemCaIdentity {
        path: "/etc/ssl/second.pem".into(),
        sha256: "22".repeat(32),
        trust_metadata_sha256: None,
        certificate_count: 2,
    };

    assert_ne!(
        session_cache_namespace(&policy, Some(&first)),
        session_cache_namespace(&policy, Some(&second))
    );
}

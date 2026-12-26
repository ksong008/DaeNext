use super::*;

fn generated_key() -> (Mldsa65VerifyKey, boring_sys::MLDSA65_private_key) {
    let mut encoded = vec![0_u8; MLDSA65_PUBLIC_KEY_BYTES];
    let mut seed = [0_u8; 32];
    let mut private_key = MaybeUninit::<boring_sys::MLDSA65_private_key>::uninit();
    let generated = unsafe {
        boring_sys::MLDSA65_generate_key(
            encoded.as_mut_ptr(),
            seed.as_mut_ptr(),
            private_key.as_mut_ptr(),
        )
    };
    assert_eq!(generated, 1);
    (Mldsa65VerifyKey::from_bytes(encoded).unwrap(), unsafe {
        private_key.assume_init()
    })
}

#[test]
fn parses_canonical_raw_url_base64_and_redacts_debug() {
    let (key, _) = generated_key();
    let encoded = key.canonical_base64().to_owned();
    let parsed = Mldsa65VerifyKey::parse_base64(&encoded).unwrap();

    assert_eq!(parsed, key);
    assert_eq!(encoded.len(), MLDSA65_PUBLIC_KEY_BASE64_BYTES);
    assert!(!encoded.contains('='));
    assert!(!format!("{parsed:?}").contains(&encoded));
}

#[test]
fn rejects_standard_base64_padding_and_wrong_lengths() {
    assert!(matches!(
        Mldsa65VerifyKey::parse_base64(&"A".repeat(MLDSA65_PUBLIC_KEY_BASE64_BYTES - 1)),
        Err(Mldsa65VerifyKeyError::InvalidEncodedLength { .. })
    ));
    assert!(matches!(
        Mldsa65VerifyKey::parse_base64(&format!(
            "{}=",
            "A".repeat(MLDSA65_PUBLIC_KEY_BASE64_BYTES - 1)
        )),
        Err(Mldsa65VerifyKeyError::InvalidBase64(_))
    ));
}

#[test]
fn verifies_mldsa65_with_empty_context() {
    let (key, private_key) = generated_key();
    let message = b"Reality transcript authentication";
    let mut signature = vec![0_u8; MLDSA65_SIGNATURE_BYTES];
    let signed = unsafe {
        boring_sys::MLDSA65_sign(
            signature.as_mut_ptr(),
            &private_key,
            message.as_ptr(),
            message.len(),
            std::ptr::null(),
            0,
        )
    };
    assert_eq!(signed, 1);
    assert!(key.verify(message, &signature));

    signature[0] ^= 1;
    assert!(!key.verify(message, &signature));
}

use super::*;

fn generated_key() -> (Mldsa65VerifyKey, aws_lc_rs::signature::PqdsaKeyPair) {
    use aws_lc_rs::signature::{KeyPair, ML_DSA_65_SIGNING, PqdsaKeyPair};
    let private_key = PqdsaKeyPair::generate(&ML_DSA_65_SIGNING).unwrap();
    let public_key =
        Mldsa65VerifyKey::from_bytes(private_key.public_key().as_ref().to_vec()).unwrap();
    (public_key, private_key)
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
    assert_eq!(
        private_key.sign(message, &mut signature).unwrap(),
        signature.len()
    );
    assert!(key.verify(message, &signature));

    signature[0] ^= 1;
    assert!(!key.verify(message, &signature));
}

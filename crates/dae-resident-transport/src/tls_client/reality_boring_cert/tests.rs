use super::*;
use std::mem::MaybeUninit;

#[test]
fn reality_cert_match_requires_auth_key_hmac_signature() {
    let auth_key = [7_u8; 32];
    let pubkey = [9_u8; ED25519_PUBLIC_KEY_LEN];
    let signature = hmac_sha512(&auth_key, &pubkey).unwrap();

    assert!(reality_cert_signature_matches_auth_key(
        &pubkey, &signature, &auth_key
    ));

    let mut wrong_key = auth_key;
    wrong_key[0] ^= 1;
    assert!(!reality_cert_signature_matches_auth_key(
        &pubkey, &signature, &wrong_key
    ));
}

#[test]
fn reality_cert_match_rejects_invalid_signature_length() {
    let auth_key = [7_u8; 32];
    let pubkey = [9_u8; ED25519_PUBLIC_KEY_LEN];
    let signature = [0_u8; REALITY_CERT_SIGNATURE_LEN - 1];

    assert!(!reality_cert_signature_matches_auth_key(
        &pubkey, &signature, &auth_key
    ));
}

#[test]
fn reality_pqv_verifies_exact_official_transcript_message() {
    let mut encoded_public_key =
        vec![0_u8; dae_outbound_stream::shared_transport::MLDSA65_PUBLIC_KEY_BYTES];
    let mut seed = [0_u8; 32];
    let mut private_key = MaybeUninit::<boring_sys::MLDSA65_private_key>::uninit();
    let generated = unsafe {
        boring_sys::MLDSA65_generate_key(
            encoded_public_key.as_mut_ptr(),
            seed.as_mut_ptr(),
            private_key.as_mut_ptr(),
        )
    };
    assert_eq!(generated, 1);
    let private_key = unsafe { private_key.assume_init() };
    let verify_key = Mldsa65VerifyKey::from_bytes(encoded_public_key).unwrap();
    let public_key = [9_u8; ED25519_PUBLIC_KEY_LEN];
    let auth_key = [7_u8; 32];
    let transcript = RealityBoringTranscript {
        client_hello: vec![1, 0, 0, 3, 1, 2, 3],
        server_hello: vec![2, 0, 0, 2, 4, 5],
    };
    let mut authenticated = Vec::new();
    authenticated.extend_from_slice(&public_key);
    authenticated.extend_from_slice(&transcript.client_hello);
    authenticated.extend_from_slice(&transcript.server_hello);
    let message = hmac_sha512(&auth_key, &authenticated).unwrap();
    let mut signature = vec![0_u8; dae_outbound_stream::shared_transport::MLDSA65_SIGNATURE_BYTES];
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
    assert!(reality_mldsa65_signature_matches(
        &verify_key,
        &public_key,
        &auth_key,
        &transcript,
        &signature,
    ));

    let mut wrong_transcript = transcript;
    wrong_transcript.server_hello[4] ^= 1;
    assert!(!reality_mldsa65_signature_matches(
        &verify_key,
        &public_key,
        &auth_key,
        &wrong_transcript,
        &signature,
    ));
}

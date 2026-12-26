use super::*;

#[test]
fn cached_context_derivation_matches_blake3_wire_key() {
    let psk = [0x31_u8; 16];
    let salt = [0x72_u8; 8];
    let mut material = Vec::from(psk);
    material.extend_from_slice(&salt);

    assert_eq!(
        derive_session_subkey(&psk, &salt),
        blake3::derive_key(SESSION_SUBKEY_CONTEXT, &material)
    );
}

use super::*;

#[test]
fn byte_context_matches_public_blake3_for_utf8_contexts() {
    for (context, material) in [
        (b"VLESS".as_slice(), b"material".as_slice()),
        (b"test context".as_slice(), b"".as_slice()),
        (b"large context".as_slice(), &[7_u8; 1500][..]),
    ] {
        assert_eq!(
            derive_key_bytes(context, material),
            blake3::derive_key(std::str::from_utf8(context).unwrap(), material)
        );
    }
}

#[test]
fn binary_context_is_stable_and_not_lossily_reencoded() {
    let context = [0xff, 0x00, 0x80, b'V', b'L', b'E', b'S', b'S'];
    let material = [0x5a; 64];
    let derived = derive_key_bytes(&context, &material);
    assert_eq!(
        derived,
        [
            0x4b, 0x2d, 0x28, 0xa8, 0x53, 0xdc, 0x82, 0x7c, 0x74, 0x6c, 0xae, 0xb9, 0x2b, 0x9f,
            0x67, 0x34, 0x5c, 0xa5, 0xaa, 0x8f, 0xf6, 0xd0, 0x21, 0x83, 0xf3, 0x29, 0xa2, 0x0a,
            0xdc, 0x3f, 0x9a, 0xb0,
        ]
    );
    assert_ne!(
        derived,
        blake3::derive_key(&String::from_utf8_lossy(&context), &material)
    );
}

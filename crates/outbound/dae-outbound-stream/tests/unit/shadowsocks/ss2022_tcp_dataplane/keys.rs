use super::increment_nonce_le_12;

#[test]
fn nonce_increment_is_little_endian_with_full_carry() {
    let mut nonce = [0_u8; 12];
    increment_nonce_le_12(&mut nonce);
    assert_eq!(nonce, [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);

    nonce = [0xff, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    increment_nonce_le_12(&mut nonce);
    assert_eq!(nonce, [0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);

    nonce = [0xff; 12];
    increment_nonce_le_12(&mut nonce);
    assert_eq!(nonce, [0; 12]);
}

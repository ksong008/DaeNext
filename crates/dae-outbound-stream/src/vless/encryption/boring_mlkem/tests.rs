use super::*;

#[test]
fn boring_mlkem_round_trip_has_fixed_wire_lengths() {
    let (public, private) = DecapsulationKey::generate();
    let encapsulation = EncapsulationKey::from_encoded(&public).unwrap();
    let (ciphertext, sender_secret) = encapsulation.encapsulate();
    let receiver_secret = private.decapsulate(&ciphertext).unwrap();
    assert_eq!(ciphertext.len(), CIPHERTEXT_BYTES);
    assert_eq!(sender_secret.as_bytes(), receiver_secret.as_bytes());
}

#[test]
fn boring_mlkem_rejects_trailing_or_short_public_key() {
    assert!(EncapsulationKey::from_encoded(&[0_u8; PUBLIC_KEY_BYTES - 1]).is_err());
    let (mut public, _) = DecapsulationKey::generate();
    public[0] ^= 0xff;
    let mut trailing = public.to_vec();
    trailing.push(0);
    assert!(EncapsulationKey::from_encoded(&trailing).is_err());
}

#[test]
fn boring_mlkem_rejects_wrong_ciphertext_length() {
    let (_, private) = DecapsulationKey::generate();
    assert!(private.decapsulate(&[0_u8; CIPHERTEXT_BYTES - 1]).is_err());
}

#[test]
fn boring_seed_round_trip_preserves_decapsulation_interoperability() {
    let mut public = [0_u8; PUBLIC_KEY_BYTES];
    let mut seed = [0_u8; 64];
    let mut generated_private = MaybeUninit::<MLKEM768_private_key>::zeroed();
    unsafe {
        MLKEM768_generate_key(
            public.as_mut_ptr(),
            seed.as_mut_ptr(),
            generated_private.as_mut_ptr(),
        );
    }
    let generated_private = DecapsulationKey {
        key: SecretKey(unsafe { generated_private.assume_init() }),
    };
    let mut restored_private = MaybeUninit::<MLKEM768_private_key>::zeroed();
    let restored = unsafe {
        boring_sys::MLKEM768_private_key_from_seed(
            restored_private.as_mut_ptr(),
            seed.as_ptr(),
            seed.len(),
        )
    };
    assert_eq!(restored, 1);
    let restored_private = DecapsulationKey {
        key: SecretKey(unsafe { restored_private.assume_init() }),
    };
    let encapsulation = EncapsulationKey::from_encoded(&public).unwrap();
    let (ciphertext, sender_secret) = encapsulation.encapsulate();
    let generated_secret = generated_private.decapsulate(&ciphertext).unwrap();
    let restored_secret = restored_private.decapsulate(&ciphertext).unwrap();
    assert_eq!(sender_secret.as_bytes(), generated_secret.as_bytes());
    assert_eq!(generated_secret.as_bytes(), restored_secret.as_bytes());
}

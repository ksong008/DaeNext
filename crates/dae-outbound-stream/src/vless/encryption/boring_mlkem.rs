//! Small, audited Rust boundary for the vendor BoringSSL ML-KEM-768 API.
//!
//! The opaque BoringSSL key layouts intentionally never cross this module.
//! Only the protocol's fixed-size encoded public key, ciphertext, and shared
//! secret are exposed to VLESS Encryption. Secret-bearing buffers are cleared
//! through BoringSSL's constant-time memory wipe before being dropped.

use boring_sys::{
    MLKEM768_decap, MLKEM768_encap, MLKEM768_generate_key, MLKEM768_parse_public_key,
    MLKEM768_private_key, MLKEM768_public_key,
};
use std::io::{Error, ErrorKind, Result};
use std::mem::MaybeUninit;

pub(crate) const PUBLIC_KEY_BYTES: usize = 1184;
pub(crate) const CIPHERTEXT_BYTES: usize = 1088;
pub(crate) const SHARED_SECRET_BYTES: usize = 32;

struct SecretKey(MLKEM768_private_key);

impl Drop for SecretKey {
    fn drop(&mut self) {
        unsafe {
            boring_sys::OPENSSL_cleanse(
                (&mut self.0 as *mut MLKEM768_private_key).cast(),
                std::mem::size_of::<MLKEM768_private_key>(),
            );
        }
    }
}

struct PublicKey(MLKEM768_public_key);

impl Drop for PublicKey {
    fn drop(&mut self) {
        unsafe {
            boring_sys::OPENSSL_cleanse(
                (&mut self.0 as *mut MLKEM768_public_key).cast(),
                std::mem::size_of::<MLKEM768_public_key>(),
            );
        }
    }
}

pub(crate) struct EncapsulationKey {
    key: PublicKey,
}

pub(crate) struct SharedSecret([u8; SHARED_SECRET_BYTES]);

impl SharedSecret {
    pub(crate) fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl Drop for SharedSecret {
    fn drop(&mut self) {
        unsafe {
            boring_sys::OPENSSL_cleanse(self.0.as_mut_ptr().cast(), self.0.len());
        }
    }
}

impl EncapsulationKey {
    pub(crate) fn from_encoded(encoded: &[u8]) -> Result<Self> {
        if encoded.len() != PUBLIC_KEY_BYTES {
            return Err(Error::new(
                ErrorKind::InvalidInput,
                "VLESS ML-KEM-768 public key length mismatch",
            ));
        }
        let mut key = MaybeUninit::<MLKEM768_public_key>::zeroed();
        let mut cbs = boring_sys::CBS {
            data: encoded.as_ptr(),
            len: encoded.len(),
        };
        let ok = unsafe { MLKEM768_parse_public_key(key.as_mut_ptr(), &mut cbs) };
        if ok != 1 || cbs.len != 0 {
            return Err(Error::new(
                ErrorKind::InvalidInput,
                "invalid VLESS ML-KEM-768 public key",
            ));
        }
        Ok(Self {
            key: PublicKey(unsafe { key.assume_init() }),
        })
    }

    pub(crate) fn encapsulate(&self) -> Result<([u8; CIPHERTEXT_BYTES], SharedSecret)> {
        let mut ciphertext = [0_u8; CIPHERTEXT_BYTES];
        let mut secret = [0_u8; SHARED_SECRET_BYTES];
        unsafe { MLKEM768_encap(ciphertext.as_mut_ptr(), secret.as_mut_ptr(), &self.key.0) };
        Ok((ciphertext, SharedSecret(secret)))
    }
}

pub(crate) struct DecapsulationKey {
    key: SecretKey,
}

impl DecapsulationKey {
    pub(crate) fn generate() -> Result<([u8; PUBLIC_KEY_BYTES], Self)> {
        let mut public = [0_u8; PUBLIC_KEY_BYTES];
        let mut private = MaybeUninit::<MLKEM768_private_key>::zeroed();
        unsafe {
            MLKEM768_generate_key(
                public.as_mut_ptr(),
                std::ptr::null_mut(),
                private.as_mut_ptr(),
            )
        };
        Ok((
            public,
            Self {
                key: SecretKey(unsafe { private.assume_init() }),
            },
        ))
    }

    pub(crate) fn decapsulate(&self, ciphertext: &[u8]) -> Result<SharedSecret> {
        if ciphertext.len() != CIPHERTEXT_BYTES {
            return Err(Error::new(
                ErrorKind::InvalidInput,
                "VLESS ML-KEM-768 ciphertext length mismatch",
            ));
        }
        let mut secret = [0_u8; SHARED_SECRET_BYTES];
        let ok = unsafe {
            MLKEM768_decap(
                secret.as_mut_ptr(),
                ciphertext.as_ptr(),
                ciphertext.len(),
                &self.key.0,
            )
        };
        if ok != 1 {
            return Err(Error::new(
                ErrorKind::InvalidData,
                "VLESS ML-KEM-768 decapsulation failed",
            ));
        }
        Ok(SharedSecret(secret))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn boring_mlkem_round_trip_has_fixed_wire_lengths() {
        let (public, private) = DecapsulationKey::generate().unwrap();
        let encapsulation = EncapsulationKey::from_encoded(&public).unwrap();
        let (ciphertext, sender_secret) = encapsulation.encapsulate().unwrap();
        let receiver_secret = private.decapsulate(&ciphertext).unwrap();
        assert_eq!(ciphertext.len(), CIPHERTEXT_BYTES);
        assert_eq!(sender_secret.as_ref(), receiver_secret.as_ref());
    }

    #[test]
    fn boring_mlkem_rejects_trailing_or_short_public_key() {
        assert!(EncapsulationKey::from_encoded(&[0_u8; PUBLIC_KEY_BYTES - 1]).is_err());
        let (mut public, _) = DecapsulationKey::generate().unwrap();
        public[0] ^= 0xff;
        let mut trailing = public.to_vec();
        trailing.push(0);
        assert!(EncapsulationKey::from_encoded(&trailing).is_err());
    }

    #[test]
    fn boring_mlkem_rejects_wrong_ciphertext_length() {
        let (_, private) = DecapsulationKey::generate().unwrap();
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
        let (ciphertext, sender_secret) = encapsulation.encapsulate().unwrap();
        let generated_secret = generated_private.decapsulate(&ciphertext).unwrap();
        let restored_secret = restored_private.decapsulate(&ciphertext).unwrap();
        assert_eq!(sender_secret.as_ref(), generated_secret.as_ref());
        assert_eq!(generated_secret.as_ref(), restored_secret.as_ref());
    }
}

//! Safe access to AWS-LC's combined TLS CBC encryption and authentication.

#![deny(unsafe_op_in_unsafe_fn)]

use aws_lc_sys as ffi;
use zeroize::Zeroizing;

mod rsa;
pub use rsa::encrypt_rsa_premaster;

pub const BLOCK_LEN: usize = 16;
pub const MAC_LEN: usize = 20;

#[derive(Debug)]
pub struct RecordError;

pub struct SealingKey(RecordKey);
pub struct OpeningKey(RecordKey);

struct RecordKey(Box<ffi::EVP_AEAD_CTX>);

// SAFETY: the context has a fixed address and is owned by a single key.
// Calling AWS-LC on this context always requires exclusive access.
unsafe impl Send for RecordKey {}
unsafe impl Sync for RecordKey {}

impl RecordKey {
    fn new(
        key: &[u8],
        mac_key: &[u8],
        direction: ffi::evp_aead_direction_t,
    ) -> Result<Self, RecordError> {
        if mac_key.len() != MAC_LEN || !matches!(key.len(), 16 | 32) {
            return Err(RecordError);
        }
        let mut material = Zeroizing::new([0; MAC_LEN + 32]);
        let material = &mut material[..MAC_LEN + key.len()];
        let mut context = Self(Box::default());
        material[..MAC_LEN].copy_from_slice(mac_key);
        material[MAC_LEN..].copy_from_slice(key);
        // SAFETY: the selected AEAD pointers are static and the context is
        // zero-initialized. The key input is MAC key followed by AES key.
        let ok = unsafe {
            let algorithm = if key.len() == 16 {
                ffi::EVP_aead_aes_128_cbc_sha1_tls()
            } else {
                ffi::EVP_aead_aes_256_cbc_sha1_tls()
            };
            ffi::EVP_AEAD_CTX_init_with_direction(
                &mut *context.0,
                algorithm,
                material.as_ptr(),
                material.len(),
                0,
                direction,
            )
        };
        check_result(ok)?;
        Ok(context)
    }
}

impl Drop for RecordKey {
    fn drop(&mut self) {
        let context: *mut ffi::EVP_AEAD_CTX = &mut *self.0;
        // SAFETY: we exclusively own the initialized or zeroed allocation.
        unsafe {
            ffi::EVP_AEAD_CTX_cleanup(context);
            ffi::OPENSSL_cleanse(context.cast(), size_of::<ffi::EVP_AEAD_CTX>());
        }
    }
}

impl SealingKey {
    pub fn new(key: &[u8], mac_key: &[u8]) -> Result<Self, RecordError> {
        RecordKey::new(key, mac_key, ffi::evp_aead_direction_t_evp_aead_seal).map(Self)
    }

    pub fn seal_in_place(
        &mut self,
        iv: &[u8; BLOCK_LEN],
        aad: &[u8; 11],
        buffer: &mut [u8],
        plaintext_len: usize,
    ) -> Result<usize, RecordError> {
        if plaintext_len > buffer.len() {
            return Err(RecordError);
        }
        let mut written = 0;
        let ptr = buffer.as_mut_ptr();
        // SAFETY: exact aliasing is supported by AWS-LC. Input and output
        // lengths fit the allocated slice, and the IV and AAD are disjoint.
        let ok = unsafe {
            ffi::EVP_AEAD_CTX_seal(
                &*self.0.0,
                ptr,
                &mut written,
                buffer.len(),
                iv.as_ptr(),
                iv.len(),
                ptr,
                plaintext_len,
                aad.as_ptr(),
                aad.len(),
            )
        };
        check_result(ok)?;
        Ok(written)
    }
}

impl OpeningKey {
    pub fn new(key: &[u8], mac_key: &[u8]) -> Result<Self, RecordError> {
        RecordKey::new(key, mac_key, ffi::evp_aead_direction_t_evp_aead_open).map(Self)
    }

    pub fn open_in_place(
        &mut self,
        iv: &[u8; BLOCK_LEN],
        aad: &[u8; 11],
        buffer: &mut [u8],
    ) -> Result<usize, RecordError> {
        let mut written = 0;
        let ptr = buffer.as_mut_ptr();
        // SAFETY: exact aliasing is supported by AWS-LC. Input and output
        // lengths fit the allocated slice, and the IV and AAD are disjoint.
        let ok = unsafe {
            ffi::EVP_AEAD_CTX_open(
                &*self.0.0,
                ptr,
                &mut written,
                buffer.len(),
                iv.as_ptr(),
                iv.len(),
                ptr,
                buffer.len(),
                aad.as_ptr(),
                aad.len(),
            )
        };
        check_result(ok)?;
        Ok(written)
    }
}

fn check_result(ok: i32) -> Result<(), RecordError> {
    if ok == 1 {
        Ok(())
    } else {
        // SAFETY: this clears the current thread's AWS-LC error queue.
        unsafe { ffi::ERR_clear_error() };
        Err(RecordError)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tls12_cbc_authenticates_records_and_rejects_modifications() {
        for key in [&[0x10; 16][..], &[0x20; 32][..]] {
            let mac = [0x30; MAC_LEN];
            let mut sealer = SealingKey::new(key, &mac).unwrap();
            let mut opener = OpeningKey::new(key, &mac).unwrap();
            for (index, size) in [0, 1, 11, 12, 16, 16384]
                .into_iter()
                .enumerate()
            {
                let iv = [index as u8; BLOCK_LEN];
                let aad = [index as u8; 11];
                let mut record = vec![0; size + MAC_LEN + BLOCK_LEN];
                record[..size].fill(0xa0);
                let sealed = sealer
                    .seal_in_place(&iv, &aad, &mut record, size)
                    .unwrap();
                record.truncate(sealed);
                let mut corrupt = record.clone();
                corrupt[0] ^= 1;
                assert!(
                    opener
                        .open_in_place(&iv, &aad, &mut corrupt)
                        .is_err()
                );
                assert!(
                    opener
                        .open_in_place(&iv, &[0xff; 11], &mut record.clone())
                        .is_err()
                );
                let opened = opener
                    .open_in_place(&iv, &aad, &mut record)
                    .unwrap();
                assert_eq!(opened, size);
                assert!(
                    record[..opened]
                        .iter()
                        .all(|byte| *byte == 0xa0)
                );
            }
        }
    }
}

use std::ptr::{NonNull, null_mut};

use aws_lc_sys as ffi;

use super::{RecordError, check_result};

struct Certificate(NonNull<ffi::X509>);
struct EncryptContext(NonNull<ffi::EVP_PKEY_CTX>);

impl Drop for Certificate {
    fn drop(&mut self) {
        // SAFETY: this is the owned X509 returned by d2i_X509.
        unsafe { ffi::X509_free(self.0.as_ptr()) };
    }
}

impl Drop for EncryptContext {
    fn drop(&mut self) {
        // SAFETY: this is the owned context returned by EVP_PKEY_CTX_new.
        unsafe { ffi::EVP_PKEY_CTX_free(self.0.as_ptr()) };
    }
}

/// Encrypt the TLS 1.2 RSA premaster secret for an already verified leaf.
/// The leaf must permit key encipherment when it contains a Key Usage extension.
pub fn encrypt_rsa_premaster(der: &[u8], secret: &[u8; 48]) -> Result<Vec<u8>, RecordError> {
    let mut input = der.as_ptr();
    let len = der
        .len()
        .try_into()
        .map_err(|_| RecordError)?;
    // SAFETY: the DER slice remains live and AWS-LC may advance its pointer.
    let cert = unsafe { ffi::d2i_X509(null_mut(), &mut input, len) };
    check_result(i32::from(!cert.is_null()))?;
    let cert = Certificate(NonNull::new(cert).ok_or(RecordError)?);
    if input != der.as_ptr().wrapping_add(der.len()) {
        return Err(RecordError);
    }
    // SAFETY: the certificate owns the borrowed key until after the encryption
    // context has been dropped. Each return code is checked before continuing.
    unsafe {
        let cert = cert.0.as_ptr();
        let flags = ffi::X509_get_extension_flags(cert);
        if flags & ffi::EXFLAG_INVALID as u32 != 0
            || (flags & ffi::EXFLAG_KUSAGE as u32 != 0
                && ffi::X509_get_key_usage(cert) & ffi::KU_KEY_ENCIPHERMENT as u32 == 0)
        {
            return Err(RecordError);
        }
        let key = ffi::X509_get0_pubkey(cert);
        if key.is_null() || ffi::EVP_PKEY_id(key) != ffi::EVP_PKEY_RSA {
            return Err(RecordError);
        }
        if !(2048..=8192).contains(&ffi::EVP_PKEY_bits(key)) {
            return Err(RecordError);
        }
        let context = NonNull::new(ffi::EVP_PKEY_CTX_new(key, null_mut()))
            .map(EncryptContext)
            .ok_or(RecordError)?;
        let mut written = ffi::EVP_PKEY_size(key) as usize;
        let mut ciphertext = vec![0; written];
        let context_ptr = context.0.as_ptr();
        check_result(ffi::EVP_PKEY_encrypt_init(context_ptr))?;
        check_result(ffi::EVP_PKEY_CTX_set_rsa_padding(
            context_ptr,
            ffi::RSA_PKCS1_PADDING,
        ))?;
        check_result(ffi::EVP_PKEY_encrypt(
            context_ptr,
            ciphertext.as_mut_ptr(),
            &mut written,
            secret.as_ptr(),
            secret.len(),
        ))?;
        ciphertext.truncate(written);
        Ok(ciphertext)
    }
}

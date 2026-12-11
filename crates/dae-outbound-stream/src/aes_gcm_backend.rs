#[cfg(feature = "experiment-aws-lc-encryption")]
use aws_lc_rs::aead::{self, Aad, LessSafeKey, Nonce, UnboundKey};
#[cfg(not(feature = "experiment-aws-lc-encryption"))]
use boring::aead::{AeadCtx, Algorithm};

pub(crate) struct AesGcm {
    #[cfg(feature = "experiment-aws-lc-encryption")]
    key: LessSafeKey,
    #[cfg(not(feature = "experiment-aws-lc-encryption"))]
    key: AeadCtx,
}

impl AesGcm {
    pub(crate) fn aes128(key: &[u8]) -> Result<Self, String> {
        #[cfg(feature = "experiment-aws-lc-encryption")]
        let key = UnboundKey::new(&aead::AES_128_GCM, key).map(LessSafeKey::new);
        #[cfg(not(feature = "experiment-aws-lc-encryption"))]
        let key = AeadCtx::new_default_tag(&Algorithm::aes_128_gcm(), key);
        key.map(|key| Self { key }).map_err(|err| err.to_string())
    }

    pub(crate) fn aes256(key: &[u8]) -> Result<Self, String> {
        #[cfg(feature = "experiment-aws-lc-encryption")]
        let key = UnboundKey::new(&aead::AES_256_GCM, key).map(LessSafeKey::new);
        #[cfg(not(feature = "experiment-aws-lc-encryption"))]
        let key = AeadCtx::new_default_tag(&Algorithm::aes_256_gcm(), key);
        key.map(|key| Self { key }).map_err(|err| err.to_string())
    }

    pub(crate) fn seal_in_place_mut(
        &mut self,
        nonce: &[u8],
        payload: &mut [u8],
        tag: &mut [u8],
        aad: &[u8],
    ) -> Result<(), ()> {
        #[cfg(feature = "experiment-aws-lc-encryption")]
        {
            if tag.len() != aead::MAX_TAG_LEN {
                return Err(());
            }
            let nonce = Nonce::try_assume_unique_for_key(nonce).map_err(|_| ())?;
            let sealed_tag = self
                .key
                .seal_in_place_separate_tag(nonce, Aad::from(aad), payload)
                .map_err(|_| ())?;
            tag.copy_from_slice(sealed_tag.as_ref());
            Ok(())
        }
        #[cfg(not(feature = "experiment-aws-lc-encryption"))]
        self.key
            .seal_in_place_mut(nonce, payload, tag, aad)
            .map(|_| ())
            .map_err(|_| ())
    }

    pub(crate) fn open_in_place_mut(
        &mut self,
        nonce: &[u8],
        payload: &mut [u8],
        tag: &[u8],
        aad: &[u8],
    ) -> Result<(), ()> {
        #[cfg(feature = "experiment-aws-lc-encryption")]
        {
            if tag.len() != aead::MAX_TAG_LEN {
                return Err(());
            }
            let nonce = Nonce::try_assume_unique_for_key(nonce).map_err(|_| ())?;
            self.key
                .open_in_place_separate_tag(nonce, Aad::from(aad), tag, payload)
                .map(|_| ())
                .map_err(|_| ())
        }
        #[cfg(not(feature = "experiment-aws-lc-encryption"))]
        self.key
            .open_in_place_mut(nonce, payload, tag, aad)
            .map_err(|_| ())
    }
}

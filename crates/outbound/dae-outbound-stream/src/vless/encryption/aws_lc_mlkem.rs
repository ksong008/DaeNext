use aws_lc_rs::kem::{self, ML_KEM_768, SharedSecret};
use std::io::{Error, ErrorKind, Result};

const PUBLIC_KEY_BYTES: usize = 1184;
const CIPHERTEXT_BYTES: usize = 1088;

pub(crate) struct EncapsulationKey(kem::EncapsulationKey);
pub(crate) struct DecapsulationKey(kem::DecapsulationKey);

impl EncapsulationKey {
    pub(crate) fn from_encoded(encoded: &[u8]) -> Result<Self> {
        kem::EncapsulationKey::new(&ML_KEM_768, encoded)
            .map(Self)
            .map_err(|_| {
                Error::new(
                    ErrorKind::InvalidInput,
                    "invalid VLESS ML-KEM-768 public key",
                )
            })
    }

    pub(crate) fn encapsulate(&self) -> Result<([u8; CIPHERTEXT_BYTES], SharedSecret)> {
        let (ciphertext, secret) = self
            .0
            .encapsulate()
            .map_err(|_| Error::other("VLESS ML-KEM-768 encapsulation failed"))?;
        let ciphertext = ciphertext
            .as_ref()
            .try_into()
            .map_err(|_| Error::other("VLESS ML-KEM-768 ciphertext length mismatch"))?;
        Ok((ciphertext, secret))
    }
}

impl DecapsulationKey {
    pub(crate) fn generate() -> Result<([u8; PUBLIC_KEY_BYTES], Self)> {
        let key = kem::DecapsulationKey::generate(&ML_KEM_768)
            .map_err(|_| Error::other("VLESS ML-KEM-768 key generation failed"))?;
        let public = key
            .encapsulation_key()
            .and_then(|key| key.key_bytes())
            .map_err(|_| Error::other("VLESS ML-KEM-768 public key export failed"))?;
        let public = public
            .as_ref()
            .try_into()
            .map_err(|_| Error::other("VLESS ML-KEM-768 public key length mismatch"))?;
        Ok((public, Self(key)))
    }

    pub(crate) fn decapsulate(&self, ciphertext: &[u8]) -> Result<SharedSecret> {
        if ciphertext.len() != CIPHERTEXT_BYTES {
            return Err(Error::new(
                ErrorKind::InvalidInput,
                "VLESS ML-KEM-768 ciphertext length mismatch",
            ));
        }
        self.0.decapsulate(ciphertext.into()).map_err(|_| {
            Error::new(
                ErrorKind::InvalidData,
                "VLESS ML-KEM-768 decapsulation failed",
            )
        })
    }
}

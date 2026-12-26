use std::sync::OnceLock;

use rustls::client::EchGreaseConfig;
use rustls::crypto::aws_lc_rs::hpke::DH_KEM_X25519_HKDF_SHA256_AES_128;
use rustls::crypto::hpke::Hpke;
use rustls::{ClientConfig, Error};

pub fn with_chrome_ech_grease(config: ClientConfig) -> Result<ClientConfig, Error> {
    static GREASE: OnceLock<EchGreaseConfig> = OnceLock::new();
    let grease = if let Some(grease) = GREASE.get() {
        grease
    } else {
        let suite = DH_KEM_X25519_HKDF_SHA256_AES_128;
        let (key, _) = suite.generate_key_pair()?;
        GREASE.get_or_init(|| EchGreaseConfig::new(suite, key))
    };
    Ok(config.with_ech_grease(grease.clone()))
}

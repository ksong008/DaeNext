mod client;
mod ech_grease;
mod https_client;
mod system_ca;
mod trust_anchor_retry;

pub use client::{TlsClientError, TlsClientErrorKind};
pub use ech_grease::with_chrome_ech_grease;
pub use https_client::{connect_https_async, connect_https_sync};
pub use system_ca::{
    SYSTEM_CA_BUNDLE_PATHS, SystemCaError, SystemCaIdentity, SystemCaSnapshot,
    invalidate_system_ca_snapshot, refresh_system_ca_snapshot, system_ca_snapshot,
};
pub use trust_anchor_retry::{TrustAnchorRetry, select_trusted_id};

pub fn node_ca_root_store(certificate_der: &[u8]) -> Result<rustls::RootCertStore, rustls::Error> {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(rustls::pki_types::CertificateDer::from(certificate_der))?;
    Ok(roots)
}

mod client;
mod system_ca;
mod trust_anchor_retry;

pub use client::{
    BoringTlsOrigin, BoringTlsVerification, TlsClientError, TlsClientErrorKind,
    build_boring_tls_context, build_boring_tls_context_with_alpn,
    build_boring_tls_context_with_system_ca, configure_boring_tls_client, connect_boring_tls_async,
    connect_boring_tls_sync,
};
pub use system_ca::{
    SYSTEM_CA_BUNDLE_PATHS, SystemCaError, SystemCaIdentity, SystemCaSnapshot,
    invalidate_system_ca_snapshot, refresh_system_ca_snapshot, system_ca_snapshot,
};
pub use trust_anchor_retry::TrustAnchorRetry;

/// Build an isolated trust store for a single configured DER CA.
pub fn node_ca_root_store(der: &[u8]) -> Result<boring::x509::store::X509Store, &'static str> {
    use boring::x509::{X509, store::X509StoreBuilder};
    use foreign_types::ForeignType;
    let ca = X509::from_der(der).map_err(|_| "invalid node CA")?;
    // SAFETY: ca owns the X509 for the full call. BoringSSL only borrows it.
    if ca.to_der().map_err(|_| "invalid node CA")? != der
        || unsafe { boring_sys::X509_check_ca(ca.as_ptr()) } != 1
    {
        return Err("expected a single DER CA certificate");
    }
    let mut store = X509StoreBuilder::new().map_err(|_| "create node CA store")?;
    store.add_cert(ca).map_err(|_| "install node CA")?;
    Ok(store.build())
}

mod client;
mod https_client;
mod system_ca;
mod trust_anchor_retry;

pub use client::{
    BoringTlsVerification, TlsClientError, TlsClientErrorKind, build_boring_tls_context,
    build_boring_tls_context_with_alpn, build_boring_tls_context_with_system_ca,
    configure_boring_tls_client, connect_boring_tls_async, connect_boring_tls_sync,
};
pub use https_client::{connect_https_async, connect_https_sync};
pub use system_ca::{
    SYSTEM_CA_BUNDLE_PATHS, SystemCaError, SystemCaIdentity, SystemCaSnapshot,
    invalidate_system_ca_snapshot, refresh_system_ca_snapshot, system_ca_snapshot,
};
pub use trust_anchor_retry::TrustAnchorRetry;

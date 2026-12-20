use std::sync::{Arc, Mutex};

use dae_tls::{SystemCaIdentity, SystemCaSnapshot};
use rustls::ClientConfig;

#[cfg(test)]
#[path = "../../../../tests/unit/runtime/transport/wire/quic_tls/tests.rs"]
mod tests;

#[derive(Clone, Default)]
pub struct DnsQuicSessionCache(Arc<Mutex<Option<CachedConfig>>>);

struct CachedConfig {
    ca: SystemCaIdentity,
    alpn: String,
    quic: quinn::ClientConfig,
}

pub fn new_dns_quic_session_cache() -> DnsQuicSessionCache {
    DnsQuicSessionCache::default()
}

impl DnsQuicSessionCache {
    pub(in crate::runtime) fn clear(&self) {
        let mut guard = self.0.lock().unwrap_or_else(|err| err.into_inner());
        guard.take();
        self.0.clear_poison();
    }

    pub(super) fn client_config(
        &self,
        alpn: &str,
        snapshot: &SystemCaSnapshot,
    ) -> Result<quinn::ClientConfig, String> {
        let mut guard = self
            .0
            .lock()
            .map_err(|_| "DNS QUIC TLS config cache is poisoned")?;
        if let Some(entry) = &*guard
            && entry.ca == *snapshot.identity()
            && entry.alpn == alpn
        {
            return Ok(entry.quic.clone());
        }
        if alpn.is_empty() || alpn.len() > u8::MAX as usize {
            return Err("invalid DNS QUIC ALPN length".into());
        }
        let mut tls = ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|err| format!("configure DNS QUIC TLS versions: {err}"))?
        .with_root_certificates(Arc::clone(snapshot.rustls_roots()))
        .with_no_client_auth();
        tls.alpn_protocols = vec![alpn.as_bytes().to_vec()];
        let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls)
            .map_err(|err| format!("build DNS QUIC TLS config: {err}"))?;
        let config = quinn::ClientConfig::new(Arc::new(crypto));
        *guard = Some(CachedConfig {
            ca: snapshot.identity().clone(),
            alpn: alpn.to_owned(),
            quic: config.clone(),
        });
        Ok(config)
    }
}

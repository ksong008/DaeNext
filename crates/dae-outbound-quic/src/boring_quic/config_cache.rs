use super::*;
use dae_netutil::IndexedCache;
use std::sync::{Mutex, OnceLock, Weak};

struct Entry {
    policy: BoringQuicClientPolicy,
    ca: Option<SystemCaIdentity>,
    sessions: Option<Weak<dyn quinn_boring::SessionCache>>,
    config: quinn::ClientConfig,
    crypto: Arc<quinn_boring::ClientConfig>,
}
static CONFIGS: OnceLock<Mutex<IndexedCache<Entry>>> = OnceLock::new();

pub(super) fn client_config(
    policy: &BoringQuicClientPolicy,
    transport: Arc<quinn::TransportConfig>,
    sessions: Option<BoringQuicSessionCache>,
    ca: Option<Arc<SystemCaSnapshot>>,
) -> Result<(quinn::ClientConfig, Arc<quinn_boring::ClientConfig>), OutboundError> {
    let ca = if verification_requires_system_roots(&policy.verification) {
        Some(match ca {
            Some(ca) => ca,
            None => system_ca_snapshot().map_err(|error| {
                OutboundError::BadSharedTransport(format!(
                    "load BoringSSL QUIC system CA bundle: {error}"
                ))
            })?,
        })
    } else {
        None
    };
    let ca_identity = ca.as_ref().map(|ca| ca.identity());
    let configs = CONFIGS.get_or_init(|| Mutex::new(IndexedCache::new(64)));
    {
        let mut cache = configs.lock().unwrap_or_else(|error| error.into_inner());
        let hash = cache.hash((
            policy,
            ca_identity,
            sessions
                .as_ref()
                .map(|s| Arc::as_ptr(s) as *const () as usize),
        ));
        if let Some(entry) = cache.get(hash, |entry| {
            &entry.policy == policy
                && entry.ca.as_ref() == ca_identity
                && match (&entry.sessions, &sessions) {
                    (None, None) => true,
                    (Some(old), Some(new)) => {
                        old.upgrade().is_some_and(|old| Arc::ptr_eq(&old, new))
                    }
                    _ => false,
                }
        }) {
            let mut config = entry.config.clone();
            // Congestion factories and transport limits belong to this caller.
            config.transport_config(transport);
            return Ok((config, Arc::clone(&entry.crypto)));
        }
    }
    #[cfg(test)]
    BUILDS.with(|count| count.set(count.get() + 1));
    let crypto = Arc::new(build_boring_quic_client_crypto_with_session_cache(
        policy,
        sessions.clone(),
        ca.clone(),
    )?);
    let mut config = quinn::ClientConfig::new(crypto.clone());
    config.transport_config(transport);
    let entry = Entry {
        policy: policy.clone(),
        ca: ca_identity.cloned(),
        sessions: sessions.as_ref().map(Arc::downgrade),
        config: config.clone(),
        crypto: Arc::clone(&crypto),
    };
    let retired = {
        let mut cache = configs.lock().unwrap_or_else(|error| error.into_inner());
        let hash = cache.hash((
            policy,
            ca_identity,
            sessions
                .as_ref()
                .map(|s| Arc::as_ptr(s) as *const () as usize),
        ));
        cache.insert(hash, entry)
    };
    drop(retired);
    Ok((config, crypto))
}

#[cfg(test)]
#[path = "../../tests/unit/boring_quic/config_cache/helpers.rs"]
mod test_helpers;
#[cfg(test)]
use self::test_helpers::BUILDS;

#[cfg(test)]
#[path = "../../tests/unit/boring_quic/config_cache/tests.rs"]
mod tests;

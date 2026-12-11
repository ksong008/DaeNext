use super::*;
use rustls::ClientConfig;
use rustls::client::ClientHelloProfile;
use rustls::pki_types::ServerName;

pub(super) static CONNECTORS: OnceLock<Mutex<ResidentTlsConfigCache<ClientConfig>>> =
    OnceLock::new();

pub(super) fn supports_proxy(proxy: &ResidentProxyPlan, policy: &ResidentTlsPolicy) -> bool {
    matches!(
        policy.verification,
        ResidentPeerVerificationPolicy::SystemRoots
    ) && proxy.execution_plan().security.is_standard_tls_stream()
        && proxy.execution_plan().protocol != ResidentProtocolShape::VlessVision
        && (proxy.utls_fingerprint.is_none() || hello_profile(proxy).is_some())
        && proxy.ech.is_none()
        && policy.session == ResidentTlsSessionPolicy::ProviderManagedNoEarlyData
}

fn hello_profile(proxy: &ResidentProxyPlan) -> Option<ClientHelloProfile> {
    match proxy.utls_fingerprint.as_ref()?.name.as_str() {
        "firefox_105" => Some(ClientHelloProfile::Firefox105),
        "safari_16_0" => Some(ClientHelloProfile::Safari16_0),
        _ => None,
    }
}

pub(super) async fn open_proxy(
    proxy: &ResidentProxyPlan,
    policy: &ResidentTlsPolicy,
    tcp: TokioTcpStream,
) -> Result<AsyncVlessTlsClient, String> {
    let server_name = ServerName::try_from(policy.server_name.clone())
        .map_err(|err| format!("invalid TLS server name: {err}"))?;
    let snapshot = system_ca_snapshot().map_err(|err| format!("load system CA bundle: {err}"))?;
    let key = ResidentTlsClientConfigKey::from_proxy(proxy, Some(&snapshot));
    let cache = CONNECTORS.get_or_init(|| Mutex::new(ResidentTlsConfigCache::default()));
    let existing = lock_tls_config_cache(cache).get(&key);
    let config = if let Some(config) = existing {
        config
    } else {
        let mut config = ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .map_err(|err| format!("configure rustls versions: {err}"))?
        .with_root_certificates(snapshot.rustls_roots().clone())
        .with_no_client_auth();
        config.alpn_protocols = policy
            .alpn
            .iter()
            .filter(|name| !name.is_empty())
            .map(|name| name.as_bytes().to_vec())
            .collect();
        if config
            .alpn_protocols
            .iter()
            .any(|name| name.len() > u8::MAX as usize)
        {
            return Err("TLS ALPN item too long".into());
        }
        if let Some(profile) = hello_profile(proxy) {
            config = config
                .with_client_hello_profile(profile)
                .map_err(|err| format!("configure Craftls TCP profile: {err}"))?;
        }
        lock_tls_config_cache(cache).insert_or_get(key, Arc::new(config))
    };
    let stream = AsyncResidentTcpStream::new(tcp, proxy.tls_fragment.clone());
    let tls = time::timeout(
        RESIDENT_CONNECT_TIMEOUT,
        tokio_rustls::TlsConnector::from(config).connect(server_name, stream),
    )
    .await
    .map_err(|_| "rustls handshake timed out".to_owned())?
    .map_err(|error| format!("rustls handshake: {error}"))?;
    Ok(AsyncVlessTlsClient {
        engine: AsyncVlessTlsEngine::Rustls { tls: Box::new(tls) },
    })
}

use super::*;
use rustls::client::{ClientHelloProfile, EchConfig, EchGreaseConfig, EchStatus};
use rustls::internal::msgs::codec::Codec;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};

mod insecure;
use insecure::InsecureVerifier;

pub(super) static CONNECTORS: OnceLock<Mutex<ResidentTlsConfigCache<ClientConfig>>> =
    OnceLock::new();

pub(super) fn supports_proxy(proxy: &ResidentProxyPlan, policy: &ResidentTlsPolicy) -> bool {
    matches!(
        policy.verification,
        ResidentPeerVerificationPolicy::SystemRoots
            | ResidentPeerVerificationPolicy::ExplicitInsecure
    ) && proxy.execution_plan().security.is_standard_tls_stream()
        && (proxy.utls_fingerprint.is_none()
            || tcp_hello_profile(proxy.utls_fingerprint.as_ref(), policy).is_some())
        && proxy.ech.is_none()
        && policy.session == ResidentTlsSessionPolicy::ProviderManagedNoEarlyData
}

fn tcp_hello_profile(
    fingerprint: Option<&ResidentUtlsFingerprintPlan>,
    policy: &ResidentTlsPolicy,
) -> Option<ClientHelloProfile> {
    if policy.verification.allow_insecure() && fingerprint?.canonical == "chrome_152" {
        return Some(ClientHelloProfile::Chrome152);
    }
    hello_profile(fingerprint)
}

pub(super) fn hello_profile(
    fingerprint: Option<&ResidentUtlsFingerprintPlan>,
) -> Option<ClientHelloProfile> {
    match fingerprint?.canonical.as_str() {
        "chrome_auto" => Some(ClientHelloProfile::ChromeDefault),
        "firefox_105" => Some(ClientHelloProfile::Firefox105),
        "safari_16_0" => Some(ClientHelloProfile::Safari16_0),
        "chrome_132" => Some(ClientHelloProfile::Chrome132),
        _ => None,
    }
}

pub(super) fn with_profile(
    config: ClientConfig,
    profile: ClientHelloProfile,
) -> Result<ClientConfig, String> {
    let config = config
        .with_client_hello_profile(profile)
        .map_err(|err| format!("configure Craftls profile: {err}"))?;
    if !profile.uses_modern_chrome_tcp_extensions() {
        return Ok(config);
    }
    use rustls::crypto::aws_lc_rs::hpke::DH_KEM_X25519_HKDF_SHA256_AES_128;
    use rustls::crypto::hpke::Hpke;

    static GREASE: OnceLock<EchGreaseConfig> = OnceLock::new();
    let grease = if let Some(grease) = GREASE.get() {
        grease
    } else {
        let suite = DH_KEM_X25519_HKDF_SHA256_AES_128;
        let (key, _) = suite
            .generate_key_pair()
            .map_err(|err| format!("generate ECH GREASE key: {err}"))?;
        GREASE.get_or_init(|| EchGreaseConfig::new(suite, key))
    };
    Ok(config.with_ech_grease(grease.clone()))
}

pub(super) async fn open_proxy(
    proxy: &ResidentProxyPlan,
    policy: &ResidentTlsPolicy,
    tcp: TokioTcpStream,
) -> Result<AsyncVlessTlsClient, String> {
    let snapshot = snapshot_for_policy(policy)?;
    let key = ResidentTlsClientConfigKey::from_proxy(proxy, snapshot.as_deref());
    let vision = proxy.execution_plan().protocol == ResidentProtocolShape::VlessVision;
    connect(
        policy,
        snapshot.as_deref(),
        key,
        tcp_hello_profile(proxy.utls_fingerprint.as_ref(), policy),
        vision && proxy.utls_fingerprint.is_none(),
        if vision && proxy.vless_encryption().ok().flatten().is_none() {
            AsyncResidentTcpStream::new_vision(tcp, proxy.tls_fragment.clone())
        } else {
            AsyncResidentTcpStream::new(tcp, proxy.tls_fragment.clone())
        },
    )
    .await
}

pub(super) fn supports_xhttp_endpoint(
    endpoint: &ResidentXhttpEndpointPlan,
    policy: &ResidentTlsPolicy,
) -> bool {
    matches!(
        policy.verification,
        ResidentPeerVerificationPolicy::SystemRoots
            | ResidentPeerVerificationPolicy::ExplicitInsecure
    ) && endpoint.ech.is_none()
        && (endpoint.utls_fingerprint.is_none()
            || tcp_hello_profile(endpoint.utls_fingerprint.as_ref(), policy).is_some())
        && policy.session == ResidentTlsSessionPolicy::ProviderManagedNoEarlyData
}

pub(super) async fn open_xhttp_endpoint(
    endpoint: &ResidentXhttpEndpointPlan,
    policy: &ResidentTlsPolicy,
    tcp: TokioTcpStream,
) -> Result<AsyncVlessTlsClient, String> {
    let snapshot = snapshot_for_policy(policy)?;
    let key = ResidentTlsClientConfigKey::from_xhttp_endpoint(endpoint, snapshot.as_deref());
    connect(
        policy,
        snapshot.as_deref(),
        key,
        tcp_hello_profile(endpoint.utls_fingerprint.as_ref(), policy),
        false,
        AsyncResidentTcpStream::new(tcp, endpoint.tls_fragment.clone()),
    )
    .await
}

pub(super) fn supports_ech(
    policy: &ResidentTlsPolicy,
    fingerprint: Option<&ResidentUtlsFingerprintPlan>,
) -> bool {
    (fingerprint.is_none() || hello_profile(fingerprint) == Some(ClientHelloProfile::Chrome132))
        && policy.verification == ResidentPeerVerificationPolicy::SystemRoots
        && policy.session == ResidentTlsSessionPolicy::ProviderManagedNoEarlyData
}

pub(super) async fn open_ech(
    policy: &ResidentTlsPolicy,
    stream: AsyncResidentTcpStream,
    config_list: &[u8],
    fingerprint: Option<&ResidentUtlsFingerprintPlan>,
) -> Result<AsyncVlessTlsClient, ResidentEchHandshakeError> {
    let snapshot = system_ca_snapshot().map_err(|err| {
        ResidentEchHandshakeError::Failed(format!("load system CA bundle: {err}"))
    })?;
    connect_ech(
        policy,
        snapshot.rustls_roots(),
        stream,
        config_list,
        hello_profile(fingerprint),
    )
    .await
}

pub(super) async fn connect_ech(
    policy: &ResidentTlsPolicy,
    roots: &RootCertStore,
    stream: AsyncResidentTcpStream,
    config_list: &[u8],
    profile: Option<ClientHelloProfile>,
) -> Result<AsyncVlessTlsClient, ResidentEchHandshakeError> {
    use ResidentEchHandshakeError::Failed;
    use rustls::crypto::aws_lc_rs::hpke::ALL_SUPPORTED_SUITES;

    let server_name = ServerName::try_from(policy.server_name.clone())
        .map_err(|err| Failed(format!("invalid TLS server name: {err}")))?;
    let ech = EchConfig::new(config_list.to_vec().into(), ALL_SUPPORTED_SUITES)
        .map_err(|err| Failed(format!("configure Craftls ECH: {err}")))?;
    let mut config = ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_ech(ech.into())
    .map_err(|err| Failed(format!("configure Craftls ECH: {err}")))?
    .with_root_certificates(roots.clone())
    .with_no_client_auth();
    configure_alpn(&mut config, policy).map_err(Failed)?;
    if let Some(profile) = profile {
        config = config
            .with_client_hello_profile(profile)
            .map_err(|err| Failed(format!("configure Craftls ECH profile: {err}")))?;
    }

    let tls = time::timeout(
        RESIDENT_CONNECT_TIMEOUT,
        tokio_rustls::TlsConnector::from(Arc::new(config)).connect(server_name, stream),
    )
    .await
    .map_err(|_| Failed("Craftls ECH handshake timed out".into()))?
    .map_err(|error| {
        if let Some(rustls::Error::PeerIncompatible(
            rustls::PeerIncompatible::ServerRejectedEncryptedClientHello(Some(configs)),
        )) = error
            .get_ref()
            .and_then(|err| err.downcast_ref::<rustls::Error>())
            && !configs.is_empty()
        {
            return ResidentEchHandshakeError::Rejected(configs.get_encoding());
        }
        Failed(format!("Craftls ECH handshake: {error}"))
    })?;
    if tls.get_ref().1.ech_status() != EchStatus::Accepted {
        return Err(Failed(
            "Craftls handshake completed without accepting required ECH".into(),
        ));
    }
    Ok(AsyncVlessTlsClient {
        engine: AsyncVlessTlsEngine::Rustls { tls: Box::new(tls) },
    })
}

fn snapshot_for_policy(
    policy: &ResidentTlsPolicy,
) -> Result<Option<Arc<SystemCaSnapshot>>, String> {
    matches!(
        policy.verification,
        ResidentPeerVerificationPolicy::SystemRoots
    )
    .then(system_ca_snapshot)
    .transpose()
    .map_err(|err| format!("load system CA bundle: {err}"))
}

async fn connect(
    policy: &ResidentTlsPolicy,
    snapshot: Option<&SystemCaSnapshot>,
    key: ResidentTlsClientConfigKey,
    profile: Option<ClientHelloProfile>,
    tls13_only: bool,
    stream: AsyncResidentTcpStream,
) -> Result<AsyncVlessTlsClient, String> {
    let server_name = ServerName::try_from(policy.server_name.clone())
        .map_err(|err| format!("invalid TLS server name: {err}"))?;
    let cache = CONNECTORS.get_or_init(|| Mutex::new(ResidentTlsConfigCache::default()));
    let existing = lock_tls_config_cache(cache).get(&key);
    let config = if let Some(config) = existing {
        config
    } else {
        let provider = Arc::new(if profile.is_some() {
            rustls::crypto::aws_lc_rs::browser_compatibility_provider()
        } else {
            rustls::crypto::aws_lc_rs::default_provider()
        });
        let builder = ClientConfig::builder_with_provider(provider.clone());
        let builder = if tls13_only {
            builder.with_protocol_versions(&[&rustls::version::TLS13])
        } else {
            builder.with_safe_default_protocol_versions()
        }
        .map_err(|err| format!("configure rustls versions: {err}"))?;
        let mut config = match policy.verification {
            ResidentPeerVerificationPolicy::SystemRoots => builder
                .with_root_certificates(
                    snapshot
                        .ok_or("missing system CA snapshot")?
                        .rustls_roots()
                        .clone(),
                )
                .with_no_client_auth(),
            ResidentPeerVerificationPolicy::ExplicitInsecure => builder
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(InsecureVerifier {
                    algorithms: provider.signature_verification_algorithms,
                }))
                .with_no_client_auth(),
            ResidentPeerVerificationPolicy::Reality { .. } => {
                return Err("REALITY requires its authenticated TLS factory".into());
            }
        };
        configure_alpn(&mut config, policy)?;
        if let Some(profile) = profile {
            config = with_profile(config, profile)?;
        }
        lock_tls_config_cache(cache).insert_or_get(key, Arc::new(config))
    };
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

pub(super) fn configure_alpn(
    config: &mut ClientConfig,
    policy: &ResidentTlsPolicy,
) -> Result<(), String> {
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
    Ok(())
}

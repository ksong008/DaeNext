use super::*;
use rustls::client::{ClientHelloProfile, EchConfig, EchStatus};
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
            || hello_profile(proxy.utls_fingerprint.as_ref()).is_some())
        && proxy.ech.is_none()
        && policy.session == ResidentTlsSessionPolicy::ProviderManagedNoEarlyData
}

pub(super) fn hello_profile(
    fingerprint: Option<&ResidentUtlsFingerprintPlan>,
) -> Option<ClientHelloProfile> {
    match fingerprint?.canonical.as_str() {
        "chrome_auto" => Some(ClientHelloProfile::ChromeDefault),
        "firefox_105" => Some(ClientHelloProfile::Firefox105),
        "safari_16_0" => Some(ClientHelloProfile::Safari16_0),
        "chrome_132" => Some(ClientHelloProfile::Chrome132),
        "chrome_152" => Some(ClientHelloProfile::Chrome152),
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
    dae_tls::with_chrome_ech_grease(config)
        .map_err(|error| format!("configure ECH GREASE: {error}"))
}

pub(super) async fn open_proxy(
    proxy: &ResidentProxyPlan,
    policy: &ResidentTlsPolicy,
    tcp: TokioTcpStream,
    retry_dial: Option<(u32, bool)>,
) -> Result<AsyncVlessTlsClient, String> {
    let snapshot = snapshot_for_policy(policy)?;
    let key = ResidentTlsClientConfigKey::from_proxy(proxy, snapshot.as_deref());
    let vision = proxy.execution_plan().protocol == ResidentProtocolShape::VlessVision;
    let wrap = |tcp| {
        if vision && proxy.vless_encryption().ok().flatten().is_none() {
            AsyncResidentTcpStream::new_vision(tcp, proxy.tls_fragment.clone())
        } else {
            AsyncResidentTcpStream::new(tcp, proxy.tls_fragment.clone())
        }
    };
    connect(
        policy,
        snapshot.as_deref(),
        key,
        hello_profile(proxy.utls_fingerprint.as_ref()),
        vision && proxy.utls_fingerprint.is_none(),
        tcp,
        retry_dial,
        wrap,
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
            || hello_profile(endpoint.utls_fingerprint.as_ref()).is_some())
        && policy.session == ResidentTlsSessionPolicy::ProviderManagedNoEarlyData
}

pub(super) async fn open_xhttp_endpoint(
    endpoint: &ResidentXhttpEndpointPlan,
    policy: &ResidentTlsPolicy,
    tcp: TokioTcpStream,
    retry_dial: (u32, bool),
) -> Result<AsyncVlessTlsClient, String> {
    let snapshot = snapshot_for_policy(policy)?;
    let key = ResidentTlsClientConfigKey::from_xhttp_endpoint(endpoint, snapshot.as_deref());
    connect(
        policy,
        snapshot.as_deref(),
        key,
        hello_profile(endpoint.utls_fingerprint.as_ref()),
        false,
        tcp,
        Some(retry_dial),
        |tcp| AsyncResidentTcpStream::new(tcp, endpoint.tls_fragment.clone()),
    )
    .await
}

pub(super) fn supports_ech(
    policy: &ResidentTlsPolicy,
    fingerprint: Option<&ResidentUtlsFingerprintPlan>,
) -> bool {
    (fingerprint.is_none()
        || hello_profile(fingerprint)
            .is_some_and(ClientHelloProfile::uses_modern_chrome_tcp_extensions))
        && matches!(
            policy.verification,
            ResidentPeerVerificationPolicy::SystemRoots
                | ResidentPeerVerificationPolicy::ExplicitInsecure
        )
        && policy.session == ResidentTlsSessionPolicy::ProviderManagedNoEarlyData
}

pub(super) async fn open_ech(
    policy: &ResidentTlsPolicy,
    stream: AsyncResidentTcpStream,
    config_list: &[u8],
    fingerprint: Option<&ResidentUtlsFingerprintPlan>,
) -> Result<AsyncVlessTlsClient, ResidentEchHandshakeError> {
    let snapshot = snapshot_for_policy(policy).map_err(ResidentEchHandshakeError::Failed)?;
    connect_ech(
        policy,
        snapshot.as_deref().map(SystemCaSnapshot::rustls_roots),
        stream,
        config_list,
        hello_profile(fingerprint),
        snapshot.as_deref(),
    )
    .await
}

pub(super) async fn connect_ech(
    policy: &ResidentTlsPolicy,
    roots: Option<&RootCertStore>,
    stream: AsyncResidentTcpStream,
    config_list: &[u8],
    profile: Option<ClientHelloProfile>,
    snapshot: Option<&SystemCaSnapshot>,
) -> Result<AsyncVlessTlsClient, ResidentEchHandshakeError> {
    use ResidentEchHandshakeError::Failed;
    use rustls::crypto::aws_lc_rs::hpke::ALL_SUPPORTED_SUITES;

    let server_name = ServerName::try_from(policy.server_name.clone())
        .map_err(|err| Failed(format!("invalid TLS server name: {err}")))?;
    let ech = EchConfig::new(config_list.to_vec().into(), ALL_SUPPORTED_SUITES)
        .map_err(|err| Failed(format!("configure Craftls ECH: {err}")))?;
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let builder = ClientConfig::builder_with_provider(provider.clone())
        .with_ech(ech.into())
        .map_err(|err| Failed(format!("configure Craftls ECH: {err}")))?;
    let trust_snapshot = snapshot.filter(|_| profile == Some(ClientHelloProfile::Chrome152));
    let verify_peer = policy.verification == ResidentPeerVerificationPolicy::SystemRoots;
    let mut config = if policy.verification == ResidentPeerVerificationPolicy::ExplicitInsecure {
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(InsecureVerifier {
                algorithms: provider.signature_verification_algorithms,
            }))
            .with_no_client_auth()
    } else if let Some(snapshot) = trust_snapshot {
        builder
            .dangerous()
            .with_custom_certificate_verifier(
                snapshot
                    .chrome_152_rustls_verifier(provider)
                    .map_err(|err| Failed(format!("configure Craftls ECH verifier: {err}")))?,
            )
            .with_no_client_auth()
    } else {
        builder
            .with_root_certificates(
                roots
                    .ok_or_else(|| Failed("missing verified ECH trust roots".to_owned()))?
                    .clone(),
            )
            .with_no_client_auth()
    };
    configure_alpn(&mut config, policy).map_err(Failed)?;
    if let Some(profile) = profile {
        config = config
            .with_client_hello_profile(profile)
            .map_err(|err| Failed(format!("configure Craftls ECH profile: {err}")))?;
    }
    if let Some(snapshot) = trust_snapshot {
        let ids =
            snapshot.chrome_152_requested_trust_anchor_ids(rustls::pki_types::UnixTime::now());
        if !ids.is_empty() {
            config = config
                .with_requested_trust_anchor_ids(ids)
                .map_err(|err| Failed(format!("configure Craftls ECH trust anchors: {err}")))?;
        }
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
            if verify_peer {
                return ResidentEchHandshakeError::Rejected(configs.get_encoding());
            }
            return Failed("Craftls ECH rejection supplied unauthenticated retry configs while allowInsecure is enabled".to_owned());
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

pub(crate) async fn connect_carrier<S>(
    policy: &ResidentTlsPolicy,
    stream: S,
) -> Result<tokio_rustls::client::TlsStream<S>, String>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let name = ServerName::try_from(policy.server_name.clone())
        .map_err(|error| format!("invalid TLS server name: {error}"))?;
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let builder = ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .map_err(|error| error.to_string())?;
    let mut config = match policy.verification {
        ResidentPeerVerificationPolicy::SystemRoots => builder
            .with_root_certificates(
                system_ca_snapshot()
                    .map_err(|error| error.to_string())?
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
    tokio_rustls::TlsConnector::from(Arc::new(config))
        .connect(name, stream)
        .await
        .map_err(|error| error.to_string())
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn connect(
    policy: &ResidentTlsPolicy,
    snapshot: Option<&SystemCaSnapshot>,
    key: ResidentTlsClientConfigKey,
    profile: Option<ClientHelloProfile>,
    tls13_only: bool,
    tcp: TokioTcpStream,
    retry_dial: Option<(u32, bool)>,
    wrap: impl Fn(TokioTcpStream) -> AsyncResidentTcpStream,
) -> Result<AsyncVlessTlsClient, String> {
    let trust_snapshot = snapshot.filter(|_| profile == Some(ClientHelloProfile::Chrome152));
    let cache_config = !trust_snapshot.is_some_and(SystemCaSnapshot::has_mtc_trust);
    let server_name = ServerName::try_from(policy.server_name.clone())
        .map_err(|err| format!("invalid TLS server name: {err}"))?;
    let cache = CONNECTORS.get_or_init(|| Mutex::new(ResidentTlsConfigCache::default()));
    let existing = cache_config
        .then(|| lock_tls_config_cache(cache).get(&key))
        .flatten();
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
            ResidentPeerVerificationPolicy::SystemRoots if trust_snapshot.is_some() => builder
                .dangerous()
                .with_custom_certificate_verifier(
                    trust_snapshot
                        .unwrap()
                        .chrome_152_rustls_verifier(provider.clone())
                        .map_err(|error| format!("configure Craftls trust verifier: {error}"))?,
                )
                .with_no_client_auth(),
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
        if let Some(ids) = trust_snapshot
            .map(|snapshot| {
                snapshot.chrome_152_requested_trust_anchor_ids(rustls::pki_types::UnixTime::now())
            })
            .filter(|ids| !ids.is_empty())
        {
            config = config
                .with_requested_trust_anchor_ids(ids)
                .map_err(|err| err.to_string())?;
        }
        if cache_config {
            lock_tls_config_cache(cache).insert_or_get(key, Arc::new(config))
        } else {
            config.resumption = rustls::client::Resumption::disabled();
            Arc::new(config)
        }
    };
    let retry = retry_dial
        .and_then(|(mark, mptcp)| tcp.peer_addr().ok().map(|peer| (peer, mark, mptcp)))
        .zip(trust_snapshot.map(SystemCaSnapshot::chrome_152_trust_anchor_ids))
        .filter(|(_, trusted)| !trusted.is_empty());
    let tls = time::timeout(RESIDENT_CONNECT_TIMEOUT, async {
        let first = tokio_rustls::TlsConnector::from(config.clone())
            .connect(server_name.clone(), wrap(tcp))
            .await;
        let failure = match first {
            Ok(tls) => return Ok(tls),
            Err(failure) => failure,
        };
        let offered = failure
            .get_ref()
            .and_then(|err| err.downcast_ref::<rustls::Error>())
            .and_then(|err| match err {
                rustls::Error::UnknownIssuerWithTrustAnchorIds(ids) => Some(ids.as_slice()),
                _ => None,
            });
        let Some((((peer, mark, mptcp), trusted), offered)) = retry.zip(offered) else {
            return Err(format!("rustls handshake: {failure}"));
        };
        let Some(id) = dae_tls::select_trusted_id(offered, trusted) else {
            return Err(format!("rustls handshake: {failure}"));
        };
        let mut retry_config = (*config)
            .clone()
            .with_requested_trust_anchor_ids(id.to_vec())
            .map_err(|err| err.to_string())?;
        retry_config.resumption = rustls::client::Resumption::disabled();
        let connected = open_direct_tcp_connection_async(peer.to_string(), mark, mptcp).await?;
        let tcp = TokioTcpStream::from_std(connected.stream)
            .map_err(|err| format!("adopt Craftls trust anchor retry socket: {err}"))?;
        tokio_rustls::TlsConnector::from(Arc::new(retry_config))
            .connect(server_name, wrap(tcp))
            .await
            .map_err(|err| format!("rustls handshake after one trust anchor retry: {err}"))
    })
    .await
    .map_err(|_| "rustls handshake timed out".to_owned())??;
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

use super::*;

pub(super) fn boring_vless_connector(
    proxy: &ResidentProxyPlan,
    policy: &ResidentTlsPolicy,
) -> Result<Arc<ResidentBoringTlsContextEntry>, String> {
    require_tcp_tls_session_policy(policy)?;
    if proxy.tcp_tls_trust != policy.tcp_tls_trust
        || (proxy.tcp_tls_trust.is_some()
            && (policy.verification.allow_insecure() || proxy.reality.is_some()))
    {
        return Err("node TLS trust requires a matching verified policy".into());
    }
    let system_ca = proxy_system_ca_snapshot(proxy)?;
    if let Some(connector) = cached_connector_matching(|key| {
        key.protocol_namespace == proxy.protocol
            && key.tcp_tls_trust == proxy.tcp_tls_trust.as_ref().map(|t| t.identity())
            && key.server_name == proxy.server_name
            && key.flow == proxy.flow
            && key.alpn == proxy.alpn
            && key.matches_security(
                proxy.allow_insecure,
                system_ca.as_deref(),
                proxy.utls_fingerprint.as_ref(),
                proxy.ech.as_ref(),
                proxy.reality.as_ref(),
            )
    })? {
        return Ok(connector);
    }
    let key = ResidentTlsClientConfigKey::from_proxy(proxy, system_ca.as_deref());
    let alpn = boring_alpn_wire(proxy, policy)?;
    boring_connector_cached(
        key,
        "VLESS",
        proxy.tcp_tls_trust.as_deref(),
        system_ca.as_deref(),
        policy.verification.allow_insecure(),
        boring_read_ahead_enabled(proxy),
        proxy.utls_fingerprint.is_none()
            && (policy.verification.reality_material().is_some()
                || proxy.execution_plan().protocol == ResidentProtocolShape::VlessVision),
        proxy.utls_fingerprint.as_ref(),
        &alpn,
    )
}

#[allow(clippy::too_many_arguments)]
fn boring_connector_cached(
    key: ResidentTlsClientConfigKey,
    context: &'static str,
    node_trust: Option<&proxy_model::ResidentTcpTlsTrust>,
    system_ca: Option<&SystemCaSnapshot>,
    allow_insecure: bool,
    read_ahead: bool,
    tls13_only: bool,
    fingerprint: Option<&ResidentUtlsFingerprintPlan>,
    alpn: &[u8],
) -> Result<Arc<ResidentBoringTlsContextEntry>, String> {
    let cache =
        BORING_CONNECTOR_CACHE.get_or_init(|| Mutex::new(ResidentTlsConfigCache::default()));
    {
        let mut cache = lock_tls_config_cache(cache);
        if let Some(connector) = cache.get(&key) {
            return Ok(connector);
        }
    }
    let mut builder = SslConnector::builder(SslMethod::tls())
        .map_err(|err| format!("create {context} BoringSSL connector: {err}"))?;
    if let Some(der) = node_trust.and_then(|t| t.ca_der()) {
        builder.set_cert_store(tls::node_ca_root_store(der)?);
    } else if let Some(system_ca) = system_ca {
        system_ca.install_boring_builder(&mut builder);
    }
    configure_boring_certificate_verification(&mut builder, allow_insecure);
    builder.set_read_ahead(read_ahead);
    if tls13_only {
        builder
            .set_min_proto_version(Some(SslVersion::TLS1_3))
            .map_err(|err| format!("set {context} BoringSSL min TLS version: {err}"))?;
        builder
            .set_max_proto_version(Some(SslVersion::TLS1_3))
            .map_err(|err| format!("set {context} BoringSSL max TLS version: {err}"))?;
    }
    if let Some(fingerprint) = fingerprint {
        configure_boring_fingerprint(&mut builder, fingerprint)?;
        configure_utls_template_boring_context(&mut builder, fingerprint, system_ca)?;
    }
    if !alpn.is_empty() {
        builder
            .set_alpn_protos(alpn)
            .map_err(|err| format!("set {context} BoringSSL ALPN: {err}"))?;
    }
    let mut connector = ResidentBoringTlsContextEntry::build(builder, context)?;
    connector.trust_anchor_ids = Arc::from(chrome_152_trust_anchors(fingerprint, system_ca));
    let mut cache = lock_tls_config_cache(cache);
    Ok(cache.insert_or_get(key, Arc::new(connector)))
}

pub(super) fn boring_xhttp_endpoint_connector(
    endpoint: &ResidentXhttpEndpointPlan,
) -> Result<Arc<ResidentBoringTlsContextEntry>, String> {
    let system_ca = xhttp_endpoint_system_ca_snapshot(endpoint)?;
    if let Some(connector) = cached_connector_matching(|key| {
        key.protocol_namespace == "xhttp-endpoint"
            && key.tcp_tls_trust.is_none()
            && key.server_name == endpoint.server_name
            && key.flow.is_empty()
            && key.alpn == endpoint.alpn
            && key.matches_security(
                endpoint.allow_insecure,
                system_ca.as_deref(),
                endpoint.utls_fingerprint.as_ref(),
                endpoint.ech.as_ref(),
                endpoint.reality.as_ref(),
            )
    })? {
        return Ok(connector);
    }
    let key = ResidentTlsClientConfigKey::from_xhttp_endpoint(endpoint, system_ca.as_deref());
    let cache =
        BORING_CONNECTOR_CACHE.get_or_init(|| Mutex::new(ResidentTlsConfigCache::default()));
    {
        let mut cache = lock_tls_config_cache(cache);
        if let Some(connector) = cache.get(&key) {
            return Ok(connector);
        }
    }
    let mut builder = SslConnector::builder(SslMethod::tls())
        .map_err(|err| format!("create xHTTP BoringSSL connector: {err}"))?;
    if let Some(system_ca) = system_ca.as_deref() {
        system_ca.install_boring_builder(&mut builder);
    }
    configure_boring_certificate_verification(&mut builder, endpoint.allow_insecure);
    if endpoint.ech.is_some() || endpoint.reality.is_some() {
        builder
            .set_min_proto_version(Some(SslVersion::TLS1_3))
            .map_err(|err| format!("set xHTTP BoringSSL min TLS version: {err}"))?;
        builder
            .set_max_proto_version(Some(SslVersion::TLS1_3))
            .map_err(|err| format!("set xHTTP BoringSSL max TLS version: {err}"))?;
    }
    if let Some(fingerprint) = &endpoint.utls_fingerprint {
        configure_boring_fingerprint(&mut builder, fingerprint)?;
        configure_utls_template_boring_context(&mut builder, fingerprint, system_ca.as_deref())?;
    }
    let alpn = encode_boring_alpn_wire(&endpoint.alpn, "xHTTP")?;
    if !alpn.is_empty() {
        builder
            .set_alpn_protos(&alpn)
            .map_err(|err| format!("set xHTTP BoringSSL ALPN: {err}"))?;
    }
    let mut connector = ResidentBoringTlsContextEntry::build(builder, "xHTTP")?;
    connector.trust_anchor_ids = Arc::from(chrome_152_trust_anchors(
        endpoint.utls_fingerprint.as_ref(),
        system_ca.as_deref(),
    ));
    let mut cache = lock_tls_config_cache(cache);
    Ok(cache.insert_or_get(key, Arc::new(connector)))
}

pub(super) fn configure_boring_certificate_verification(
    builder: &mut SslConnectorBuilder,
    allow_insecure: bool,
) {
    if allow_insecure {
        builder.set_verify(SslVerifyMode::NONE);
        return;
    }
    builder.set_verify_callback(SslVerifyMode::PEER, |preverify_ok, context| {
        if preverify_ok {
            return true;
        }
        if context.error_depth() != 0
            || context.verify_result() != Err(X509VerifyError::HOSTNAME_MISMATCH)
        {
            return false;
        }
        let Ok(ssl_index) = X509StoreContext::ssl_idx() else {
            return false;
        };
        let Some(ssl) = context.ex_data(ssl_index) else {
            return false;
        };
        let Some(public_name) = ssl.get_ech_name_override() else {
            return false;
        };
        let Ok(public_name) = std::str::from_utf8(public_name) else {
            return false;
        };
        context
            .current_cert()
            .and_then(|certificate| certificate.check_host(public_name).ok())
            .unwrap_or(false)
    });
}

impl ResidentTlsClientConfigKey {
    fn matches_security(
        &self,
        insecure: bool,
        ca: Option<&SystemCaSnapshot>,
        fingerprint: Option<&ResidentUtlsFingerprintPlan>,
        ech: Option<&proxy_model::ResidentEchPlan>,
        reality: Option<&ResidentRealityUnderlayPlan>,
    ) -> bool {
        self.allow_insecure == insecure
            && self.system_ca.as_ref() == ca.map(|ca| ca.identity())
            && self.ech == ech.map(|ech| *ech.config_list_sha256())
            && self.utls_fingerprint.is_some() == fingerprint.is_some()
            && self
                .utls_fingerprint
                .as_ref()
                .zip(fingerprint)
                .is_none_or(|(key, plan)| {
                    key.source == plan.source
                        && key.requested == plan.requested
                        && key.name == plan.name
                        && key.canonical == plan.canonical
                        && key.family == plan.family
                        && key.client == plan.client
                        && key.randomized == plan.randomized
                        && key.alpn_policy == plan.alpn_policy
                        && key.default_alpn == plan.default_alpn
                })
            && self.reality.is_some() == reality.is_some()
            && self
                .reality
                .as_ref()
                .zip(reality)
                .is_none_or(|(key, plan)| {
                    key.public_key == plan.public_key
                        && key.short_id == plan.short_id
                        && key.mldsa65_verify
                            == plan.mldsa65_verify.as_ref().map(|key| *key.sha256())
                })
    }

    pub(super) fn from_proxy(
        proxy: &ResidentProxyPlan,
        system_ca: Option<&SystemCaSnapshot>,
    ) -> Self {
        Self {
            protocol_namespace: proxy.protocol.to_owned(),
            server_name: proxy.server_name.clone(),
            flow: proxy.flow.clone(),
            alpn: proxy.alpn.clone(),
            tcp_tls_trust: proxy.tcp_tls_trust.as_ref().map(|t| t.identity()),
            allow_insecure: proxy.allow_insecure,
            system_ca: system_ca.map(|snapshot| snapshot.identity().clone()),
            utls_fingerprint: proxy
                .utls_fingerprint
                .as_ref()
                .map(ResidentTlsFingerprintConfigKey::from_plan),
            ech: proxy.ech.as_ref().map(|ech| *ech.config_list_sha256()),
            reality: proxy
                .reality
                .as_ref()
                .map(ResidentRealityConfigKey::from_plan),
        }
    }

    pub(super) fn from_xhttp_endpoint(
        endpoint: &ResidentXhttpEndpointPlan,
        system_ca: Option<&SystemCaSnapshot>,
    ) -> Self {
        Self {
            protocol_namespace: "xhttp-endpoint".to_owned(),
            server_name: endpoint.server_name.clone(),
            flow: String::new(),
            alpn: endpoint.alpn.clone(),
            tcp_tls_trust: None,
            allow_insecure: endpoint.allow_insecure,
            system_ca: system_ca.map(|snapshot| snapshot.identity().clone()),
            utls_fingerprint: endpoint
                .utls_fingerprint
                .as_ref()
                .map(ResidentTlsFingerprintConfigKey::from_plan),
            ech: endpoint.ech.as_ref().map(|ech| *ech.config_list_sha256()),
            reality: endpoint
                .reality
                .as_ref()
                .map(ResidentRealityConfigKey::from_plan),
        }
    }
}

fn cached_connector_matching(
    matches: impl Fn(&ResidentTlsClientConfigKey) -> bool,
) -> Result<Option<Arc<ResidentBoringTlsContextEntry>>, String> {
    let cache =
        BORING_CONNECTOR_CACHE.get_or_init(|| Mutex::new(ResidentTlsConfigCache::default()));
    Ok(lock_tls_config_cache(cache).get_matching(matches))
}

impl ResidentTlsFingerprintConfigKey {
    pub(super) fn from_plan(plan: &ResidentUtlsFingerprintPlan) -> Self {
        Self {
            source: plan.source,
            requested: plan.requested.clone(),
            name: plan.name.clone(),
            canonical: plan.canonical.clone(),
            family: plan.family.clone(),
            client: plan.client.clone(),
            randomized: plan.randomized,
            alpn_policy: plan.alpn_policy.clone(),
            default_alpn: plan.default_alpn.clone(),
        }
    }
}

impl ResidentRealityConfigKey {
    pub(super) fn from_plan(plan: &ResidentRealityUnderlayPlan) -> Self {
        Self {
            public_key: plan.public_key,
            short_id: plan.short_id.clone(),
            mldsa65_verify: plan.mldsa65_verify.as_ref().map(|key| *key.sha256()),
        }
    }
}

fn proxy_system_ca_snapshot(
    proxy: &ResidentProxyPlan,
) -> Result<Option<Arc<SystemCaSnapshot>>, String> {
    if proxy.allow_insecure
        || proxy.reality.is_some()
        || proxy
            .tcp_tls_trust
            .as_ref()
            .is_some_and(|t| t.ca_der().is_some())
    {
        return Ok(None);
    }
    system_ca_snapshot()
        .map(Some)
        .map_err(|err| format!("load VLESS system CA bundle: {err}"))
}

fn xhttp_endpoint_system_ca_snapshot(
    endpoint: &ResidentXhttpEndpointPlan,
) -> Result<Option<Arc<SystemCaSnapshot>>, String> {
    if endpoint.allow_insecure || endpoint.reality.is_some() {
        return Ok(None);
    }
    system_ca_snapshot()
        .map(Some)
        .map_err(|err| format!("load xHTTP system CA bundle: {err}"))
}

pub(super) fn configure_boring_fingerprint(
    builder: &mut boring::ssl::SslConnectorBuilder,
    fingerprint: &ResidentUtlsFingerprintPlan,
) -> Result<(), String> {
    match fingerprint.family.as_str() {
        UTLS_FAMILY_FIREFOX => {
            builder
                .set_curves_list("X25519:P-256:P-384:P-521")
                .map_err(|err| format!("set VLESS BoringSSL Firefox-style groups: {err}"))?;
        }
        UTLS_FAMILY_ANDROID => {
            builder
                .set_curves_list("X25519:P-256")
                .map_err(|err| format!("set VLESS BoringSSL Android-style groups: {err}"))?;
        }
        _ => {
            builder.set_grease_enabled(true);
            builder
                .set_curves_list("X25519:P-256:P-384")
                .map_err(|err| format!("set VLESS BoringSSL browser-style groups: {err}"))?;
        }
    }

    if matches!(
        fingerprint.family.as_str(),
        UTLS_FAMILY_CHROME
            | UTLS_FAMILY_EDGE
            | UTLS_FAMILY_RANDOM
            | UTLS_FAMILY_360
            | UTLS_FAMILY_QQ
    ) {
        builder.set_permute_extensions(true);
    }
    Ok(())
}

pub(super) fn boring_alpn_wire(
    proxy: &ResidentProxyPlan,
    policy: &ResidentTlsPolicy,
) -> Result<Vec<u8>, String> {
    if proxy
        .utls_fingerprint
        .as_ref()
        .is_some_and(|fingerprint| fingerprint.alpn_policy == UTLS_ALPN_POLICY_RANDOMIZED_NO_ALPN)
    {
        return Ok(Vec::new());
    }
    let mut protocols = policy.alpn.clone();
    if protocols.is_empty()
        && let Some(fingerprint) = proxy.utls_fingerprint.as_ref()
        && fingerprint.alpn_policy == UTLS_ALPN_POLICY_RANDOMIZED_ALPN
    {
        protocols.extend(fingerprint.default_alpn.iter().cloned());
    }
    encode_boring_alpn_wire(&protocols, "VLESS")
}

fn encode_boring_alpn_wire(protocols: &[String], label: &str) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    for protocol in protocols {
        let bytes = protocol.as_bytes();
        if bytes.is_empty() {
            continue;
        }
        if bytes.len() > u8::MAX as usize {
            return Err(format!("{label} ALPN item too long: {protocol}"));
        }
        out.push(bytes.len() as u8);
        out.extend_from_slice(bytes);
    }
    Ok(out)
}

pub(super) fn boring_read_ahead_enabled(proxy: &ResidentProxyPlan) -> bool {
    proxy.execution_plan().protocol != ResidentProtocolShape::VlessVision
}

fn require_tcp_tls_session_policy(policy: &ResidentTlsPolicy) -> Result<(), String> {
    if policy.session == ResidentTlsSessionPolicy::ProviderManagedNoEarlyData {
        Ok(())
    } else {
        Err(format!(
            "resident TCP TLS factory rejects session policy {} (zero-rtt={})",
            policy.session.resumption_label(),
            policy.session.zero_rtt_admitted()
        ))
    }
}

#[cfg(test)]
#[path = "../../tests/unit/tls_client/config.rs"]
mod tests;

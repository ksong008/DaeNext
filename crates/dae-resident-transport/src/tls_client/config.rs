use super::*;

impl ResidentTlsClientConfigKey {
    pub(super) fn from_proxy(
        proxy: &ResidentProxyPlan,
        system_ca: Option<&SystemCaSnapshot>,
    ) -> Self {
        Self {
            protocol_namespace: proxy.protocol.to_owned(),
            server_name: proxy.server_name.clone(),
            flow: proxy.flow.clone(),
            alpn: proxy.alpn.clone(),
            allow_insecure: proxy.allow_insecure,
            system_ca: system_ca.map(|snapshot| snapshot.identity().clone()),
            tcp_tls_trust: proxy.tcp_tls_trust.as_ref().map(|trust| trust.identity()),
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
            allow_insecure: endpoint.allow_insecure,
            system_ca: system_ca.map(|snapshot| snapshot.identity().clone()),
            tcp_tls_trust: None,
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

#[cfg(test)]
#[path = "../../tests/unit/tls_client/config/tests.rs"]
mod tests;

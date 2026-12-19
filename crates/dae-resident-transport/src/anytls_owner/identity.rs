use dae_resident_model::{ResidentProxyBinding, ResidentProxyPlan, ResidentProxyProtocolPlan};
use dae_runtime_control::OwnerGeneration;
use sha2::{Digest, Sha256};

const ANYTLS_OWNER_IDENTITY_DOMAIN: &[u8] = b"dae/anytls-owner/v1";

#[derive(Clone, Copy, Eq, Hash, PartialEq)]
pub(super) struct AnyTlsOwnerKey {
    pub(super) generation: OwnerGeneration,
    digest: [u8; 32],
}

impl AnyTlsOwnerKey {
    pub(super) fn for_binding(binding: &ResidentProxyBinding) -> Self {
        let mut digest = Sha256::new();
        digest.update(ANYTLS_OWNER_IDENTITY_DOMAIN);
        update_proxy_identity_with_mark(
            &mut digest,
            binding.plan(),
            binding.effective_socket_mark(),
            Some(binding),
        );
        Self {
            generation: binding.runtime_generation(),
            digest: digest.finalize().into(),
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
pub fn anytls_owner_key_digest_for_test(proxy: &ResidentProxyPlan) -> [u8; 32] {
    let mut digest = Sha256::new();
    digest.update(ANYTLS_OWNER_IDENTITY_DOMAIN);
    update_proxy_identity(&mut digest, proxy);
    digest.finalize().into()
}

impl std::fmt::Debug for AnyTlsOwnerKey {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("AnyTlsOwnerKey")
            .field("generation", &self.generation)
            .field("digest", &"<redacted>")
            .finish()
    }
}

fn update_identity_part(digest: &mut Sha256, value: &[u8]) {
    digest.update((value.len() as u64).to_be_bytes());
    digest.update(value);
}

fn update_identity_field(digest: &mut Sha256, field: &[u8], value: &[u8]) {
    update_identity_part(digest, field);
    update_identity_part(digest, value);
}

fn update_proxy_identity(digest: &mut Sha256, proxy: &ResidentProxyPlan) {
    update_proxy_identity_with_mark(digest, proxy, proxy.mark, None);
}

fn update_proxy_identity_with_mark(
    digest: &mut Sha256,
    proxy: &ResidentProxyPlan,
    effective_mark: u32,
    binding: Option<&ResidentProxyBinding>,
) {
    update_identity_field(digest, b"proxy", b"begin");
    update_identity_field(digest, b"graph-link-hash", proxy.graph_link_hash.as_bytes());
    update_identity_field(digest, b"server-host", proxy.server_host.as_bytes());
    update_identity_field(digest, b"server-port", &proxy.server_port.to_be_bytes());
    update_identity_field(digest, b"server-name", proxy.server_name.as_bytes());
    update_identity_field(digest, b"tls", proxy.tls.as_bytes());
    update_identity_field(digest, b"so-mark", &effective_mark.to_be_bytes());
    update_identity_field(digest, b"mptcp", &[u8::from(proxy.mptcp)]);
    update_identity_field(digest, b"allow-insecure", &[u8::from(proxy.allow_insecure)]);
    update_identity_field(
        digest,
        b"alpn-count",
        &(proxy.alpn.len() as u64).to_be_bytes(),
    );
    for alpn in &proxy.alpn {
        update_identity_field(digest, b"alpn", alpn.as_bytes());
    }
    update_identity_field(
        digest,
        b"tls-fragment-present",
        &[u8::from(proxy.tls_fragment.is_some())],
    );
    if let Some(fragment) = proxy.tls_fragment.as_ref() {
        update_identity_field(
            digest,
            b"tls-fragment-min-length",
            &fragment.min_length().to_be_bytes(),
        );
        update_identity_field(
            digest,
            b"tls-fragment-max-length",
            &fragment.max_length().to_be_bytes(),
        );
        update_identity_field(
            digest,
            b"tls-fragment-min-interval-ms",
            &fragment.min_interval_ms().to_be_bytes(),
        );
        update_identity_field(
            digest,
            b"tls-fragment-max-interval-ms",
            &fragment.max_interval_ms().to_be_bytes(),
        );
    }
    update_identity_field(
        digest,
        b"utls-fingerprint-present",
        &[u8::from(proxy.utls_fingerprint.is_some())],
    );
    if let Some(fingerprint) = proxy.utls_fingerprint.as_ref() {
        update_identity_field(digest, b"utls-source", fingerprint.source.as_bytes());
        update_identity_field(digest, b"utls-requested", fingerprint.requested.as_bytes());
        update_identity_field(digest, b"utls-name", fingerprint.name.as_bytes());
        update_identity_field(digest, b"utls-canonical", fingerprint.canonical.as_bytes());
        update_identity_field(digest, b"utls-family", fingerprint.family.as_bytes());
        update_identity_field(digest, b"utls-client", fingerprint.client.as_bytes());
        update_identity_field(
            digest,
            b"utls-randomized",
            &[u8::from(fingerprint.randomized)],
        );
        update_identity_field(
            digest,
            b"utls-alpn-policy",
            fingerprint.alpn_policy.as_bytes(),
        );
        update_identity_field(
            digest,
            b"utls-default-alpn-count",
            &(fingerprint.default_alpn.len() as u64).to_be_bytes(),
        );
        for alpn in &fingerprint.default_alpn {
            update_identity_field(digest, b"utls-default-alpn", alpn.as_bytes());
        }
    }
    update_identity_field(
        digest,
        b"reality-present",
        &[u8::from(proxy.reality.is_some())],
    );
    if let Some(reality) = proxy.reality.as_ref() {
        update_identity_field(digest, b"reality-public-key", &reality.public_key);
        update_identity_field(digest, b"reality-short-id", &reality.short_id);
        update_identity_field(digest, b"reality-spider-x", reality.spider_x.as_bytes());
    }
    if let ResidentProxyProtocolPlan::AnyTlsTcpTls { auth } = &proxy.handler {
        update_identity_field(digest, b"anytls-auth", auth.as_bytes());
    }
    if let Some(binding) = binding {
        let parent = binding
            .chain_parent()
            .expect("published AnyTLS proxy chain execution must be materialized");
        update_identity_field(
            digest,
            b"chain-parent-present",
            &[u8::from(parent.is_some())],
        );
        if let Some(parent) = parent.as_ref() {
            update_proxy_identity_with_mark(
                digest,
                parent.plan(),
                parent.effective_socket_mark(),
                Some(parent),
            );
        }
    } else {
        update_identity_field(
            digest,
            b"chain-parent-present",
            &[u8::from(proxy.chain_parent.is_some())],
        );
        if let Some(parent) = proxy.chain_parent.as_deref() {
            update_proxy_identity(digest, parent);
        }
    }
    update_identity_field(digest, b"proxy", b"end");
}

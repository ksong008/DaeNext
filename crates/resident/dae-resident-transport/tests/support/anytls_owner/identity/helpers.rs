use super::*;

pub fn anytls_owner_key_digest_for_test(proxy: &ResidentProxyPlan) -> [u8; 32] {
    let mut digest = Sha256::new();
    digest.update(ANYTLS_OWNER_IDENTITY_DOMAIN);
    update_proxy_identity(&mut digest, proxy);
    digest.finalize().into()
}

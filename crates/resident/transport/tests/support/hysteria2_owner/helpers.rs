use super::*;

pub fn hysteria2_owner_identity_digest_for_test(binding: &ResidentProxyBinding) -> [u8; 32] {
    Hysteria2OwnerKey::for_binding(binding).digest
}

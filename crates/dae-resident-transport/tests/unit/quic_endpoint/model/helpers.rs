use super::*;

impl QuicEndpointOpenContext {
    pub(in super::super) fn isolated_test(
        protocol: QuicEndpointProtocol,
        caller: QuicEndpointCallerClass,
        generation: Option<OwnerGeneration>,
        identity_material: &[u8],
    ) -> Self {
        let mut identity = IdentityDigest::new();
        identity.part(protocol.as_str().as_bytes());
        identity.part(identity_material);
        Self {
            protocol,
            caller,
            generation,
            key_seed: identity.finish(),
        }
    }
}

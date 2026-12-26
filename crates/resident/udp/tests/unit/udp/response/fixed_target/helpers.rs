use super::*;

impl UdpFixedTargetExpectation {
    pub(in crate::udp) const fn with_protocol_identity(
        source: SocketAddr,
        protocol_identity: UdpResponseIdentityToken,
    ) -> Self {
        Self {
            source,
            mode: UdpFixedTargetExpectationMode::Decoded {
                protocol_identity: Some(protocol_identity),
            },
        }
    }
}

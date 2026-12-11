use dae_outbound_core::OutboundError;

#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum QuicClientHelloProfile {
    #[default]
    Generic,
    Chrome,
    ChromeHybrid,
    Chrome152,
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub enum QuicVerificationPolicy {
    SystemRoots,
    ExplicitInsecure,
    PinnedCertChainSha256(String),
    PinnedLeafSha256 {
        digest: [u8; 32],
        require_webpki: bool,
    },
}

impl QuicVerificationPolicy {
    pub const fn evidence_label(&self) -> &'static str {
        match self {
            Self::SystemRoots => "system-roots",
            Self::ExplicitInsecure => "explicit-insecure",
            Self::PinnedCertChainSha256(_) => "pinned-certchain-sha256",
            Self::PinnedLeafSha256 {
                require_webpki: true,
                ..
            } => "webpki-and-pinned-raw-cert-sha256",
            Self::PinnedLeafSha256 {
                require_webpki: false,
                ..
            } => "pinned-raw-cert-sha256",
        }
    }
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct QuicClientPolicy {
    pub alpn: Vec<Vec<u8>>,
    pub verification: QuicVerificationPolicy,
    pub zero_rtt: bool,
    pub client_hello: QuicClientHelloProfile,
}

impl QuicClientPolicy {
    pub fn new(alpn: impl IntoIterator<Item = impl AsRef<[u8]>>) -> Result<Self, OutboundError> {
        let alpn = alpn
            .into_iter()
            .map(|protocol| protocol.as_ref().to_vec())
            .collect::<Vec<_>>();
        validate_alpn(&alpn)?;
        Ok(Self {
            alpn,
            verification: QuicVerificationPolicy::SystemRoots,
            zero_rtt: false,
            client_hello: QuicClientHelloProfile::Generic,
        })
    }

    pub fn allow_insecure(mut self, allow: bool) -> Self {
        self.verification = if allow {
            QuicVerificationPolicy::ExplicitInsecure
        } else {
            QuicVerificationPolicy::SystemRoots
        };
        self
    }

    pub fn zero_rtt(mut self, enabled: bool) -> Self {
        self.zero_rtt = enabled;
        self
    }

    pub fn client_hello_profile(mut self, profile: QuicClientHelloProfile) -> Self {
        self.client_hello = profile;
        self
    }

    pub fn pinned_certchain_sha256(mut self, pin: &str) -> Self {
        self.verification = QuicVerificationPolicy::PinnedCertChainSha256(pin.to_owned());
        self
    }

    pub fn pinned_leaf_sha256(mut self, digest: [u8; 32], require_webpki: bool) -> Self {
        self.verification = QuicVerificationPolicy::PinnedLeafSha256 {
            digest,
            require_webpki,
        };
        self
    }
}

pub(crate) fn validate_alpn(alpn: &[Vec<u8>]) -> Result<(), OutboundError> {
    if alpn.is_empty() {
        return Err(OutboundError::BadSharedTransport(
            "QUIC requires at least one ALPN protocol".to_owned(),
        ));
    }
    if let Some(protocol) = alpn
        .iter()
        .find(|protocol| protocol.is_empty() || protocol.len() > u8::MAX as usize)
    {
        return Err(OutboundError::BadSharedTransport(format!(
            "invalid QUIC ALPN length {}",
            protocol.len()
        )));
    }
    Ok(())
}

mod craftls;

pub use craftls::{
    QuicSessionCache, QuicTrustAnchorConfig, build_client_config,
    build_client_config_with_snapshot, new_session_cache,
};

#[cfg(any(test, feature = "test-support"))]
pub(crate) fn selected_alpn(connection: &quinn::Connection) -> Option<Vec<u8>> {
    if let Some(data) = connection.handshake_data()
        && let Some(rustls) = data.downcast_ref::<quinn::crypto::rustls::HandshakeData>()
    {
        return rustls.protocol.clone();
    }
    crate::boring_quic::selected_connection_alpn(connection)
}

//! Opt-in ClientHello shaping for the DaeNext Craftls port experiment.

use alloc::vec;
use alloc::vec::Vec;

use super::{ClientConfig, KeyShareSelection, KeyShareSelector};
use crate::crypto::SupportedKxGroup;
use crate::NamedGroup;
use crate::enums::{CipherSuite, SignatureScheme};
use crate::error::Error;
use crate::msgs::base::{PayloadU8, PayloadU16};
use crate::msgs::enums::ExtensionType;
use crate::msgs::handshake::{
    ApplicationSettingsProtocols, ClientHelloPayload, ClientSessionTicket, KeyShareEntry,
};
use crate::sync::Arc;

/// Receives alternate trust anchor IDs when certificate verification fails
/// with an unknown issuer. The callback cannot change the verification result.
pub trait TrustAnchorOfferObserver: core::fmt::Debug + Send + Sync {
    /// Observe the peer's u8-length-prefixed trust anchor IDs.
    fn unknown_issuer(&self, ids: &[u8]);
}

/// Browser-derived ClientHello preferences for the experimental client.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ClientHelloProfile {
    /// DaeNext's default Chrome family profile for TLS over TCP.
    ChromeDefault,
    /// Chrome 102 and Edge 106 preferences for TLS over TCP.
    Chrome102,
    /// Chrome 132 preferences for TLS over TCP, with X25519MLKEM768.
    Chrome132,
    /// Chrome 152 TLS over TCP preferences without trust anchor metadata.
    Chrome152,
    /// Chrome 133 preferences for TLS over TCP, including GREASE.
    Chrome133,
    /// Chrome 115 preferences for TLS 1.3 over QUIC.
    Chrome115Quic,
    /// DaeNext Chrome QUIC profile with classical groups and GREASE.
    ChromeQuic,
    /// DaeNext Chrome QUIC profile with X25519MLKEM768 and GREASE.
    ChromeHybridQuic,
    /// DaeNext Chrome 152 profile with X25519MLKEM768 and H3 application settings.
    Chrome152Quic,
    /// Firefox 105 preferences for TLS over TCP.
    Firefox105,
    /// Safari 16.0 preferences for TLS over TCP, including GREASE.
    Safari16_0,
}

const CHROME_SUITES: &[CipherSuite] = &[
    CipherSuite::TLS13_AES_128_GCM_SHA256,
    CipherSuite::TLS13_AES_256_GCM_SHA384,
    CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
    CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
    CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
    CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
    CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
    CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
    CipherSuite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
];

const CHROME_TCP_SUITES: &[u16] = &[
    0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014, 0x009c,
    0x009d, 0x002f, 0x0035,
];

const CHROME_DEFAULT_SUITES: &[u16] = &[
    0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc009, 0xc013, 0xc00a,
    0xc014, 0x009c, 0x009d, 0x002f, 0x0035,
];

const CHROME_SIGNATURES: &[SignatureScheme] = &[
    SignatureScheme::ECDSA_NISTP256_SHA256,
    SignatureScheme::RSA_PSS_SHA256,
    SignatureScheme::RSA_PKCS1_SHA256,
    SignatureScheme::ECDSA_NISTP384_SHA384,
    SignatureScheme::RSA_PSS_SHA384,
    SignatureScheme::RSA_PKCS1_SHA384,
    SignatureScheme::RSA_PSS_SHA512,
    SignatureScheme::RSA_PKCS1_SHA512,
];

const CHROME_GROUPS: &[NamedGroup] = &[
    NamedGroup::X25519MLKEM768,
    NamedGroup::X25519,
    NamedGroup::secp256r1,
    NamedGroup::secp384r1,
];

const CHROME_DEFAULT_SIGNATURES: &[SignatureScheme] = &[
    SignatureScheme::ML_DSA_44,
    SignatureScheme::ML_DSA_65,
    SignatureScheme::ML_DSA_87,
    SignatureScheme::ECDSA_NISTP256_SHA256,
    SignatureScheme::RSA_PSS_SHA256,
    SignatureScheme::RSA_PKCS1_SHA256,
    SignatureScheme::ECDSA_NISTP384_SHA384,
    SignatureScheme::RSA_PSS_SHA384,
    SignatureScheme::RSA_PKCS1_SHA384,
    SignatureScheme::RSA_PSS_SHA512,
    SignatureScheme::RSA_PKCS1_SHA512,
];

// Projects the ordered lists from DaeNext's uTLS wire fixtures onto the
// algorithms the configured provider can actually negotiate.
const FIREFOX_SUITES: &[u16] = &[
    0x1301, 0x1303, 0x1302, 0xc02b, 0xc02f, 0xcca9, 0xcca8, 0xc02c, 0xc030, 0xc00a, 0xc009, 0xc013,
    0xc014, 0x009c, 0x009d, 0x002f, 0x0035,
];
const SAFARI_SUITES: &[u16] = &[
    0x1301, 0x1302, 0x1303, 0xc02c, 0xc02b, 0xcca9, 0xc030, 0xc02f, 0xcca8, 0xc00a, 0xc009, 0xc014,
    0xc013, 0x009d, 0x009c, 0x0035, 0x002f, 0xc008, 0xc012, 0x000a,
];
const FIREFOX_SIGNATURES: &[u16] = &[
    0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0203, 0x0201,
];
const SAFARI_SIGNATURES: &[u16] = &[
    0x0403, 0x0804, 0x0401, 0x0503, 0x0203, 0x0805, 0x0501, 0x0806, 0x0601, 0x0201,
];
const CLASSICAL_GROUPS: &[NamedGroup] = &[
    NamedGroup::X25519,
    NamedGroup::secp256r1,
    NamedGroup::secp384r1,
    NamedGroup::secp521r1,
    NamedGroup::FFDHE2048,
    NamedGroup::FFDHE3072,
];

const CHROME102_EXTENSIONS: &[ExtensionType] = &{
    use ExtensionType::*;
    [
        ServerName,
        ExtendedMasterSecret,
        RenegotiationInfo,
        EllipticCurves,
        ECPointFormats,
        SessionTicket,
        ALProtocolNegotiation,
        StatusRequest,
        SignatureAlgorithms,
        SCT,
        KeyShare,
        PSKKeyExchangeModes,
        SupportedVersions,
        CompressCertificate,
        Padding,
    ]
};
const FIREFOX_EXTENSIONS: &[ExtensionType] = &{
    use ExtensionType::*;
    [
        ServerName,
        ExtendedMasterSecret,
        RenegotiationInfo,
        EllipticCurves,
        ECPointFormats,
        SessionTicket,
        ALProtocolNegotiation,
        StatusRequest,
        KeyShare,
        SupportedVersions,
        SignatureAlgorithms,
        PSKKeyExchangeModes,
        Padding,
    ]
};
const SAFARI_EXTENSIONS: &[ExtensionType] = &{
    use ExtensionType::*;
    [
        ServerName,
        ExtendedMasterSecret,
        RenegotiationInfo,
        EllipticCurves,
        ECPointFormats,
        ALProtocolNegotiation,
        StatusRequest,
        SignatureAlgorithms,
        SCT,
        KeyShare,
        PSKKeyExchangeModes,
        SupportedVersions,
        CompressCertificate,
        Padding,
    ]
};

fn preference<T: PartialEq>(order: &[T], value: T) -> usize {
    order
        .iter()
        .position(|item| *item == value)
        .unwrap_or(order.len())
}

fn grease(seed: u8) -> u16 {
    u16::from((seed & 0xf0) | 0x0a) * 0x0101
}

impl ClientConfig {
    /// Observe certificate selection failures for a single connection attempt.
    pub fn with_trust_anchor_observer(mut self, observer: Arc<dyn TrustAnchorOfferObserver>) -> Self {
        self.trust_anchor_observer = Some(observer);
        self
    }

    /// Request trust anchor IDs from the server in a TLS 1.3 handshake.
    ///
    /// IDs are a concatenation of u8-length-prefixed ASN.1 relative OIDs.
    /// Certificate verification still uses the configured verifier.
    pub fn with_requested_trust_anchor_ids(mut self, ids: Vec<u8>) -> Result<Self, Error> {
        if !valid_trust_anchor_ids(&ids) || ids.len() > usize::from(u16::MAX) - 2 {
            return Err(Error::General("invalid requested TLS trust anchor IDs".into()));
        }
        self.requested_trust_anchor_ids = Some(PayloadU16::new(ids));
        Ok(self)
    }

    /// Apply a ClientHello profile using this config's existing crypto provider.
    ///
    /// Advertised algorithms remain backed by the provider. The caller supplies
    /// its own ALPN list and verification settings. Applying a profile also
    /// installs its initial key share selector.
    pub fn with_client_hello_profile(mut self, profile: ClientHelloProfile) -> Result<Self, Error> {
        if self.ech_mode.is_some()
            && !profile.uses_modern_chrome_tcp_extensions()
            && !matches!(
                profile,
                ClientHelloProfile::ChromeDefault
                    | ClientHelloProfile::Firefox105
                    | ClientHelloProfile::Safari16_0
            )
        {
            return Err(Error::General(
                "experimental ClientHello profiles do not support ECH".into(),
            ));
        }
        let provider = Arc::make_mut(&mut self.provider);
        if let Some(suites) = profile.dae_chrome_tcp_ciphers() {
            provider
                .cipher_suites
                .retain(|suite| suites.contains(&u16::from(suite.suite())));
        }
        provider
            .cipher_suites
            .sort_by_key(|suite| match profile {
                ClientHelloProfile::Firefox105 => {
                    preference(FIREFOX_SUITES, u16::from(suite.suite()))
                }
                ClientHelloProfile::Safari16_0 => {
                    preference(SAFARI_SUITES, u16::from(suite.suite()))
                }
                _ => match profile.dae_chrome_tcp_ciphers() {
                    Some(suites) => preference(suites, u16::from(suite.suite())),
                    None => preference(CHROME_SUITES, suite.suite()),
                },
            });
        let groups = match profile {
            ClientHelloProfile::Chrome132
            | ClientHelloProfile::Chrome152
            | ClientHelloProfile::Chrome133
            | ClientHelloProfile::ChromeHybridQuic
            | ClientHelloProfile::Chrome152Quic => CHROME_GROUPS,
            ClientHelloProfile::ChromeDefault
            | ClientHelloProfile::Chrome102
            | ClientHelloProfile::Chrome115Quic
            | ClientHelloProfile::ChromeQuic => &CHROME_GROUPS[1..],
            ClientHelloProfile::Firefox105 | ClientHelloProfile::Safari16_0 => CLASSICAL_GROUPS,
        };
        if matches!(
            profile,
            ClientHelloProfile::ChromeDefault
                | ClientHelloProfile::Chrome102
                | ClientHelloProfile::Chrome132
                | ClientHelloProfile::Chrome152
                | ClientHelloProfile::Firefox105
                | ClientHelloProfile::Safari16_0
                | ClientHelloProfile::ChromeQuic
                | ClientHelloProfile::ChromeHybridQuic
                | ClientHelloProfile::Chrome152Quic
        ) {
            provider
                .kx_groups
                .retain(|group| groups.contains(&group.name()));
            if provider.kx_groups.is_empty() {
                return Err(Error::General(
                    "no key exchange group for ClientHello profile".into(),
                ));
            }
        }
        if matches!(
            profile,
            ClientHelloProfile::Chrome132
                | ClientHelloProfile::Chrome152
                | ClientHelloProfile::ChromeHybridQuic
                | ClientHelloProfile::Chrome152Quic
        ) && !provider
            .kx_groups
            .iter()
            .any(|group| group.name() == NamedGroup::X25519MLKEM768)
        {
            return Err(Error::General(
                "ClientHello profile requires X25519MLKEM768".into(),
            ));
        }
        provider
            .kx_groups
            .sort_by_key(|group| preference(groups, group.name()));
        match profile {
            ClientHelloProfile::ChromeDefault | ClientHelloProfile::Firefox105 => {
                self.cert_decompressors.clear()
            }
            ClientHelloProfile::Chrome102
            | ClientHelloProfile::Chrome132
            | ClientHelloProfile::Chrome152
            | ClientHelloProfile::ChromeQuic
            | ClientHelloProfile::ChromeHybridQuic
            | ClientHelloProfile::Chrome152Quic => self
                .cert_decompressors
                .retain(|decoder| {
                    decoder.algorithm() == crate::CertificateCompressionAlgorithm::Brotli
                }),
            ClientHelloProfile::Safari16_0 => self
                .cert_decompressors
                .retain(|decoder| {
                    decoder.algorithm() == crate::CertificateCompressionAlgorithm::Zlib
                }),
            _ => self
                .cert_decompressors
                .sort_by_key(|decoder| {
                    decoder.algorithm() != crate::CertificateCompressionAlgorithm::Brotli
                }),
        }
        self.kx_selector = match profile {
            ClientHelloProfile::Firefox105 => &ProfileShares::Firefox,
            ClientHelloProfile::Safari16_0
            | ClientHelloProfile::Chrome133
            | ClientHelloProfile::Chrome115Quic => &ProfileShares::WithHint,
            _ => &ProfileShares::Fixed,
        };
        self.hello_profile = Some(profile);
        Ok(self)
    }
}

// Profiles sort the provider's groups before selecting the first flight.
// Let rustls own all exchanges, including hybrid components and retries.
#[derive(Debug)]
enum ProfileShares {
    Fixed,
    WithHint,
    Firefox,
}

impl KeyShareSelector for ProfileShares {
    fn select_key_shares(
        &self,
        hint: Option<usize>,
        supported: &[&'static dyn SupportedKxGroup],
    ) -> KeyShareSelection {
        let primary = match self {
            Self::WithHint => hint.unwrap_or(0),
            Self::Fixed | Self::Firefox => 0,
        };
        let Some(group) = supported.get(primary) else {
            return KeyShareSelection::new();
        };
        let mut selected = KeyShareSelection::new().with(primary);
        let extra = match group.name() {
            NamedGroup::X25519MLKEM768 => NamedGroup::X25519,
            NamedGroup::X25519 if matches!(self, Self::Firefox) => NamedGroup::secp256r1,
            _ => return selected,
        };
        if let Some(index) = supported.iter().position(|group| group.name() == extra) {
            selected.insert(index);
        }
        selected
    }
}

pub(super) fn valid_trust_anchor_ids(mut ids: &[u8]) -> bool {
    while let Some((&length, rest)) = ids.split_first() {
        let length = usize::from(length);
        if !(1..=32).contains(&length) || length > rest.len() {
            return false;
        }
        let (id, remaining) = rest.split_at(length);
        let mut at_component_start = true;
        for &byte in id {
            if at_component_start && byte == 0x80 {
                return false;
            }
            at_component_start = byte & 0x80 == 0;
        }
        if !at_component_start {
            return false;
        }
        ids = remaining;
    }
    true
}

impl ClientHelloProfile {
    fn dae_chrome_tcp_ciphers(self) -> Option<&'static [u16]> {
        match self {
            Self::ChromeDefault => Some(CHROME_DEFAULT_SUITES),
            Self::Chrome102 | Self::Chrome132 | Self::Chrome152 => Some(CHROME_TCP_SUITES),
            _ => None,
        }
    }

    /// Whether the TCP profile uses ALPS and supports ECH.
    pub fn uses_modern_chrome_tcp_extensions(self) -> bool {
        matches!(self, Self::Chrome132 | Self::Chrome152)
    }

    pub(super) fn application_settings_protocol(self) -> Option<&'static [u8]> {
        match self {
            Self::Chrome132 | Self::Chrome152 => Some(b"h2"),
            Self::Chrome152Quic => Some(b"h3"),
            _ => None,
        }
    }

    pub(super) fn padding_target(self) -> Option<usize> {
        matches!(self, Self::Chrome102 | Self::Firefox105 | Self::Safari16_0).then_some(512)
    }

    pub(super) fn requests_sct(self) -> bool {
        matches!(
            self,
            Self::Chrome102
                | Self::Chrome132
                | Self::Chrome152
                | Self::ChromeQuic
                | Self::ChromeHybridQuic
                | Self::Safari16_0
        )
    }

    pub(super) fn uses_grease(self) -> bool {
        matches!(
            self,
            Self::ChromeDefault
                | Self::Chrome102
                | Self::Chrome132
                | Self::Chrome152
                | Self::Chrome133
                | Self::Safari16_0
                | Self::ChromeQuic
                | Self::ChromeHybridQuic
        )
    }

    pub(super) fn check_protocol(self, quic: bool) -> Result<(), Error> {
        if quic
            != matches!(
                self,
                Self::Chrome115Quic | Self::ChromeQuic | Self::ChromeHybridQuic | Self::Chrome152Quic
            )
        {
            return Err(Error::General(
                "ClientHello profile and transport differ".into(),
            ));
        }
        Ok(())
    }

    pub(super) fn shape_hello(
        self,
        hello: &mut ClientHelloPayload,
        seed: [u8; 6],
        retry: bool,
        authenticated_hello: bool,
    ) {
        if let Some(schemes) = &mut hello.signature_schemes {
            let classical = match self {
                Self::Firefox105 => Some(FIREFOX_SIGNATURES),
                Self::Safari16_0 => Some(SAFARI_SIGNATURES),
                _ => None,
            };
            if let Some(order) = classical {
                // REALITY also uses the verifier's Ed25519 capability.
                if !authenticated_hello {
                    schemes.retain(|scheme| order.contains(&u16::from(*scheme)));
                }
                schemes.sort_by_key(|scheme| preference(order, u16::from(*scheme)));
            } else {
                let order = if matches!(self, Self::ChromeDefault | Self::Chrome152) {
                    CHROME_DEFAULT_SIGNATURES
                } else {
                    CHROME_SIGNATURES
                };
                if (self.dae_chrome_tcp_ciphers().is_some() || self == Self::Chrome152Quic)
                    && !authenticated_hello
                {
                    schemes.retain(|scheme| order.contains(scheme));
                }
                schemes.sort_by_key(|scheme| preference(order, *scheme));
            }
            if self == Self::Chrome152 {
                schemes.insert(0, SignatureScheme::from(grease(seed[5])));
            }
        }

        if self == Self::Chrome115Quic {
            return;
        }

        if self.requests_sct() {
            hello.signed_certificate_timestamps_request = Some(());
        }
        if matches!(self, Self::ChromeDefault | Self::Chrome152Quic) {
            hello.certificate_status_request = None;
        }
        if matches!(self, Self::Chrome152 | Self::Chrome152Quic) {
            hello.server_padding_request = Some(0);
        }
        if let Some(alps) = self.application_settings_protocol() {
            if hello
                .supported_versions
                .is_some_and(|versions| versions.tls13)
                && hello
                    .protocols
                    .as_ref()
                    .is_some_and(|protocols| {
                        protocols
                            .iter()
                            .any(|protocol| protocol.as_ref() == alps)
                    })
            {
                hello.application_settings_protocols =
                    Some(ApplicationSettingsProtocols::Static(alps));
            }
        }
        if self == Self::Chrome152Quic {
            hello.extended_master_secret_request = None;
            hello.ec_point_formats = None;
        }
        if matches!(self, Self::ChromeQuic | Self::ChromeHybridQuic) {
            hello.extended_master_secret_request = None;
            hello.ec_point_formats = None;
            if let Some(signatures) = &mut hello.signature_schemes {
                const PQ: &[SignatureScheme] = &[
                    SignatureScheme::ML_DSA_44,
                    SignatureScheme::ML_DSA_65,
                    SignatureScheme::ML_DSA_87,
                ];
                signatures
                    .retain(|scheme| PQ.contains(scheme) || CHROME_SIGNATURES.contains(scheme));
                signatures.sort_by_key(|scheme| {
                    if PQ.contains(scheme) {
                        preference(PQ, *scheme)
                    } else {
                        PQ.len() + preference(CHROME_SIGNATURES, *scheme)
                    }
                });
            }
        }

        let tls12 = hello
            .supported_versions
            .is_some_and(|versions| versions.tls12);
        if self == Self::Safari16_0
            && matches!(hello.session_ticket, Some(ClientSessionTicket::Request))
        {
            hello.session_ticket = None;
        }
        hello.profile_extension_order = match self {
            Self::Chrome102 => CHROME102_EXTENSIONS,
            Self::Firefox105 => FIREFOX_EXTENSIONS,
            Self::Safari16_0 => SAFARI_EXTENSIONS,
            _ => &[],
        };
        if tls12
            && (self == Self::ChromeDefault
                || self.uses_modern_chrome_tcp_extensions()
                || !hello.profile_extension_order.is_empty())
        {
            hello.renegotiation_info = Some(PayloadU8::empty());
            hello
                .cipher_suites
                .retain(|suite| *suite != CipherSuite::TLS_EMPTY_RENEGOTIATION_INFO_SCSV);
        }
        if !self.uses_grease() {
            return;
        }

        let first_extension = grease(seed[0]);
        let mut last_extension = grease(seed[1]);
        if first_extension == last_extension {
            last_extension ^= 0x1010;
        }
        hello.profile_grease = Some([first_extension, last_extension, grease(seed[2])]);
        hello
            .cipher_suites
            .insert(0, CipherSuite::from(grease(seed[3])));
        let group = NamedGroup::from(grease(seed[4]));
        if let Some(groups) = &mut hello.named_groups {
            groups.insert(0, group);
        }
        if !retry {
            if let Some(shares) = &mut hello.key_shares {
                shares.insert(0, KeyShareEntry::new(group, vec![0]));
            }
        }
    }
}

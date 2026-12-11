//! Opt-in ClientHello shaping for the DaeNext Craftls port experiment.

use alloc::vec;

use super::ClientConfig;
use crate::NamedGroup;
use crate::enums::{CipherSuite, SignatureScheme};
use crate::error::Error;
use crate::msgs::base::PayloadU8;
use crate::msgs::enums::ExtensionType;
use crate::msgs::handshake::{ClientHelloPayload, ClientSessionTicket, KeyShareEntry};
use crate::sync::Arc;

/// Browser-derived ClientHello preferences for the experimental client.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ClientHelloProfile {
    /// Chrome 133 preferences for TLS over TCP, including GREASE.
    Chrome133,
    /// Chrome 115 preferences for TLS 1.3 over QUIC.
    Chrome115Quic,
    /// DaeNext Chrome QUIC profile with classical groups and GREASE.
    ChromeQuic,
    /// DaeNext Chrome QUIC profile with X25519MLKEM768 and GREASE.
    ChromeHybridQuic,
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
        KeyShare,
        PSKKeyExchangeModes,
        SupportedVersions,
        CompressCertificate,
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
    /// Apply a ClientHello profile using this config's existing crypto provider.
    ///
    /// Advertised algorithms remain backed by the provider. The caller supplies
    /// its own ALPN list and verification settings. ECH is outside this prototype.
    pub fn with_client_hello_profile(mut self, profile: ClientHelloProfile) -> Result<Self, Error> {
        if self.ech_mode.is_some() {
            return Err(Error::General(
                "experimental ClientHello profiles do not support ECH".into(),
            ));
        }
        let provider = Arc::make_mut(&mut self.provider);
        provider
            .cipher_suites
            .sort_by_key(|suite| match profile {
                ClientHelloProfile::Firefox105 => {
                    preference(FIREFOX_SUITES, u16::from(suite.suite()))
                }
                ClientHelloProfile::Safari16_0 => {
                    preference(SAFARI_SUITES, u16::from(suite.suite()))
                }
                _ => preference(CHROME_SUITES, suite.suite()),
            });
        let groups = match profile {
            ClientHelloProfile::Chrome133 | ClientHelloProfile::ChromeHybridQuic => CHROME_GROUPS,
            ClientHelloProfile::Chrome115Quic | ClientHelloProfile::ChromeQuic => {
                &CHROME_GROUPS[1..]
            }
            ClientHelloProfile::Firefox105 | ClientHelloProfile::Safari16_0 => CLASSICAL_GROUPS,
        };
        if matches!(
            profile,
            ClientHelloProfile::Firefox105
                | ClientHelloProfile::Safari16_0
                | ClientHelloProfile::ChromeQuic
                | ClientHelloProfile::ChromeHybridQuic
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
        provider
            .kx_groups
            .sort_by_key(|group| preference(groups, group.name()));
        match profile {
            ClientHelloProfile::Firefox105 => self.cert_decompressors.clear(),
            ClientHelloProfile::ChromeQuic | ClientHelloProfile::ChromeHybridQuic => self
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
        self.hello_profile = Some(profile);
        Ok(self)
    }
}

impl ClientHelloProfile {
    pub(super) fn requests_sct(self) -> bool {
        matches!(self, Self::ChromeQuic | Self::ChromeHybridQuic)
    }

    pub(super) fn additional_key_share_group(self, primary: NamedGroup) -> Option<NamedGroup> {
        (self == Self::Firefox105 && primary == NamedGroup::X25519).then_some(NamedGroup::secp256r1)
    }

    pub(super) fn uses_cached_key_share_hint(self) -> bool {
        !matches!(
            self,
            Self::Firefox105 | Self::ChromeQuic | Self::ChromeHybridQuic
        )
    }

    pub(super) fn uses_grease(self) -> bool {
        matches!(
            self,
            Self::Chrome133 | Self::Safari16_0 | Self::ChromeQuic | Self::ChromeHybridQuic
        )
    }

    pub(super) fn check_protocol(self, quic: bool) -> Result<(), Error> {
        if quic
            != matches!(
                self,
                Self::Chrome115Quic | Self::ChromeQuic | Self::ChromeHybridQuic
            )
        {
            return Err(Error::General(
                "ClientHello profile and transport differ".into(),
            ));
        }
        Ok(())
    }

    pub(super) fn shape_hello(self, hello: &mut ClientHelloPayload, seed: [u8; 5], retry: bool) {
        if let Some(schemes) = &mut hello.signature_schemes {
            schemes.sort_by_key(|scheme| match self {
                Self::Firefox105 => preference(FIREFOX_SIGNATURES, u16::from(*scheme)),
                Self::Safari16_0 => preference(SAFARI_SIGNATURES, u16::from(*scheme)),
                _ => preference(CHROME_SIGNATURES, *scheme),
            });
        }

        if self == Self::Chrome115Quic {
            return;
        }

        if self.requests_sct() {
            hello.signed_certificate_timestamps_request = Some(());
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
            Self::Firefox105 => FIREFOX_EXTENSIONS,
            Self::Safari16_0 => SAFARI_EXTENSIONS,
            _ => &[],
        };
        if tls12 && !hello.profile_extension_order.is_empty() {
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

use crate::error::OutboundError;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UtlsFingerprint {
    pub name: &'static str,
    pub canonical: &'static str,
    pub family: &'static str,
    pub client: &'static str,
    pub auto_alias: bool,
    pub randomized: bool,
    pub alpn_policy: &'static str,
}

pub const U_TLS_WIRE_STACK_DEFERRED: bool = true;
pub const UTLS_ALPN_H2: &str = "h2";
pub const UTLS_ALPN_HTTP_1_1: &str = "http/1.1";
pub const UTLS_BROWSER_DEFAULT_ALPN: &[&str] = &[UTLS_ALPN_H2, UTLS_ALPN_HTTP_1_1];
pub const UTLS_ALPN_POLICY_AUTO: &str = "auto";
pub const UTLS_ALPN_POLICY_FIXED: &str = "fixed";
pub const UTLS_ALPN_POLICY_RANDOMIZED_ALPN: &str = "randomized-alpn";
pub const UTLS_ALPN_POLICY_RANDOMIZED_NO_ALPN: &str = "randomized-no-alpn";
pub const UTLS_FAMILY_360: &str = "360";
pub const UTLS_FAMILY_ANDROID: &str = "android";
pub const UTLS_FAMILY_CHROME: &str = "chrome";
pub const UTLS_FAMILY_EDGE: &str = "edge";
pub const UTLS_FAMILY_FIREFOX: &str = "firefox";
pub const UTLS_FAMILY_IOS: &str = "ios";
pub const UTLS_FAMILY_QQ: &str = "qq";
pub const UTLS_FAMILY_RANDOM: &str = "random";
pub const UTLS_FAMILY_SAFARI: &str = "safari";
pub const DEFAULT_UTLS_FINGERPRINT: &str = UTLS_FAMILY_CHROME;
pub const UTLS_CONTRACT_LINK_PROBE_FINGERPRINT: &str = DEFAULT_UTLS_FINGERPRINT;
pub const UTLS_CONTRACT_GLOBAL_PROBE_FINGERPRINT: &str = UTLS_FAMILY_SAFARI;
pub const UTLS_CONTRACT_UNKNOWN_PROBE_FINGERPRINT: &str = "Chrome";

pub const SUPPORTED_UTLS_FINGERPRINTS: &[UtlsFingerprint] = &[
    fp(
        "firefox",
        "firefox_150",
        "firefox",
        "Firefox",
        true,
        false,
        UTLS_ALPN_POLICY_AUTO,
    ),
    fp(
        "firefox_auto",
        "firefox_150",
        "firefox",
        "Firefox",
        false,
        false,
        UTLS_ALPN_POLICY_AUTO,
    ),
    fp(
        "firefox_150",
        "firefox_150",
        "firefox",
        "Firefox",
        false,
        false,
        UTLS_ALPN_POLICY_FIXED,
    ),
    fp(
        "firefox_105",
        "firefox_105",
        "firefox",
        "Firefox",
        false,
        false,
        UTLS_ALPN_POLICY_FIXED,
    ),
    fp(
        "chrome",
        "chrome_155",
        "chrome",
        "Chrome",
        true,
        false,
        UTLS_ALPN_POLICY_AUTO,
    ),
    fp(
        "chrome_auto",
        "chrome_155",
        "chrome",
        "Chrome",
        false,
        false,
        UTLS_ALPN_POLICY_AUTO,
    ),
    fp(
        "chrome_155",
        "chrome_155",
        "chrome",
        "Chrome",
        false,
        false,
        UTLS_ALPN_POLICY_FIXED,
    ),
    fp(
        "chrome_132",
        "chrome_132",
        "chrome",
        "Chrome",
        false,
        false,
        UTLS_ALPN_POLICY_FIXED,
    ),
    fp(
        "chrome_152",
        "chrome_152",
        "chrome",
        "Chrome",
        false,
        false,
        UTLS_ALPN_POLICY_FIXED,
    ),
    fp(
        "safari",
        "safari_27_2",
        "safari",
        "Safari",
        true,
        false,
        UTLS_ALPN_POLICY_AUTO,
    ),
    fp(
        "safari_auto",
        "safari_27_2",
        "safari",
        "Safari",
        false,
        false,
        UTLS_ALPN_POLICY_AUTO,
    ),
    fp(
        "safari_27_2",
        "safari_27_2",
        "safari",
        "Safari",
        false,
        false,
        UTLS_ALPN_POLICY_FIXED,
    ),
    fp(
        "safari_16_0",
        "safari_16_0",
        "safari",
        "Safari",
        false,
        false,
        UTLS_ALPN_POLICY_FIXED,
    ),
];

pub fn resolve_utls_client_hello_id(name: &str) -> Result<UtlsFingerprint, OutboundError> {
    SUPPORTED_UTLS_FINGERPRINTS
        .iter()
        .copied()
        .find(|fingerprint| fingerprint.name == name)
        .ok_or_else(|| {
            OutboundError::BadSharedTransport(format!("unknown uTLS Client Hello ID: {name}"))
        })
}

pub fn supported_utls_fingerprint_count() -> usize {
    SUPPORTED_UTLS_FINGERPRINTS.len()
}

pub fn utls_fingerprint_names() -> Vec<&'static str> {
    SUPPORTED_UTLS_FINGERPRINTS
        .iter()
        .map(|fingerprint| fingerprint.name)
        .collect()
}

pub fn utls_fingerprint_default_alpn_protocols(
    fingerprint: &UtlsFingerprint,
) -> &'static [&'static str] {
    match fingerprint.alpn_policy {
        UTLS_ALPN_POLICY_RANDOMIZED_NO_ALPN => &[],
        UTLS_ALPN_POLICY_RANDOMIZED_ALPN => UTLS_BROWSER_DEFAULT_ALPN,
        _ if matches!(fingerprint.family, UTLS_FAMILY_ANDROID | UTLS_FAMILY_RANDOM) => &[],
        _ => UTLS_BROWSER_DEFAULT_ALPN,
    }
}

const fn fp(
    name: &'static str,
    canonical: &'static str,
    family: &'static str,
    client: &'static str,
    auto_alias: bool,
    randomized: bool,
    alpn_policy: &'static str,
) -> UtlsFingerprint {
    UtlsFingerprint {
        name,
        canonical,
        family,
        client,
        auto_alias,
        randomized,
        alpn_policy,
    }
}

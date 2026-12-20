use super::*;
#[path = "shared/imports.rs"]
mod imports;
pub(super) use self::imports::*;
#[path = "shared/generic_fixtures.rs"]
mod generic_fixtures;
pub(super) use self::generic_fixtures::*;
#[path = "shared/semantic_assertions.rs"]
mod semantic_assertions;
pub(super) use self::semantic_assertions::*;
#[path = "shared/config.rs"]
mod config;
pub(super) use self::config::*;
#[path = "shared/shadowsocks_fixtures.rs"]
mod shadowsocks_fixtures;
pub(super) use self::shadowsocks_fixtures::*;
#[path = "shared/vless_fixtures.rs"]
mod vless_fixtures;
pub(super) use self::vless_fixtures::*;
#[path = "shared/trojan_fixtures.rs"]
mod trojan_fixtures;
pub(super) use self::trojan_fixtures::*;
#[path = "shared/quic_fixtures.rs"]
mod quic_fixtures;
pub(super) use self::quic_fixtures::*;
#[path = "shared/vmess_fixtures.rs"]
mod vmess_fixtures;
pub(super) use self::vmess_fixtures::*;
#[path = "shared/source_fixture_contract.rs"]
mod source_fixture_contract;

pub(super) const fn expected_resident_tls_provider() -> &'static str {
    "boringssl"
}

pub(super) const fn expected_resident_reality_provider() -> &'static str {
    "reality-boringssl"
}

pub(super) const fn expected_resident_quic_provider() -> &'static str {
    "quinn-boringssl"
}

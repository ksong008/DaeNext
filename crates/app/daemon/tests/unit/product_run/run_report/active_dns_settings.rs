use std::net::{Ipv4Addr, Ipv6Addr};

use super::*;

const CONFIGURED_DNS_CHECK_PORT: u16 = 8053;

fn configured_dns_domain() -> String {
    "localhost".to_owned()
}

fn configured_dns_domain_with_port() -> String {
    format!("{}:{}", configured_dns_domain(), CONFIGURED_DNS_CHECK_PORT)
}

fn configured_dns_address() -> Ipv4Addr {
    Ipv4Addr::LOCALHOST
}

fn configured_dns_address_string() -> String {
    configured_dns_address().to_string()
}

fn configured_dns_address_with_port() -> String {
    format!("{}:{}", configured_dns_address(), CONFIGURED_DNS_CHECK_PORT)
}

fn configured_dns_ipv6_address() -> Ipv6Addr {
    Ipv6Addr::LOCALHOST
}

fn configured_dns_ipv6_address_string() -> String {
    configured_dns_ipv6_address().to_string()
}

fn configured_dns_ipv6_address_with_port() -> String {
    format!(
        "[{}]:{}",
        configured_dns_ipv6_address(),
        CONFIGURED_DNS_CHECK_PORT
    )
}

#[test]
fn configured_active_dns_target_prefers_udp_check_explicit_address() {
    let target = configured_active_dns_target_from_global(
        &[
            configured_dns_domain_with_port(),
            configured_dns_address_string(),
        ],
        false,
    )
    .unwrap()
    .unwrap();
    assert_eq!(
        target,
        ConfiguredActiveDnsTarget {
            target_ip: configured_dns_address_string(),
            target_port: CONFIGURED_DNS_CHECK_PORT,
        }
    );
}

#[test]
fn configured_active_dns_target_accepts_combined_udp_check_string() {
    let target = configured_active_dns_target_from_global(
        &[format!(
            "{},{}",
            configured_dns_domain_with_port(),
            configured_dns_address_string()
        )],
        false,
    )
    .unwrap()
    .unwrap();
    assert_eq!(
        target,
        ConfiguredActiveDnsTarget {
            target_ip: configured_dns_address_string(),
            target_port: CONFIGURED_DNS_CHECK_PORT,
        }
    );
}

#[test]
fn configured_active_dns_target_accepts_combined_udp_check_address_port() {
    let target = configured_active_dns_target_from_global(
        &[format!(
            "{},{}",
            configured_dns_domain(),
            configured_dns_address_with_port()
        )],
        false,
    )
    .unwrap()
    .unwrap();
    assert_eq!(
        target,
        ConfiguredActiveDnsTarget {
            target_ip: configured_dns_address_string(),
            target_port: CONFIGURED_DNS_CHECK_PORT,
        }
    );
}

#[test]
fn configured_active_dns_target_uses_udp_check_ipv4_host() {
    let target =
        configured_active_dns_target_from_global(&[configured_dns_address_with_port()], false)
            .unwrap()
            .unwrap();
    assert_eq!(
        target,
        ConfiguredActiveDnsTarget {
            target_ip: configured_dns_address_string(),
            target_port: CONFIGURED_DNS_CHECK_PORT,
        }
    );
}

#[test]
fn configured_active_dns_target_uses_bare_udp_check_ipv4_setting() {
    let target =
        configured_active_dns_target_from_global(&[configured_dns_address_string()], false)
            .unwrap()
            .unwrap();
    assert_eq!(
        target,
        ConfiguredActiveDnsTarget {
            target_ip: configured_dns_address_string(),
            target_port: CONFIGURED_DNS_CHECK_DEFAULT_PORT,
        }
    );
}

#[test]
fn configured_active_dns_target_uses_udp_check_ipv6_host() {
    let target =
        configured_active_dns_target_from_global(&[configured_dns_ipv6_address_with_port()], false)
            .unwrap()
            .unwrap();
    assert_eq!(
        target,
        ConfiguredActiveDnsTarget {
            target_ip: configured_dns_ipv6_address_string(),
            target_port: CONFIGURED_DNS_CHECK_PORT,
        }
    );
}

#[test]
fn configured_active_dns_target_uses_bare_udp_check_ipv6_setting() {
    let target =
        configured_active_dns_target_from_global(&[configured_dns_ipv6_address_string()], false)
            .unwrap()
            .unwrap();
    assert_eq!(
        target,
        ConfiguredActiveDnsTarget {
            target_ip: configured_dns_ipv6_address_string(),
            target_port: CONFIGURED_DNS_CHECK_DEFAULT_PORT,
        }
    );
}

#[test]
fn configured_active_dns_target_prefers_explicit_ipv6_address() {
    let target = configured_active_dns_target_from_global(
        &[
            configured_dns_domain_with_port(),
            configured_dns_ipv6_address_string(),
        ],
        false,
    )
    .unwrap()
    .unwrap();
    assert_eq!(
        target,
        ConfiguredActiveDnsTarget {
            target_ip: configured_dns_ipv6_address_string(),
            target_port: CONFIGURED_DNS_CHECK_PORT,
        }
    );
}

#[test]
fn configured_active_dns_target_accepts_domain_only_without_inventing_ip() {
    let target =
        configured_active_dns_target_from_global(&[configured_dns_domain_with_port()], false)
            .unwrap();
    assert_eq!(
        target, None,
        "domain-only config is valid, but no synthetic IP target is invented"
    );
}

#[test]
fn configured_active_dns_target_accepts_bare_domain_only_without_inventing_ip() {
    assert_eq!(
        configured_active_dns_target_from_global(&[configured_dns_domain()], false).unwrap(),
        None
    );
}

#[test]
fn configured_active_dns_target_accepts_empty_config_as_no_target() {
    assert_eq!(
        configured_active_dns_target_from_global(&["".to_owned()], true).unwrap(),
        None
    );
}

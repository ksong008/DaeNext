use super::*;
use std::net::{Ipv4Addr, Ipv6Addr};

#[test]
fn lookup_policy_keeps_small_sets_linear_and_indexes_large_sets() {
    let small = prefix_sequence(63);
    let large = prefix_sequence(64);

    assert!(!IpPrefixLookup::for_prefixes(&small).is_indexed());
    assert!(IpPrefixLookup::for_prefixes(&large).is_indexed());
}

#[test]
fn indexed_lookup_matches_linear_reference_for_both_families() {
    let mut prefixes = prefix_sequence(256);
    prefixes.extend([
        IpPrefix::parse("10.1.2.3/8").unwrap(),
        IpPrefix::parse("2001:db8:1:2::1/48").unwrap(),
        IpPrefix::parse("2001:db8:ffff::/64").unwrap(),
    ]);
    let lookup = IpPrefixLookup::for_prefixes(&prefixes);
    assert!(lookup.is_indexed());

    let mut state = 0x67d5_6cda_91e1_0da5_u64;
    for _ in 0..4096 {
        state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
        let ipv4 = IpAddr::V4(Ipv4Addr::from(state as u32));
        assert_eq!(
            lookup.contains(&prefixes, ipv4),
            prefixes.iter().any(|prefix| prefix.contains(ipv4))
        );

        state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
        let raw = (u128::from(state) << 64) | u128::from(state.rotate_left(29));
        let ipv6 = IpAddr::V6(Ipv6Addr::from(raw));
        assert_eq!(
            lookup.contains(&prefixes, ipv6),
            prefixes.iter().any(|prefix| prefix.contains(ipv6))
        );
    }
}

#[test]
fn indexed_lookup_merges_duplicate_overlapping_and_adjacent_ranges() {
    let mut prefixes = prefix_sequence(64);
    prefixes.extend([
        IpPrefix::parse("192.0.2.1/24").unwrap(),
        IpPrefix::parse("192.0.2.0/25").unwrap(),
        IpPrefix::parse("192.0.3.0/24").unwrap(),
        IpPrefix::parse("2001:db8::/127").unwrap(),
        IpPrefix::parse("2001:db8::2/127").unwrap(),
    ]);
    let IpPrefixLookup::Indexed(index) = IpPrefixLookup::for_prefixes(&prefixes) else {
        panic!("expected indexed lookup");
    };

    assert!(index.contains("192.0.2.255".parse().unwrap()));
    assert!(index.contains("192.0.3.255".parse().unwrap()));
    assert!(!index.contains("192.0.4.0".parse().unwrap()));
    assert!(index.contains("2001:db8::3".parse().unwrap()));
    assert!(!index.contains("2001:db8::4".parse().unwrap()));
}

#[test]
fn indexed_lookup_handles_zero_length_prefixes_by_family() {
    let mut ipv4 = prefix_sequence(64);
    ipv4.push(IpPrefix::parse("203.0.113.42/0").unwrap());
    let ipv4_lookup = IpPrefixLookup::for_prefixes(&ipv4);
    assert!(ipv4_lookup.contains(&ipv4, "192.0.2.1".parse().unwrap()));
    assert!(!ipv4_lookup.contains(&ipv4, "2001:db8::1".parse().unwrap()));

    let mut ipv6 = prefix_sequence(64);
    ipv6.push(IpPrefix::parse("2001:db8::1/0").unwrap());
    let ipv6_lookup = IpPrefixLookup::for_prefixes(&ipv6);
    assert!(ipv6_lookup.contains(&ipv6, "2001:db8:ffff::1".parse().unwrap()));
    assert!(!ipv6_lookup.contains(&ipv6, "192.0.2.1".parse().unwrap()));
}

fn prefix_sequence(count: usize) -> Vec<IpPrefix> {
    (0..count)
        .map(|index| {
            let addr = Ipv4Addr::from(0x0a00_0000_u32.wrapping_add(index as u32 * 257));
            IpPrefix::new(IpAddr::V4(addr), 32).unwrap()
        })
        .collect()
}

impl IpPrefixLookup {
    pub(super) fn is_indexed(&self) -> bool {
        matches!(self, Self::Indexed(_))
    }
}

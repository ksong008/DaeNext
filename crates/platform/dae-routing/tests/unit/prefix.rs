use super::*;
use std::net::Ipv4Addr;

#[test]
fn bare_ip_is_converted_to_host_prefix() {
    let fixture = dae_golden::load_json("routing/prefix/bare_ip_to_host_prefix.json").unwrap();
    let case = &fixture["cases"][0];
    let inputs: Vec<_> = case["inputs"]
        .as_array()
        .unwrap()
        .iter()
        .map(|value| value.as_str().unwrap())
        .collect();
    let want: Vec<_> = case["want"]
        .as_array()
        .unwrap()
        .iter()
        .map(|value| value.as_str().unwrap().to_owned())
        .collect();

    assert_eq!(parse_prefixes_to_strings(&inputs).unwrap(), want);
}

#[test]
fn prefix_contains_matches_ip_version() {
    let prefix = IpPrefix::parse("203.0.113.0/24").unwrap();

    assert!(prefix.contains(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 42))));
    assert!(!prefix.contains(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42))));
    assert!(!prefix.contains(IpAddr::V6(Ipv6Addr::LOCALHOST)));
}

#[test]
fn shared_prefix_set_keeps_a_compact_clone_handle() {
    assert!(std::mem::size_of::<SharedIpPrefixSet>() <= 3 * std::mem::size_of::<usize>());
}

#[test]
fn rebuilt_prefix_sets_do_not_mutate_previous_shared_generations() {
    let old = SharedIpPrefixSet::new(
        (0..64)
            .map(|index| IpPrefix::new(IpAddr::V4(Ipv4Addr::new(198, 51, index, 42)), 32).unwrap())
            .collect::<Vec<_>>(),
    );
    let inherited = old.clone();
    let replacement = SharedIpPrefixSet::new([
        IpPrefix::parse("203.0.113.0/24").unwrap(),
        IpPrefix::parse("2001:db8::/32").unwrap(),
    ]);

    assert!(old.ptr_eq(&inherited));
    assert!(!old.ptr_eq(&replacement));
    assert!(old.contains("198.51.63.42".parse().unwrap()));
    assert!(!old.contains("203.0.113.42".parse().unwrap()));
    assert!(replacement.contains("203.0.113.42".parse().unwrap()));
}

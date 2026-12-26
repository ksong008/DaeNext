use super::*;

#[test]
fn reads_loopback_addresses_and_applies_global_scope_filter() {
    for only_global in [false, true] {
        let links = interfaces(only_global).unwrap();
        let loopback = links.iter().find(|link| link["name"] == "lo").unwrap();
        let details = loopback["addressDetails"].as_array().unwrap();
        let ipv4 = details
            .iter()
            .find(|address| address["local"] == "127.0.0.1");
        if only_global {
            assert!(ipv4.is_none());
        } else {
            assert_eq!(
                ipv4.unwrap(),
                &json!({
                    "family": "inet", "local": "127.0.0.1", "prefixlen": 8, "scope": "host"
                })
            );
        }
    }
}

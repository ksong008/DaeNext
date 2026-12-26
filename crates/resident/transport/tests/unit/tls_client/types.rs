use super::*;

fn cache_key(flow: &str) -> ResidentTlsClientConfigKey {
    ResidentTlsClientConfigKey {
        protocol_namespace: "test".to_owned(),
        server_name: "example.com".to_owned(),
        flow: flow.to_owned(),
        alpn: Vec::new(),
        allow_insecure: false,
        system_ca: None,
        tcp_tls_trust: None,
        utls_fingerprint: None,
        ech: None,
        reality: None,
    }
}

#[test]
fn resident_tls_config_cache_clear_releases_retained_entries() {
    let mut cache = ResidentTlsConfigCache::<usize>::default();
    let first = cache_key("first");
    let second = cache_key("second");

    cache.insert_or_get(first, Arc::new(1));
    cache.insert_or_get(second, Arc::new(2));

    assert_eq!(cache.clear(), 2);
    assert_eq!(cache.clear(), 0);
}

#[test]
fn resident_tls_config_cache_partitions_system_ca_identity() {
    let mut cache = ResidentTlsConfigCache::<usize>::default();
    let mut first = cache_key("tls");
    first.system_ca = Some(SystemCaIdentity {
        path: "/etc/ssl/certs/ca-certificates.crt".into(),
        sha256: "first".to_owned(),
        trust_metadata_sha256: None,
        certificate_count: 1,
    });
    let mut second = first.clone();
    second.system_ca.as_mut().unwrap().sha256 = "second".to_owned();

    cache.insert_or_get(first.clone(), Arc::new(1));
    cache.insert_or_get(second.clone(), Arc::new(2));

    assert_eq!(*cache.get(&first).unwrap(), 1);
    assert_eq!(*cache.get(&second).unwrap(), 2);
}

#[test]
fn resident_tls_config_cache_partitions_protocol_and_server_name() {
    let mut cache = ResidentTlsConfigCache::<usize>::default();
    let first = cache_key("tls");
    let mut other_protocol = first.clone();
    other_protocol.protocol_namespace = "other-protocol".to_owned();
    let mut other_server = first.clone();
    other_server.server_name = "other.example".to_owned();

    cache.insert_or_get(first.clone(), Arc::new(1));
    cache.insert_or_get(other_protocol.clone(), Arc::new(2));
    cache.insert_or_get(other_server.clone(), Arc::new(3));

    assert_eq!(*cache.get(&first).unwrap(), 1);
    assert_eq!(*cache.get(&other_protocol).unwrap(), 2);
    assert_eq!(*cache.get(&other_server).unwrap(), 3);
}

#[test]
fn resident_tls_config_cache_retain_removes_inactive_keys() {
    let mut cache = ResidentTlsConfigCache::<usize>::default();
    let first = cache_key("first");
    let second = cache_key("second");
    cache.insert_or_get(first.clone(), Arc::new(1));
    cache.insert_or_get(second, Arc::new(2));

    let active = std::iter::once(first).collect::<BTreeSet<_>>();
    let report = cache.retain_active(&active, &BTreeSet::new());

    assert_eq!(
        report,
        ResidentTlsConfigCacheRetainReport {
            before: 2,
            after: 1,
            pruned: 1,
            active_keys: 1,
            ca_identity_fallbacks: 0,
        }
    );
    assert_eq!(cache.len(), 1);
}

#[test]
fn resident_tls_config_cache_ca_fallback_keeps_only_matching_active_plans() {
    let mut cache = ResidentTlsConfigCache::<usize>::default();
    let mut active_old_ca = cache_key("active");
    active_old_ca.system_ca = Some(SystemCaIdentity {
        path: "/etc/ssl/certs/ca-certificates.crt".into(),
        sha256: "old".to_owned(),
        trust_metadata_sha256: None,
        certificate_count: 1,
    });
    let mut inactive = cache_key("inactive");
    inactive.system_ca = active_old_ca.system_ca.clone();
    cache.insert_or_get(active_old_ca.clone(), Arc::new(1));
    cache.insert_or_get(inactive, Arc::new(2));

    let mut active_without_identity = active_old_ca.clone();
    active_without_identity.system_ca = None;
    let fallback = std::iter::once(active_without_identity).collect::<BTreeSet<_>>();
    let report = cache.retain_active(&BTreeSet::new(), &fallback);

    assert_eq!(report.before, 2);
    assert_eq!(report.after, 1);
    assert_eq!(report.pruned, 1);
    assert_eq!(report.ca_identity_fallbacks, 1);
    assert!(cache.get(&active_old_ca).is_some());
}

#[test]
fn resident_tls_config_cache_exact_ca_identity_replaces_fallback_retention() {
    let mut cache = ResidentTlsConfigCache::<usize>::default();
    let mut old_ca = cache_key("active");
    old_ca.system_ca = Some(SystemCaIdentity {
        path: "/etc/ssl/certs/ca-certificates.crt".into(),
        sha256: "old".to_owned(),
        trust_metadata_sha256: None,
        certificate_count: 1,
    });
    let mut current_ca = old_ca.clone();
    current_ca.system_ca.as_mut().unwrap().sha256 = "current".to_owned();
    cache.insert_or_get(old_ca, Arc::new(1));
    cache.insert_or_get(current_ca.clone(), Arc::new(2));

    let exact = std::iter::once(current_ca.clone()).collect::<BTreeSet<_>>();
    let report = cache.retain_active(&exact, &BTreeSet::new());

    assert_eq!(report.after, 1);
    assert_eq!(*cache.get(&current_ca).unwrap(), 2);
}

use super::*;

#[test]
fn only_registered_publishers_retain_a_name() {
    let cache = Arc::new(ResidentDnsRuntimeCache::default());
    let key = DnsCacheKey::new("until-dropped.test", 1, 1);
    let a = cache.start(&key);
    let b = cache.start(&DnsCacheKey {
        qtype: 28,
        ..key.clone()
    });
    // Emulate a concurrent destructor that has exited the registry lock
    // but has yet to release its fields.
    let pending_drop = Arc::clone(&a.state);
    drop(a);
    assert_eq!(cache.publications.names.lock().unwrap().len(), 1);
    drop(b);
    assert!(cache.publications.names.lock().unwrap().is_empty());
    assert!(!Arc::ptr_eq(&pending_drop, &cache.start(&key).state));
}

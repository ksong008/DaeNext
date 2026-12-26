use super::*;

use dae_geodata::paths::product_system_geodata_dirs;

const DAED_PRODUCT_DIR_NAME: &str = "daed";

const DAE_PRODUCT_DIR_NAME: &str = "dae";

#[test]
fn geodata_product_dirs_for_daed_prioritize_daed_scope() {
    assert_eq!(
        product_system_geodata_dirs(DAED_PRODUCT_DIR_NAME),
        vec![
            PathBuf::from("/etc/daed"),
            PathBuf::from("/usr/local/share/daed"),
            PathBuf::from("/usr/share/daed"),
        ]
    );
}

#[test]
fn geodata_product_dirs_for_dae_stay_dae_scoped() {
    assert_eq!(
        product_system_geodata_dirs(DAE_PRODUCT_DIR_NAME),
        vec![
            PathBuf::from("/etc/dae"),
            PathBuf::from("/usr/local/share/dae"),
            PathBuf::from("/usr/share/dae"),
        ]
    );
}

#[test]
fn lru_eviction_bounds_a_cache_and_drops_the_oldest_entry() {
    let resolver = GeodataResolver::new(Vec::<PathBuf>::new());
    let mut map = BTreeMap::new();
    for index in 0..8_u64 {
        map.insert(format!("k{index}"), (format!("v{index}"), index));
    }
    resolver.evict_lru_entries(&mut map, 4, |(_, last_used)| *last_used);
    assert_eq!(map.len(), 4);
    assert!(!map.contains_key("k0"), "oldest entry evicted");
    assert!(map.contains_key("k7"), "newest entry retained");
}

#[test]
fn lru_eviction_spares_recently_touched_entries() {
    let resolver = GeodataResolver::new(Vec::<PathBuf>::new());
    let mut map = BTreeMap::new();
    for index in 0..8_u64 {
        map.insert(format!("k{index}"), (format!("v{index}"), index));
    }
    // Touch k0 with a tick strictly newer than every entry so it becomes
    // the most recently used (entry ticks start at 0..7).
    map.get_mut("k0").unwrap().1 = resolver.next_cache_tick() + 64;
    resolver.evict_lru_entries(&mut map, 4, |(_, last_used)| *last_used);
    assert_eq!(map.len(), 4);
    assert!(map.contains_key("k0"), "touched entry survives");
    for evicted in ["k1", "k2", "k3", "k4"] {
        assert!(!map.contains_key(evicted), "{evicted} is the oldest");
    }
    for retained in ["k5", "k6", "k7"] {
        assert!(map.contains_key(retained), "{retained} must survive");
    }
}

#[test]
fn asset_cache_is_capped_and_evicts_least_recently_used() {
    let root = std::env::temp_dir().join(format!("daed-geodata-asset-cap-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).unwrap();
    let resolver = GeodataResolver::new([root.clone()]);
    for index in 0..(GEODATA_ASSET_CACHE_MAX_ENTRIES + 8) {
        let filename = format!("asset-{index}.dat");
        fs::write(root.join(&filename), b"raw").unwrap();
        let asset = resolver.read_asset(&filename).unwrap();
        assert!(!asset.cache_hit, "freshly written asset must miss");
    }
    let first_evicted = {
        let cached = resolver.asset_cache.lock().unwrap();
        assert!(
            cached.len() <= GEODATA_ASSET_CACHE_MAX_ENTRIES,
            "asset cache must stay at its cap: {}",
            cached.len()
        );
        assert!(
            !cached.contains_key("asset-0.dat"),
            "least-recently-used asset must be evicted"
        );
        !cached.contains_key("asset-0.dat")
    };
    assert!(first_evicted);
    // A repeat read of a surviving asset is served from the cache.
    assert!(
        resolver.read_asset("asset-8.dat").unwrap().cache_hit,
        "surviving asset must be served from cache"
    );
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn shared_domain_set_strong_cache_reuses_and_evicts_lru() {
    let resolver = GeodataResolver::new(Vec::<PathBuf>::new());
    let first = resolver
        .shared_domain_set_for_test("full", vec!["first.example".to_owned()])
        .unwrap();
    let first_again = resolver
        .shared_domain_set_for_test("full", vec!["first.example".to_owned()])
        .unwrap();
    assert!(
        first.ptr_eq(&first_again),
        "strong cache must reuse the same set"
    );
    // Distinct sets beyond the cap evict the least-recently-used strong
    // reference; the set itself stays reachable through our Arc.
    for index in 0..(GEODATA_SHARED_SET_CACHE_MAX_ENTRIES + 8) {
        let _ = resolver
            .shared_domain_set_for_test("full", vec![format!("set-{index}.example")])
            .unwrap();
    }
    assert!(
        resolver.shared_domain_set_count() <= GEODATA_SHARED_SET_CACHE_MAX_ENTRIES,
        "strong set cache must stay at its cap"
    );
    assert!(first.ptr_eq(&first_again));
}

#[test]
fn prefix_interner_preserves_live_entries_and_sweeps_expired_batches() {
    let mut interner = PrefixInterner::default();
    let key = |i: u32| {
        let mut digest = [0; 32];
        digest[..4].copy_from_slice(&i.to_le_bytes());
        SharedSetCacheKey {
            kind: "prefix",
            key: String::new(),
            len: 1,
            digest,
        }
    };
    let set = |i: u32| -> SharedResidentIpPrefixSet {
        Arc::from([IpPrefix::new(std::net::Ipv4Addr::from(i).into(), 32).unwrap()])
    };
    let live = interner.intern(key(0), set(0u32));
    let retired: Vec<_> = (1..1024).map(|i| interner.intern(key(i), set(i))).collect();
    assert_eq!(interner.entries.len(), 1024);
    drop(retired);
    for i in 1024..2050 {
        interner.intern(key(i), set(i));
    }
    assert!(interner.entries.len() <= 4);
    assert!(Arc::ptr_eq(&interner.intern(key(0), set(0)), &live));
}

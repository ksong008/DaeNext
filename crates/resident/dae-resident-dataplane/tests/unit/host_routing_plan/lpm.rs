use super::*;
use dae_routing::IpPrefix;

#[test]
fn compilation_reuses_first_logical_id_across_index_threshold() {
    let mut sets = Vec::new();
    let mut index = LpmIndex::default();
    let set = |i: usize| -> SharedResidentIpPrefixSet {
        Arc::from([IpPrefix::parse(&format!("192.0.2.{i}/32")).unwrap()])
    };
    for i in 0..=INDEX_THRESHOLD + 1 {
        assert_eq!(index.intern(&mut sets, set(i)), i as u32);
        assert_eq!(index.intern(&mut sets, set(0)), 0);
        assert_eq!(index.intern(&mut sets, set(i)), i as u32);
    }
    assert_eq!(sets.len(), INDEX_THRESHOLD + 2);
    let different = Arc::from([IpPrefix::parse("192.0.2.0/24").unwrap()]);
    assert_eq!(
        index.intern(&mut sets, different),
        (INDEX_THRESHOLD + 2) as u32
    );
}

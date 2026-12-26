use super::*;
use std::collections::HashMap;
use std::hash::Hasher;

#[derive(Clone, Debug, PartialEq, Eq)]
struct Colliding(u32);

impl Hash for Colliding {
    fn hash<H: Hasher>(&self, h: &mut H) {
        (self.0 % 4).hash(h);
    }
}

#[test]
fn collisions_relink_head_middle_and_tail_across_growth_and_reuse() {
    let mut routes = RouteIndex::default();
    let mut model = HashMap::new();
    let mut seed = 101u32;
    for i in 0..20000 {
        seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
        let key = Colliding(seed >> 24);
        match seed % 5 {
            0 => {
                *routes.get_or_default(key.clone()) += 1;
                *model.entry(key).or_insert(0) += 1;
            }
            1 | 2 => assert_eq!(routes.remove_entry(&key), model.remove_entry(&key)),
            _ => assert_eq!(routes.insert(key.clone(), i), model.insert(key, i)),
        }
        if i % 100 == 0 {
            routes.shrink_to(0);
            assert_eq!(routes.len(), model.len());
            for (k, v) in &model {
                assert_eq!(routes.get(k), Some(v));
            }
        }
    }
    let before = routes.clone();
    assert!(routes.try_reserve(usize::MAX).is_err());
    assert_eq!(routes, before);
    for k in model.keys() {
        assert_eq!(routes.remove(k), model.get(k).copied());
    }
    routes.shrink_to(0);
    assert_eq!(routes.capacity(), 0);
    assert!(routes.insert(Colliding(1), 15).is_none());
}

#[test]
fn steady_eviction_never_grows_the_live_reservation() {
    let mut index = RouteIndex::default();
    index.try_reserve(4096).unwrap();
    let reserved = (index.rows.capacity(), index.heads.capacity());
    for n in 0..200_000 {
        if n >= 4096 {
            assert_eq!(index.remove(&(n - 4096)), Some(n - 4096));
        }
        assert_eq!(index.insert(n, n), None);
    }
    assert_eq!((index.rows.capacity(), index.heads.capacity()), reserved);
    let mut named = RouteIndex::default();
    named.insert("example".to_owned(), 1);
    assert_eq!(named.remove("example"), Some(1));
}

#[test]
fn link_capacity_overflow_keeps_existing_chains_and_reservations() {
    let mut routes = RouteIndex::default();
    routes.try_reserve(4096).unwrap();
    for key in 0..8 {
        routes.insert(Colliding(key), key);
    }
    let reserved = (routes.rows.capacity(), routes.heads.capacity());
    let before = routes.clone();
    // Even a single live row makes this request exceed the last valid link.
    assert!(routes.try_reserve(u32::MAX as usize).is_err());
    assert_eq!((routes.rows.capacity(), routes.heads.capacity()), reserved);
    assert_eq!(routes, before);
    assert_eq!(std::mem::size_of_val(&routes.heads[0]), 4);
    assert_eq!(std::mem::size_of_val(&routes.rows[0].next), 4);
    for key in [3, 4, 0, 7, 6, 2, 5, 1] {
        assert_eq!(routes.remove(&Colliding(key)), Some(key));
    }
    assert!(routes.is_empty());
}

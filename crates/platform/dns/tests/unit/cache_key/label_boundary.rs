use super::*;
use std::hash::DefaultHasher;
fn hash_text(name: &str) -> u64 {
    let mut h = DefaultHasher::new();
    hash_dns_cache_key_parts(name, 1, 1, &mut h);
    h.finish()
}
#[test]
fn presentation_names_preserve_labels_octets_and_hash_identity() {
    let names: &[&[u8]] = &[
        b"\x03a.b\x04test\0",
        b"\x01a\x01b\x04test\0",
        b"\x03A\\B\x04test\0",
        b"\x03a|b\x04test\0",
        b"\x03a\0\xff\x04test\0",
        b"\0",
    ];
    let mut keys = std::collections::BTreeSet::new();
    for wire in names {
        let text = crate::name::canonical_wire_name(wire).unwrap();
        let key = DnsCacheKey::new(&text, 1, 1);
        assert!(keys.insert(key.clone()));
        assert_eq!(parse_dns_cache_key(&key.to_string()).unwrap(), key);
        let mut h = DefaultHasher::new();
        hash_dns_cache_key_wire_parts(wire, 1, 1, &mut h);
        assert_eq!(h.finish(), hash_text(&text));
        let mut rebuilt = Vec::new();
        crate::encode_dns_name_into(&mut rebuilt, &text).unwrap();
        assert!(wire.eq_ignore_ascii_case(&rebuilt));
        assert_eq!(key, DnsCacheKey::new(text.to_ascii_uppercase(), 1, 1));
    }
    assert_eq!(
        DnsCacheKey::new(r"a\.b.test", 1, 1),
        DnsCacheKey::new(r"a\046b.test", 1, 1)
    );
    assert_ne!(hash_text(r"a\046b.test."), hash_text("a.b.test."));
    assert_eq!(hash_text(r"\065.test."), hash_text("a.test."));
    for text in ["a|b.test", "a b.test"] {
        let canonical = DnsCacheKey::new(text, 1, 1);
        assert_eq!(hash_text(text), hash_text(&canonical.qname));
        assert!(canonical.matches_view(DnsCacheKeyView {
            qname: text,
            qtype: 1,
            qclass: 1
        }));
    }
}

#[test]
fn equivalent_labels_make_the_same_hasher_calls_for_packet_and_text() {
    // DefaultHasher is streaming and can hide differences between a whole
    // label and several byte writes. Check a non-streaming hasher as well.
    use std::hash::BuildHasher;
    let builder = hashbrown::DefaultHashBuilder::default();
    for wire in [
        vec![0],
        b"\x03AbC\x04TeST\0".to_vec(),
        [vec![63], vec![b'X'; 63], vec![0]].concat(),
        [vec![63], vec![b'.'; 63], vec![0]].concat(),
        b"\x04A\0.\\\x02BC\0".to_vec(),
    ] {
        let text = crate::name::canonical_wire_name(&wire).unwrap();
        let key = DnsCacheKey::new(&text, 28, 1);
        let mut packet = builder.build_hasher();
        hash_dns_cache_key_wire_parts(&wire, 28, 1, &mut packet);
        assert_eq!(builder.hash_one(&key), packet.finish());
        let upper = text.to_ascii_uppercase();
        let view = DnsCacheKeyView {
            qname: &upper,
            qtype: 28,
            qclass: 1,
        };
        assert_eq!(builder.hash_one(view), packet.finish());
    }
}

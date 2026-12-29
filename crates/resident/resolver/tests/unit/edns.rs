use super::*;
use crate::runtime::build_dns_query_packet;
#[test]
fn padding_is_last_idempotent_and_preserves_ecs_and_do() {
    for bits in [0, 16, 24] {
        let wire = build_dns_query_packet(9, "pad.example", 1).unwrap();
        let mut q = ecs_query(
            &DnsPacketView::parse(&wire).unwrap(),
            &::routing::IpPrefix::new("8.8.4.0".parse().unwrap(), bits).unwrap(),
        )
        .unwrap();
        let start = wire.len();
        q[start + 7] = 128;
        q.extend([0, 12, 0, 3, 0, 0, 0, 0, 12, 0, 0, 0xfd, 0xff, 0, 1, 17]);
        let n = (q.len() - start - 11) as u16;
        q[start + 9..start + 11].copy_from_slice(&n.to_be_bytes());
        let p = pad_query(&q).unwrap().unwrap();
        assert_eq!(p.len(), 128);
        assert_eq!(pad_query(&p).unwrap().unwrap(), p);
        assert_eq!(p[start + 7], 128);
        assert!(p.windows(7).any(|w| w == [0xfd, 0xff, 0, 1, 17, 0, 12]));
        assert_eq!(&p[start + 11..start + 19], &q[start + 11..start + 19]);
        assert_eq!(p.windows(2).filter(|w| *w == [0, 12]).count(), 1);
    }
}
#[test]
fn padding_can_have_zero_length_and_does_not_escape_to_plain_clients() {
    let q = build_dns_query_packet(
        101,
        &format!("{}.{}.net", "a".repeat(55), "b".repeat(35)),
        1,
    )
    .unwrap();
    assert_eq!(q.len(), 113);
    let mut p = pad_query(&q).unwrap().unwrap();
    assert_eq!(p.len(), 128);
    assert!(p.ends_with(&[0, 12, 0, 0]));
    remove_padding_offer(&mut p).unwrap();
    assert_eq!(p, q);
    p[11] = 1;
    p.extend([0, 0, 41, 4, 208, 0, 0, 0, 0, 0, 4, 0, 12, 0, 1]);
    assert!(pad_query(&p).is_err());
}

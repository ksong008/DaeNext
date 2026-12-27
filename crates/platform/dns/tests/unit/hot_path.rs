use super::*;
use crate::{DnsPacketAnswerView, DnsPacketView};
use std::net::IpAddr;

const NOW: i64 = 1_700_000_000;
const QUERY: &[u8] = &[
    0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x07, b'e', b'x', b'a',
    b'm', b'p', b'l', b'e', 0x03, b'c', b'o', b'm', 0x00, 0x00, 0x01, 0x00, 0x01,
];
const RESPONSE: &[u8] = &[
    0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x07, b'e', b'x', b'a',
    b'm', b'p', b'l', b'e', 0x03, b'c', b'o', b'm', 0x00, 0x00, 0x01, 0x00, 0x01, 0xc0, 0x0c, 0x00,
    0x05, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x04, 1, b'y', 0xc0, 0x0c, 0xc0, 0x29, 0x00,
    0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x78, 0x00, 0x04, 0xcb, 0x00, 0x71, 0x14,
];

const DNS_HEADER_LEN: usize = 12;

#[test]
fn truncated_responses_never_produce_cache_or_route_owner_plans() {
    for fixed_ttl in [None, Some(0), Some(600)] {
        for partial_answers in [false, true] {
            let mut packet = if partial_answers { RESPONSE } else { QUERY }.to_vec();
            packet[2] = 0x83; // QR, TC and RD
            packet[3] = 0x80;
            assert!(
                build_response_cache_plan_from_packet(NOW, &packet, fixed_ttl)
                    .unwrap()
                    .is_none()
            );
        }
        assert!(
            build_response_cache_plan_from_packet(NOW, RESPONSE, fixed_ttl)
                .unwrap()
                .is_some()
        );
    }
}

#[test]
fn response_cache_plan_preserves_dns_normalization_contract() {
    let plan = build_response_cache_plan_from_packet(NOW, RESPONSE, Some(0))
        .unwrap()
        .expect("cache plan");
    assert_eq!(plan.key, DnsCacheKey::new("example.com.", 1, 1));
    assert_eq!(plan.entry.route_owner_key, "example.com.|1|1");
    assert_eq!(plan.min_ttl, 60);
    assert_eq!(plan.entry.deadline_unix, NOW);
    assert_eq!(plan.entry.original_deadline_unix, NOW + 60);
    assert_eq!(plan.answer_count, 2);
    assert_eq!(plan.ip_count, 1);
    assert!(plan.entry.has_any_ip);
    assert_eq!(
        plan.entry.ips,
        vec!["203.0.113.20".parse::<IpAddr>().unwrap()]
    );
    assert_eq!(&plan.entry.packed_response[0..2], &[0, 0]);

    let packet = DnsPacketView::parse(&plan.entry.packed_response).unwrap();
    let answers = packet.answers().collect::<Result<Vec<_>, _>>().unwrap();
    assert!(answers.iter().all(|answer| answer.ttl() == 0));
    assert!(matches!(answers[0], DnsPacketAnswerView::Cname { .. }));
    assert!(matches!(answers[1], DnsPacketAnswerView::A { .. }));
}

#[test]
fn request_cache_hot_path_restores_packed_response_id_from_packet() {
    let plan = build_response_cache_plan_from_packet(NOW, RESPONSE, None)
        .unwrap()
        .expect("cache plan");
    let mut store = DnsCacheStore::new(8);
    store.insert_without_route_owner_key(NOW, plan.key, plan.entry);

    let mut restored = Vec::new();
    let hit =
        restore_cached_response_for_packet_question(&mut store, NOW, QUERY, false, &mut restored)
            .unwrap()
            .expect("cache hit");
    assert_eq!(hit.request_id, 0x1234);
    assert_eq!(hit.response_len, restored.len());
    assert_eq!(&restored[0..2], &[0x12, 0x34]);
    assert_eq!(store.stats().hit_total, 1);
}

#[test]
fn response_cache_plan_skips_errors_and_empty_success_without_soa() {
    let mut request = QUERY.to_vec();
    request[2] = 0x01;
    request[3] = 0x00;
    assert!(
        build_response_cache_plan_from_packet(NOW, &request, None)
            .unwrap()
            .is_none()
    );

    let mut nxdomain = RESPONSE.to_vec();
    nxdomain[3] = 0x83;
    assert!(
        build_response_cache_plan_from_packet(NOW, &nxdomain, None)
            .unwrap()
            .is_none()
    );

    let mut empty = RESPONSE.to_vec();
    empty[6] = 0;
    empty[7] = 0;
    empty.truncate(DNS_HEADER_LEN + QUERY.len() - DNS_HEADER_LEN);
    assert!(
        build_response_cache_plan_from_packet(NOW, &empty, None)
            .unwrap()
            .is_none()
    );
}

#[test]
fn unrelated_addresses_and_alias_loops_cannot_supply_a_terminal_answer() {
    // The valid fixture maps example.com to y.example.com at offset 41.
    let mut unrelated = RESPONSE.to_vec();
    unrelated[46] = 12;
    assert!(
        build_response_cache_plan_from_packet(NOW, &unrelated, None)
            .unwrap()
            .is_none()
    );
    let mut looping = RESPONSE.to_vec();
    looping[40] = 2;
    looping.drain(41..43);
    looping[44] = 12;
    assert!(
        build_response_cache_plan_from_packet(NOW, &looping, None)
            .unwrap()
            .is_none()
    );
}

#[test]
fn unrelated_cname_preserves_direct_answer_ttl_and_route_owner() {
    let mut wire = QUERY.to_vec();
    wire[2..4].copy_from_slice(&[0x81, 0x80]);
    wire[7] = 1;
    // x.example.com -> y.example.com has no bearing on example.com.
    wire.extend([
        1, b'x', 192, 12, 0, 5, 0, 1, 0, 0, 0, 1, 0, 4, 1, b'y', 192, 12,
    ]);
    let mut disposition = RouteDisposition::Keep;
    for (rcode, expected) in [
        (0, RouteDisposition::ClearType),
        (3, RouteDisposition::ClearName),
    ] {
        wire[3] = 0x80 | rcode;
        assert!(
            analyze_response(NOW, &wire, None, 0, usize::MAX, &mut disposition)
                .unwrap()
                .is_none()
        );
        assert_eq!(disposition, expected);
    }
    wire[3] = 0x80;
    wire[7] = 2;
    wire.extend([192, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 9]);
    let plan = analyze_response(NOW, &wire, None, 0, usize::MAX, &mut disposition)
        .unwrap()
        .unwrap();
    assert_eq!(disposition, RouteDisposition::Replace);
    assert_eq!(plan.min_ttl, 60);
    assert_eq!(plan.entry.ips, ["192.0.2.9".parse::<IpAddr>().unwrap()]);
    assert!(plan.entry.aliases.is_none());
}

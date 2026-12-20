use super::*;
const NOW: i64 = 1_700_000_000;
fn negative(rcode: u8, ttl: u32, minimum: u32, cname: bool) -> Vec<u8> {
    let mut packet = vec![
        0,
        1,
        0x81,
        0x80 | rcode,
        0,
        1,
        0,
        u8::from(cname),
        0,
        1,
        0,
        0,
    ];
    packet.extend_from_slice(b"\x07example\x03com\0\0\x01\0\x01");
    if cname {
        packet.extend_from_slice(&[0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 10, 0, 4, 1, b'y', 0xc0, 12]);
    }
    packet.extend_from_slice(&[0xc0, 12, 0, 6, 0, 1]);
    packet.extend(ttl.to_be_bytes());
    packet.extend([0, 24, 0xc0, 12, 0xc0, 12]);
    for field in [1, 2, 3, 4, minimum] {
        packet.extend(field.to_be_bytes());
    }
    packet
}
#[test]
fn negative_cache_uses_soa_ttl_and_minimum_and_fixed_ttl_only_shortens() {
    for rcode in [0, 3] {
        for (ttl, minimum) in [(60, 120), (120, 60)] {
            for fixed in [None, Some(-1), Some(0), Some(30), Some(60), Some(600)] {
                let packet = negative(rcode, ttl, minimum, false);
                let plan = build_response_cache_plan_from_packet(NOW, &packet, fixed).unwrap();
                if fixed.is_some_and(|v| v <= 0) {
                    assert!(plan.is_none());
                    continue;
                }
                let plan = plan.unwrap();
                assert_eq!(plan.min_ttl, 60);
                assert_eq!(plan.entry.original_deadline_unix, NOW + 60);
                assert_eq!(plan.entry.deadline_unix, NOW + fixed.unwrap_or(60).min(60));
                assert!(plan.entry.ips.is_empty());
                assert!(!plan.entry.has_any_ip);
                let (_, extended) = section_cache_metadata(
                    &DnsPacketView::parse(&plan.entry.packed_response).unwrap(),
                    "example.com.",
                )
                .unwrap();
                assert!(!extended);
                let mut cache = DnsCacheStore::new(8);
                cache.insert(NOW, plan.key, plan.entry);
                let mut query = packet[..29].to_vec();
                query[2..4].copy_from_slice(&0x0100u16.to_be_bytes());
                query[6..12].fill(0);
                let mut response = Vec::new();
                assert!(
                    restore_cached_response_for_packet_question(
                        &mut cache,
                        NOW + 1,
                        &query,
                        false,
                        &mut response
                    )
                    .unwrap()
                    .is_some()
                );
                let view = DnsPacketView::parse(&response).unwrap();
                assert_eq!(
                    section_cache_metadata(&view, "example.com.").unwrap().0,
                    Some(fixed.unwrap_or(60).min(60) as u32 - 1)
                );
                assert!(
                    restore_cached_response_for_packet_question(
                        &mut cache,
                        NOW + 60,
                        &query,
                        false,
                        &mut response
                    )
                    .unwrap()
                    .is_none()
                );
            }
        }
    }
}
#[test]
fn negative_cache_excludes_referrals_failures_truncation_and_missing_or_zero_soa() {
    for rcode in [0, 3] {
        let packet = negative(rcode, 60, 60, false);
        for (ttl, minimum) in [(0, 60), (60, 0)] {
            assert!(
                build_response_cache_plan_from_packet(
                    NOW,
                    &negative(rcode, ttl, minimum, false),
                    None
                )
                .unwrap()
                .is_none()
            );
        }
        let mut missing = packet[..29].to_vec();
        missing[9] = 0;
        assert!(
            build_response_cache_plan_from_packet(NOW, &missing, None)
                .unwrap()
                .is_none()
        );
        let mut tc = packet.clone();
        tc[2] |= 2;
        assert!(
            build_response_cache_plan_from_packet(NOW, &tc, None)
                .unwrap()
                .is_none()
        );
        let mut failure = packet.clone();
        failure[3] = 0x82;
        assert!(
            build_response_cache_plan_from_packet(NOW, &failure, None)
                .unwrap()
                .is_none()
        );
        let mut referral = packet.clone();
        referral[32] = 2;
        assert!(
            build_response_cache_plan_from_packet(NOW, &referral, None)
                .unwrap()
                .is_none()
        );
        let mut extended = packet.clone();
        extended[11] = 1;
        extended.extend([0, 0, 41, 4, 208, 1, 0, 0, 0, 0, 0]);
        assert!(
            build_response_cache_plan_from_packet(NOW, &extended, None)
                .unwrap()
                .is_none()
        );
    }
    for rcode in [0, 3] {
        let plan =
            build_response_cache_plan_from_packet(NOW, &negative(rcode, 120, 60, true), None)
                .unwrap()
                .unwrap();
        assert_eq!(plan.min_ttl, 10);
        assert!(!plan.entry.has_any_ip);
    }
}

use super::*;

#[test]
fn direct_pool_promotes_with_both_pending_and_quarantined_ids() {
    let now = time::Instant::now();
    let delay = Duration::from_secs(2);
    let mut ids = DnsRequestIdAllocator::direct_udp(delay);
    let first = ids.allocate_at(2, now).unwrap();
    for _ in 1..4096 {
        let id = ids.allocate_at(2, now).unwrap();
        assert_ne!(id, first);
        ids.release_at(id, now);
        ids.release_at(id, now);
    }
    assert!(ids.pool.is_none());
    let next = ids.allocate_at(2, now).unwrap();
    assert!(ids.pool.is_some());
    assert!(ids.quarantine_deadlines.is_empty());
    assert_ne!(next, first);
    assert!(ids.is_occupied(first));
    assert!(!ids.is_quarantined(next));
    assert!(ids.allocate_at(2, now).is_err());
    assert_eq!(ids.available(), DNS_UDP_REQUEST_ID_SPACE - 4097);
    ids.reap_quarantine(now + delay - Duration::from_nanos(1));
    assert_eq!(ids.available(), DNS_UDP_REQUEST_ID_SPACE - 4097);
    ids.reap_quarantine(now + delay + Duration::from_millis(5));
    assert_eq!(ids.available(), DNS_UDP_REQUEST_ID_SPACE - 2);
}

#[test]
fn full_direct_pool_recovers_without_early_reuse_over_multiple_wraps() {
    let delay = Duration::from_millis(2666);
    let mut ids = DnsRequestIdAllocator::direct_udp(delay);
    let mut now = time::Instant::now();
    for _ in 0..3 {
        let mut used = vec![false; DNS_UDP_REQUEST_ID_SPACE];
        for _ in 0..DNS_UDP_REQUEST_ID_SPACE {
            let id = ids.allocate_at(1, now).unwrap();
            assert!(!std::mem::replace(&mut used[id as usize], true));
            ids.release_at(id, now);
        }
        assert_eq!(ids.available(), 0);
        assert!(ids.is_quarantined(0));
        assert!(ids.is_quarantined(u16::MAX));
        let until = ids.next_release().unwrap();
        assert!(until >= now + delay && until <= now + delay + Duration::from_millis(5));
        assert!(
            ids.allocate_at(1, now + delay - Duration::from_nanos(1))
                .is_err()
        );
        now = until;
        ids.reap_quarantine(now);
        assert_eq!(ids.available(), DNS_UDP_REQUEST_ID_SPACE);
        assert!(!ids.is_quarantined(0));
        assert!(!ids.is_quarantined(u16::MAX));
    }
}

#[test]
fn release_buckets_never_reuse_later_members_before_their_deadline() {
    let delay = Duration::from_secs(2);
    let now = time::Instant::now();
    let mut ids = DnsRequestIdAllocator::direct_udp(delay);
    for _ in 0..4097 {
        let id = ids.allocate_at(1, now).unwrap();
        ids.release_at(id, now);
    }
    let mut release = |ms| {
        let at = now + Duration::from_millis(ms);
        let id = ids.allocate_at(1, at).unwrap();
        ids.release_at(id, at);
        id
    };
    let a = release(4);
    let b = release(6);
    ids.reap_quarantine(now + delay + Duration::from_millis(3));
    assert!(ids.is_quarantined(a));
    ids.reap_quarantine(now + delay + Duration::from_millis(5));
    assert!(!ids.is_quarantined(a));
    assert!(ids.is_quarantined(b));
    assert_eq!(ids.available(), DNS_UDP_REQUEST_ID_SPACE - 1);
    ids.reap_quarantine(now + delay + Duration::from_millis(11));
    assert_eq!(ids.available(), DNS_UDP_REQUEST_ID_SPACE);
}

#[test]
fn slow_response_starts_a_full_hold_and_promotion_is_sticky() {
    let begin = time::Instant::now();
    let ttl = Duration::from_millis(2666);
    let mut ids = DnsRequestIdAllocator::direct_udp(ttl);
    let first = ids.allocate_at(1, begin).unwrap();
    ids.release_at(first, begin + ttl);
    assert_eq!(ids.last_release(), Some(begin + ttl * 2));
    ids.reap_quarantine(begin + ttl + Duration::from_millis(1));
    assert!(ids.is_quarantined(first));
    for _ in 0..4096 {
        let id = ids
            .allocate_at(1, begin + ttl + Duration::from_millis(2))
            .unwrap();
        ids.release_at(id, begin + ttl + Duration::from_millis(2));
    }
    let end = ids.last_release().unwrap();
    assert!(end >= begin + ttl * 2 + Duration::from_millis(2));
    ids.reap_quarantine(end);
    assert_eq!(ids.available(), DNS_UDP_REQUEST_ID_SPACE);
    assert!(ids.pool.is_some());
}

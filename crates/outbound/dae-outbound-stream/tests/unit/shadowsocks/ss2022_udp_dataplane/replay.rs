use super::*;
use std::collections::HashSet;

fn policy(
    window_size: usize,
    active: usize,
    retained: usize,
    bytes: usize,
    ttl: u64,
) -> Ss2022UdpReplayPolicy {
    Ss2022UdpReplayPolicy::new(window_size, active, retained, bytes, ttl).unwrap()
}

#[test]
fn bitmap_accepts_reordering_once_and_handles_u64_edges() {
    let mut filter = SlidingWindowFilter::new(65);
    assert!(filter.check_and_update(u64::MAX - 1));
    assert!(filter.check_and_update(u64::MAX));
    assert!(filter.check_and_update(u64::MAX - 2));
    assert!(!filter.check_and_update(u64::MAX - 2));
    assert!(!filter.check_and_update(u64::MAX - 65));

    let mut jump = SlidingWindowFilter::new(17);
    assert!(jump.check_and_update(1));
    assert!(jump.check_and_update(u64::MAX));
    assert!(!jump.check_and_update(u64::MAX - 17));
    assert!(jump.check_and_update(u64::MAX - 16));
}

#[test]
fn bitmap_matches_the_packet_window_contract_for_arbitrary_sizes() {
    let sequence = [
        10,
        9,
        10,
        11,
        8,
        75,
        74,
        12,
        76,
        u64::MAX - 1,
        u64::MAX,
        u64::MAX - 2,
        u64::MAX - 1,
    ];
    for window_size in [1, 2, 7, 63, 64, 65, 127] {
        let mut bitmap = SlidingWindowFilter::new(window_size);
        let mut latest = None;
        let mut seen = HashSet::new();
        for packet_id in sequence {
            let expected = match latest {
                None => {
                    latest = Some(packet_id);
                    seen.insert(packet_id);
                    true
                }
                Some(current_latest)
                    if packet_id <= current_latest
                        && current_latest - packet_id >= window_size as u64 =>
                {
                    false
                }
                Some(_) if seen.contains(&packet_id) => false,
                Some(current_latest) => {
                    if packet_id > current_latest {
                        latest = Some(packet_id);
                        seen.retain(|seen_id| packet_id - *seen_id < window_size as u64);
                    }
                    seen.insert(packet_id);
                    true
                }
            };
            assert_eq!(
                bitmap.check_and_update(packet_id),
                expected,
                "window={window_size} packet={packet_id}"
            );
        }
    }
}

#[test]
fn lru_eviction_quarantines_old_session_and_saturates_without_growth() {
    let one_window = active_window_charge(64);
    let tombstone = quarantined_session_charge();
    let mut table =
        Ss2022UdpReplayTable::new(policy(64, 2, 3, one_window * 2 + tombstone, 60)).unwrap();
    assert!(table.check(*b"session1", 0, 1).is_ok());
    assert!(table.check(*b"session2", 0, 2).is_ok());
    assert!(table.check(*b"session1", 1, 3).is_ok());
    assert!(table.check(*b"session3", 0, 4).is_ok());
    assert!(table.check(*b"session2", 1, 5).is_err());
    assert!(table.check(*b"session4", 0, 5).is_err());

    let snapshot = table.metrics_snapshot();
    assert_eq!(snapshot.active_windows, 2);
    assert_eq!(snapshot.quarantined_sessions, 1);
    assert_eq!(snapshot.retained_sessions, 3);
    assert_eq!(snapshot.lru_evictions, 1);
    assert_eq!(snapshot.replay_rejections, 1);
    assert_eq!(snapshot.saturation_rejections, 1);
    assert_eq!(snapshot.estimated_bytes, one_window * 2 + tombstone);
}

#[test]
fn byte_budget_can_saturate_before_retained_count() {
    let one_window = active_window_charge(64);
    let mut table = Ss2022UdpReplayTable::new(policy(64, 4, 8, one_window * 2, 60)).unwrap();
    assert!(table.check(*b"session1", 0, 1).is_ok());
    assert!(table.check(*b"session2", 0, 1).is_ok());
    assert!(table.check(*b"session3", 0, 1).is_err());
    let snapshot = table.metrics_snapshot();
    assert_eq!(snapshot.retained_sessions, 2);
    assert_eq!(snapshot.saturation_rejections, 1);
    assert!(snapshot.estimated_bytes <= one_window * 2);
}

#[test]
fn expiration_recovers_capacity_deterministically() {
    let one_window = active_window_charge(64);
    let mut table = Ss2022UdpReplayTable::new(policy(64, 1, 1, one_window, 10)).unwrap();
    assert!(table.check(*b"session1", 7, 5).is_ok());
    assert!(table.check(*b"session2", 0, 14).is_err());
    assert!(table.check(*b"session2", 0, 15).is_ok());
    let snapshot = table.metrics_snapshot();
    assert_eq!(snapshot.retained_sessions, 1);
    assert_eq!(snapshot.ttl_expirations, 1);
    assert_eq!(snapshot.saturation_rejections, 1);
}

#[test]
fn policy_rejects_unusable_limits() {
    assert!(Ss2022UdpReplayPolicy::new(0, 1, 1, 1024, 1).is_err());
    assert!(Ss2022UdpReplayPolicy::new(64, 0, 1, 1024, 1).is_err());
    assert!(Ss2022UdpReplayPolicy::new(64, 2, 1, 1024, 1).is_err());
    assert!(Ss2022UdpReplayPolicy::new(64, 1, 1, 1, 1).is_err());
    assert!(Ss2022UdpReplayPolicy::new(64, 1, 1, 1024, 0).is_err());
}

use super::*;

#[cfg(feature = "allocator-jemalloc")]
#[global_allocator]
static GLOBAL_ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[test]
fn idle_reclaim_pressure_tracks_physical_resident_slack_not_virtual_retained_extents() {
    let stats = AllocatorStatsSnapshot {
        allocated: 36 * 1024 * 1024,
        active: 40 * 1024 * 1024,
        metadata: 8 * 1024 * 1024,
        resident: 52 * 1024 * 1024,
        mapped: 72 * 1024 * 1024,
        retained: 220 * 1024 * 1024,
        merged_tcache: 6 * 1024 * 1024,
    };

    assert_eq!(stats.idle_reclaim_pressure_bytes(), 12 * 1024 * 1024);
    assert_eq!(stats.cache_reclaim_pressure_bytes(), 6 * 1024 * 1024);
    assert_eq!(stats.application_live_excluding_tcache(), 30 * 1024 * 1024);
}

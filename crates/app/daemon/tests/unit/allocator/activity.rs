use super::*;

#[test]
fn busy_lease_is_released_by_raii() {
    if !crate::tests::in_isolated_process() {
        return;
    }
    let before = allocator_reclaim_busy_count();
    {
        let _lease = allocator_reclaim_busy(AllocatorReclaimBusyKind::Geodata);
        assert_eq!(allocator_reclaim_busy_count(), before + 1);
    }
    assert_eq!(allocator_reclaim_busy_count(), before);
}

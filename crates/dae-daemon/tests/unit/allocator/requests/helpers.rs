use super::*;

pub(crate) fn allocator_reset_reclaim_requests_for_test() {
    *RECLAIM_REQUEST_REGISTRY
        .get_or_init(|| Mutex::new(AllocatorReclaimRequestRegistry::default()))
        .lock()
        .unwrap() = AllocatorReclaimRequestRegistry::default();
}

pub(super) fn allocator_pending_publication_reclaim() -> bool {
    RECLAIM_REQUEST_REGISTRY
        .get_or_init(|| Mutex::new(AllocatorReclaimRequestRegistry::default()))
        .lock()
        .map(|registry| {
            !registry.pending.is_empty() && registry.pending.publication_through.is_some()
        })
        .unwrap_or(false)
}

pub(super) fn allocator_pending_reclaim_reason(reason: AllocatorReclaimReason) -> bool {
    RECLAIM_REQUEST_REGISTRY
        .get_or_init(|| Mutex::new(AllocatorReclaimRequestRegistry::default()))
        .lock()
        .map(|registry| registry.pending.reason_bits & reason.request_bit() != 0)
        .unwrap_or(false)
}

pub(super) fn allocator_pending_reclaim_is_only(reason: AllocatorReclaimReason) -> bool {
    RECLAIM_REQUEST_REGISTRY
        .get_or_init(|| Mutex::new(AllocatorReclaimRequestRegistry::default()))
        .lock()
        .map(|registry| {
            !registry.pending.is_empty() && registry.pending.reason_bits == reason.request_bit()
        })
        .unwrap_or(false)
}

pub(super) fn allocator_pending_reclaim_scope() -> Option<AllocatorReclaimScope> {
    RECLAIM_REQUEST_REGISTRY
        .get_or_init(|| Mutex::new(AllocatorReclaimRequestRegistry::default()))
        .lock()
        .ok()
        .and_then(|registry| (!registry.pending.is_empty()).then_some(registry.pending.scope))
}

impl AllocatorReclaimRequestBatch {
    pub(crate) fn urgency(&self) -> AllocatorReclaimUrgency {
        self.urgency
    }

    pub(crate) fn publication_ids(&self) -> &[u64] {
        &self.publication_ids
    }
}

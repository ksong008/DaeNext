use super::*;

pub(crate) fn resident_allocator_stats_json() -> Value {
    hooks()
        .read()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .stats_json()
}

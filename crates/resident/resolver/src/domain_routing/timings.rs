use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::time::Instant;

static HANDSHAKES: [AtomicU64; 4] = [const { AtomicU64::new(0) }; 4];

pub(crate) fn handshake(https: bool, resumed: bool) {
    HANDSHAKES[2 * usize::from(https) + usize::from(resumed)].fetch_add(1, Relaxed);
}

pub(crate) fn tls_metrics() -> serde_json::Value {
    let [dot, dot_resumed, doh, doh_resumed] = HANDSHAKES.each_ref().map(|n| n.load(Relaxed));
    serde_json::json!({"dotFull":dot,"dotResumed":dot_resumed,"dohFull":doh,"dohResumed":doh_resumed})
}

// Stages overlap (e.g. owner merge includes the kernel transaction). Expose
// counts and sums to allow differencing snapshots without averaging percentiles.
#[derive(Clone, Copy)]
pub(crate) enum Stage {
    Admission,
    RouteCheck,
    Unrouted,
    AddressHold,
    InlineWait,
    InlineCommit,
    BlockingQueue,
    KernelTransaction,
    Commit,
    OwnerMerge,
    Prepare,
    Publish,
    LeaderAdmission,
    Exchange,
    Validation,
    ResponsePolicy,
    Analyze,
    FlightAdmission,
    Resolution,
}
const STAGES: &[(Stage, &str)] = &[
    (Stage::Admission, "admission"),
    (Stage::RouteCheck, "routeCheck"),
    (Stage::Unrouted, "unrouted"),
    (Stage::AddressHold, "addressHold"),
    (Stage::InlineWait, "inlineWait"),
    (Stage::InlineCommit, "inlineCommit"),
    (Stage::BlockingQueue, "blockingQueue"),
    (Stage::KernelTransaction, "kernelTransaction"),
    (Stage::Commit, "commit"),
    (Stage::OwnerMerge, "ownerMerge"),
    (Stage::Prepare, "prepare"),
    (Stage::Publish, "publish"),
    (Stage::LeaderAdmission, "leaderAdmission"),
    (Stage::Exchange, "exchange"),
    (Stage::Validation, "validation"),
    (Stage::ResponsePolicy, "responsePolicy"),
    (Stage::Analyze, "analyze"),
    (Stage::FlightAdmission, "flightAdmission"),
    (Stage::Resolution, "resolution"),
];
const BINS: usize = 24;
static BUCKETS: [[AtomicU64; BINS]; STAGES.len()] =
    [const { [const { AtomicU64::new(0) }; BINS] }; STAGES.len()];
static ELAPSED: [AtomicU64; STAGES.len()] = [const { AtomicU64::new(0) }; STAGES.len()];

impl Stage {
    pub(crate) fn record(self, start: Instant) {
        let nanos = start.elapsed().as_nanos().min(u128::from(u64::MAX)) as u64;
        let us = nanos.div_ceil(1000).max(1);
        let bin = us.next_power_of_two().ilog2().min((BINS - 1) as u32);
        ELAPSED[self as usize].fetch_add(nanos, Relaxed);
        BUCKETS[self as usize][bin as usize].fetch_add(1, Relaxed);
    }
}

fn percentile(bins: &[u64; BINS], count: u64, per_mille: u64) -> u64 {
    if count == 0 {
        return 0;
    }
    let mut total = 0;
    let target = (u128::from(count) * u128::from(per_mille)).div_ceil(1000);
    for (index, n) in bins.iter().enumerate() {
        total += n;
        if u128::from(total) >= target {
            return 1 << index;
        }
    }
    0
}

pub(crate) fn metrics() -> serde_json::Value {
    let mut result = serde_json::Map::new();
    for &(stage, name) in STAGES {
        let bins = BUCKETS[stage as usize].each_ref().map(|v| v.load(Relaxed));
        let count: u64 = bins.iter().sum();
        result.insert(
            name.into(),
            serde_json::json!({
                "count":count,
                "totalNs":ELAPSED[stage as usize].load(Relaxed),
                "p99BucketUs":percentile(&bins,count,990),
                "p999BucketUs":percentile(&bins,count,999)
            }),
        );
    }
    result.into()
}

#[cfg(test)]
#[path = "../../tests/unit/domain_routing/timings.rs"]
mod tests;

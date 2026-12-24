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

static BUCKETS: [[AtomicU64; 24]; 7] = [const { [const { AtomicU64::new(0) }; 24] }; 7];

pub(super) fn record(stage: usize, start: Instant) {
    let us = start.elapsed().as_micros().max(1);
    let bin = us.next_power_of_two().ilog2().min(23);
    BUCKETS[stage][bin as usize].fetch_add(1, Relaxed);
}

pub(crate) fn metrics() -> serde_json::Value {
    let mut result = serde_json::Map::new();
    for (name, bins) in [
        "admission",
        "blockingQueue",
        "kernelTransaction",
        "commit",
        "ownerMerge",
        "prepare",
        "publish",
    ]
    .into_iter()
    .zip(&BUCKETS)
    {
        let bins = bins.each_ref().map(|v| v.load(Relaxed));
        let count: u64 = bins.iter().sum();
        let mut total = 0;
        let p99 = bins
            .iter()
            .position(|v| {
                total += v;
                total >= (count * 99).div_ceil(100)
            })
            .unwrap_or(23);
        result.insert(
            name.into(),
            serde_json::json!({"count":count,"p99BucketUs":if count>0 {1<<p99}else{0}}),
        );
    }
    result.into()
}

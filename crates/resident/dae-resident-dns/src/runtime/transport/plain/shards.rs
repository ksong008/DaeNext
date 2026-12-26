use super::*;
use crate::runtime::transport::udp_multiplex::{DNS_UDP_REQUEST_ID_SPACE, ID_LOW_WATERMARK};
use std::sync::atomic::Ordering;

pub(super) struct SelectedShard<'a> {
    pub index: usize,
    pub ready: Option<ResidentDnsUdpMultiplexHandle>,
    pub lease: ResidentDnsUdpShardLease<'a>,
}

// The first sockets grow with concurrency. Additional sockets only open
// for sustained ID pressure or when the active in-flight windows fill.
impl ResidentDnsUdpForwarder {
    pub(super) fn acquire_shard(&self, rejected: &[usize]) -> Option<SelectedShard<'_>> {
        let count = self.shards.len();
        if count == 0 {
            return None;
        }
        let start = self.next_shard.fetch_add(1, Ordering::Relaxed) % count;
        let base = self
            .runtime_config
            .actor_worker_threads
            .saturating_add(1)
            .min(count);
        let window = (self.runtime_config.inflight_window / count).max(1);
        let mut unopened = None;
        let mut best = None;
        let mut active = 0;
        let mut peak_free = 0;
        for offset in 0..count {
            let index = (start + offset) % count;
            if rejected.contains(&index) {
                continue;
            }
            let shard = &self.shards[index];
            let load = shard.inflight.load(Ordering::Acquire);
            let free = if !shard.opened.load(Ordering::Acquire) {
                // Prefer index zero when starting up. Only it stays resident.
                if unopened.is_none() || index == 0 {
                    unopened = Some(index);
                }
                continue;
            } else if let Ok(slot) = shard.handle.try_lock() {
                match slot.as_ref() {
                    Some(h) if !h.is_closed() => {
                        let free = h.remaining_ids();
                        // Zero load is optimal. With plenty of IDs this actor
                        // also rules out expansion. Reuse the handle under
                        // this lock instead of relocking it after the scan.
                        if load == 0 && free >= ID_LOW_WATERMARK {
                            return Some(SelectedShard {
                                index,
                                ready: Some(h.clone()),
                                lease: ResidentDnsUdpShardLease::new(shard),
                            });
                        }
                        free
                    }
                    _ if load == 0 => {
                        shard.opened.store(false, Ordering::Release);
                        unopened.get_or_insert(index);
                        continue;
                    }
                    _ => DNS_UDP_REQUEST_ID_SPACE,
                }
            } else {
                // Opening or cloning a handle. Check capacity again after
                // acquiring it rather than waiting here in the scan.
                DNS_UDP_REQUEST_ID_SPACE
            };
            active += 1;
            if free == 0 {
                continue;
            }
            peak_free = peak_free.max(free);
            // Give nearly depleted sockets time to recover while there
            // are others with headroom. Break equal loads round-robin.
            let rank = (free < ID_LOW_WATERMARK / 2, load);
            if best.is_none_or(|(previous, _)| rank < previous) {
                best = Some((rank, index));
            }
        }
        let expand = best.is_none_or(|((_, load), _)| {
            peak_free < ID_LOW_WATERMARK || load >= window || (active < base && load != 0)
        });
        let index = match (expand, unopened, best) {
            (true, Some(index), _) => {
                // Concurrent openers serialize on this shard's handle lock.
                self.shards[index].opened.store(true, Ordering::Release);
                index
            }
            (_, _, Some((_, index))) => index,
            _ => return None,
        };
        Some(SelectedShard {
            index,
            ready: None,
            lease: ResidentDnsUdpShardLease::new(&self.shards[index]),
        })
    }
}

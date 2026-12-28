//! This counter limits a subset of the already admitted ingress payloads.
//! It belongs to the physical dataplane, shared by all shards and generations.
use super::*;

const MAX_BYTES: u64 = 2 * 1024 * 1024;

#[derive(Default, Debug)]
pub(super) struct ColdCounters {
    current: AtomicU64,
    peak: AtomicU64,
    borrowed: AtomicU64,
    returned: AtomicU64,
    denied: AtomicU64,
    expired: AtomicU64,
    discarded: AtomicU64,
}

impl ColdCounters {
    pub(super) fn append_to(&self, snapshot: &mut Value) {
        for (name, counter) in [
            ("udpColdCurrentBytes", &self.current),
            ("udpColdPeakBytes", &self.peak),
            ("udpColdBorrowedPackets", &self.borrowed),
            ("udpColdReturnedPackets", &self.returned),
            ("udpColdDeniedPackets", &self.denied),
            ("udpColdTimeoutPackets", &self.expired),
            ("udpColdDiscardedPackets", &self.discarded),
        ] {
            snapshot[name] = json!(counter.load(Ordering::Relaxed));
        }
    }
}

impl ResidentDataplaneMetrics {
    /// No second payload reservation. The original permit remains in UdpPayload.
    pub fn try_borrow_udp_cold(&self, bytes: usize) -> bool {
        let cold = &self.udp_cold;
        let bytes = bytes as u64;
        match cold
            .current
            .try_update(Ordering::AcqRel, Ordering::Relaxed, |n| {
                n.checked_add(bytes)
                    .filter(|&next| bytes != 0 && next <= MAX_BYTES)
            }) {
            Ok(old) => {
                cold.peak.fetch_max(old + bytes, Ordering::Relaxed);
                cold.borrowed.fetch_add(1, Ordering::Relaxed);
                true
            }
            Err(_) => {
                cold.denied.fetch_add(1, Ordering::Relaxed);
                false
            }
        }
    }

    pub fn return_udp_cold(&self, bytes: usize) {
        self.udp_cold
            .current
            .fetch_sub(bytes as u64, Ordering::AcqRel);
        self.udp_cold.returned.fetch_add(1, Ordering::Relaxed);
    }

    pub fn udp_cold_discarded(&self, len: usize, expired: bool) {
        self.udp_session_queued_dropped(len);
        self.udp_cold.discarded.fetch_add(1, Ordering::Relaxed);
        if expired {
            self.udp_cold.expired.fetch_add(1, Ordering::Relaxed);
        }
    }
}

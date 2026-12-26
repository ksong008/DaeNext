// Only monotonic totals are striped. Instantaneous work counts and capacity
// decisions must still observe one authoritative word for every transition.
use super::*;
use std::sync::atomic::AtomicUsize;

const STRIPES: usize = 8;

thread_local! {
    static STRIPE: usize = {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        NEXT.fetch_add(1, Ordering::Relaxed) % STRIPES
    };
}

#[repr(align(64))]
#[derive(Debug, Default)]
pub(super) struct Totals {
    pub(super) upload_total: AtomicU64,
    pub(super) download_total: AtomicU64,
    pub(super) udp_session_dispatch_queued: AtomicU64,
    pub(super) udp_session_reused: AtomicU64,
    pub(super) udp_response_packets: AtomicU64,
    pub(super) udp_response_validated: AtomicU64,
    pub(super) udp_reply_sent: AtomicU64,
    pub(super) udp_reply_datagrams: AtomicU64,
}

#[derive(Debug, Default)]
pub(super) struct HotCounters([Totals; STRIPES]);

impl HotCounters {
    #[inline]
    pub(super) fn local(&self) -> &Totals {
        &self.0[STRIPE.with(|index| *index)]
    }

    #[inline]
    pub(super) fn sum(&self, field: impl Fn(&Totals) -> &AtomicU64) -> u64 {
        self.0.iter().fold(0, |sum, row| {
            sum.wrapping_add(field(row).load(Ordering::Relaxed))
        })
    }
}

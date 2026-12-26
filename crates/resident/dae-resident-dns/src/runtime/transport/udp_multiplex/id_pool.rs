use super::DNS_UDP_REQUEST_ID_SPACE;
use dae_resident_core::WireRandomPool;
use std::collections::VecDeque;
use std::time::Duration;
use tokio::time::Instant;

// Each non-pending ID appears exactly once. The prefix is available for
// random removal. The suffix is in release order and never participates in
// swaps. A bucket's deadline is an upper bound on every deadline it covers.
pub(super) struct IdPool {
    ids: VecDeque<u16>,
    ready: usize,
    buckets: VecDeque<(Instant, usize)>,
}

impl IdPool {
    pub(super) fn from_bitmaps(occupied: &[u64], quarantined: &[u64]) -> Self {
        let mut ids = VecDeque::with_capacity(DNS_UDP_REQUEST_ID_SPACE);
        for (index, (&active, &held)) in occupied.iter().zip(quarantined).enumerate() {
            let mut bits = !(active | held);
            while bits != 0 {
                ids.push_back((index * 64 + bits.trailing_zeros() as usize) as u16);
                bits &= bits - 1;
            }
        }
        Self {
            ready: ids.len(),
            ids,
            buckets: VecDeque::new(),
        }
    }

    pub(super) fn available(&self) -> usize {
        self.ready
    }

    pub(super) fn next_release(&self) -> Option<Instant> {
        self.buckets.front().map(|&(at, _)| at)
    }

    pub(super) fn last_release(&self) -> Option<Instant> {
        self.buckets.back().map(|&(at, _)| at)
    }

    pub(super) fn release(&mut self, id: u16, deadline: Instant) {
        self.ids.push_back(id);
        if let Some((until, count)) = self.buckets.back_mut()
            && deadline <= *until
        {
            *count += 1;
        } else {
            // Round only towards later reuse. At most one bucket per 5 ms
            // of monotonic release time, even during a burst.
            self.buckets
                .push_back((deadline + Duration::from_millis(5), 1));
        }
    }

    // Diagnostic only. Allocation samples the ready prefix directly and
    // never searches this suffix, even at the last available ID.
    pub(super) fn is_quarantined(&self, id: u16) -> bool {
        self.ids.range(self.ready..).any(|&held| held == id)
    }

    pub(super) fn reap(&mut self, now: Instant) {
        while let Some(&(deadline, count)) = self.buckets.front() {
            if deadline > now {
                break;
            }
            self.buckets.pop_front();
            // The suffix is authoritative after promotion. A whole bucket
            // becomes eligible by advancing just one boundary.
            self.ready += count;
        }
    }

    pub(super) fn take(&mut self, random: &mut WireRandomPool<512>) -> Result<u16, String> {
        if self.ready == 0 {
            return Err("DNS multiplex request id space is quarantined".to_owned());
        }
        let bound = self.ready as u32;
        // Multiply-high with rejection removes modulo bias. Neither the RNG
        // nor lookup cost scales with the fraction of unavailable wire IDs.
        let index = loop {
            let mut bytes = [0; 4];
            random.fill(&mut bytes).map_err(|error| error.to_string())?;
            let product = u64::from(u32::from_ne_bytes(bytes)) * u64::from(bound);
            let low = product as u32;
            if low >= bound || low >= bound.wrapping_neg() % bound {
                break (product >> 32) as usize;
            }
        };
        let id = self
            .ids
            .swap_remove_front(index)
            .ok_or_else(|| "DNS multiplex ready id missing".to_owned())?;
        self.ready -= 1;
        Ok(id)
    }
}

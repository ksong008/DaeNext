use std::collections::VecDeque;
use std::time::Duration;

use super::id_pool::IdPool;
use super::*;

const DNS_REQUEST_ID_BITMAP_WORD_BITS: usize = u64::BITS as usize;
const DNS_REQUEST_ID_BITMAP_WORDS: usize =
    DNS_UDP_REQUEST_ID_SPACE / DNS_REQUEST_ID_BITMAP_WORD_BITS;

pub struct DnsRequestIdAllocator {
    occupied: [u64; DNS_REQUEST_ID_BITMAP_WORDS],
    quarantined: [u64; DNS_REQUEST_ID_BITMAP_WORDS],
    quarantine_deadlines: VecDeque<(u16, time::Instant)>,
    random: dae_resident_core::WireRandomPool<512>,
    #[cfg(test)]
    pub next_test_id: Option<u16>,
    in_use: usize,
    quarantine_duration: Duration,
    direct_udp: bool,
    pool: Option<IdPool>,
}

impl Default for DnsRequestIdAllocator {
    fn default() -> Self {
        Self::new(ResidentDnsUdpRuntimeConfig::standalone().attempt_timeout)
    }
}

impl DnsRequestIdAllocator {
    pub fn new(quarantine_duration: Duration) -> Self {
        Self {
            occupied: [0_u64; DNS_REQUEST_ID_BITMAP_WORDS],
            quarantined: [0_u64; DNS_REQUEST_ID_BITMAP_WORDS],
            quarantine_deadlines: VecDeque::new(),
            random: Default::default(),
            #[cfg(test)]
            next_test_id: None,
            in_use: 0,
            quarantine_duration,
            direct_udp: false,
            pool: None,
        }
    }

    pub(super) fn direct_udp(duration: Duration) -> Self {
        let mut ids = Self::new(duration);
        ids.direct_udp = true;
        ids
    }

    pub(super) fn available(&self) -> usize {
        self.pool.as_ref().map_or_else(
            || DNS_UDP_REQUEST_ID_SPACE - self.in_use - self.quarantine_deadlines.len(),
            IdPool::available,
        )
    }

    pub(super) fn next_release(&self) -> Option<time::Instant> {
        self.pool.as_ref().and_then(IdPool::next_release)
    }

    pub(super) fn last_release(&self) -> Option<time::Instant> {
        match &self.pool {
            Some(pool) => pool.last_release(),
            None => self.quarantine_deadlines.back().map(|&(_, at)| at),
        }
    }

    pub fn allocate(&mut self, capacity: usize) -> Result<u16, String> {
        self.allocate_at(capacity, time::Instant::now())
    }

    pub fn allocate_at(&mut self, capacity: usize, now: time::Instant) -> Result<u16, String> {
        self.reap_quarantine(now);
        let capacity = capacity.min(DNS_UDP_REQUEST_ID_SPACE);
        if self.in_use >= capacity {
            return Err("DNS multiplex pending request limit is reached".to_owned());
        }
        // Keep sparse actors cheap. Only a busy direct UDP socket needs
        // the 128 KiB ID ring. Preserve every pending and quarantined ID
        // when switching. TCP and proxy allocators keep exact deadlines.
        if self.direct_udp
            && self.pool.is_none()
            && self.in_use + self.quarantine_deadlines.len() >= 4096
        {
            let mut pool = IdPool::from_bitmaps(&self.occupied, &self.quarantined);
            for (id, deadline) in std::mem::take(&mut self.quarantine_deadlines) {
                pool.release(id, deadline);
            }
            // Promotion lasts for the lifetime of this socket. The old
            // quarantine bitmap is no longer consulted or maintained.
            self.quarantined.fill(0);
            self.pool = Some(pool);
        }
        if let Some(pool) = self.pool.as_mut() {
            let id = pool.take(&mut self.random)?;
            self.set_occupied(id, true);
            self.in_use += 1;
            return Ok(id);
        }
        if self.available() == 0 {
            return Err("DNS multiplex request id space is quarantined".to_owned());
        }
        // Try independent cryptographic candidates first. At high occupancy a
        // random start plus bounded scan guarantees progress without weakening
        // the occupied/quarantined checks or permitting predictable fresh IDs.
        let mut next = 0_u16;
        for attempt in 0..DNS_UDP_REQUEST_ID_SPACE + 32 {
            if attempt < 32 {
                let mut bytes = [0; 2];
                self.random
                    .fill(&mut bytes)
                    .map_err(|error| error.to_string())?;
                next = u16::from_ne_bytes(bytes);
                #[cfg(test)]
                if let Some(forced) = self.next_test_id.take() {
                    next = forced;
                }
            }
            let candidate = next;
            next = next.wrapping_add(1);
            if self.is_unavailable(candidate) {
                continue;
            }
            self.set_occupied(candidate, true);
            self.in_use += 1;
            return Ok(candidate);
        }
        Err("DNS multiplex request id space is exhausted".to_owned())
    }

    pub fn release(&mut self, id: u16) {
        self.release_at(id, time::Instant::now());
    }

    pub fn release_at(&mut self, id: u16, now: time::Instant) {
        if !self.is_occupied(id) {
            return;
        }
        self.set_occupied(id, false);
        self.in_use = self.in_use.saturating_sub(1);
        let deadline = now + self.quarantine_duration;
        if let Some(pool) = self.pool.as_mut() {
            pool.release(id, deadline);
        } else {
            self.set_quarantined(id, true);
            self.quarantine_deadlines.push_back((id, deadline));
        }
    }

    pub fn is_occupied(&self, id: u16) -> bool {
        let (word, bit) = dns_request_id_bitmap_slot(id);
        self.occupied[word] & (1_u64 << bit) != 0
    }

    fn set_occupied(&mut self, id: u16, occupied: bool) {
        let (word, bit) = dns_request_id_bitmap_slot(id);
        let mask = 1_u64 << bit;
        if occupied {
            self.occupied[word] |= mask;
        } else {
            self.occupied[word] &= !mask;
        }
    }

    fn is_unavailable(&self, id: u16) -> bool {
        self.is_occupied(id) || self.is_quarantined(id)
    }

    pub fn is_quarantined(&self, id: u16) -> bool {
        if let Some(pool) = &self.pool {
            return pool.is_quarantined(id);
        }
        let (word, bit) = dns_request_id_bitmap_slot(id);
        self.quarantined[word] & (1_u64 << bit) != 0
    }

    fn set_quarantined(&mut self, id: u16, quarantined: bool) {
        let (word, bit) = dns_request_id_bitmap_slot(id);
        let mask = 1_u64 << bit;
        if quarantined {
            self.quarantined[word] |= mask;
        } else {
            self.quarantined[word] &= !mask;
        }
    }

    pub fn reap_quarantine(&mut self, now: time::Instant) {
        if let Some(pool) = self.pool.as_mut() {
            pool.reap(now);
            return;
        }
        while self
            .quarantine_deadlines
            .front()
            .is_some_and(|(_, deadline)| *deadline <= now)
        {
            let Some((id, _)) = self.quarantine_deadlines.pop_front() else {
                break;
            };
            self.set_quarantined(id, false);
        }
    }
}

fn dns_request_id_bitmap_slot(id: u16) -> (usize, usize) {
    let index = id as usize;
    (
        index / DNS_REQUEST_ID_BITMAP_WORD_BITS,
        index % DNS_REQUEST_ID_BITMAP_WORD_BITS,
    )
}

#[cfg(test)]
#[path = "../../../../tests/unit/runtime/transport/udp_multiplex/id_allocator.rs"]
mod tests;

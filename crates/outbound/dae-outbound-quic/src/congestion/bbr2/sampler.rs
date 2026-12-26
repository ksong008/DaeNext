use super::Acked;
mod bandwidth_sampler;
mod windowed_filter;
pub(super) use bandwidth_sampler::{BandwidthSampler, SendTimeState};

use std::collections::VecDeque;

#[derive(Clone, Debug)]
struct ConnectionStateMap<T> {
    packet_map: VecDeque<(u64, Option<T>)>,
}

impl<T> Default for ConnectionStateMap<T> {
    fn default() -> Self {
        ConnectionStateMap {
            packet_map: VecDeque::new(),
        }
    }
}

impl<T> ConnectionStateMap<T> {
    // Tokens are contiguous even across QUIC packet-number spaces. A late
    // outcome beyond the retained span must never consume a newer sample.
    const MAX_SPAN: usize = 65_536;

    fn insert(&mut self, pkt_num: u64, val: T) {
        if self.packet_map.len() == Self::MAX_SPAN {
            self.packet_map.pop_front();
        }
        self.packet_map.push_back((pkt_num, Some(val)));
    }

    fn take(&mut self, pkt_num: u64) -> Option<T> {
        let index = usize::try_from(pkt_num.checked_sub(self.packet_map.front()?.0)?).ok()?;
        let (token, entry) = self.packet_map.get_mut(index)?;
        if *token != pkt_num {
            return None;
        }
        let value = entry.take();
        while let Some((_, None)) = self.packet_map.front() {
            self.packet_map.pop_front();
        }
        value
    }
}

#[cfg(test)]
#[path = "../../../tests/unit/congestion/bbr2/sampler.rs"]
mod tests;

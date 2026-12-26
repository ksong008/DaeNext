use super::*;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(in super::super) struct QuicUdpFragmentBufferSnapshot {
    pub(in super::super) pending_packets: usize,
    pub(in super::super) pending_bytes: usize,
    pub(in super::super) quarantined_packets: usize,
    pub(in super::super) high_water_packets: usize,
    pub(in super::super) high_water_bytes: usize,
    pub(in super::super) accepted_fragments: u64,
    pub(in super::super) duplicate_fragments: u64,
    pub(in super::super) expired_packets: u64,
    pub(in super::super) late_fragments: u64,
    pub(in super::super) rejected_fragments: u64,
    pub(in super::super) rejected_bytes: u64,
}

impl QuicUdpFragmentBuffer {
    pub(super) fn push_at(
        &mut self,
        now: Instant,
        packet_id: u16,
        fragment_id: u8,
        fragment_count: u8,
        payload: Vec<u8>,
        label: &str,
    ) -> Result<QuicUdpFragmentOutcome, String> {
        self.push_at_with_reassembly_limit(
            now,
            QuicUdpFragmentInput {
                packet_id,
                fragment_id,
                fragment_count,
                payload,
            },
            self.max_reassembled_bytes,
            label,
        )
    }

    pub(in super::super) fn snapshot(&self) -> QuicUdpFragmentBufferSnapshot {
        QuicUdpFragmentBufferSnapshot {
            pending_packets: self.pending.len(),
            pending_bytes: self.pending_bytes,
            quarantined_packets: self.quarantined.len(),
            high_water_packets: self.high_water_packets,
            high_water_bytes: self.high_water_bytes,
            accepted_fragments: self.accepted_fragments,
            duplicate_fragments: self.duplicate_fragments,
            expired_packets: self.expired_packets,
            late_fragments: self.late_fragments,
            rejected_fragments: self.rejected_fragments,
            rejected_bytes: self.rejected_bytes,
        }
    }
}

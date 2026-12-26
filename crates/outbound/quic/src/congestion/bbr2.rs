//! BBRv2 for Hysteria2 and Juicity. Quinn owns packet pacing and recovery.
//! The sampler and network model are derived from quiche 0.30.2 (see bbr2/LICENSE-quiche).
mod bandwidth;
mod model;
mod sampler;

use bandwidth::Bandwidth;
use model::BBRv2;
use quinn_proto::congestion::{Controller, ControllerFactory, PacketOutcome};
use std::{
    any::Any,
    sync::Arc,
    time::{Duration, Instant},
};

const INITIAL_WINDOW: usize = 240_000;
const MAX_WINDOW_PACKETS: usize = 32_768;

#[derive(Clone, Debug)]
struct Acked {
    pkt_num: u64,
}
#[derive(Clone, Debug)]
struct Lost {
    packet_number: u64,
    bytes_lost: usize,
}

pub(super) struct Bbr2Config;
impl ControllerFactory for Bbr2Config {
    fn build(self: Arc<Self>, _now: Instant, mtu: u16) -> Box<dyn Controller> {
        Box::new(Bbr2::new(mtu))
    }
}

fn new_model(window: usize, mtu: u16) -> BBRv2 {
    let mtu = usize::from(mtu);
    BBRv2::new(window, MAX_WINDOW_PACKETS, mtu, Duration::from_millis(333))
}

#[derive(Clone)]
pub(crate) struct Bbr2 {
    model: BBRv2,
    mtu: u16,
    sequence: u64,
    retired_through: u64,
    acked: Vec<Acked>,
    lost: Vec<Lost>,
    removed: usize,
    persistent: bool,
    ce: bool,
    next_ce: Option<Instant>,
}

impl Bbr2 {
    pub(crate) fn new(mtu: u16) -> Self {
        Self {
            model: new_model(INITIAL_WINDOW, mtu),
            mtu,
            sequence: 0,
            retired_through: 0,
            acked: Vec::new(),
            lost: Vec::new(),
            removed: 0,
            persistent: false,
            ce: false,
            next_ce: None,
        }
    }
}

impl Controller for Bbr2 {
    fn track_packet(&mut self, sent: Instant, prior: u64, size: u16) -> u64 {
        // Monotonic across Initial, Handshake and Data, even for a single GSO send.
        self.sequence += 1;
        self.model
            .on_packet_sent(sent, prior as usize, self.sequence, usize::from(size), true);
        self.sequence
    }

    fn packet_outcome(&mut self, token: u64, size: u16, outcome: PacketOutcome) {
        if token <= self.retired_through {
            return;
        }
        match outcome {
            PacketOutcome::Acked => self.acked.push(Acked { pkt_num: token }),
            PacketOutcome::Lost => self.lost.push(Lost {
                packet_number: token,
                bytes_lost: usize::from(size),
            }),
            PacketOutcome::Discarded => return self.model.on_packet_neutered(token),
        }
        self.removed += usize::from(size);
    }

    fn on_congestion_event(
        &mut self,
        _now: Instant,
        _sent: Instant,
        persistent: bool,
        lost_bytes: u64,
    ) {
        self.persistent |= persistent;
        self.ce |= lost_bytes == 0;
    }

    fn finish_feedback(&mut self, now: Instant, flight: u64, limited: bool, rtt: Duration) {
        let flight = flight as usize;
        if self.persistent {
            // Delayed feedback for packets sent before this reset is stale.
            self.model = new_model(4 * usize::from(self.mtu), self.mtu);
            self.retired_through = self.sequence;
            self.persistent = false;
            self.next_ce = None;
        } else if self.removed != 0 {
            self.model
                .on_congestion_event(flight + self.removed, now, &self.acked, &self.lost);
        }
        self.acked.clear();
        self.lost.clear();
        self.removed = 0;
        if self.ce && self.next_ce.is_none_or(|after| now >= after) {
            self.model.on_ecn_ce();
            self.next_ce = now.checked_add(rtt);
        }
        self.ce = false;
        if limited {
            self.model.on_app_limited(flight);
        }
    }

    fn on_mtu_update(&mut self, mtu: u16) {
        self.mtu = mtu;
        self.model.update_mss(usize::from(mtu));
    }

    fn window(&self) -> u64 {
        self.model.get_congestion_window() as u64
    }
    fn initial_window(&self) -> u64 {
        INITIAL_WINDOW as u64
    }
    fn clone_for_path(&self, _now: Instant, mtu: u16) -> Box<dyn Controller> {
        Box::new(Self::new(mtu))
    }
    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(self.clone())
    }
    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

#[cfg(test)]
#[path = "../../tests/unit/congestion/bbr2.rs"]
mod tests;

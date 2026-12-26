use std::any::Any;
use std::sync::{
    Arc,
    atomic::{AtomicU8, AtomicU64, Ordering},
};
use std::time::{Duration, Instant};

use crate::congestion::Bbr2;
use quinn::congestion::{Controller, ControllerFactory, ControllerMetrics, NewReno, NewRenoConfig};
use quinn_proto::RttEstimator;
use quinn_proto::congestion::PacketOutcome;

use dae_outbound_core::error::OutboundError;
pub use dae_outbound_core::hysteria2::{
    Hysteria2BbrProfile, Hysteria2CongestionConfig, Hysteria2CongestionController,
    Hysteria2CongestionNegotiation, Hysteria2EffectiveCongestionController,
    Hysteria2ServerBandwidthResponse,
};

const BRUTAL_SAMPLE_SECONDS: usize = 5;
const BRUTAL_MINIMUM_SAMPLE_PACKETS: u64 = 50;
const BRUTAL_MINIMUM_ACK_RATE: f64 = 0.8;
const BRUTAL_INITIAL_WINDOW_BYTES: u64 = 10_240;
const BRUTAL_CONGESTION_WINDOW_MULTIPLIER: u64 = 2;

#[derive(Debug)]
struct Hysteria2CongestionState {
    server_response: AtomicU8,
    server_rx: AtomicU64,
    effective_tx: AtomicU64,
}
#[derive(Clone, Debug)]
pub struct Hysteria2CongestionRuntime {
    config: Hysteria2CongestionConfig,
    max_tx: u64,
    max_rx: u64,
    state: Arc<Hysteria2CongestionState>,
}

impl Hysteria2CongestionRuntime {
    pub fn new(
        config: Hysteria2CongestionConfig,
        max_tx: u64,
        max_rx: u64,
    ) -> Result<Self, OutboundError> {
        Ok(Self {
            config: config.validate_quinn()?,
            max_tx,
            max_rx,
            state: Arc::new(Hysteria2CongestionState {
                server_response: AtomicU8::new(Hysteria2ServerBandwidthResponse::Pending.code()),
                server_rx: AtomicU64::new(0),
                effective_tx: AtomicU64::new(0),
            }),
        })
    }

    pub const fn requested_rx(&self) -> u64 {
        self.max_rx
    }

    pub fn apply_server_response(&self, rx_auto: bool, server_rx: u64) {
        let response = if rx_auto {
            Hysteria2ServerBandwidthResponse::Auto
        } else if server_rx == 0 {
            Hysteria2ServerBandwidthResponse::Unlimited
        } else {
            Hysteria2ServerBandwidthResponse::Known
        };
        let effective_tx = if rx_auto {
            0
        } else if server_rx == 0 || server_rx > self.max_tx {
            self.max_tx
        } else {
            server_rx
        };
        self.state.server_rx.store(server_rx, Ordering::Relaxed);
        self.state
            .effective_tx
            .store(effective_tx, Ordering::Release);
        self.state
            .server_response
            .store(response.code(), Ordering::Release);
    }

    pub fn negotiation(&self) -> Hysteria2CongestionNegotiation {
        let server_response = Hysteria2ServerBandwidthResponse::from_code(
            self.state.server_response.load(Ordering::Acquire),
        );
        let effective_tx = self.state.effective_tx.load(Ordering::Relaxed);
        Hysteria2CongestionNegotiation {
            max_tx: self.max_tx,
            max_rx: self.max_rx,
            server_response,
            server_rx: self.state.server_rx.load(Ordering::Relaxed),
            effective_tx,
            controller: if effective_tx > 0 {
                Hysteria2EffectiveCongestionController::Brutal
            } else {
                match self.config.controller {
                    Hysteria2CongestionController::Bbr => {
                        Hysteria2EffectiveCongestionController::Bbr
                    }
                    Hysteria2CongestionController::Reno => {
                        Hysteria2EffectiveCongestionController::Reno
                    }
                }
            },
            profile: self.config.bbr_profile,
            loss_compensation: effective_tx > 0 && !self.config.disable_loss_compensation,
        }
    }
}

impl ControllerFactory for Hysteria2CongestionRuntime {
    fn build(self: Arc<Self>, now: Instant, current_mtu: u16) -> Box<dyn Controller> {
        let configured = match self.config.controller {
            Hysteria2CongestionController::Bbr => {
                ConfiguredController::Bbr(Box::new(Bbr2::new(current_mtu)))
            }
            Hysteria2CongestionController::Reno => ConfiguredController::Reno(NewReno::new(
                Arc::new(NewRenoConfig::default()),
                now,
                current_mtu,
            )),
        };
        Box::new(Hysteria2CongestionControllerRuntime {
            runtime: self,
            configured,
            brutal: BrutalController::new(now, current_mtu),
        })
    }
}

#[derive(Clone)]
enum ConfiguredController {
    Bbr(Box<Bbr2>),
    Reno(NewReno),
}

impl ConfiguredController {
    fn on_sent(&mut self, now: Instant, bytes: u64, packet: u64) {
        match self {
            Self::Bbr(controller) => controller.on_sent(now, bytes, packet),
            Self::Reno(controller) => controller.on_sent(now, bytes, packet),
        }
    }

    fn on_ack(
        &mut self,
        now: Instant,
        sent: Instant,
        bytes: u64,
        app_limited: bool,
        rtt: &RttEstimator,
    ) {
        match self {
            Self::Bbr(controller) => controller.on_ack(now, sent, bytes, app_limited, rtt),
            Self::Reno(controller) => controller.on_ack(now, sent, bytes, app_limited, rtt),
        }
    }

    fn on_end_acks(
        &mut self,
        now: Instant,
        in_flight: u64,
        app_limited: bool,
        largest_packet_num_acked: Option<u64>,
    ) {
        match self {
            Self::Bbr(controller) => {
                controller.on_end_acks(now, in_flight, app_limited, largest_packet_num_acked)
            }
            Self::Reno(controller) => {
                controller.on_end_acks(now, in_flight, app_limited, largest_packet_num_acked)
            }
        }
    }

    fn on_congestion_event(
        &mut self,
        now: Instant,
        sent: Instant,
        persistent: bool,
        lost_bytes: u64,
    ) {
        match self {
            Self::Bbr(controller) => {
                controller.on_congestion_event(now, sent, persistent, lost_bytes)
            }
            Self::Reno(controller) => {
                controller.on_congestion_event(now, sent, persistent, lost_bytes)
            }
        }
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        match self {
            Self::Bbr(controller) => controller.on_mtu_update(new_mtu),
            Self::Reno(controller) => controller.on_mtu_update(new_mtu),
        }
    }

    fn window(&self) -> u64 {
        match self {
            Self::Bbr(controller) => controller.window(),
            Self::Reno(controller) => controller.window(),
        }
    }

    fn metrics(&self) -> ControllerMetrics {
        match self {
            Self::Bbr(controller) => controller.metrics(),
            Self::Reno(controller) => controller.metrics(),
        }
    }

    fn initial_window(&self) -> u64 {
        match self {
            Self::Bbr(controller) => controller.initial_window(),
            Self::Reno(controller) => controller.initial_window(),
        }
    }
}

#[derive(Clone)]
struct Hysteria2CongestionControllerRuntime {
    runtime: Arc<Hysteria2CongestionRuntime>,
    configured: ConfiguredController,
    brutal: BrutalController,
}

impl Hysteria2CongestionControllerRuntime {
    fn brutal_enabled(&self) -> bool {
        self.runtime.state.effective_tx.load(Ordering::Acquire) > 0
    }
}

impl Controller for Hysteria2CongestionControllerRuntime {
    fn pacing_rate_bytes_per_second(&self) -> Option<std::num::NonZeroU64> {
        let target = self.runtime.state.effective_tx.load(Ordering::Acquire);
        if target == 0 {
            return None;
        }
        std::num::NonZeroU64::new(self.brutal.compensated_rate(target))
    }

    fn track_packet(&mut self, sent: Instant, prior: u64, size: u16) -> u64 {
        if self.brutal_enabled() {
            return 0;
        }
        match &mut self.configured {
            ConfiguredController::Bbr(cc) => cc.track_packet(sent, prior, size),
            ConfiguredController::Reno(_) => 0,
        }
    }

    fn packet_outcome(&mut self, token: u64, size: u16, outcome: PacketOutcome) {
        // Authentication may have switched controllers with BBR packets in flight.
        let outcome = if self.brutal_enabled() {
            PacketOutcome::Discarded
        } else {
            outcome
        };
        if let ConfiguredController::Bbr(cc) = &mut self.configured {
            cc.packet_outcome(token, size, outcome);
        }
    }

    fn finish_feedback(&mut self, now: Instant, flight: u64, limited: bool, rtt: Duration) {
        if let ConfiguredController::Bbr(cc) = &mut self.configured {
            cc.finish_feedback(now, flight, limited, rtt);
        }
    }

    fn clone_for_path(&self, _now: Instant, mtu: u16) -> Box<dyn Controller> {
        let configured = match &self.configured {
            ConfiguredController::Bbr(_) => ConfiguredController::Bbr(Box::new(Bbr2::new(mtu))),
            ConfiguredController::Reno(reno) => ConfiguredController::Reno(reno.clone()),
        };
        Box::new(Self {
            runtime: self.runtime.clone(),
            configured,
            brutal: self.brutal.clone(),
        })
    }

    fn on_sent(&mut self, now: Instant, bytes: u64, last_packet_number: u64) {
        if self.brutal_enabled() {
            self.brutal.on_sent(now, bytes);
        } else {
            self.configured.on_sent(now, bytes, last_packet_number);
        }
    }

    fn on_ack(
        &mut self,
        now: Instant,
        sent: Instant,
        bytes: u64,
        app_limited: bool,
        rtt: &RttEstimator,
    ) {
        if self.brutal_enabled() {
            self.brutal.on_ack(now, bytes, rtt);
        } else {
            self.configured.on_ack(now, sent, bytes, app_limited, rtt);
        }
    }

    fn on_end_acks(
        &mut self,
        now: Instant,
        in_flight: u64,
        app_limited: bool,
        largest_packet_num_acked: Option<u64>,
    ) {
        if self.brutal_enabled() {
            self.brutal
                .update_ack_rate(now, self.runtime.config.disable_loss_compensation);
        } else {
            self.configured
                .on_end_acks(now, in_flight, app_limited, largest_packet_num_acked);
        }
    }

    fn on_congestion_event(
        &mut self,
        now: Instant,
        sent: Instant,
        is_persistent_congestion: bool,
        lost_bytes: u64,
    ) {
        if self.brutal_enabled() {
            self.brutal.on_loss(now, lost_bytes);
        } else {
            self.configured
                .on_congestion_event(now, sent, is_persistent_congestion, lost_bytes);
        }
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.configured.on_mtu_update(new_mtu);
        self.brutal.mtu = new_mtu;
    }

    fn window(&self) -> u64 {
        let target = self.runtime.state.effective_tx.load(Ordering::Acquire);
        if target > 0 {
            self.brutal.window(target)
        } else {
            self.configured.window()
        }
    }

    fn metrics(&self) -> ControllerMetrics {
        let target = self.runtime.state.effective_tx.load(Ordering::Acquire);
        if target == 0 {
            return self.configured.metrics();
        }
        let compensated = self.brutal.compensated_rate(target);
        let mut metrics = ControllerMetrics::default();
        metrics.congestion_window = self.brutal.window(target);
        metrics.pacing_rate = Some(compensated.saturating_mul(8));
        metrics
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(self.clone())
    }

    fn initial_window(&self) -> u64 {
        self.configured.initial_window()
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

#[derive(Clone, Copy, Debug)]
struct BrutalSample {
    second: u64,
    acknowledgements: u64,
    losses: u64,
}

#[derive(Clone)]
struct BrutalController {
    origin: Instant,
    mtu: u16,
    smoothed_rtt: Duration,
    samples: [BrutalSample; BRUTAL_SAMPLE_SECONDS],
    acknowledgement_rate: f64,
}

impl BrutalController {
    fn new(origin: Instant, mtu: u16) -> Self {
        Self {
            origin,
            mtu,
            smoothed_rtt: Duration::ZERO,
            samples: [BrutalSample {
                second: u64::MAX,
                acknowledgements: 0,
                losses: 0,
            }; BRUTAL_SAMPLE_SECONDS],
            acknowledgement_rate: 1.0,
        }
    }

    fn on_sent(&mut self, _now: Instant, _bytes: u64) {}

    fn on_ack(&mut self, now: Instant, bytes: u64, rtt: &RttEstimator) {
        self.smoothed_rtt = rtt.get();
        let packets = packet_count(bytes, self.mtu);
        let sample = self.sample_mut(now);
        sample.acknowledgements = sample.acknowledgements.saturating_add(packets);
    }

    fn on_loss(&mut self, now: Instant, bytes: u64) {
        let packets = packet_count(bytes, self.mtu);
        let sample = self.sample_mut(now);
        sample.losses = sample.losses.saturating_add(packets);
    }

    fn sample_mut(&mut self, now: Instant) -> &mut BrutalSample {
        let second = now
            .checked_duration_since(self.origin)
            .unwrap_or_default()
            .as_secs();
        let slot = second as usize % BRUTAL_SAMPLE_SECONDS;
        if self.samples[slot].second != second {
            self.samples[slot] = BrutalSample {
                second,
                acknowledgements: 0,
                losses: 0,
            };
        }
        &mut self.samples[slot]
    }

    fn update_ack_rate(&mut self, now: Instant, disable_loss_compensation: bool) {
        if disable_loss_compensation {
            self.acknowledgement_rate = 1.0;
            return;
        }
        let current = now
            .checked_duration_since(self.origin)
            .unwrap_or_default()
            .as_secs();
        let earliest = current.saturating_sub(BRUTAL_SAMPLE_SECONDS as u64);
        let (acknowledgements, losses) = self.samples.iter().fold((0_u64, 0_u64), |sum, sample| {
            if sample.second < earliest || sample.second > current {
                sum
            } else {
                (
                    sum.0.saturating_add(sample.acknowledgements),
                    sum.1.saturating_add(sample.losses),
                )
            }
        });
        let total = acknowledgements.saturating_add(losses);
        self.acknowledgement_rate = if total < BRUTAL_MINIMUM_SAMPLE_PACKETS {
            1.0
        } else {
            ((acknowledgements as f64) / (total as f64)).max(BRUTAL_MINIMUM_ACK_RATE)
        };
    }

    fn compensated_rate(&self, target: u64) -> u64 {
        ((target as f64) / self.acknowledgement_rate).min(u64::MAX as f64) as u64
    }

    fn window(&self, target: u64) -> u64 {
        if self.smoothed_rtt.is_zero() {
            return BRUTAL_INITIAL_WINDOW_BYTES.max(u64::from(self.mtu));
        }
        let compensated = u128::from(self.compensated_rate(target));
        let window = compensated
            .saturating_mul(self.smoothed_rtt.as_nanos())
            .saturating_mul(u128::from(BRUTAL_CONGESTION_WINDOW_MULTIPLIER))
            / 1_000_000_000_u128;
        u64::try_from(window)
            .unwrap_or(u64::MAX)
            // Quinn blocks a send when flight + pending bytes >= cwnd.
            // Leave space for a pending segment and an ACK-eliciting pair
            // even when the path BDP is smaller than a datagram.
            .max(4 * u64::from(self.mtu))
    }
}

fn packet_count(bytes: u64, mtu: u16) -> u64 {
    let mtu = u64::from(mtu).max(1);
    bytes.saturating_add(mtu - 1) / mtu
}

pub fn parse_hysteria2_bandwidth(value: &str) -> Result<u64, OutboundError> {
    let normalized = value.trim().to_ascii_lowercase();
    if normalized.is_empty() {
        return Err(bad_congestion("empty Hysteria2 bandwidth"));
    }
    let split = normalized
        .char_indices()
        .find_map(|(index, character)| (!character.is_ascii_digit()).then_some(index));
    let Some(split) = split else {
        return normalized
            .parse::<u64>()
            .map_err(|_| bad_congestion("invalid Hysteria2 bandwidth"));
    };
    if split == 0 {
        return Err(bad_congestion("invalid Hysteria2 bandwidth"));
    }
    let value = normalized[..split]
        .parse::<u64>()
        .map_err(|_| bad_congestion("invalid Hysteria2 bandwidth"))?;
    let multiplier = match normalized[split..].trim() {
        "b" | "bps" => 1_u64,
        "k" | "kb" | "kbps" => 1_000,
        "m" | "mb" | "mbps" => 1_000_000,
        "g" | "gb" | "gbps" => 1_000_000_000,
        "t" | "tb" | "tbps" => 1_000_000_000_000,
        _ => return Err(bad_congestion("unsupported Hysteria2 bandwidth unit")),
    };
    value
        .checked_mul(multiplier)
        .map(|bits| bits / 8)
        .ok_or_else(|| bad_congestion("Hysteria2 bandwidth exceeds u64"))
}

fn bad_congestion(message: impl Into<String>) -> OutboundError {
    OutboundError::BadHysteria2(message.into())
}

#[cfg(test)]
#[path = "../../tests/unit/hysteria2/congestion.rs"]
mod tests;

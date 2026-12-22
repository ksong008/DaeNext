//! Pacing of packet transmissions.

use crate::{Duration, Instant};

use tracing::warn;

/// A simple token-bucket pacer
///
/// The pacer's capacity is derived on a fraction of the congestion window
/// which can be sent in regular intervals
/// Once the bucket is empty, further transmission is blocked.
/// The bucket refills at a rate slightly faster
/// than one congestion window per RTT, as recommended in
/// <https://tools.ietf.org/html/draft-ietf-quic-recovery-34#section-7.7>
pub(super) struct Pacer {
    capacity: u64,
    last_window: u64,
    last_mtu: u16,
    tokens: u64,
    prev: Instant,
    explicit_rate: Option<std::num::NonZeroU64>,
    fractional: u32,
}

impl Pacer {
    /// Obtains a new [`Pacer`].
    pub(super) fn new(smoothed_rtt: Duration, window: u64, mtu: u16, now: Instant) -> Self {
        let capacity = optimal_capacity(smoothed_rtt, window, mtu);
        Self {
            capacity,
            last_window: window,
            last_mtu: mtu,
            tokens: capacity,
            prev: now,
            explicit_rate: None,
            fractional: 0,
        }
    }

    /// Record that a packet has been transmitted.
    pub(super) fn on_transmit(&mut self, packet_length: u16) {
        self.tokens = self.tokens.saturating_sub(packet_length.into())
    }

    /// Explicit rates already include the controller's compensation. Neither
    /// Quinn's 1.25 gain nor the window/RTT estimate applies to this budget.
    pub(super) fn delay_with_rate(
        &mut self,
        rtt: Duration,
        bytes: u64,
        mtu: u16,
        window: u64,
        now: Instant,
        rate: Option<std::num::NonZeroU64>,
    ) -> Option<Instant> {
        let Some(rate) = rate else {
            if self.explicit_rate.is_some() {
                *self = Self::new(rtt, window, mtu, now);
            }
            return self.delay(rtt, bytes, mtu, window, now);
        };
        const SECOND: u128 = 1_000_000_000;
        let mtu = u64::from(mtu);
        let bps = rate.get();
        // Allow for timer granularity. Quinn can check a new datagram while
        // the preceding GSO segment is still pending accounting.
        let capacity = (bps / 250).clamp(2 * mtu, MAX_BURST_SIZE * mtu);
        if self.explicit_rate.is_none() {
            // Never transfer a handshake burst into the negotiated budget.
            self.tokens = mtu;
            self.prev = now;
        }
        let previous = self.explicit_rate.replace(rate).unwrap_or(rate);
        if self.prev == now && self.tokens >= bytes && previous == rate && self.tokens <= capacity {
            return None;
        }

        // Credit elapsed time at the previous rate. Preserve sub-byte credit
        // across repeated polls and never grant new credit for a clock rewind.
        let elapsed = now.saturating_duration_since(self.prev).as_nanos();
        self.prev = now.max(self.prev);
        let accrued = elapsed
            .saturating_mul(u128::from(previous.get()))
            .saturating_add(u128::from(self.fractional));
        let credit = u128::from(self.tokens) + accrued / SECOND;
        self.tokens = credit.min(u128::from(capacity)) as u64;
        self.fractional = if self.tokens == capacity {
            0
        } else {
            (accrued % SECOND) as u32
        };
        if self.tokens >= bytes {
            return None;
        }

        // Batch wakeups for fast links. Slow links wait for a single packet.
        let goal = bytes.max((bps / 2_000).min(capacity));
        let missing = u128::from(goal - self.tokens) * SECOND - u128::from(self.fractional);
        let ns = missing.div_ceil(u128::from(bps));
        Some(self.prev + Duration::from_nanos(ns.min(u128::from(u64::MAX)) as u64))
    }

    /// Return how long we need to wait before sending `bytes_to_send`
    ///
    /// If we can send a packet right away, this returns `None`. Otherwise, returns `Some(d)`,
    /// where `d` is the time before this function should be called again.
    ///
    /// The 5/4 ratio used here comes from the suggestion that N = 1.25 in the draft IETF RFC for
    /// QUIC.
    pub(super) fn delay(
        &mut self,
        smoothed_rtt: Duration,
        bytes_to_send: u64,
        mtu: u16,
        window: u64,
        now: Instant,
    ) -> Option<Instant> {
        debug_assert_ne!(
            window, 0,
            "zero-sized congestion control window is nonsense"
        );

        if window != self.last_window || mtu != self.last_mtu {
            self.capacity = optimal_capacity(smoothed_rtt, window, mtu);

            // Clamp the tokens
            self.tokens = self.capacity.min(self.tokens);
            self.last_window = window;
            self.last_mtu = mtu;
        }

        // if we can already send a packet, there is no need for delay
        if self.tokens >= bytes_to_send {
            return None;
        }

        // we disable pacing for extremely large windows
        if window > u64::from(u32::MAX) {
            return None;
        }

        let window = window as u32;

        let time_elapsed = now.checked_duration_since(self.prev).unwrap_or_else(|| {
            warn!("received a timestamp early than a previous recorded time, ignoring");
            Default::default()
        });

        if smoothed_rtt.as_nanos() == 0 {
            return None;
        }

        let elapsed_rtts = time_elapsed.as_secs_f64() / smoothed_rtt.as_secs_f64();
        let new_tokens = window as f64 * 1.25 * elapsed_rtts;
        self.tokens = self
            .tokens
            .saturating_add(new_tokens as _)
            .min(self.capacity);

        self.prev = now;

        // if we can already send a packet, there is no need for delay
        if self.tokens >= bytes_to_send {
            return None;
        }

        let unscaled_delay = smoothed_rtt
            .checked_mul((bytes_to_send.max(self.capacity) - self.tokens) as _)
            .unwrap_or(Duration::MAX)
            / window;

        // divisions come before multiplications to prevent overflow
        // this is the time at which the pacing window becomes empty
        Some(self.prev + (unscaled_delay / 5) * 4)
    }
}

/// Calculates a pacer capacity for a certain window and RTT
///
/// The goal is to emit a burst (of size `capacity`) in timer intervals
/// which compromise between
/// - ideally distributing datagrams over time
/// - constantly waking up the connection to produce additional datagrams
///
/// Too short burst intervals means we will never meet them since the timer
/// accuracy in user-space is not high enough. If we miss the interval by more
/// than 25%, we will lose that part of the congestion window since no additional
/// tokens for the extra-elapsed time can be stored.
///
/// Too long burst intervals make pacing less effective.
fn optimal_capacity(smoothed_rtt: Duration, window: u64, mtu: u16) -> u64 {
    let rtt = smoothed_rtt.as_nanos().max(1);

    let capacity = ((window as u128 * BURST_INTERVAL_NANOS) / rtt) as u64;

    // Small bursts are less efficient (no GSO), could increase latency and don't effectively
    // use the channel's buffer capacity. Large bursts might block the connection on sending.
    capacity.clamp(MIN_BURST_SIZE * mtu as u64, MAX_BURST_SIZE * mtu as u64)
}

/// The burst interval
///
/// The capacity will we refilled in 4/5 of that time.
/// 2ms is chosen here since framework timers might have 1ms precision.
/// If kernel-level pacing is supported later a higher time here might be
/// more applicable.
const BURST_INTERVAL_NANOS: u128 = 2_000_000; // 2ms

/// Allows some usage of GSO, and doesn't slow down the handshake.
const MIN_BURST_SIZE: u64 = 10;

/// Creating 256 packets took 1ms in a benchmark, so larger bursts don't make sense.
const MAX_BURST_SIZE: u64 = 256;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn does_not_panic_on_bad_instant() {
        let old_instant = Instant::now();
        let new_instant = old_instant + Duration::from_micros(15);
        let rtt = Duration::from_micros(400);

        assert!(Pacer::new(rtt, 30000, 1500, new_instant)
            .delay(Duration::from_micros(0), 0, 1500, 1, old_instant)
            .is_none());
        assert!(Pacer::new(rtt, 30000, 1500, new_instant)
            .delay(Duration::from_micros(0), 1600, 1500, 1, old_instant)
            .is_none());
        assert!(Pacer::new(rtt, 30000, 1500, new_instant)
            .delay(Duration::from_micros(0), 1500, 1500, 3000, old_instant)
            .is_none());
    }

    #[test]
    fn derives_initial_capacity() {
        let window = 2_000_000;
        let mtu = 1500;
        let rtt = Duration::from_millis(50);
        let now = Instant::now();

        let pacer = Pacer::new(rtt, window, mtu, now);
        assert_eq!(
            pacer.capacity,
            (window as u128 * BURST_INTERVAL_NANOS / rtt.as_nanos()) as u64
        );
        assert_eq!(pacer.tokens, pacer.capacity);

        let pacer = Pacer::new(Duration::from_millis(0), window, mtu, now);
        assert_eq!(pacer.capacity, MAX_BURST_SIZE * mtu as u64);
        assert_eq!(pacer.tokens, pacer.capacity);

        let pacer = Pacer::new(rtt, 1, mtu, now);
        assert_eq!(pacer.capacity, MIN_BURST_SIZE * mtu as u64);
        assert_eq!(pacer.tokens, pacer.capacity);
    }

    #[test]
    fn adjusts_capacity() {
        let window = 2_000_000;
        let mtu = 1500;
        let rtt = Duration::from_millis(50);
        let now = Instant::now();

        let mut pacer = Pacer::new(rtt, window, mtu, now);
        assert_eq!(
            pacer.capacity,
            (window as u128 * BURST_INTERVAL_NANOS / rtt.as_nanos()) as u64
        );
        assert_eq!(pacer.tokens, pacer.capacity);
        let initial_tokens = pacer.tokens;

        pacer.delay(rtt, mtu as u64, mtu, window * 2, now);
        assert_eq!(
            pacer.capacity,
            (2 * window as u128 * BURST_INTERVAL_NANOS / rtt.as_nanos()) as u64
        );
        assert_eq!(pacer.tokens, initial_tokens);

        pacer.delay(rtt, mtu as u64, mtu, window / 2, now);
        assert_eq!(
            pacer.capacity,
            (window as u128 / 2 * BURST_INTERVAL_NANOS / rtt.as_nanos()) as u64
        );
        assert_eq!(pacer.tokens, initial_tokens / 2);

        pacer.delay(rtt, mtu as u64, mtu * 2, window, now);
        assert_eq!(
            pacer.capacity,
            (window as u128 * BURST_INTERVAL_NANOS / rtt.as_nanos()) as u64
        );

        pacer.delay(rtt, mtu as u64, 20_000, window, now);
        assert_eq!(pacer.capacity, 20_000_u64 * MIN_BURST_SIZE);
    }

    #[test]
    fn computes_pause_correctly() {
        let window = 2_000_000u64;
        let mtu = 1000;
        let rtt = Duration::from_millis(50);
        let old_instant = Instant::now();

        let mut pacer = Pacer::new(rtt, window, mtu, old_instant);
        let packet_capacity = pacer.capacity / mtu as u64;

        for _ in 0..packet_capacity {
            assert_eq!(
                pacer.delay(rtt, mtu as u64, mtu, window, old_instant),
                None,
                "When capacity is available packets should be sent immediately"
            );

            pacer.on_transmit(mtu);
        }

        let pace_duration = Duration::from_nanos((BURST_INTERVAL_NANOS * 4 / 5) as u64);

        assert_eq!(
            pacer
                .delay(rtt, mtu as u64, mtu, window, old_instant)
                .expect("Send must be delayed")
                .duration_since(old_instant),
            pace_duration
        );

        // Refill half of the tokens
        assert_eq!(
            pacer.delay(
                rtt,
                mtu as u64,
                mtu,
                window,
                old_instant + pace_duration / 2
            ),
            None
        );
        assert_eq!(pacer.tokens, pacer.capacity / 2);

        for _ in 0..packet_capacity / 2 {
            assert_eq!(
                pacer.delay(rtt, mtu as u64, mtu, window, old_instant),
                None,
                "When capacity is available packets should be sent immediately"
            );

            pacer.on_transmit(mtu);
        }

        // Refill all capacity by waiting more than the expected duration
        assert_eq!(
            pacer.delay(
                rtt,
                mtu as u64,
                mtu,
                window,
                old_instant + pace_duration * 3 / 2
            ),
            None
        );
        assert_eq!(pacer.tokens, pacer.capacity);
    }
}

#[cfg(test)]
mod rate_tests {
    use super::*;
    use std::num::NonZeroU64;

    #[test]
    fn explicit_rate_is_in_bytes_and_excludes_window_gain() {
        let t = Instant::now();
        let rtt = Duration::from_micros(100);
        let mut pacer = Pacer::new(rtt, u64::MAX / 10000, 1200, t);
        let rate = NonZeroU64::new(1_200_000);
        assert_eq!(
            pacer.delay_with_rate(rtt, 1200, 1200, 240000, t, rate),
            None
        );
        pacer.on_transmit(1200);
        let deadline = t + Duration::from_millis(1);
        assert_eq!(
            pacer.delay_with_rate(rtt, 1200, 1200, 240000, t, rate),
            Some(deadline)
        );
        assert_eq!(
            pacer.delay_with_rate(rtt, 1200, 1200, 480000, deadline, rate),
            None
        );
        pacer.on_transmit(1200);
        assert_eq!(pacer.tokens, 0);
        assert_eq!(
            pacer.delay_with_rate(rtt, 1200, 1200, 240000, deadline, None),
            None
        );
        assert_eq!(pacer.tokens, optimal_capacity(rtt, 240000, 1200));
        assert!(pacer.explicit_rate.is_none());
    }

    #[test]
    fn changing_rates_preserves_elapsed_credit_and_bounds_gso_bursts() {
        let t = Instant::now();
        let rtt = Duration::from_millis(80);
        let mut pacer = Pacer::new(rtt, 4800, 1200, t);
        let send_at = |pacer: &mut Pacer, dt, bps| {
            pacer.delay_with_rate(
                rtt,
                2400,
                1200,
                4800,
                t + Duration::from_millis(dt),
                NonZeroU64::new(bps),
            )
        };
        assert_eq!(
            send_at(&mut pacer, 0, 120_000),
            Some(t + Duration::from_millis(10))
        );
        assert_eq!(
            send_at(&mut pacer, 5, 60_000),
            Some(t + Duration::from_millis(15))
        );
        assert_eq!(send_at(&mut pacer, 15, 60_000), None);
        pacer.on_transmit(1200);
        pacer.on_transmit(1200);
        assert_eq!(send_at(&mut pacer, 1015, 60_000), None);
        assert_eq!(pacer.tokens, 2400);
        pacer.on_transmit(1200);
        pacer.on_transmit(1200);
        assert_eq!(
            send_at(&mut pacer, 1015, 60_000),
            Some(t + Duration::from_millis(1055))
        );
    }

    #[test]
    fn sub_byte_polls_and_rewound_clocks_cannot_create_or_lose_credit() {
        let t = Instant::now();
        let mut p = Pacer::new(Duration::ZERO, 5000, 1200, t);
        let check = |p: &mut Pacer, ms| {
            p.delay_with_rate(
                Duration::ZERO,
                1200,
                1200,
                5000,
                t + Duration::from_millis(ms),
                NonZeroU64::new(100),
            )
        };
        assert_eq!(check(&mut p, 0), None);
        p.on_transmit(1200);
        for ms in [1, 2, 5, 3, 9, 31, 11999] {
            assert_eq!(check(&mut p, ms), Some(t + Duration::from_secs(12)));
        }
        assert_eq!(check(&mut p, 12000), None);
    }

    #[test]
    fn high_rate_credit_stays_bounded_after_idle() {
        let t = Instant::now();
        let mut p = Pacer::new(Duration::ZERO, u32::MAX.into(), 1200, t);
        for dt in [0, 60] {
            assert_eq!(
                p.delay_with_rate(
                    Duration::ZERO,
                    1200,
                    1200,
                    u64::MAX,
                    t + Duration::from_secs(dt),
                    NonZeroU64::new(u64::MAX)
                ),
                None
            );
        }
        assert_eq!(p.tokens, MAX_BURST_SIZE * 1200);
    }
}

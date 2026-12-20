use super::*;

pub(super) const UDP_ROUTE_REASON_DNS_FAST_PATH: &str =
    "handled resident DNS packet without UDP session";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum UdpGenerationChoice {
    Available(u64),
    PinUnavailable,
}

pub(super) fn udp_generation_pin_for_packet(
    pins: &HashMap<UdpGenerationPinKey, UdpGenerationPin>,
    key: UdpGenerationPinKey,
    now: Instant,
    active_generation: u64,
) -> Option<&UdpGenerationPin> {
    pins.get(&key)
        .filter(|pin| pin.expires_at > now)
        .filter(|pin| udp_generation_pin_is_eligible(pin, active_generation))
}

/// Evict the pin with the earliest expiry once the map is at its cap.
///
/// Pins with the earliest `expires_at` are the ones closest to being reclaimed
/// by the idle sweep, so evicting them loses the least active routing state.
/// Active-generation sessions keep refreshing their pin's `expires_at`, so an
/// eviction only forces the next packet of that tuple to be re-routed.
pub(super) fn udp_generation_choice(
    pinned: Option<u64>,
    active: u64,
    is_available: impl FnOnce(u64) -> bool,
) -> UdpGenerationChoice {
    match pinned {
        Some(generation) if is_available(generation) => UdpGenerationChoice::Available(generation),
        Some(_) => UdpGenerationChoice::PinUnavailable,
        None => UdpGenerationChoice::Available(active),
    }
}

pub(super) fn request_udp_generation_reclaim() {}

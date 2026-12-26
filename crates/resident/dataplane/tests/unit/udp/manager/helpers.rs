use super::*;

pub(super) const UDP_ROUTE_REASON_DNS_FAST_PATH: &str =
    "handled resident DNS packet without UDP session";

pub(super) fn udp_generation_pin_for_packet(
    pins: &HashMap<UdpGenerationPinKey, UdpGenerationPin>,
    key: UdpGenerationPinKey,
    now: Instant,
    active_generation: u64,
) -> Option<&UdpGenerationPin> {
    pins.get(&key)
        .filter(|pin| pin.expires_at > now)
        .filter(|pin| pin.generation == active_generation || !pin.follows_active_generation())
}

pub(super) fn request_udp_generation_reclaim() {}

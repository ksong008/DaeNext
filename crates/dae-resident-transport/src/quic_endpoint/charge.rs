use super::model::QuicEndpointUnderlay;

pub(super) const QUIC_ENDPOINT_CHARGE_SCHEMA: &str = "quinn-endpoint-charge";
pub(super) const QUIC_ENDPOINT_CHARGE_SCHEMA_VERSION: u64 = 3;
pub(super) const QUIC_ENDPOINT_CHARGE_MODEL: &str =
    "quinn-0.11-endpoint-and-underlay-safety-reserve";
pub(super) const QUIC_ENDPOINT_CHARGE_MODEL_VERSION: u64 = 8;

const QUINN_RECEIVE_DATAGRAM_LIMIT_BYTES: u64 = 64 * 1024;
const QUINN_GRO_RECEIVE_SEGMENTS: usize = 64;
const QUINN_SINGLE_DATAGRAM_RECEIVE_SEGMENTS: usize = 1;

// Accounting reserves shared by socket admission and the reported charge model.
const QUIC_TRANSPORT_RESERVE: u64 = 256 * 1024;
const HTTP3_RESERVE: u64 = 256 * 1024;
const TLS_RESERVE: u64 = 128 * 1024;
const QUEUE_RESERVE: u64 =
    dae_outbound_quic::PROXY_DATAGRAM_RECEIVE_BUFFER_BYTES as u64 + 64 * 1024;

fn underlay_socket_reserve(receive_bytes: usize, scratch_bytes: u64) -> u64 {
    // Linux doubles both requested socket buffer sizes for skb accounting.
    2 * (receive_bytes as u64 + super::QUIC_UDP_SOCKET_BUFFER_BYTES as u64) + scratch_bytes
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct QuicEndpointCharge {
    pub receive_slab_bytes: u64,
    pub quic_transport_bytes: u64,
    pub http3_bytes: u64,
    pub tls_bytes: u64,
    pub queue_bytes: u64,
    pub underlay_socket_bytes: u64,
    pub total_bytes: u64,
    pub max_udp_payload_bytes: u64,
    pub receive_segments: u64,
    pub batch_size: u64,
    pub udp_socket_count: u64,
}

impl QuicEndpointCharge {
    pub(super) fn before_socket(
        endpoint_config: &quinn::EndpointConfig,
        underlay: QuicEndpointUnderlay,
        uses_http3: bool,
    ) -> Result<Self, String> {
        let receive_segments = if underlay.uses_single_datagram_receive() {
            QUINN_SINGLE_DATAGRAM_RECEIVE_SEGMENTS
        } else {
            conservative_platform_receive_segments()
        };
        Self::for_socket_count(
            endpoint_config,
            receive_segments,
            underlay.socket_charge_count(),
            uses_http3,
        )
    }

    pub(super) fn for_wrapped_underlay(
        endpoint_config: &quinn::EndpointConfig,
        max_receive_segments: usize,
        underlay: QuicEndpointUnderlay,
        uses_http3: bool,
    ) -> Result<Self, String> {
        Self::for_socket_count(
            endpoint_config,
            max_receive_segments,
            underlay.socket_charge_count(),
            uses_http3,
        )
    }

    fn for_socket_count(
        endpoint_config: &quinn::EndpointConfig,
        max_receive_segments: usize,
        udp_socket_count: usize,
        uses_http3: bool,
    ) -> Result<Self, String> {
        let max_udp_payload_bytes = endpoint_config
            .get_max_udp_payload_size()
            .min(QUINN_RECEIVE_DATAGRAM_LIMIT_BYTES);
        let receive_segments = u64::try_from(max_receive_segments)
            .map_err(|_| "QUIC receive segment count does not fit u64".to_owned())?;
        let batch_size = u64::try_from(quinn::udp::BATCH_SIZE)
            .map_err(|_| "QUIC UDP batch size does not fit u64".to_owned())?;
        let udp_socket_count = u64::try_from(udp_socket_count)
            .map_err(|_| "QUIC UDP socket count does not fit u64".to_owned())?;
        let receive_slab_bytes = max_udp_payload_bytes
            .checked_mul(receive_segments)
            .and_then(|value| value.checked_mul(batch_size))
            .ok_or_else(|| "QUIC receive-slab charge overflow".to_owned())?;
        let http3_bytes = if uses_http3 { HTTP3_RESERVE } else { 0 };
        let underlay_socket_bytes = underlay_socket_reserve(
            super::receive_tier::socket_receive_bytes(),
            super::receive_tier::scratch_reserve(),
        )
        .checked_mul(udp_socket_count)
        .ok_or_else(|| "QUIC underlay-socket charge overflow".to_owned())?;
        let total_bytes = receive_slab_bytes
            .checked_add(QUIC_TRANSPORT_RESERVE)
            .and_then(|value| value.checked_add(http3_bytes))
            .and_then(|value| value.checked_add(TLS_RESERVE))
            .and_then(|value| value.checked_add(QUEUE_RESERVE))
            .and_then(|value| value.checked_add(underlay_socket_bytes))
            .ok_or_else(|| "QUIC endpoint total charge overflow".to_owned())?;
        Ok(Self {
            receive_slab_bytes,
            quic_transport_bytes: QUIC_TRANSPORT_RESERVE,
            http3_bytes,
            tls_bytes: TLS_RESERVE,
            queue_bytes: QUEUE_RESERVE,
            underlay_socket_bytes,
            total_bytes,
            max_udp_payload_bytes,
            receive_segments,
            batch_size,
            udp_socket_count,
        })
    }
}

fn conservative_platform_receive_segments() -> usize {
    if cfg!(target_os = "linux") {
        return super::receive_tier::selected_segments();
    }
    if cfg!(any(target_os = "android", target_os = "windows")) {
        // Android and Windows retain Quinn's conservative 64-segment estimate
        // until the wrapped socket reports its receive capacity.
        QUINN_GRO_RECEIVE_SEGMENTS
    } else {
        QUINN_SINGLE_DATAGRAM_RECEIVE_SEGMENTS
    }
}

pub(super) fn charge_model_json() -> serde_json::Value {
    let receive_bytes = super::receive_tier::socket_receive_bytes();
    let scratch_bytes = super::receive_tier::scratch_reserve();
    serde_json::json!({
        "schema": QUIC_ENDPOINT_CHARGE_SCHEMA,
        "schemaVersion": QUIC_ENDPOINT_CHARGE_SCHEMA_VERSION,
        "model": QUIC_ENDPOINT_CHARGE_MODEL,
        "modelVersion": QUIC_ENDPOINT_CHARGE_MODEL_VERSION,
        "quinnReceivePayloadCapBytes": QUINN_RECEIVE_DATAGRAM_LIMIT_BYTES,
        "quinnUdpBatchSize": quinn::udp::BATCH_SIZE,
        "udpSocketBufferRequestBytes": super::QUIC_UDP_SOCKET_BUFFER_BYTES,
        "udpSocketReceiveRequestBytes": receive_bytes,
        "groScratchBytesEach": scratch_bytes,
        "udpSocketSendRequestBytes": super::QUIC_UDP_SOCKET_BUFFER_BYTES,
        "udpSocketBufferPolicy": "profile receive, fixed send; independent of RESIDENT_UDP_SOCKET_BUFFER_BYTES",
        "preSocketOrdinaryReceiveSegments": conservative_platform_receive_segments(),
        "preSocketSalamanderReceiveSegments": QUINN_SINGLE_DATAGRAM_RECEIVE_SEGMENTS,
        "portHoppingSocketCountSource": "runtimeProfile",
        "receiveSlabScope": "one Quinn Endpoint-wide receive slab, independent of wrapped underlay socket count",
        "portHoppingChargeScope": "underlay socket reserve only; QUIC, HTTP/3, TLS, queue and receive-slab reserves remain one physical owner",
        "safetyReserve": {
            "quicTransportBytes": QUIC_TRANSPORT_RESERVE,
            "http3Bytes": HTTP3_RESERVE,
            "tlsBytes": TLS_RESERVE,
            "queueBytes": QUEUE_RESERVE,
            "underlaySocketBytesEach": underlay_socket_reserve(receive_bytes, scratch_bytes),
        },
        "admissionEnforced": true,
        "rssClaim": false,
    })
}

#[cfg(test)]
#[path = "../../tests/unit/quic_endpoint/charge.rs"]
mod tests;

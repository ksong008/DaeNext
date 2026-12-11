use std::sync::Arc;
use std::time::Duration;

use dae_outbound_core::error::OutboundError;

use super::Hysteria2CongestionRuntime;
use super::tls_policy::{Hysteria2ApplicationProtocol, Hysteria2TlsIdentity};

pub const DEFAULT_HYSTERIA2_ALPN: &str = Hysteria2ApplicationProtocol::Http3.wire_value();
pub const DEFAULT_HYSTERIA2_SERVER_NAME: &str = "localhost";
pub const DEFAULT_HYSTERIA2_KEEPALIVE_SECS: u64 = 10;
pub const DEFAULT_HYSTERIA2_MAX_IDLE_TIMEOUT_SECS: u64 = 30;
pub const DEFAULT_HYSTERIA2_MTU_DISCOVERY_UPPER_BOUND: u16 = 1452;
const HYSTERIA2_MINIMUM_QUIC_UDP_PAYLOAD: u16 = 1200;

#[cfg(any(test, feature = "test-support"))]
pub fn build_hysteria2_server_config(
    server_name: &str,
) -> Result<(quinn::ServerConfig, Vec<u8>), OutboundError> {
    let identity = crate::test_support::self_signed_tls_identity(&[server_name])
        .map_err(|err| bad_tls(format!("generate Hysteria2 BoringSSL cert: {err}")))?;
    let cert_der = identity
        .certificate_der()
        .map_err(|err| bad_tls(format!("encode Hysteria2 BoringSSL cert: {err}")))?;
    let config = crate::test_support::boring_quic_server_config(
        &identity,
        &[DEFAULT_HYSTERIA2_ALPN.as_bytes().to_vec()],
        Arc::new(hysteria2_transport_config(0, None)?),
    )
    .map_err(|err| bad_tls(format!("Hysteria2 BoringSSL server QUIC TLS: {err}")))?;
    Ok((config, cert_der))
}

pub fn build_hysteria2_runtime_client_config(
    identity: &Hysteria2TlsIdentity,
) -> Result<quinn::ClientConfig, OutboundError> {
    build_hysteria2_runtime_client_config_with_udp_overhead(identity, 0)
}

pub fn build_hysteria2_runtime_client_config_with_udp_overhead(
    identity: &Hysteria2TlsIdentity,
    udp_packet_overhead: usize,
) -> Result<quinn::ClientConfig, OutboundError> {
    build_hysteria2_runtime_client_config_with_congestion(identity, udp_packet_overhead, None)
}

pub fn build_hysteria2_runtime_client_config_with_congestion(
    identity: &Hysteria2TlsIdentity,
    udp_packet_overhead: usize,
    congestion: Option<Arc<Hysteria2CongestionRuntime>>,
) -> Result<quinn::ClientConfig, OutboundError> {
    build_hysteria2_runtime_client_config_with_session_cache(
        identity,
        udp_packet_overhead,
        congestion,
        None,
    )
}

pub fn build_hysteria2_runtime_client_config_with_session_cache(
    identity: &Hysteria2TlsIdentity,
    udp_packet_overhead: usize,
    congestion: Option<Arc<Hysteria2CongestionRuntime>>,
    session_cache: Option<crate::runtime_tls::QuicSessionCache>,
) -> Result<quinn::ClientConfig, OutboundError> {
    build_hysteria2_runtime_client_config_with_receive_budget(
        identity,
        udp_packet_overhead,
        congestion,
        session_cache,
        crate::receive_budget::QuicReceiveBudget::default(),
    )
}

pub fn build_hysteria2_runtime_client_config_with_receive_budget(
    identity: &Hysteria2TlsIdentity,
    udp_packet_overhead: usize,
    congestion: Option<Arc<Hysteria2CongestionRuntime>>,
    session_cache: Option<crate::runtime_tls::QuicSessionCache>,
    receive_budget: crate::receive_budget::QuicReceiveBudget,
) -> Result<quinn::ClientConfig, OutboundError> {
    let mut transport = hysteria2_transport_config(udp_packet_overhead, congestion.clone())?;
    receive_budget.apply(&mut transport);
    let transport = Arc::new(transport);
    let mut policy = crate::boring_quic::BoringQuicClientPolicy::new([identity
        .application_protocol()
        .wire_value()
        .as_bytes()])?
    .allow_insecure(identity.policy().allow_insecure())
    .zero_rtt(false);
    if let Some(pin) = identity.policy().leaf_certificate_sha256_digest() {
        policy = policy.pinned_leaf_sha256(pin, identity.policy().requires_webpki());
    }
    crate::runtime_tls::build_client_config(&policy, transport, session_cache)
        .map_err(|err| bad_tls(format!("Hysteria2 QUIC TLS: {err}")))
}

#[cfg(test)]
fn build_hysteria2_test_client_config(
    identity: &Hysteria2TlsIdentity,
    system_ca: Option<Arc<crate::system_ca::SystemCaSnapshot>>,
) -> Result<quinn::ClientConfig, OutboundError> {
    let transport = Arc::new(hysteria2_transport_config(0, None)?);
    let mut policy = crate::boring_quic::BoringQuicClientPolicy::new([identity
        .application_protocol()
        .wire_value()
        .as_bytes()])?
    .allow_insecure(identity.policy().allow_insecure())
    .zero_rtt(false);
    if let Some(pin) = identity.policy().leaf_certificate_sha256_digest() {
        policy = policy.pinned_leaf_sha256(pin, identity.policy().requires_webpki());
    }
    #[cfg(feature = "experiment-rustls-h3")]
    let config =
        crate::runtime_tls::build_client_config_with_snapshot(&policy, transport, None, system_ca);
    #[cfg(not(feature = "experiment-rustls-h3"))]
    let config = match system_ca {
        Some(system_ca) => {
            crate::boring_quic::build_boring_quic_client_config_with_system_ca_snapshot(
                &policy, transport, system_ca,
            )
        }
        None => crate::boring_quic::build_boring_quic_client_config(&policy, transport),
    };
    config.map_err(|err| bad_tls(format!("Hysteria2 QUIC TLS test: {err}")))
}

#[cfg(any(test, feature = "test-support"))]
pub fn selected_alpn(connection: &quinn::Connection) -> String {
    crate::runtime_tls::selected_alpn(connection)
        .map(|protocol| String::from_utf8_lossy(&protocol).into_owned())
        .unwrap_or_default()
}

pub(crate) fn hysteria2_transport_config(
    udp_packet_overhead: usize,
    congestion: Option<Arc<Hysteria2CongestionRuntime>>,
) -> Result<quinn::TransportConfig, OutboundError> {
    let mut transport = quinn::TransportConfig::default();
    crate::receive_budget::QuicReceiveBudget::default().apply(&mut transport);
    transport.keep_alive_interval(Some(Duration::from_secs(DEFAULT_HYSTERIA2_KEEPALIVE_SECS)));
    transport.max_idle_timeout(Some(
        Duration::from_secs(DEFAULT_HYSTERIA2_MAX_IDLE_TIMEOUT_SECS)
            .try_into()
            .map_err(|err| bad_tls(format!("Hysteria2 idle timeout config: {err}")))?,
    ));
    transport.datagram_receive_buffer_size(Some(crate::PROXY_DATAGRAM_RECEIVE_BUFFER_BYTES));
    transport.datagram_send_buffer_size(64 * 1024);
    let mtu_upper_bound = hysteria2_mtu_discovery_upper_bound(udp_packet_overhead)?;
    let mut mtu_discovery = quinn::MtuDiscoveryConfig::default();
    mtu_discovery.upper_bound(mtu_upper_bound);
    transport.mtu_discovery_config(Some(mtu_discovery));
    if let Some(congestion) = congestion {
        transport.congestion_controller_factory(congestion);
    }
    Ok(transport)
}

fn hysteria2_mtu_discovery_upper_bound(udp_packet_overhead: usize) -> Result<u16, OutboundError> {
    let udp_packet_overhead = u16::try_from(udp_packet_overhead)
        .map_err(|_| bad_tls("Hysteria2 UDP packet overhead exceeds u16"))?;
    let upper_bound = DEFAULT_HYSTERIA2_MTU_DISCOVERY_UPPER_BOUND
        .checked_sub(udp_packet_overhead)
        .ok_or_else(|| bad_tls("Hysteria2 UDP packet overhead exceeds MTU upper bound"))?;
    if upper_bound < HYSTERIA2_MINIMUM_QUIC_UDP_PAYLOAD {
        return Err(bad_tls(format!(
            "Hysteria2 UDP packet overhead leaves QUIC MTU below {HYSTERIA2_MINIMUM_QUIC_UDP_PAYLOAD} bytes"
        )));
    }
    Ok(upper_bound)
}

fn bad_tls(message: impl Into<String>) -> OutboundError {
    OutboundError::BadHysteria2(message.into())
}

#[cfg(test)]
#[path = "tls/tests.rs"]
mod tests;

#[tokio::test]
async fn hysteria2_receive_queue_preserves_a_multiplexed_udp_burst() {
    crate::datagram_tests::assert_receive_burst(hysteria2_transport_config(0, None).unwrap()).await;
}

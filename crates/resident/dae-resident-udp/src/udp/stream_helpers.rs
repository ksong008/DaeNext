use super::*;

use dae_resident_transport::resolve_socket_addr_candidates;

pub(super) fn proxy_server_authority(proxy: &ResidentProxyPlan) -> String {
    dae_resident_transport::authority_from_host_port(&proxy.server_host, proxy.server_port)
}

pub(super) async fn resolve_proxy_udp_socket_addr_candidates_async(
    proxy: &ResidentProxyPlan,
) -> Result<Vec<SocketAddr>, String> {
    let authority = proxy_server_authority(proxy);
    resolve_socket_addr_candidates(
        &authority,
        RESIDENT_UDP_RESPONSE_TIMEOUT,
        "resolve UDP proxy",
    )
    .await
    .map_err(|err| err.to_string())
}

pub(super) async fn socks5_udp_relay_addr_candidates_async(
    bind: &str,
    control_peer: SocketAddr,
) -> Result<Vec<SocketAddr>, String> {
    let parsed =
        Socks5Address::parse(bind).map_err(|err| format!("parse SOCKS5 UDP bind: {err}"))?;
    let port = parsed.port();
    if port == 0 {
        return Err("SOCKS5 UDP associate returned port 0".to_owned());
    }
    let host = parsed.host();
    if host == "0.0.0.0" || host == "::" || host.is_empty() {
        return Ok(vec![SocketAddr::new(control_peer.ip(), port)]);
    }
    let authority = parsed.authority();
    resolve_socket_addr_candidates(
        &authority,
        RESIDENT_UDP_RESPONSE_TIMEOUT,
        "resolve SOCKS5 UDP relay",
    )
    .await
    .map_err(|err| err.to_string())
}

pub(super) async fn write_async_tls_plain_all<T: tokio::io::AsyncWrite + Unpin>(
    client: &mut T,
    payload: &[u8],
    label: &str,
) -> Result<(), String> {
    time::timeout(RESIDENT_UDP_RESPONSE_TIMEOUT, async {
        use tokio::io::AsyncWriteExt;
        client
            .write_all(payload)
            .await
            .map_err(|error| format!("{label}: {error}"))?;
        client
            .flush()
            .await
            .map_err(|error| format!("flush {label}: {error}"))
    })
    .await
    .map_err(|_| format!("{label} timeout"))?
}

#[cfg(test)]
#[path = "../../tests/unit/udp/stream_helpers.rs"]
mod tests;

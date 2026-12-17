use dae_outbound_stream::{
    mieru::{MieruStream, open_session},
    socks5::Socks5Command,
};
use dae_resident_core::RESIDENT_CONNECT_TIMEOUT;
use dae_resident_model::{ResidentProxyBinding, ResidentProxyProtocolPlan};
use tokio::{net::TcpStream, time};

pub async fn open_mieru_session(
    binding: &ResidentProxyBinding,
    target: &str,
    command: Socks5Command,
) -> Result<MieruStream<TcpStream>, String> {
    let ResidentProxyProtocolPlan::MieruTcp(profile) = &binding.handler else {
        return Err("Mieru executor received an incompatible plan".to_owned());
    };
    time::timeout(RESIDENT_CONNECT_TIMEOUT, async {
        let carrier = crate::open_proxy_tcp_stream_with_binding(binding, binding.mptcp).await?;
        open_session(carrier, profile, command, target)
            .await
            .map_err(|error| format!("open Mieru session: {error}"))
    })
    .await
    .map_err(|_| "open Mieru session timed out".to_owned())?
}

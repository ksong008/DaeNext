use dae_outbound_stream::{
    mieru::{MieruStream, open_session},
    socks5::Socks5Command,
};
use dae_resident_core::RESIDENT_CONNECT_TIMEOUT;
use dae_resident_model::{ResidentProxyBinding, ResidentProxyProtocolPlan};
use tokio::{net::TcpStream, time};

#[derive(Debug)]
pub enum MieruSessionError {
    Connect(String),
    Open(String),
}

pub async fn open_mieru_session(
    binding: &ResidentProxyBinding,
    target: &str,
    command: Socks5Command,
) -> Result<MieruStream<TcpStream>, String> {
    open_mieru_session_staged(binding, target, command)
        .await
        .map_err(|error| match error {
            MieruSessionError::Connect(message) | MieruSessionError::Open(message) => message,
        })
}

pub async fn open_mieru_session_staged(
    binding: &ResidentProxyBinding,
    target: &str,
    command: Socks5Command,
) -> Result<MieruStream<TcpStream>, MieruSessionError> {
    let ResidentProxyProtocolPlan::MieruTcp(profile) = &binding.handler else {
        return Err(MieruSessionError::Open(
            "Mieru executor received an incompatible plan".to_owned(),
        ));
    };
    let deadline = time::Instant::now() + RESIDENT_CONNECT_TIMEOUT;
    let carrier = time::timeout_at(
        deadline,
        crate::open_proxy_tcp_stream_with_binding(binding, binding.mptcp),
    )
    .await
    .map_err(|_| MieruSessionError::Connect("connect Mieru carrier timed out".to_owned()))?
    .map_err(MieruSessionError::Connect)?;
    time::timeout_at(deadline, open_session(carrier, profile, command, target))
        .await
        .map_err(|_| MieruSessionError::Open("open Mieru session timed out".to_owned()))?
        .map_err(|error| MieruSessionError::Open(format!("open Mieru session: {error}")))
}

#[cfg(test)]
use tokio::io::AsyncReadExt;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream as TokioTcpStream;
#[cfg(test)]
use tokio::time;

use dae_resident_core::TcpRelayResourceProfile;
pub use dae_resident_transport::{DirectTcpConnection, open_direct_tcp_connection_async};

#[cfg(test)]
use dae_resident_core::ResidentStopSignal;
use dae_resident_core::{ResidentDataplaneMetrics, SharedResidentStopSignal};

use super::relay_raw_tcp_streams_with_buffer_size;

#[derive(Default, Debug, Eq, PartialEq)]
pub struct DirectTcpRelayStats {
    pub client_to_direct: usize,
    pub direct_to_client: usize,
}

pub async fn relay_tcp_direct_async(
    inbound: &mut TokioTcpStream,
    direct: &mut TokioTcpStream,
    stop: SharedResidentStopSignal,
    initial_payload: Vec<u8>,
    metrics: &ResidentDataplaneMetrics,
) -> Result<DirectTcpRelayStats, String> {
    let mut stats = DirectTcpRelayStats::default();
    if !initial_payload.is_empty() {
        let mut remaining = initial_payload.as_slice();
        let result = direct.write_all_buf(&mut remaining).await;
        stats.client_to_direct = initial_payload.len() - remaining.len();
        if stats.client_to_direct > 0 {
            metrics.add_upload(stats.client_to_direct);
        }
        result.map_err(|err| format!("write sniffed client payload to direct TCP: {err}"))?;
    }
    drop(initial_payload);

    relay_raw_tcp_streams_with_buffer_size(
        inbound,
        direct,
        stop,
        stats,
        metrics,
        TcpRelayResourceProfile::selected().tcp_relay_buffer_bytes(),
    )
    .await
}

#[cfg(test)]
#[path = "../tests/unit/direct/tests.rs"]
mod tests;

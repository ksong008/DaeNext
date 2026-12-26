use super::*;
use crate::{DnsTcpFrameReader, write_dns_tcp_payload_async};
use crate::{RESIDENT_DNS_DEFAULT_PORT, RESIDENT_UDP_RESPONSE_TIMEOUT};

pub fn transparent_tcp_dns_destination(original_dst: SocketAddr) -> bool {
    original_dst.port() == RESIDENT_DNS_DEFAULT_PORT
}

pub fn transparent_tcp_dns_fast_path_applies(
    original_dst: SocketAddr,
    initial_route: Option<&BpfRoutingResult>,
) -> bool {
    transparent_tcp_dns_destination(original_dst)
        && initial_route.is_none_or(|route| route.must == 0)
}

pub async fn handle_transparent_tcp_dns_fast_path_async(
    inbound: &mut TokioTcpStream,
    original_dst: SocketAddr,
    dns: SharedResidentTcpDnsResolver,
    stop: SharedResidentStopSignal,
    metrics: Arc<ResidentDataplaneMetrics>,
) -> Result<(), String> {
    let _tcp_guard = ResidentTcpConnectionGuard::new(Arc::clone(&metrics));
    let peer = inbound.peer_addr().map_err(|e| e.to_string())?;
    let mut frame_reader = DnsTcpFrameReader::default();
    loop {
        if stop.load(Ordering::Relaxed) {
            return Ok(());
        }
        let Some(request) = time::timeout(
            RESIDENT_UDP_RESPONSE_TIMEOUT,
            frame_reader.read_frame(inbound),
        )
        .await
        .map_err(|_| "transparent DNS TCP read timeout".to_owned())??
        else {
            return Ok(());
        };
        metrics.add_upload(request.len());
        let response = match time::timeout(
            RESIDENT_UDP_RESPONSE_TIMEOUT,
            dns.query_tcp_from(peer, original_dst, &request),
        )
        .await
        {
            Ok(Ok(response)) => response,
            Ok(Err(_)) | Err(_) => dns.server_failure_response(&request)?,
        };
        time::timeout(
            RESIDENT_UDP_RESPONSE_TIMEOUT,
            write_dns_tcp_payload_async(inbound, &response),
        )
        .await
        .map_err(|_| "transparent DNS TCP write timeout".to_owned())??;
        metrics.add_download(response.len());
    }
}

#[cfg(test)]
#[path = "../tests/unit/dns_fast_path.rs"]
mod tests;

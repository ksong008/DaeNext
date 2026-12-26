use super::*;

pub(super) const DNS_UDP_MAX_STALE_RESPONSES: usize = 8;

pub async fn forward_dns_udp_with_attempts_async(
    target: SocketAddr,
    payload: &[u8],
    mark: u32,
    attempts: usize,
    attempt_timeout: std::time::Duration,
) -> Result<Vec<u8>, String> {
    let attempts = attempts.max(1);
    let bind = match target {
        SocketAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        SocketAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
    };
    let socket =
        std::net::UdpSocket::bind(bind).map_err(|err| format!("bind DNS UDP socket: {err}"))?;
    apply_udp_socket_buffer_tuning(
        socket.as_raw_fd(),
        ResidentDnsUdpRuntimeConfig::standalone().socket_buffer_bytes,
    );
    if mark != 0 {
        set_socket_mark(socket.as_raw_fd(), mark)
            .map_err(|err| format!("set DNS UDP SO_MARK {mark}: {err}"))?;
    }
    socket
        .set_nonblocking(true)
        .map_err(|err| format!("set DNS UDP nonblocking: {err}"))?;
    let socket = tokio::net::UdpSocket::from_std(socket)
        .map_err(|err| format!("adopt async DNS UDP socket: {err}"))?;
    let request = DnsPacketView::parse(payload).ok();
    let mut response = vec![0_u8; DNS_RESPONSE_READ_LIMIT];
    for _ in 0..attempts {
        socket
            .send_to(payload, target)
            .await
            .map_err(|err| format!("send DNS UDP packet: {err}"))?;
        let deadline = time::Instant::now() + attempt_timeout;
        let mut stale_responses = 0_usize;
        loop {
            let now = time::Instant::now();
            if now >= deadline {
                break;
            }
            match time::timeout(deadline - now, socket.recv_from(&mut response)).await {
                Ok(Ok((read, peer))) => {
                    match validate_dns_udp_response(
                        target,
                        peer,
                        request.as_ref(),
                        &response[..read],
                    ) {
                        Ok(()) => {
                            response.truncate(read);
                            return Ok(response);
                        }
                        Err(err) => {
                            stale_responses += 1;
                            if stale_responses > DNS_UDP_MAX_STALE_RESPONSES {
                                return Err(format!(
                                    "too many stale DNS UDP responses from {target}: {err}"
                                ));
                            }
                        }
                    }
                }
                Ok(Err(err)) => return Err(format!("receive DNS UDP response: {err}")),
                Err(_) => break,
            }
        }
    }
    Err(format!(
        "receive DNS UDP response timeout after {attempts} attempts"
    ))
}

pub(super) fn validate_dns_udp_response(
    target: SocketAddr,
    peer: SocketAddr,
    request: Option<&DnsPacketView<'_>>,
    response: &[u8],
) -> Result<(), String> {
    if peer != target {
        return Err(format!("unexpected DNS UDP peer {peer}, expected {target}"));
    }
    let Some(request) = request else {
        return Ok(());
    };
    let response = DnsPacketView::parse(response)
        .map_err(|err| format!("parse DNS UDP response for request validation: {err}"))?;
    validate_dns_packet_response_for_request_fast(request, Some(&response), true)
        .map_err(|err| format!("validate DNS UDP response for request: {err:?}"))
}

use super::*;

// Direct TCP event assembly keeps sniff, route, dial report, and metrics fields explicit.
#[allow(clippy::too_many_arguments)]
pub async fn handle_direct_tcp_connection_async(
    inbound: &mut TokioTcpStream,
    peer: SocketAddr,
    original_dst: SocketAddr,
    selection: TcpDirectSelection,
    stop: SharedResidentStopSignal,
    sniff: TcpSniffReport,
    metrics: &ResidentDataplaneMetrics,
) -> Result<Value, String> {
    let build =
        relay_direct_with_event(inbound, peer, original_dst, selection, stop, sniff, metrics)
            .await?;
    Ok(build())
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn relay_direct_with_event(
    inbound: &mut TokioTcpStream,
    peer: SocketAddr,
    original_dst: SocketAddr,
    selection: TcpDirectSelection,
    stop: SharedResidentStopSignal,
    mut sniff: TcpSniffReport,
    metrics: &ResidentDataplaneMetrics,
) -> Result<impl FnOnce() -> Value + use<>, String> {
    let direct = open_direct_tcp_connection_async(
        selection.route.dial_target.clone(),
        selection.route.final_mark,
        selection.mptcp,
    )
    .await?;
    let DirectTcpConnection {
        stream,
        report,
        target,
    } = direct;
    let mut direct_stream = TokioTcpStream::from_std(stream)
        .map_err(|err| format!("adopt async direct TCP stream: {err}"))?;
    let initial_payload = sniff.take_payload();
    let stats =
        relay_tcp_direct_async(inbound, &mut direct_stream, stop, initial_payload, metrics).await?;
    Ok(move || {
        direct_tcp_finished_event(
            peer,
            original_dst,
            &selection,
            &sniff,
            target,
            &report,
            &stats,
            "async-direct",
        )
    })
}

// Direct finished events preserve all route, sniff, dial, and relay statistics fields.
#[allow(clippy::too_many_arguments)]
pub fn direct_tcp_finished_event(
    peer: SocketAddr,
    original_dst: SocketAddr,
    selection: &TcpDirectSelection,
    sniff: &TcpSniffReport,
    direct_target: SocketAddr,
    direct_report: &TcpDirectDialReport,
    stats: &DirectTcpRelayStats,
    execution: &'static str,
) -> Value {
    let mut event = json!({
        "event": "tcp_connection_finished",
        "outbound_kind": "direct",
        "peer": resident_socket_addr_display(peer),
        "original_dst": resident_socket_addr_display(original_dst),
        "dial_target": &selection.route.dial_target,
        "dial_ip": selection.route.dial_ip,
        "initial_outbound": selection.route.initial_outbound,
        "final_outbound": selection.route.final_outbound,
        "final_mark": selection.route.final_mark,
        "userspace_route_executed": selection.route.userspace_route_executed,
        "userspace_route_must": selection.route.userspace_route_must,
        "sniffed_domain": &sniff.domain,
        "sniff_error": &sniff.error,
        "direct_target": resident_socket_addr_display(direct_target),
        "direct_peer_addr": &direct_report.peer_addr,
        "direct_local_addr": &direct_report.local_addr,
        "direct_so_mark": direct_report.so_mark,
        "direct_so_mark_applied": direct_report.so_mark_applied,
        "direct_mptcp_requested": direct_report.requested_mptcp,
        "direct_mptcp_socket_attempted": direct_report.mptcp_socket_attempted,
        "direct_mptcp_socket_created": direct_report.mptcp_socket_created,
        "direct_mptcp_tcp_retry_used": direct_report.mptcp_tcp_retry_used,
        "bytes_client_to_direct": stats.client_to_direct,
        "bytes_direct_to_client": stats.direct_to_client,
    });
    append_tcp_execution_fields(&mut event, execution);
    append_tcp_route_log_fields(&mut event, &selection.route, "direct", "fixed", "direct");
    event
}

pub fn append_tcp_route_log_fields(
    event: &mut Value,
    route: &TcpRouteSelection,
    outbound: &str,
    policy: &str,
    dialer: &str,
) {
    let network = event["original_dst"]
        .as_str()
        .and_then(|addr| addr.parse::<SocketAddr>().ok())
        .map(resident_tcp_network_name)
        .unwrap_or("tcp");
    event["network"] = json!(network);
    event["outbound"] = json!(outbound);
    event["policy"] = json!(policy);
    event["dialer"] = json!(dialer);
    event["sniffed"] = event["sniffed_domain"].clone();
    event["ip"] = event["original_dst"]
        .as_str()
        .and_then(|addr| addr.parse::<SocketAddr>().ok())
        .map(resident_socket_addr_display)
        .map(Value::String)
        .unwrap_or_else(|| event["original_dst"].clone());
    event["pid"] = json!(route.log_metadata.pid);
    event["dscp"] = json!(route.log_metadata.dscp);
    event["pname"] = json!(&route.log_metadata.pname);
    event["mac"] = json!(&route.log_metadata.mac);
}

pub async fn sniff_initial_tcp_payload_async(
    inbound: &mut TokioTcpStream,
    timeout: Duration,
) -> Result<TcpSniffReport, String> {
    if timeout.is_zero() {
        return Ok(TcpSniffReport {
            payload: Vec::new(),
            domain: String::new(),
            error: None,
        });
    }

    let deadline = time::Instant::now() + timeout;
    let mut payload = Vec::new();
    let mut buf = [0_u8; 4096];
    let mut last_error = None;
    loop {
        let now = time::Instant::now();
        if now >= deadline {
            return Ok(TcpSniffReport {
                payload,
                domain: String::new(),
                error: last_error.or_else(|| Some("sniffing timeout".to_owned())),
            });
        }
        match time::timeout(
            deadline.saturating_duration_since(now),
            inbound.read(&mut buf),
        )
        .await
        {
            Ok(Ok(0)) => {
                return Ok(TcpSniffReport {
                    payload,
                    domain: String::new(),
                    error: last_error,
                });
            }
            Ok(Ok(read)) => {
                payload.extend_from_slice(&buf[..read]);
                if payload.len() > TCP_SNIFF_BUFFER_LIMIT {
                    return Ok(TcpSniffReport {
                        payload,
                        domain: String::new(),
                        error: Some(format!(
                            "sniffing skipped after buffered payload exceeded {TCP_SNIFF_BUFFER_LIMIT} bytes"
                        )),
                    });
                }
            }
            Ok(Err(err)) => return Err(format!("read inbound TCP for async sniffing: {err}")),
            Err(_) => {
                return Ok(TcpSniffReport {
                    payload,
                    domain: String::new(),
                    error: last_error.or_else(|| Some("sniffing timeout".to_owned())),
                });
            }
        }

        match sniff_tcp(&payload) {
            Ok(domain) => {
                return Ok(TcpSniffReport {
                    payload,
                    domain,
                    error: None,
                });
            }
            Err(err) if sniff_needs_more(&err) => {
                last_error = Some(err.to_string());
            }
            Err(err) => {
                return Ok(TcpSniffReport {
                    payload,
                    domain: String::new(),
                    error: Some(err.to_string()),
                });
            }
        }
    }
}

pub fn sniff_needs_more(err: &SniffingError) -> bool {
    matches!(err, SniffingError::NeedMore) || err.to_string().contains("need more")
}

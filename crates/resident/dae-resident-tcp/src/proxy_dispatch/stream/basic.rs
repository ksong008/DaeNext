use super::*;

pub async fn handle_basic_stream_proxy_async(
    mut inbound: TokioTcpStream,
    peer: SocketAddr,
    original_dst: SocketAddr,
    selection: TcpProxySelection,
    stop: SharedResidentStopSignal,
    mut sniff: TcpSniffReport,
    metrics: Arc<ResidentDataplaneMetrics>,
) -> Result<Value, String> {
    let execution = selection.proxy.execution_plan();
    match &selection.proxy.handler {
        ResidentProxyProtocolPlan::Socks5Tcp { username, password } => {
            let username = username.clone();
            let password = password.clone();
            handle_socks5_proxy_tcp_connection_async(
                &mut inbound,
                peer,
                original_dst,
                selection,
                stop,
                &mut sniff,
                &metrics,
                &username,
                &password,
            )
            .await
        }
        ResidentProxyProtocolPlan::MieruTcp(_) => {
            let mut tunnel = dae_resident_transport::open_mieru_session(
                &selection.proxy,
                &selection.route.dial_target,
                dae_outbound_stream::socks5::Socks5Command::Connect,
            )
            .await?;
            let initial = sniff.take_payload();
            tunnel
                .write_all(&initial)
                .await
                .map_err(|error| format!("write Mieru initial payload: {error}"))?;
            tunnel
                .flush()
                .await
                .map_err(|error| format!("flush Mieru initial payload: {error}"))?;
            metrics.add_upload(initial.len());
            let result = relay_tcp_over_resident_tls_plain_async(
                &mut inbound,
                &mut tunnel,
                stop,
                &metrics,
                Vec::new(),
            )
            .await;
            match result {
                Ok(mut stats) => {
                    stats.client_to_direct += initial.len();
                    Ok(generic_proxy_tcp_finished_event(
                        peer,
                        original_dst,
                        &selection,
                        &sniff,
                        "mieru",
                        &stats,
                        "mieru-tcp-stream",
                    ))
                }
                Err(error) => Ok(generic_proxy_tcp_failed_event(
                    peer,
                    original_dst,
                    &selection,
                    &sniff,
                    "mieru",
                    &error,
                    "mieru-tcp-stream",
                )),
            }
        }
        ResidentProxyProtocolPlan::HttpProxyTcp {
            username,
            password,
            transport,
            transport_host,
            transport_path,
        } => {
            let username = username.clone();
            let password = password.clone();
            let transport = *transport;
            let transport_host = transport_host.clone();
            let transport_path = transport_path.clone();
            if execution.security == ResidentSecurityUnderlayPlan::None {
                handle_http_proxy_tcp_connection_async(
                    &mut inbound,
                    peer,
                    original_dst,
                    selection,
                    stop,
                    &mut sniff,
                    &metrics,
                    &username,
                    &password,
                    transport,
                    &transport_host,
                    &transport_path,
                )
                .await
            } else if execution.security.is_tls_stream() {
                handle_https_proxy_tcp_connection_async(
                    &mut inbound,
                    peer,
                    original_dst,
                    selection,
                    stop,
                    &mut sniff,
                    &metrics,
                    &username,
                    &password,
                    transport,
                    &transport_host,
                    &transport_path,
                )
                .await
            } else {
                Err(format!(
                    "resident HTTP CONNECT dispatcher rejects security underlay {:?}",
                    execution.security
                ))
            }
        }
        handler => Err(format!(
            "resident basic TCP dispatcher received incompatible handler {handler:?}"
        )),
    }
}

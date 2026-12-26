use super::*;

#[allow(clippy::too_many_arguments)]
pub async fn handle_vless_websocket_tcp_connection_async(
    inbound: &mut TokioTcpStream,
    peer: SocketAddr,
    original_dst: SocketAddr,
    selection: TcpProxySelection,
    stop: SharedResidentStopSignal,
    sniff: &mut TcpSniffReport,
    metrics: &ResidentDataplaneMetrics,
) -> Result<Value, String> {
    let mut client =
        open_async_resident_tls_client_with_binding(&selection.proxy, selection.mptcp).await?;
    let tls_underlay = async_tls_underlay_name(&client);
    let key = selection.proxy.vless_key()?;
    let options =
        HttpUpgradeOptions::new(&selection.proxy.stream_host, &selection.proxy.stream_path);
    let ws_leftover = websocket_handshake_over_resident_tls_async(&mut client, &options).await?;
    let initial_payload = sniff.take_payload();
    let initial_payload_len = initial_payload.len();
    let encryption = selection.proxy.vless_encryption()?;
    let encryption_enabled = encryption.is_some();
    let request = packet::first_write_bytes(
        &key,
        &selection.proxy.flow,
        "tcp",
        &selection.route.dial_target,
        false,
        if encryption.is_some() {
            &[]
        } else {
            &initial_payload
        },
    )
    .map_err(|err| format!("build VLESS WebSocket TCP request: {err}"))?;
    if let Some(encryption) = encryption {
        let logical = spawn_websocket_payload_stream(client, ws_leftover);
        let mut encrypted = VlessEncryptedStream::handshake(logical, encryption)
            .await
            .map_err(|err| format!("VLESS Encryption websocket handshake: {err}"))?;
        encrypted
            .write_all(&request)
            .await
            .map_err(|err| format!("write VLESS encrypted websocket request: {err}"))?;
        encrypted
            .flush()
            .await
            .map_err(|err| format!("flush VLESS encrypted websocket request: {err}"))?;
        drop(request);
        relay_tcp_over_vless_plain_async(inbound, &mut encrypted, stop, initial_payload, metrics)
            .await
    } else {
        write_websocket_binary_frame_over_resident_tls_async(
            &mut client,
            &request,
            "write VLESS websocket request",
        )
        .await?;
        if initial_payload_len != 0 {
            metrics.add_upload(initial_payload_len);
        }
        drop((request, initial_payload));
        relay_tcp_over_vless_websocket_tls_async(
            inbound,
            &mut client,
            stop,
            initial_payload_len,
            ws_leftover,
            metrics,
        )
        .await
    }
    .map(|stats| {
        let mut event = proxy_tcp_finished_event(
            peer,
            original_dst,
            &selection,
            sniff,
            tls_underlay,
            &stats,
            "async-proxy-websocket-tls",
        );
        event["stream_wrapper"] = json!("websocket");
        event["vless_encryption"] = json!(encryption_enabled);
        event
    })
    .or_else(|err| {
        let mut event = proxy_tcp_failed_event(
            peer,
            original_dst,
            &selection,
            sniff,
            tls_underlay,
            &err,
            "async-proxy-websocket-tls",
        );
        event["stream_wrapper"] = json!("websocket");
        event["vless_encryption"] = json!(encryption_enabled);
        Ok::<Value, String>(event)
    })
}

#[allow(clippy::too_many_arguments)]
pub async fn handle_vless_httpupgrade_tcp_connection_async(
    inbound: &mut TokioTcpStream,
    peer: SocketAddr,
    original_dst: SocketAddr,
    selection: TcpProxySelection,
    stop: SharedResidentStopSignal,
    sniff: &mut TcpSniffReport,
    metrics: &ResidentDataplaneMetrics,
) -> Result<Value, String> {
    let mut client =
        open_async_resident_tls_client_with_binding(&selection.proxy, selection.mptcp).await?;
    let tls_underlay = async_tls_underlay_name(&client);
    let key = selection.proxy.vless_key()?;
    let options =
        HttpUpgradeOptions::new(&selection.proxy.stream_host, &selection.proxy.stream_path);
    let response_prefix =
        httpupgrade_handshake_over_resident_tls_async(&mut client, &options).await?;
    let request = packet::first_write_bytes(
        &key,
        &selection.proxy.flow,
        "tcp",
        &selection.route.dial_target,
        false,
        &[],
    )
    .map_err(|err| format!("build VLESS HTTP Upgrade TCP request: {err}"))?;
    let initial_payload = sniff.take_payload();
    let encryption = selection.proxy.vless_encryption()?;
    let encryption_enabled = encryption.is_some();
    if let Some(encryption) = encryption {
        let prefixed = AsyncPrefixedStream::new(response_prefix, client);
        let mut encrypted = VlessEncryptedStream::handshake(prefixed, encryption)
            .await
            .map_err(|err| format!("VLESS Encryption HTTP Upgrade handshake: {err}"))?;
        encrypted
            .write_all(&request)
            .await
            .map_err(|err| format!("write VLESS encrypted HTTP Upgrade request: {err}"))?;
        encrypted
            .flush()
            .await
            .map_err(|err| format!("flush VLESS encrypted HTTP Upgrade request: {err}"))?;
        drop(request);
        if is_xtls_rprx_vision_flow(&selection.proxy.flow) {
            relay_tcp_over_vless_vision_duplex(
                inbound,
                &mut encrypted,
                stop,
                key,
                initial_payload,
                Vec::new(),
                metrics,
            )
            .await
        } else {
            relay_tcp_over_vless_plain_async(
                inbound,
                &mut encrypted,
                stop,
                initial_payload,
                metrics,
            )
            .await
        }
    } else {
        client
            .write_plain_all(&request, "write VLESS HTTP Upgrade TCP request")
            .await?;
        drop(request);
        relay_tcp_over_vless_tls_async(
            inbound,
            &mut client,
            stop,
            &selection.proxy.flow,
            key,
            initial_payload,
            response_prefix,
            metrics,
        )
        .await
    }
    .map(|stats| {
        let mut event = proxy_tcp_finished_event(
            peer,
            original_dst,
            &selection,
            sniff,
            tls_underlay,
            &stats,
            "async-proxy-httpupgrade-tls",
        );
        event["stream_wrapper"] = json!("httpupgrade");
        event["vless_encryption"] = json!(encryption_enabled);
        event
    })
    .or_else(|err| {
        let mut event = proxy_tcp_failed_event(
            peer,
            original_dst,
            &selection,
            sniff,
            tls_underlay,
            &err,
            "async-proxy-httpupgrade-tls",
        );
        event["stream_wrapper"] = json!("httpupgrade");
        event["vless_encryption"] = json!(encryption_enabled);
        Ok::<Value, String>(event)
    })
}

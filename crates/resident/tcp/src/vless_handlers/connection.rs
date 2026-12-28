use super::*;
use crate::acquire_vless_mux_logical_stream;

mod upgrade;
pub use self::upgrade::{
    handle_vless_httpupgrade_tcp_connection_async, handle_vless_websocket_tcp_connection_async,
};

#[derive(Clone, Copy, Debug)]
pub struct TcpEndpoints {
    pub peer: SocketAddr,
    pub original_dst: SocketAddr,
}

pub async fn handle_proxy_tcp_connection_async(
    inbound: &mut TokioTcpStream,
    endpoints: TcpEndpoints,
    selection: TcpProxySelection,
    stop: SharedResidentStopSignal,
    mut sniff: TcpSniffReport,
    metrics: &ResidentDataplaneMetrics,
    hysteria_owner: Option<&Hysteria2OwnerRegistryHandle>,
) -> Result<Value, String> {
    let execution = selection.proxy.execution_plan();
    if (execution.protocol == ResidentProtocolShape::VlessVision
        && execution.wrapper != ResidentStreamWrapperPlan::None)
        || matches!(
            execution.wrapper,
            ResidentStreamWrapperPlan::QuicStream | ResidentStreamWrapperPlan::Mkcp
        )
    {
        return handle_vless_encrypted_carrier(
            inbound,
            endpoints,
            selection,
            stop,
            sniff,
            metrics,
            hysteria_owner,
        )
        .await;
    }
    let TcpEndpoints { peer, original_dst } = endpoints;
    if execution.wrapper == ResidentStreamWrapperPlan::Mux {
        return handle_vless_mux_tcp_connection_async(
            inbound,
            peer,
            original_dst,
            selection,
            stop,
            &mut sniff,
            metrics,
        )
        .await;
    }
    if execution.wrapper == ResidentStreamWrapperPlan::WebSocket
        && execution.security.is_tls_stream()
    {
        return handle_vless_websocket_tcp_connection_async(
            inbound,
            peer,
            original_dst,
            selection,
            stop,
            &mut sniff,
            metrics,
        )
        .await;
    }
    if execution.wrapper == ResidentStreamWrapperPlan::HttpUpgrade
        && execution.security.is_tls_stream()
    {
        return handle_vless_httpupgrade_tcp_connection_async(
            inbound,
            peer,
            original_dst,
            selection,
            stop,
            &mut sniff,
            metrics,
        )
        .await;
    }
    if execution.wrapper == ResidentStreamWrapperPlan::Grpc {
        return handle_vless_grpc_tcp_connection_async(
            inbound,
            peer,
            original_dst,
            selection,
            stop,
            &mut sniff,
            metrics,
        )
        .await;
    }
    if execution.wrapper == ResidentStreamWrapperPlan::H2 {
        return handle_vless_h2_tcp_connection_async(
            inbound,
            peer,
            original_dst,
            selection,
            stop,
            &mut sniff,
            metrics,
        )
        .await;
    }
    if execution.wrapper == ResidentStreamWrapperPlan::Meek {
        return handle_vless_meek_tcp_connection_async(
            inbound,
            peer,
            original_dst,
            selection,
            stop,
            &mut sniff,
            metrics,
        )
        .await;
    }
    if matches!(execution.wrapper, ResidentStreamWrapperPlan::Xhttp(_)) {
        return handle_vless_xhttp_h2_tcp_connection_async(
            inbound,
            peer,
            original_dst,
            selection,
            stop,
            &mut sniff,
            metrics,
        )
        .await;
    }
    if execution.security == ResidentSecurityUnderlayPlan::None {
        return handle_vless_plain_tcp_connection_async(
            inbound,
            peer,
            original_dst,
            selection,
            stop,
            &mut sniff,
            metrics,
        )
        .await;
    }
    if execution.wrapper != ResidentStreamWrapperPlan::None {
        return Err("materialized VLESS wrapper has no TCP executor".to_owned());
    }
    let mut client =
        open_async_resident_tls_client_with_binding(&selection.proxy, selection.mptcp).await?;
    let tls_underlay = async_tls_underlay_name(&client);
    let encryption = selection.proxy.vless_encryption()?;
    let encryption_enabled = encryption.is_some();
    let key = selection.proxy.vless_key()?;
    let request = packet::first_write_bytes(
        &key,
        &selection.proxy.flow,
        "tcp",
        &selection.route.dial_target,
        false,
        &[],
    )
    .map_err(|err| format!("build VLESS TCP request: {err}"))?;
    if let Some(encryption) = encryption {
        let mut client = VlessEncryptedStream::handshake(client, encryption)
            .await
            .map_err(|err| format!("VLESS Encryption handshake over TLS: {err}"))?;
        client
            .write_all(&request)
            .await
            .map_err(|err| format!("write VLESS encrypted TCP request over TLS: {err}"))?;
        client
            .flush()
            .await
            .map_err(|err| format!("flush VLESS encrypted TCP request over TLS: {err}"))?;
        drop(request);
        let initial_payload = sniff.take_payload();
        if is_xtls_rprx_vision_flow(&selection.proxy.flow) {
            relay_tcp_over_vless_vision_duplex(
                inbound,
                &mut client,
                stop,
                key,
                initial_payload,
                Vec::new(),
                metrics,
            )
            .await
        } else {
            let gather_ready = matches!(
                execution.security,
                ResidentSecurityUnderlayPlan::RealityFingerprint
                    | ResidentSecurityUnderlayPlan::RealityBoring
            );
            relay_vless_stream(
                inbound,
                &mut client,
                stop,
                initial_payload,
                metrics,
                gather_ready,
            )
            .await
        }
    } else {
        client
            .write_plain_all(&request, "write VLESS TCP request")
            .await?;
        drop(request);
        let initial_payload = sniff.take_payload();
        relay_tcp_over_vless_tls_async(
            inbound,
            &mut client,
            stop,
            &selection.proxy.flow,
            key,
            initial_payload,
            Vec::new(),
            metrics,
        )
        .await
    }
    .map(|stats| {
        let mut event = proxy_tcp_finished_event(
            peer,
            original_dst,
            &selection,
            &sniff,
            tls_underlay,
            &stats,
            "async-proxy-tls",
        );
        event["vless_encryption"] = json!(encryption_enabled);
        event
    })
    .or_else(|err| {
        let mut event = proxy_tcp_failed_event(
            peer,
            original_dst,
            &selection,
            &sniff,
            tls_underlay,
            &err,
            "async-proxy-tls",
        );
        event["vless_encryption"] = json!(encryption_enabled);
        Ok::<Value, String>(event)
    })
}

async fn handle_vless_encrypted_carrier(
    inbound: &mut TokioTcpStream,
    TcpEndpoints { peer, original_dst }: TcpEndpoints,
    selection: TcpProxySelection,
    stop: SharedResidentStopSignal,
    mut sniff: TcpSniffReport,
    metrics: &ResidentDataplaneMetrics,
    hysteria_owner: Option<&Hysteria2OwnerRegistryHandle>,
) -> Result<Value, String> {
    let key = selection.proxy.vless_key()?;
    let encryption = selection
        .proxy
        .vless_encryption()?
        .ok_or_else(|| "VLESS carrier requires Encryption".to_owned())?;
    let request = packet::first_write_bytes(
        &key,
        &selection.proxy.flow,
        "tcp",
        &selection.route.dial_target,
        false,
        &[],
    )
    .map_err(|err| format!("build VLESS carrier request: {err}"))?;
    let (stream, underlay) = open_vless_carrier(
        &selection.proxy,
        selection.mptcp,
        hysteria_owner.map(|owner| (owner, QuicEndpointCallerClass::TcpData)),
    )
    .await?;
    let mut stream = VlessEncryptedStream::handshake(stream, encryption)
        .await
        .map_err(|err| format!("VLESS Encryption carrier handshake: {err}"))?;
    stream
        .write_all(&request)
        .await
        .map_err(|err| format!("write VLESS carrier request: {err}"))?;
    stream
        .flush()
        .await
        .map_err(|err| format!("flush VLESS carrier request: {err}"))?;
    let initial_payload = sniff.take_payload();
    let (result, executor) = if is_xtls_rprx_vision_flow(&selection.proxy.flow) {
        let result = relay_tcp_over_vless_vision_duplex(
            inbound,
            &mut stream,
            stop,
            key,
            initial_payload,
            Vec::new(),
            metrics,
        )
        .await;
        (result, "async-proxy-wrapped-vision")
    } else {
        let result =
            relay_tcp_over_vless_plain_async(inbound, &mut stream, stop, initial_payload, metrics)
                .await;
        (result, "async-proxy-vless-carrier")
    };
    let mut event = match result {
        Ok(stats) => proxy_tcp_finished_event(
            peer,
            original_dst,
            &selection,
            &sniff,
            underlay,
            &stats,
            executor,
        ),
        Err(error) => proxy_tcp_failed_event(
            peer,
            original_dst,
            &selection,
            &sniff,
            underlay,
            &error,
            executor,
        ),
    };
    event["stream_wrapper"] = json!(selection.proxy.execution_plan().wrapper.graph_label());
    event["vless_encryption"] = json!(true);
    Ok(event)
}

#[allow(clippy::too_many_arguments)]
pub async fn handle_vless_plain_tcp_connection_async(
    inbound: &mut TokioTcpStream,
    peer: SocketAddr,
    original_dst: SocketAddr,
    selection: TcpProxySelection,
    stop: SharedResidentStopSignal,
    sniff: &mut TcpSniffReport,
    metrics: &ResidentDataplaneMetrics,
) -> Result<Value, String> {
    let wrapper = selection.proxy.execution_plan().wrapper;
    let mut client =
        open_plain_vless_tcp_stream(&selection.proxy, selection.mptcp, wrapper).await?;
    let encryption = selection.proxy.vless_encryption()?;
    let encryption_enabled = encryption.is_some();
    let key = selection.proxy.vless_key()?;
    let request = packet::first_write_bytes(
        &key,
        &selection.proxy.flow,
        "tcp",
        &selection.route.dial_target,
        false,
        &[],
    )
    .map_err(|err| format!("build VLESS plain TCP request: {err}"))?;
    if let Some(encryption) = encryption {
        let mut client = VlessEncryptedStream::handshake(client, encryption)
            .await
            .map_err(|err| format!("VLESS Encryption handshake: {err}"))?;
        client
            .write_all(&request)
            .await
            .map_err(|err| format!("write VLESS encrypted TCP request: {err}"))?;
        client
            .flush()
            .await
            .map_err(|err| format!("flush VLESS encrypted TCP request: {err}"))?;
        drop(request);
        let initial_payload = sniff.take_payload();
        if is_xtls_rprx_vision_flow(&selection.proxy.flow) {
            relay_tcp_over_vless_vision_duplex(
                inbound,
                &mut client,
                stop,
                key,
                initial_payload,
                Vec::new(),
                metrics,
            )
            .await
        } else {
            relay_tcp_over_vless_plain_async(inbound, &mut client, stop, initial_payload, metrics)
                .await
        }
    } else {
        client
            .write_all(&request)
            .await
            .map_err(|err| format!("write VLESS plain TCP request: {err}"))?;
        drop(request);
        let initial_payload = sniff.take_payload();
        relay_tcp_over_vless_plain_async(inbound, &mut client, stop, initial_payload, metrics).await
    }
    .map(|stats| {
        let mut event = proxy_tcp_finished_event(
            peer,
            original_dst,
            &selection,
            sniff,
            "none",
            &stats,
            "async-proxy-plain",
        );
        if wrapper != ResidentStreamWrapperPlan::None {
            event["stream_wrapper"] = json!(wrapper.graph_label());
        }
        event["vless_encryption"] = json!(encryption_enabled);
        event
    })
    .or_else(|err| {
        let mut event = proxy_tcp_failed_event(
            peer,
            original_dst,
            &selection,
            sniff,
            "none",
            &err,
            "async-proxy-plain",
        );
        if wrapper != ResidentStreamWrapperPlan::None {
            event["stream_wrapper"] = json!(wrapper.graph_label());
        }
        event["vless_encryption"] = json!(encryption_enabled);
        Ok::<Value, String>(event)
    })
}

#[allow(clippy::too_many_arguments)]
pub async fn handle_vless_mux_tcp_connection_async(
    inbound: &mut TokioTcpStream,
    peer: SocketAddr,
    original_dst: SocketAddr,
    selection: TcpProxySelection,
    stop: SharedResidentStopSignal,
    sniff: &mut TcpSniffReport,
    metrics: &ResidentDataplaneMetrics,
) -> Result<Value, String> {
    let deadline =
        runtime_control::AbsoluteDeadline::from_now(Instant::now(), RESIDENT_CONNECT_TIMEOUT);
    let mut logical = acquire_vless_mux_logical_stream(
        selection.proxy.clone(),
        selection.route.dial_target.clone(),
        deadline,
    )
    .await?;
    let encryption_enabled = selection.proxy.vless_encryption()?.is_some();
    let tls_underlay = logical.tls_underlay();
    let mux_sid = logical.sid();
    let physical_instance_id = logical.physical_instance_id();
    let initial_payload = sniff.take_payload();
    relay_tcp_over_vless_mux_stream_async(inbound, &mut logical, stop, initial_payload, metrics)
        .await
        .map(|stats| {
            let mut event = proxy_tcp_finished_event(
                peer,
                original_dst,
                &selection,
                sniff,
                tls_underlay,
                &stats,
                "async-mux-tls",
            );
            event["stream_wrapper"] = json!("mux");
            event["packet_semantics"] = json!("multiplexed-stream");
            event["mux_sid"] = json!(mux_sid);
            event["mux_physical_instance_id"] = json!(physical_instance_id);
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
                "async-mux-tls",
            );
            event["stream_wrapper"] = json!("mux");
            event["packet_semantics"] = json!("multiplexed-stream");
            event["mux_sid"] = json!(mux_sid);
            event["mux_physical_instance_id"] = json!(physical_instance_id);
            event["vless_encryption"] = json!(encryption_enabled);
            Ok::<Value, String>(event)
        })
}

#[allow(clippy::too_many_arguments)]
pub async fn handle_vless_meek_tcp_connection_async(
    inbound: &mut TokioTcpStream,
    peer: SocketAddr,
    original_dst: SocketAddr,
    selection: TcpProxySelection,
    stop: SharedResidentStopSignal,
    sniff: &mut TcpSniffReport,
    metrics: &ResidentDataplaneMetrics,
) -> Result<Value, String> {
    let tls_underlay = "boringssl";
    let key = selection.proxy.vless_key()?;
    let options = MeekRoundTripOptions::new_session(
        &selection.proxy.stream_host,
        &selection.proxy.stream_path,
    )
    .map_err(|err| err.to_string())?;
    let initial_payload = sniff.take_payload();
    let initial_payload_len = initial_payload.len();
    let first_payload = packet::first_write_bytes(
        &key,
        "",
        "tcp",
        &selection.route.dial_target,
        false,
        &initial_payload,
    )
    .map_err(|err| format!("build VLESS Meek TCP request: {err}"))?;
    metrics.add_upload(initial_payload_len);
    drop(initial_payload);
    let mut stats = relay_tcp_over_vless_meek(
        inbound,
        &selection.proxy,
        &options,
        first_payload,
        stop,
        metrics,
    )
    .await?;
    stats.client_to_direct += initial_payload_len;

    let mut event = generic_proxy_tcp_finished_event(
        peer,
        original_dst,
        &selection,
        sniff,
        "vless",
        &stats,
        "async-proxy-meek-tls",
    );
    event["tls_underlay"] = json!(tls_underlay);
    event["stream_wrapper"] = json!("meek");
    event["meek_polling"] = json!(true);
    append_proxy_tcp_execution_fields(
        &mut event,
        "async-proxy-meek-tls",
        "vless",
        Some(tls_underlay),
        None,
    );
    Ok(event)
}

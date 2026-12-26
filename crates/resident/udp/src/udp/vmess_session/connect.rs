use super::*;

pub(super) async fn open_vmess_underlay(
    wrapper: VmessAeadUdpWrapperKind,
    binding: &ResidentProxyBinding,
    first_write: &[u8],
) -> Result<VmessAeadUdpUnderlay, String> {
    let proxy = binding.plan();
    match wrapper {
        VmessAeadUdpWrapperKind::PlainTcp => {
            let mut stream = open_proxy_tcp_stream_with_binding(binding, proxy.mptcp).await?;
            write_vmess_stream_bytes(
                &mut stream,
                first_write,
                "write VMess AEAD UDP-over-TCP session first packet",
            )
            .await?;
            Ok(VmessAeadUdpUnderlay::PlainTcp {
                stream: stream.into(),
            })
        }
        VmessAeadUdpWrapperKind::TlsTcp => {
            let mut client =
                open_async_resident_tls_client_with_binding(binding, proxy.mptcp).await?;
            let tls_underlay = async_resident_tls_underlay_name(&client);
            write_vmess_stream_bytes(
                &mut client,
                first_write,
                "write VMess TLS AEAD UDP-over-TCP session first packet",
            )
            .await?;
            Ok(VmessAeadUdpUnderlay::TlsTcp {
                client: client.into(),
                tls_underlay,
            })
        }
        VmessAeadUdpWrapperKind::TcpHttpHeaderPlain => {
            let stream = open_proxy_tcp_stream_with_binding(binding, proxy.mptcp).await?;
            let mut stream =
                open_vmess_http_header_stream(stream, &proxy.stream_host, &proxy.stream_path)
                    .await?;
            write_vmess_stream_bytes(
                &mut stream,
                first_write,
                "write VMess TCP HTTP header UDP first packet",
            )
            .await?;
            Ok(VmessAeadUdpUnderlay::TcpHttpHeaderPlain {
                stream: stream.into(),
            })
        }
        VmessAeadUdpWrapperKind::TcpHttpHeaderTls => {
            let client = open_async_resident_tls_client_with_binding(binding, proxy.mptcp).await?;
            let tls_underlay = async_resident_tls_underlay_name(&client);
            let mut client =
                open_vmess_http_header_stream(client, &proxy.stream_host, &proxy.stream_path)
                    .await?;
            write_vmess_stream_bytes(
                &mut client,
                first_write,
                "write VMess TLS TCP HTTP header UDP first packet",
            )
            .await?;
            Ok(VmessAeadUdpUnderlay::TcpHttpHeaderTls {
                client: client.into(),
                tls_underlay,
            })
        }
        VmessAeadUdpWrapperKind::WebSocketPlain => {
            let mut stream = open_proxy_tcp_stream_with_binding(binding, proxy.mptcp).await?;
            let leftover = websocket_handshake_async(
                &mut stream,
                &proxy.stream_host,
                &proxy.stream_path,
                "VMess WebSocket UDP",
            )
            .await?;
            let mut state = AsyncWebSocketPayloadState::default();
            state.inject_leftover(leftover)?;
            write_vmess_websocket_frame(
                &mut stream,
                first_write,
                "write VMess WebSocket UDP first packet",
            )
            .await?;
            Ok(VmessAeadUdpUnderlay::WebSocketPlain {
                stream: stream.into(),
                state,
            })
        }
        VmessAeadUdpWrapperKind::WebSocketTls => {
            let mut client =
                open_async_resident_tls_client_with_binding(binding, proxy.mptcp).await?;
            let tls_underlay = async_resident_tls_underlay_name(&client);
            let leftover = websocket_handshake_async(
                &mut client,
                &proxy.stream_host,
                &proxy.stream_path,
                "VMess TLS WebSocket UDP",
            )
            .await?;
            let mut state = AsyncWebSocketPayloadState::default();
            state.inject_leftover(leftover)?;
            write_vmess_websocket_frame(
                &mut client,
                first_write,
                "write VMess TLS WebSocket UDP first packet",
            )
            .await?;
            Ok(VmessAeadUdpUnderlay::WebSocketTls {
                client: client.into(),
                state,
                tls_underlay,
            })
        }
        VmessAeadUdpWrapperKind::HttpUpgradePlain => {
            let mut stream = open_proxy_tcp_stream_with_binding(binding, proxy.mptcp).await?;
            let leftover = httpupgrade_handshake_async(
                &mut stream,
                &proxy.stream_host,
                &proxy.stream_path,
                "VMess HTTPUpgrade UDP",
            )
            .await?;
            let mut stream = AsyncPrefixedStream::new(leftover, stream);
            write_vmess_stream_bytes(
                &mut stream,
                first_write,
                "write VMess HTTPUpgrade UDP first packet",
            )
            .await?;
            Ok(VmessAeadUdpUnderlay::HttpUpgradePlain {
                stream: stream.into(),
            })
        }
        VmessAeadUdpWrapperKind::HttpUpgradeTls => {
            let mut client =
                open_async_resident_tls_client_with_binding(binding, proxy.mptcp).await?;
            let tls_underlay = async_resident_tls_underlay_name(&client);
            let leftover = httpupgrade_handshake_async(
                &mut client,
                &proxy.stream_host,
                &proxy.stream_path,
                "VMess TLS HTTPUpgrade UDP",
            )
            .await?;
            let mut client = AsyncPrefixedStream::new(leftover, client);
            write_vmess_stream_bytes(
                &mut client,
                first_write,
                "write VMess TLS HTTPUpgrade UDP first packet",
            )
            .await?;
            Ok(VmessAeadUdpUnderlay::HttpUpgradeTls {
                client: client.into(),
                tls_underlay,
            })
        }
        VmessAeadUdpWrapperKind::GrpcTls => {
            let (send_stream, response, carrier_lease) =
                open_grpc_h2_stream(binding, first_write).await?;
            let tls_underlay = carrier_lease.tls_underlay();
            let grpc_mode = response.grpc_mode();
            Ok(VmessAeadUdpUnderlay::GrpcTls {
                send_stream: Arc::new(tokio::sync::Mutex::new(send_stream)),
                grpc_mode,
                response: Some(response),
                _carrier_lease: carrier_lease,
                response_rx: None,
                response_reader: None,
                tls_underlay,
            })
        }
    }
}

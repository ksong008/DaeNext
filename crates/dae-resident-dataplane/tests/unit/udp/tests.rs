use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4};
use std::sync::Arc;
use std::time::{Duration, Instant};

use super::*;
use crate::plan::{
    ResidentProxyBinding, ResidentProxyPlan, ResidentProxyProtocolPlan, ResidentXhttpSettingsPlan,
};

const XTLS_RPRX_VISION: &str = "xtls-rprx-vision";

#[test]
fn udp_payload_admission_charges_capacity_including_empty_packets() {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
    let pool = UdpPayloadPool::new(8, 1);
    let admission = ResidentUdpPayloadAdmission::new(1, 4096);
    let mut retained = Vec::new();
    for size in [0, 192, 1400] {
        sender
            .send_to(&vec![7; size], socket.local_addr().unwrap())
            .unwrap();
        let mut packet =
            dae_datapath::udp_io::try_recv_udp_with_original_dst_from_pool(&socket, 2048, &pool)
                .unwrap();
        let result = admit_udp_payload(&mut packet.payload, &admission);
        if size == 1400 {
            assert_eq!(
                result.unwrap_err().requested,
                packet.payload.retained_capacity()
            );
        } else {
            result.unwrap();
            retained.push(packet);
        }
    }
    assert_eq!(admission.current(), 4096);
    drop(retained);
    assert_eq!(admission.current(), 0);
}

fn udp_test_binding(proxy: &ResidentProxyPlan) -> ResidentProxyBinding {
    let mut proxy = proxy.clone();
    proxy.materialize_execution();
    ResidentProxyBinding::configuration(Arc::new(proxy)).expect("materialized UDP test proxy")
}

#[test]
fn resident_vless_udp_response_parser_handles_vision_payload() {
    let key = [1_u8; 16];
    let frame = xudp_new_frame(
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(8, 8, 8, 8), 53)),
        &[0x12, 0x34],
    )
    .unwrap();
    let mut response = vec![0, 0];
    response.extend_from_slice(&key);
    response.push(VISION_COMMAND_CONTINUE);
    response.extend_from_slice(&(frame.len() as u16).to_be_bytes());
    response.extend_from_slice(&3_u16.to_be_bytes());
    response.extend_from_slice(&frame);
    response.extend_from_slice(&[0xaa, 0xbb, 0xcc]);
    let payload = parse_vless_udp_response(&response, XTLS_RPRX_VISION, key)
        .unwrap()
        .unwrap();
    assert_eq!(payload, [0x12, 0x34]);
}

#[test]
fn resident_vless_xudp_frame_encodes_ipv6_destination() {
    let target = SocketAddr::new(Ipv6Addr::LOCALHOST.into(), 853);
    let frame = xudp_new_frame(target, &[0xaa]).unwrap();
    let metadata_len = u16::from_be_bytes([frame[0], frame[1]]) as usize;
    let metadata = &frame[2..2 + metadata_len];
    assert_eq!(metadata[0..2], [0, 0]);
    assert_eq!(metadata[2], XUDP_COMMAND_NEW);
    assert_eq!(metadata[3], XUDP_OPTION_DATA);
    assert_eq!(metadata[4], XUDP_NETWORK_UDP);
    assert_eq!(u16::from_be_bytes([metadata[5], metadata[6]]), 853);
    assert_eq!(metadata[7], 3);
    assert_eq!(&metadata[8..24], &Ipv6Addr::LOCALHOST.octets());
}

#[test]
fn resident_vless_xudp_keep_frame_omits_destination() {
    let frame = xudp_keep_frame(&[0xde, 0xad]).unwrap();
    let metadata_len = u16::from_be_bytes([frame[0], frame[1]]) as usize;
    let metadata = &frame[2..2 + metadata_len];
    assert_eq!(metadata, [0, 0, XUDP_COMMAND_KEEP, XUDP_OPTION_DATA]);
    let payload_len_offset = 2 + metadata_len;
    assert_eq!(
        u16::from_be_bytes([frame[payload_len_offset], frame[payload_len_offset + 1]]),
        2
    );
    assert_eq!(&frame[payload_len_offset + 2..], &[0xde, 0xad]);
}

#[test]
fn resident_vless_xudp_response_frame_reports_consumed_len() {
    let first = xudp_keep_frame(&[0x01, 0x02]).unwrap();
    let second = xudp_keep_frame(&[0x03]).unwrap();
    let mut stream = first.clone();
    stream.extend_from_slice(&second);

    let (payload, consumed) = parse_xudp_response_frame(&stream).unwrap().unwrap();
    assert_eq!(payload, [0x01, 0x02]);
    assert_eq!(consumed, first.len());

    let (payload, consumed) = parse_xudp_response_frame(&stream[consumed..])
        .unwrap()
        .unwrap();
    assert_eq!(payload, [0x03]);
    assert_eq!(consumed, second.len());
}

#[test]
fn resident_vless_vision_udp_request_uses_xudp_mux_target() {
    let mut proxy = test_udp_proxy(ResidentProxyProtocolPlan::VlessVisionTcpTls {
        key: [9_u8; 16],
        encryption: None,
    });
    proxy.protocol = "vless";
    proxy.flow = XTLS_RPRX_VISION.to_owned();
    proxy.tls = "tls".to_owned();
    proxy.materialize_execution();
    let request = build_vless_udp_request(
        &proxy,
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 53)),
        &[0xde, 0xad],
    )
    .unwrap();
    assert_eq!(request[0], VLESS_RESPONSE_VERSION);
    assert_eq!(&request[1..17], &[9_u8; 16]);
    assert!(request.windows(16).any(|window| window == [9_u8; 16]));
    assert!(request.windows(2).any(|window| window == [0xde, 0xad]));
}

#[test]
fn resident_dns_udp_check_accepts_a_answer() {
    let id = 0x1234;
    let query = build_dns_a_query(id, "connectivitycheck.gstatic.com.").unwrap();
    let mut response = Vec::new();
    response.extend_from_slice(&id.to_be_bytes());
    response.extend_from_slice(&0x8180_u16.to_be_bytes());
    response.extend_from_slice(&1_u16.to_be_bytes());
    response.extend_from_slice(&1_u16.to_be_bytes());
    response.extend_from_slice(&0_u16.to_be_bytes());
    response.extend_from_slice(&0_u16.to_be_bytes());
    response.extend_from_slice(&query[12..]);
    response.extend_from_slice(&[0xc0, 0x0c]);
    response.extend_from_slice(&1_u16.to_be_bytes());
    response.extend_from_slice(&1_u16.to_be_bytes());
    response.extend_from_slice(&0_u32.to_be_bytes());
    response.extend_from_slice(&4_u16.to_be_bytes());
    response.extend_from_slice(&[142, 250, 72, 238]);
    dns_a_response_has_answer(id, &response).unwrap();
}

#[test]
fn resident_dns_udp_check_rejects_response_without_a_answer() {
    let id = 0x3456;
    let query = build_dns_a_query(id, "connectivitycheck.gstatic.com.").unwrap();
    let mut response = Vec::new();
    response.extend_from_slice(&id.to_be_bytes());
    response.extend_from_slice(&0x8180_u16.to_be_bytes());
    response.extend_from_slice(&1_u16.to_be_bytes());
    response.extend_from_slice(&1_u16.to_be_bytes());
    response.extend_from_slice(&0_u16.to_be_bytes());
    response.extend_from_slice(&0_u16.to_be_bytes());
    response.extend_from_slice(&query[12..]);
    response.extend_from_slice(&[0xc0, 0x0c]);
    response.extend_from_slice(&28_u16.to_be_bytes());
    response.extend_from_slice(&1_u16.to_be_bytes());
    response.extend_from_slice(&0_u32.to_be_bytes());
    response.extend_from_slice(&16_u16.to_be_bytes());
    response.extend_from_slice(&[0; 16]);
    let err = dns_a_response_has_answer(id, &response).unwrap_err();
    assert!(err.contains("no A answer"));
}

#[test]
fn resident_dns_udp_response_is_bound_to_the_original_destination() {
    let original_dst: SocketAddr = "192.0.2.53:53".parse().unwrap();
    let (_, mut response) =
        resident_dns_udp_exchange_result(original_dst, b"dns-response".to_vec());
    let expectation = response.fixed_target_expectation(original_dst);
    let payload = response.take_fixed_target_payload(expectation);
    assert_eq!(payload.validation(), UdpFixedTargetValidation::Validated);
    assert_eq!(payload.into_payload().unwrap(), b"dns-response");
}

#[test]
fn resident_udp_quic_wire_helpers_roundtrip() {
    const CONFIGURED_UDP_TARGET_PORT: u16 = 8053;
    let target = format!("udp-target:{CONFIGURED_UDP_TARGET_PORT}");
    let payload = b"resident-udp-live-matrix";

    let hy2 = Hysteria2UdpMessage::new(0x1122_3344, &target, payload).unwrap();
    let encoded_hy2 = encode_hysteria2_udp_message(&hy2).unwrap();
    let parsed_hy2 = decode_hysteria2_udp_message(&encoded_hy2).unwrap();
    assert_eq!(parsed_hy2.session_id(), 0x1122_3344);
    assert_eq!(parsed_hy2.packet_id(), 0);
    assert_eq!(parsed_hy2.fragment_id(), 0);
    assert_eq!(parsed_hy2.fragment_count(), 1);
    assert_eq!(parsed_hy2.target(), target);
    assert_eq!(parsed_hy2.payload(), payload);

    let tuic =
        encode_tuic_udp_packet(&TuicUdpPacket::new(7, 9, &target, payload).unwrap()).unwrap();
    let parsed_tuic = decode_tuic_udp_packet(&tuic).unwrap();
    assert_eq!(parsed_tuic.association_id(), 7);
    assert_eq!(parsed_tuic.packet_id(), 9);
    assert_eq!(parsed_tuic.fragment_count(), 1);
    assert_eq!(parsed_tuic.fragment_id(), 0);
    assert_eq!(parsed_tuic.target(), Some(target.as_str()));
    assert_eq!(parsed_tuic.payload(), payload);

    let juicity_frame = seal_stream_packet_frame(&target, payload).unwrap();
    let juicity_request =
        build_juicity_stream_packet_request(&target, &juicity_frame.encoded).unwrap();
    assert_eq!(juicity_request[0], 3);
    let (initial_address, initial_metadata_len) =
        Socks5Address::decode(&juicity_request[1..]).unwrap();
    assert_eq!(initial_address.authority(), target);
    let decoded = decode_stream_packet_frame(&juicity_request[1 + initial_metadata_len..]).unwrap();
    assert_eq!(decoded.target, target);
    assert_eq!(decoded.payload(), payload);
}

#[test]
fn resident_udp_production_sources_do_not_reintroduce_per_packet_fallback_labels() {
    let sources = [
        include_str!("../../../../dae-resident-udp/src/udp/descriptors.rs"),
        include_str!("../../../src/udp/manager.rs"),
        include_str!("../../../src/udp/manager/binding.rs"),
        include_str!("../../../src/udp/manager/route_events.rs"),
        include_str!("../../../../dae-resident-udp/src/udp/packet_handler.rs"),
        include_str!("../../../src/udp/probe_dns.rs"),
        include_str!("../../../../dae-resident-udp/src/udp/session_actor.rs"),
        include_str!("../../../../dae-resident-udp/src/udp/session_executor.rs"),
        include_str!("../../../src/udp/worker.rs"),
    ];
    let forbidden = [
        concat!("manager-owned", "-compatibility"),
        concat!("per-packet", "-underlay"),
        concat!("dae-resident", "-udp-packet"),
        concat!("udp", "_packet_stack"),
        concat!("RESIDENT_UDP", "_PACKET_STACK"),
    ];
    for source in sources {
        for marker in forbidden {
            assert!(!source.contains(marker), "{marker}");
        }
    }
}

#[test]
fn resident_dns_fast_path_uses_one_bounded_dispatcher_task() {
    let manager = concat!(
        include_str!("../../../src/udp/manager.rs"),
        "\n",
        include_str!("../../../src/udp/manager/binding.rs"),
        "\n",
        include_str!("../../../src/udp/manager/route_events.rs"),
    );
    let dispatcher = include_str!("../../../src/udp/manager/dns_dispatcher.rs");
    let production_dispatcher = dispatcher.split("#[cfg(test)]").next().unwrap();

    assert!(!manager.contains("spawn_resident_dns_datagram_handler"));
    assert!(!manager.contains("spawn_forced_resident_dns_proxy_datagram_handler"));
    assert_eq!(production_dispatcher.matches("tokio::spawn").count(), 1);
    assert!(production_dispatcher.contains("FuturesUnordered"));
    assert!(production_dispatcher.contains("mpsc::channel(queue_depth.max(1))"));
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum UdpExecutorShape {
    Dns,
    ShadowsocksAead,
    Shadowsocks2022,
    Socks5,
    VlessVision,
    VlessStandard,
    VlessXhttpH2,
    VlessXhttpH3,
    Trojan,
    VmessAead,
    AnyTls,
    Hysteria2,
    Tuic,
    Juicity,
    FailClosed,
}

fn udp_executor_shape(executor: &UdpSessionExecutor) -> UdpExecutorShape {
    match executor.test_shape() {
        "dns" => UdpExecutorShape::Dns,
        "shadowsocks-aead" => UdpExecutorShape::ShadowsocksAead,
        "shadowsocks-2022" => UdpExecutorShape::Shadowsocks2022,
        "socks5" => UdpExecutorShape::Socks5,
        "vless-vision" => UdpExecutorShape::VlessVision,
        "vless-standard" => UdpExecutorShape::VlessStandard,
        "vless-xhttp-h2" => UdpExecutorShape::VlessXhttpH2,
        "vless-xhttp-h3" => UdpExecutorShape::VlessXhttpH3,
        "trojan" => UdpExecutorShape::Trojan,
        "vmess-aead" => UdpExecutorShape::VmessAead,
        "anytls" => UdpExecutorShape::AnyTls,
        "hysteria2" => UdpExecutorShape::Hysteria2,
        "tuic" => UdpExecutorShape::Tuic,
        "juicity" => UdpExecutorShape::Juicity,
        "fail-closed" => UdpExecutorShape::FailClosed,
        shape => panic!("unexpected UDP executor test shape {shape}"),
    }
}

pub(in crate::udp) fn test_udp_proxy(handler: ResidentProxyProtocolPlan) -> ResidentProxyPlan {
    let mut proxy = ResidentProxyPlan {
        graph_id: "resident-graph:redacted".to_owned(),
        graph_link_hash: "sha256:redacted".to_owned(),
        redacted_link_source: "source:<redacted>".to_owned(),
        protocol: "redacted",
        group_name: "proxy".to_owned(),
        group_policy: "fixed".to_owned(),
        node_tag: "redacted".to_owned(),
        server_host: String::new(),
        server_port: 0,
        server_name: String::new(),
        alpn: Vec::new(),
        flow: String::new(),
        net: "tcp".to_owned(),
        stream_host: String::new(),
        stream_path: String::new(),
        grpc_mode: GrpcMode::Gun,
        xhttp_download: None,
        xhttp_mode: ResidentXhttpMode::PacketUp,
        xhttp_settings: ResidentXhttpSettingsPlan::official_default(),
        xhttp_xmux: None,
        vless_mux: None,
        vless_hysteria: None,
        tls: String::new(),
        allow_insecure: false,
        tcp_tls_trust: None,
        tls_fragment: None,
        utls_fingerprint: None,
        ech: None,
        reality: None,
        handler,
        execution: None,
        chain_parent: None,
        mark: 0,
        mptcp: false,
    };
    proxy.materialize_execution();
    proxy
}

fn with_plain_socks5_parent(mut child: ResidentProxyPlan) -> ResidentProxyPlan {
    let parent = test_udp_proxy(ResidentProxyProtocolPlan::Socks5Tcp {
        username: String::new(),
        password: String::new(),
    });
    child.chain_parent = Some(Arc::new(parent));
    child
}

#[test]
fn chained_udp_rejects_datagram_child_without_parent_packet_carrier() {
    let proxy = with_plain_socks5_parent(test_udp_proxy(ResidentProxyProtocolPlan::Socks5Tcp {
        username: String::new(),
        password: String::new(),
    }));

    assert_eq!(
        udp_executor_shape(&UdpSessionExecutor::new_proxy_packet(&proxy)),
        UdpExecutorShape::FailClosed
    );
    let graph = proxy.executable_graph_value();
    assert_eq!(
        graph["runtimeComponents"]["packetSessionManager"]["status"],
        "fail-closed"
    );
    assert_eq!(
        graph["runtimeComponents"]["packetSessionManager"]["chainCarrier"],
        "unsupported"
    );
    assert_eq!(
        graph["runtimeComponents"]["udpExecutionAgreement"]["policyClosed"],
        true
    );
    assert_eq!(
        graph["runtimeComponents"]["packetSessionManager"]["negativePathReady"],
        true
    );
    assert_eq!(
        graph["runtimeComponents"]["packetSessionManager"]["transientExchangeCompatible"],
        false
    );
    assert_eq!(
        graph["runtimeComponents"]["probeExecutor"]["udp"]["status"],
        "fail-closed"
    );
    assert!(
        graph["runtimeComponents"]["packetSessionManager"]["unsupportedReason"]
            .as_str()
            .is_some_and(|reason| reason.contains("independent packet path"))
    );
}

#[test]
fn chained_udp_admits_vmess_packet_over_parent_stream() {
    let proxy = with_plain_socks5_parent(test_udp_proxy(ResidentProxyProtocolPlan::VmessAeadTcp {
        id: "00000000-0000-0000-0000-000000000001".to_owned(),
        body_security: dae_outbound::vmess::VMessBodySecurity::Aes128Gcm,
    }));

    assert_eq!(
        udp_executor_shape(&UdpSessionExecutor::new_proxy_packet(&proxy)),
        UdpExecutorShape::VmessAead
    );
    let graph = proxy.executable_graph_value();
    assert_eq!(
        graph["runtimeComponents"]["packetSessionManager"]["status"],
        "admitted"
    );
    assert_eq!(
        graph["runtimeComponents"]["packetSessionManager"]["chainCarrier"],
        "parent-connect-stream"
    );
    assert_eq!(
        graph["runtimeComponents"]["udpExecutionAgreement"]["policyClosed"],
        false
    );
    assert_eq!(
        graph["runtimeComponents"]["packetSessionManager"]["transientExchangeCompatible"],
        true
    );
}

#[path = "tests/execution.rs"]
mod execution;
#[path = "tests/handlers.rs"]
mod handlers;
#[path = "tests/vless.rs"]
mod vless;

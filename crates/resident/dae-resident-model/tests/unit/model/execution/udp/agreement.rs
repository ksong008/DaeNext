use super::super::ResidentUdpPolicyClosedReason;
use super::*;

#[test]
fn executable_and_policy_closed_agreements_have_distinct_contracts() {
    let executable = ResidentUdpExecutorFactory::ShadowsocksAead.agreement();
    assert_eq!(
        executable.disposition(),
        ResidentUdpExecutionDisposition::PacketRelay
    );
    assert_eq!(executable.component_status(), "admitted");
    assert!(!executable.negative_path_ready());
    assert!(executable.unsupported_reason().is_none());

    let closed =
        ResidentUdpExecutorFactory::PolicyClosed(ResidentUdpPolicyClosedReason::HttpConnect)
            .agreement();
    assert_eq!(
        closed.disposition(),
        ResidentUdpExecutionDisposition::PolicyClosed
    );
    assert_eq!(closed.component_status(), "fail-closed");
    assert!(closed.negative_path_ready());
    assert_eq!(closed.executor_label(), "http-connect-udp-protocol-closed");
    assert!(
        closed
            .admit_packet_relay("proxy-routed DNS UDP")
            .unwrap_err()
            .contains("HTTP CONNECT has no UDP relay semantics")
    );
}

#[test]
fn every_udp_factory_has_an_explicit_source_contract() {
    use super::super::ResidentStreamPacketTransport as Stream;
    use ResidentUdpWireIdentityContract as Wire;

    let decoded_source = [
        ResidentUdpExecutorFactory::Socks5Associate,
        ResidentUdpExecutorFactory::ShadowsocksAead,
        ResidentUdpExecutorFactory::Trojan(Stream::TlsTcp),
        ResidentUdpExecutorFactory::JuicityStreamPacket,
    ];
    for factory in decoded_source {
        assert_eq!(
            factory.source_contract().wire_identity(),
            Wire::DecodedSource
        );
    }

    assert_eq!(
        ResidentUdpExecutorFactory::Shadowsocks2022
            .source_contract()
            .wire_identity(),
        Wire::DecodedSourceAndProtocolSession
    );
    for factory in [
        ResidentUdpExecutorFactory::VlessStandard(Stream::PlainTcp),
        ResidentUdpExecutorFactory::VlessVisionXudp,
        ResidentUdpExecutorFactory::Vmess(Stream::PlainTcp),
        ResidentUdpExecutorFactory::AnyTlsPacketStream,
    ] {
        assert_eq!(
            factory.source_contract().wire_identity(),
            Wire::SessionBoundTarget
        );
    }
    for factory in [
        ResidentUdpExecutorFactory::Hysteria2Datagram,
        ResidentUdpExecutorFactory::TuicPacket(dae_outbound_core::tuic::TuicUdpRelayMode::Native),
    ] {
        assert_eq!(
            factory.source_contract().wire_identity(),
            Wire::ProtocolSessionAndDecodedSource
        );
    }

    let admitted = [
        ResidentUdpExecutorFactory::Socks5Associate,
        ResidentUdpExecutorFactory::ShadowsocksAead,
        ResidentUdpExecutorFactory::Shadowsocks2022,
        ResidentUdpExecutorFactory::VlessStandard(Stream::XhttpH3),
        ResidentUdpExecutorFactory::VlessVisionXudp,
        ResidentUdpExecutorFactory::Trojan(Stream::GrpcTls),
        ResidentUdpExecutorFactory::Vmess(Stream::WebSocketTls),
        ResidentUdpExecutorFactory::AnyTlsPacketStream,
        ResidentUdpExecutorFactory::Hysteria2Datagram,
        ResidentUdpExecutorFactory::TuicPacket(dae_outbound_core::tuic::TuicUdpRelayMode::Native),
        ResidentUdpExecutorFactory::TuicPacket(dae_outbound_core::tuic::TuicUdpRelayMode::Quic),
        ResidentUdpExecutorFactory::JuicityStreamPacket,
    ];
    for factory in admitted {
        let source = factory.source_contract();
        assert_eq!(source.multi_target_mode(), "rejected-not-admitted");
        assert_eq!(source.compatibility_mode(), "strict-fixed-target");
    }

    let closed =
        ResidentUdpExecutorFactory::PolicyClosed(ResidentUdpPolicyClosedReason::HttpConnect)
            .source_contract();
    assert_eq!(closed.wire_identity(), Wire::PolicyClosed);
    assert_eq!(closed.multi_target_mode(), "rejected-policy-closed");
    assert_eq!(closed.compatibility_mode(), "fail-closed");
}

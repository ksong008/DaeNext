use super::*;
use crate::ResidentXhttpHttpVersion;

#[test]
fn unframed_and_per_flow_wrappers_never_enter_shared_carriers() {
    use ResidentProtocolShape as Protocol;
    use ResidentStreamWrapperPlan as Wrapper;

    let unframed = [
        Protocol::Socks5,
        Protocol::HttpProxy,
        Protocol::ShadowsocksAead,
        Protocol::Shadowsocks2022,
        Protocol::VlessStandard,
        Protocol::VlessVision,
        Protocol::Trojan,
        Protocol::TrojanInnerShadowsocks,
        Protocol::VmessAead,
    ];
    for protocol in unframed {
        let ownership = ResidentTcpCarrierOwnership::from_execution(protocol, Wrapper::None);
        assert_eq!(ownership, ResidentTcpCarrierOwnership::PerFlowUnframed);
        assert!(!ownership.cross_flow_reuse());
    }

    for (protocol, wrapper) in [
        (Protocol::ShadowsocksSimpleObfsHttp, Wrapper::SimpleObfsHttp),
        (Protocol::ShadowsocksSimpleObfsTls, Wrapper::SimpleObfsTls),
        (
            Protocol::ShadowsocksV2rayPluginTlsWebSocket,
            Wrapper::V2rayPluginTlsWebSocket,
        ),
        (
            Protocol::Shadowsocks2022SimpleObfsHttp,
            Wrapper::SimpleObfsHttp,
        ),
        (Protocol::ShadowsocksRHttpSimple, Wrapper::LegacyObfs),
    ] {
        let ownership = ResidentTcpCarrierOwnership::from_execution(protocol, wrapper);
        assert_eq!(ownership, ResidentTcpCarrierOwnership::PerFlowWrapped);
        assert!(!ownership.cross_flow_reuse());
    }

    for protocol in [
        Protocol::VlessStandard,
        Protocol::Trojan,
        Protocol::VmessAead,
    ] {
        for wrapper in [Wrapper::WebSocket, Wrapper::HttpUpgrade] {
            let ownership = ResidentTcpCarrierOwnership::from_execution(protocol, wrapper);
            assert_eq!(ownership, ResidentTcpCarrierOwnership::PerFlowWrapped);
            assert!(!ownership.cross_flow_reuse());
        }
    }
}

#[test]
fn only_protocol_framed_transports_enter_generation_carriers() {
    use ResidentProtocolShape as Protocol;
    use ResidentStreamWrapperPlan as Wrapper;

    for (protocol, wrapper) in [
        (Protocol::VlessMux, Wrapper::Mux),
        (Protocol::Hysteria2, Wrapper::None),
        (Protocol::Tuic, Wrapper::None),
        (Protocol::Juicity, Wrapper::None),
        (Protocol::VlessStandard, Wrapper::Grpc),
        (Protocol::VlessStandard, Wrapper::H2),
        (
            Protocol::VlessStandard,
            Wrapper::Xhttp(ResidentXhttpHttpVersion::H3),
        ),
        (Protocol::Trojan, Wrapper::Grpc),
        (Protocol::VmessAead, Wrapper::Grpc),
        (Protocol::VmessAead, Wrapper::H2),
    ] {
        let ownership = ResidentTcpCarrierOwnership::from_execution(protocol, wrapper);
        assert_eq!(
            ownership,
            ResidentTcpCarrierOwnership::GenerationMultiplexed
        );
        assert!(ownership.cross_flow_reuse());
        assert_eq!(ownership.json()["unframedLiveStreamSharing"], false);
    }

    for (protocol, wrapper) in [
        (Protocol::AnyTls, Wrapper::FrameStream),
        (Protocol::VlessStandard, Wrapper::Meek),
    ] {
        let ownership = ResidentTcpCarrierOwnership::from_execution(protocol, wrapper);
        assert_eq!(ownership, ResidentTcpCarrierOwnership::GenerationFramed);
        assert!(ownership.cross_flow_reuse());
        assert_eq!(ownership.json()["unframedLiveStreamSharing"], false);
    }
}

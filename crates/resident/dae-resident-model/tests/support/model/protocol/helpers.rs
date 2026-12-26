use super::*;

impl ResidentProxyProtocolPlan {
    pub fn executor_contract(&self) -> ResidentProtocolExecutorContract {
        match self {
            Self::VlessVisionTcpTls { .. } => ResidentProtocolExecutorContract {
                tcp_executor: "resident-vless-vision-tcp",
                udp_executor: "resident-vless-xudp",
                packet_semantics: "xudp",
                udp_policy_closed: false,
            },
            Self::VlessMuxTcpTls { .. } => ResidentProtocolExecutorContract {
                tcp_executor: "resident-vless-mux-tcp",
                udp_executor: "resident-vless-xudp",
                packet_semantics: "xudp",
                udp_policy_closed: false,
            },
            Self::Socks5Tcp { .. } => ResidentProtocolExecutorContract {
                tcp_executor: "resident-socks5-connect",
                udp_executor: "resident-socks5-udp-associate",
                packet_semantics: "udp-associate",
                udp_policy_closed: false,
            },
            Self::MieruTcp(_) => ResidentProtocolExecutorContract {
                tcp_executor: "resident-mieru-tcp",
                udp_executor: "resident-mieru-udp-over-tcp",
                packet_semantics: "udp-over-stream",
                udp_policy_closed: false,
            },
            Self::HttpProxyTcp { .. } => ResidentProtocolExecutorContract {
                tcp_executor: "resident-http-connect",
                // Protocol-closed: RFC HTTP CONNECT establishes a TCP tunnel;
                // UDP requires a different protocol such as CONNECT-UDP/MASQUE.
                udp_executor: "protocol-closed",
                packet_semantics: "protocol-closed",
                udp_policy_closed: true,
            },
            Self::ShadowsocksAeadTcp { .. } => ResidentProtocolExecutorContract {
                tcp_executor: "resident-shadowsocks-aead-stream",
                udp_executor: "resident-shadowsocks-aead-datagram",
                packet_semantics: "datagram-aead",
                udp_policy_closed: false,
            },
            Self::Shadowsocks2022Tcp { .. } => ResidentProtocolExecutorContract {
                tcp_executor: "resident-shadowsocks-2022-stream",
                udp_executor: "resident-shadowsocks-2022-datagram",
                packet_semantics: "datagram-aead-2022",
                udp_policy_closed: false,
            },
            Self::ShadowsocksSimpleObfsHttpTcp { .. } => ResidentProtocolExecutorContract {
                tcp_executor: "resident-shadowsocks-simple-obfs-http-stream",
                // Policy-closed by the plugin contract: SIP003/plugin wrappers
                // are TCP stream wrappers here, not resident UDP packet relays.
                udp_executor: "plugin-udp-policy-closed",
                packet_semantics: "tcp-stream-wrapper",
                udp_policy_closed: true,
            },
            Self::ShadowsocksSimpleObfsTlsTcp { .. } => ResidentProtocolExecutorContract {
                tcp_executor: "resident-shadowsocks-simple-obfs-tls-stream",
                // Policy-closed by the plugin contract: simple-obfs TLS is a
                // TCP stream wrapper here, not a resident UDP packet relay.
                udp_executor: "plugin-udp-policy-closed",
                packet_semantics: "tcp-stream-wrapper",
                udp_policy_closed: true,
            },
            Self::ShadowsocksV2rayPluginTlsWsTcp { .. } => ResidentProtocolExecutorContract {
                tcp_executor: "resident-shadowsocks-v2ray-plugin-tls-websocket-stream",
                // Policy-closed by the plugin contract: v2ray-plugin over TLS
                // WebSocket is admitted as a TCP stream wrapper only.
                udp_executor: "plugin-udp-policy-closed",
                packet_semantics: "tcp-stream-wrapper",
                udp_policy_closed: true,
            },
            Self::Shadowsocks2022SimpleObfsHttpTcp { .. } => ResidentProtocolExecutorContract {
                tcp_executor: "resident-shadowsocks-2022-simple-obfs-http-stream",
                // Policy-closed by the plugin contract: AEAD-2022 simple-obfs
                // HTTP does not provide a resident UDP packet executor.
                udp_executor: "plugin-udp-policy-closed",
                packet_semantics: "tcp-stream-wrapper",
                udp_policy_closed: true,
            },
            Self::ShadowsocksRHttpSimpleTcp { .. } => ResidentProtocolExecutorContract {
                tcp_executor: "resident-shadowsocksr-http-simple-stream",
                // Policy-closed for this legacy row: SSR UDP needs a separate
                // legacy packet executor before resident UDP can admit it.
                udp_executor: "legacy-udp-policy-closed",
                packet_semantics: "tcp-stream-wrapper",
                udp_policy_closed: true,
            },
            Self::TrojanTcpTls { .. } => ResidentProtocolExecutorContract {
                tcp_executor: "resident-trojan-tls-stream",
                udp_executor: "resident-trojan-udp-over-tcp",
                packet_semantics: "udp-over-stream",
                udp_policy_closed: false,
            },
            Self::TrojanInnerShadowsocksTcpTls { .. } => ResidentProtocolExecutorContract {
                tcp_executor: "resident-trojan-inner-shadowsocks-stream",
                // Policy-closed: Trojan inner Shadowsocks wraps the TCP stream;
                // UDP needs explicit inner-encrypted packet semantics.
                udp_executor: "inner-encryption-udp-policy-closed",
                packet_semantics: "tcp-stream-wrapper",
                udp_policy_closed: true,
            },
            Self::AnyTlsTcpTls { .. } => ResidentProtocolExecutorContract {
                tcp_executor: "resident-anytls-frame-stream",
                udp_executor: "resident-anytls-packet-stream",
                packet_semantics: "udp-over-stream-or-datagram",
                udp_policy_closed: false,
            },
            Self::VmessAeadTcp { .. } => ResidentProtocolExecutorContract {
                tcp_executor: "resident-vmess-aead-stream",
                udp_executor: "resident-vmess-udp-over-tcp",
                packet_semantics: "udp-over-stream-or-datagram",
                udp_policy_closed: false,
            },
            Self::Hysteria2QuicTcp { .. } => ResidentProtocolExecutorContract {
                tcp_executor: "resident-hysteria2-quic-stream",
                udp_executor: "resident-hysteria2-quic-datagram",
                packet_semantics: "quic-datagram-or-stream",
                udp_policy_closed: false,
            },
            Self::TuicQuicTcp { udp_relay_mode, .. } => match udp_relay_mode {
                dae_outbound_core::tuic::TuicUdpRelayMode::Native => {
                    ResidentProtocolExecutorContract {
                        tcp_executor: "resident-tuic-quic-stream",
                        udp_executor: "resident-tuic-quic-datagram-packet",
                        packet_semantics: "quic-datagram",
                        udp_policy_closed: false,
                    }
                }
                dae_outbound_core::tuic::TuicUdpRelayMode::Quic => {
                    ResidentProtocolExecutorContract {
                        tcp_executor: "resident-tuic-quic-stream",
                        udp_executor: "resident-tuic-quic-unidirectional-stream-packet",
                        packet_semantics: "quic-stream-packet",
                        udp_policy_closed: false,
                    }
                }
            },
            Self::JuicityQuicTcp { .. } => ResidentProtocolExecutorContract {
                tcp_executor: "resident-juicity-quic-stream",
                udp_executor: "resident-juicity-quic-stream-packet",
                packet_semantics: "quic-datagram-or-stream",
                udp_policy_closed: false,
            },
        }
    }
}

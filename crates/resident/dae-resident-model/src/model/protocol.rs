use super::*;

#[derive(Clone, Debug)]
pub enum ResidentProxyProtocolPlan {
    VlessVisionTcpTls {
        key: [u8; 16],
        encryption: Option<VlessEncryptionClient>,
    },
    VlessMuxTcpTls {
        key: [u8; 16],
        encryption: Option<VlessEncryptionClient>,
    },
    Socks5Tcp {
        username: String,
        password: String,
    },
    MieruTcp(Arc<dae_outbound_stream::mieru::MieruProfile>),
    HttpProxyTcp {
        username: String,
        password: String,
        transport: bool,
        transport_host: String,
        transport_path: String,
    },
    ShadowsocksAeadTcp {
        cipher: String,
        password: String,
        salt_len: usize,
    },
    Shadowsocks2022Tcp {
        cipher: String,
        password: String,
        salt_len: usize,
        packet_nonce_len: usize,
    },
    ShadowsocksSimpleObfsHttpTcp {
        cipher: String,
        password: String,
        salt_len: usize,
        host: String,
        path: String,
    },
    ShadowsocksSimpleObfsTlsTcp {
        cipher: String,
        password: String,
        salt_len: usize,
        host: String,
    },
    ShadowsocksV2rayPluginTlsWsTcp {
        cipher: String,
        password: String,
        salt_len: usize,
        host: String,
        path: String,
    },
    Shadowsocks2022SimpleObfsHttpTcp {
        cipher: String,
        password: String,
        salt_len: usize,
        host: String,
        path: String,
    },
    ShadowsocksRHttpSimpleTcp {
        cipher: String,
        password: String,
        obfs_host: String,
        obfs_port: u16,
    },
    TrojanTcpTls {
        password: String,
    },
    TrojanInnerShadowsocksTcpTls {
        password: String,
        inner_cipher: String,
        inner_password: String,
    },
    AnyTlsTcpTls {
        auth: String,
    },
    VmessAeadTcp {
        id: String,
        body_security: dae_outbound_core::vmess::VMessBodySecurity,
    },
    Hysteria2QuicTcp {
        auth: String,
        tls_identity: Hysteria2TlsIdentity,
        max_tx: u64,
        max_rx: u64,
        congestion: Hysteria2CongestionConfig,
        obfs: ResidentHysteria2ObfsPlan,
        port_hop_ports: Vec<u16>,
        port_hop_interval: Duration,
    },
    TuicQuicTcp {
        uuid: String,
        password: String,
        alpn: Vec<String>,
        allow_insecure: bool,
        congestion: QuicCongestionController,
        udp_relay_mode: dae_outbound_core::tuic::TuicUdpRelayMode,
    },
    JuicityQuicTcp {
        uuid: String,
        password: String,
        allow_insecure: bool,
        congestion: QuicCongestionController,
        pinned_certchain_sha256: String,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ResidentProtocolExecutorContract {
    pub tcp_executor: &'static str,
    pub udp_executor: &'static str,
    pub packet_semantics: &'static str,
    pub udp_policy_closed: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ResidentHysteria2ObfsPlan {
    pub mode: String,
    pub password: String,
}

impl ResidentHysteria2ObfsPlan {
    pub fn none() -> Self {
        Self {
            mode: String::new(),
            password: String::new(),
        }
    }

    pub fn salamander(password: String) -> Self {
        Self {
            mode: "salamander".to_owned(),
            password,
        }
    }

    pub fn is_salamander(&self) -> bool {
        self.mode == "salamander"
    }

    pub fn udp_packet_overhead(&self) -> usize {
        if self.is_salamander() {
            dae_outbound_quic::hysteria2::HYSTERIA2_SALAMANDER_UDP_PACKET_OVERHEAD
        } else {
            0
        }
    }
}

impl ResidentProxyProtocolPlan {
    pub(super) fn compact_allocations(&mut self) {
        match self {
            Self::VlessVisionTcpTls { .. } | Self::VlessMuxTcpTls { .. } | Self::MieruTcp(_) => {}
            Self::Socks5Tcp { username, password } => {
                compact_string(username);
                compact_string(password);
            }
            Self::HttpProxyTcp {
                username,
                password,
                transport_host,
                transport_path,
                ..
            } => {
                compact_string(username);
                compact_string(password);
                compact_string(transport_host);
                compact_string(transport_path);
            }
            Self::ShadowsocksAeadTcp {
                cipher, password, ..
            }
            | Self::Shadowsocks2022Tcp {
                cipher, password, ..
            } => {
                compact_string(cipher);
                compact_string(password);
            }
            Self::ShadowsocksSimpleObfsHttpTcp {
                cipher,
                password,
                host,
                path,
                ..
            }
            | Self::ShadowsocksV2rayPluginTlsWsTcp {
                cipher,
                password,
                host,
                path,
                ..
            }
            | Self::Shadowsocks2022SimpleObfsHttpTcp {
                cipher,
                password,
                host,
                path,
                ..
            } => {
                compact_string(cipher);
                compact_string(password);
                compact_string(host);
                compact_string(path);
            }
            Self::ShadowsocksSimpleObfsTlsTcp {
                cipher,
                password,
                host,
                ..
            } => {
                compact_string(cipher);
                compact_string(password);
                compact_string(host);
            }
            Self::ShadowsocksRHttpSimpleTcp {
                cipher,
                password,
                obfs_host,
                ..
            } => {
                compact_string(cipher);
                compact_string(password);
                compact_string(obfs_host);
            }
            Self::TrojanTcpTls { password }
            | Self::AnyTlsTcpTls { auth: password }
            | Self::VmessAeadTcp {
                id: password,
                body_security: _,
            } => compact_string(password),
            Self::TrojanInnerShadowsocksTcpTls {
                password,
                inner_cipher,
                inner_password,
            } => {
                compact_string(password);
                compact_string(inner_cipher);
                compact_string(inner_password);
            }
            Self::Hysteria2QuicTcp {
                auth,
                obfs,
                port_hop_ports,
                ..
            } => {
                compact_string(auth);
                compact_string(&mut obfs.mode);
                compact_string(&mut obfs.password);
                port_hop_ports.shrink_to_fit();
            }
            Self::TuicQuicTcp {
                uuid,
                password,
                alpn,
                ..
            } => {
                compact_string(uuid);
                compact_string(password);
                compact_string_vec(alpn);
            }
            Self::JuicityQuicTcp {
                uuid,
                password,
                pinned_certchain_sha256,
                ..
            } => {
                compact_string(uuid);
                compact_string(password);
                compact_string(pinned_certchain_sha256);
            }
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
#[path = "../../tests/support/model/protocol/helpers.rs"]
mod test_support;

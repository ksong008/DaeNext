use super::*;

impl UdpSessionExecutor {
    pub fn runtime_disposition(&self) -> Option<ResidentUdpExecutionDisposition> {
        match self {
            Self::Dns => None,
            Self::FailClosed { .. } => Some(ResidentUdpExecutionDisposition::PolicyClosed),
            Self::ShadowsocksAead(_)
            | Self::Shadowsocks2022(_)
            | Self::Socks5(_)
            | Self::Mieru(_)
            | Self::VlessStandard(_)
            | Self::VlessVision(_)
            | Self::VlessXhttpH2(_)
            | Self::VlessXhttpH3(_)
            | Self::Trojan(_)
            | Self::VmessAead(_)
            | Self::AnyTls(_)
            | Self::Hysteria2(_)
            | Self::Tuic(_)
            | Self::Juicity(_) => Some(ResidentUdpExecutionDisposition::PacketRelay),
        }
    }

    pub fn agrees_with(&self, agreement: ResidentUdpExecutionAgreement) -> bool {
        self.runtime_disposition() == Some(agreement.disposition())
            && match self {
                Self::FailClosed { reason } => {
                    agreement.unsupported_reason() == Some(reason.as_str())
                }
                Self::Dns => false,
                _ => agreement.unsupported_reason().is_none(),
            }
    }

    pub fn test_shape(&self) -> &'static str {
        match self {
            Self::Dns => "dns",
            Self::ShadowsocksAead(_) => "shadowsocks-aead",
            Self::Shadowsocks2022(_) => "shadowsocks-2022",
            Self::Socks5(_) => "socks5",
            Self::Mieru(_) => "mieru",
            Self::VlessStandard(_) => "vless-standard",
            Self::VlessVision(_) => "vless-vision",
            Self::VlessXhttpH2(_) => "vless-xhttp-h2",
            Self::VlessXhttpH3(_) => "vless-xhttp-h3",
            Self::Trojan(_) => "trojan",
            Self::VmessAead(_) => "vmess-aead",
            Self::AnyTls(_) => "anytls",
            Self::Hysteria2(_) => "hysteria2",
            Self::Tuic(_) => "tuic",
            Self::Juicity(_) => "juicity",
            Self::FailClosed { .. } => "fail-closed",
        }
    }
}

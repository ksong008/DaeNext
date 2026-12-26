use super::*;

impl ResidentTcpRuntimeDispatch {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Vless => "vless",
            Self::FrameTls => "frame-tls",
            Self::Quic => "quic",
            Self::Stream => "stream",
            Self::PolicyClosed => "policy-closed",
        }
    }
}

use super::{
    ResidentProtocolShape, ResidentProxyPlan, ResidentSecurityUnderlayPlan,
    ResidentStreamWrapperPlan,
};
#[cfg(test)]
use super::{ResidentProxyProtocolPlan, ResidentXhttpMode, ResidentXhttpSettingsPlan};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ResidentUdpChainAdmission {
    NotChained,
    ParentStream,
    Unsupported(&'static str),
}

impl ResidentUdpChainAdmission {
    pub const fn status(self) -> &'static str {
        match self {
            Self::NotChained | Self::ParentStream => "admitted",
            Self::Unsupported(_) => "fail-closed",
        }
    }

    pub const fn carrier(self) -> &'static str {
        match self {
            Self::NotChained => "direct-child",
            Self::ParentStream => "parent-connect-stream",
            Self::Unsupported(_) => "unsupported",
        }
    }

    pub const fn unsupported_reason(self) -> Option<&'static str> {
        match self {
            Self::Unsupported(reason) => Some(reason),
            Self::NotChained | Self::ParentStream => None,
        }
    }
}

pub fn resident_udp_chain_admission(proxy: &ResidentProxyPlan) -> ResidentUdpChainAdmission {
    if proxy.chain_parent.is_none() {
        return ResidentUdpChainAdmission::NotChained;
    }

    let execution = proxy.execution_plan();
    match execution.protocol {
        ResidentProtocolShape::VmessAead
            if execution.security == ResidentSecurityUnderlayPlan::None
                && matches!(
                    execution.wrapper,
                    ResidentStreamWrapperPlan::None
                        | ResidentStreamWrapperPlan::TcpHttpHeader
                        | ResidentStreamWrapperPlan::WebSocket
                        | ResidentStreamWrapperPlan::HttpUpgrade
                ) =>
        {
            ResidentUdpChainAdmission::ParentStream
        }
        _ => ResidentUdpChainAdmission::Unsupported(
            "chained UDP is admitted only when the child packet protocol is carried entirely by the parent CONNECT stream; this child opens an independent packet path",
        ),
    }
}

#[cfg(test)]
#[path = "../tests/unit/udp_chain/tests.rs"]
mod tests;

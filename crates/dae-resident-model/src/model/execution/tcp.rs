use super::{ResidentProtocolShape, ResidentStreamWrapperPlan};
use serde_json::{Value, json};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ResidentTcpCarrierOwnership {
    PerFlowUnframed,
    PerFlowWrapped,
    GenerationFramed,
    GenerationMultiplexed,
}

impl ResidentTcpCarrierOwnership {
    pub(super) const fn from_execution(
        protocol: ResidentProtocolShape,
        wrapper: ResidentStreamWrapperPlan,
    ) -> Self {
        match protocol {
            ResidentProtocolShape::AnyTls => Self::GenerationFramed,
            ResidentProtocolShape::VlessMux
            | ResidentProtocolShape::Hysteria2
            | ResidentProtocolShape::Tuic
            | ResidentProtocolShape::Juicity => Self::GenerationMultiplexed,
            ResidentProtocolShape::VlessStandard
                if matches!(wrapper, ResidentStreamWrapperPlan::Meek) =>
            {
                Self::GenerationFramed
            }
            ResidentProtocolShape::VlessStandard
            | ResidentProtocolShape::VlessVision
            | ResidentProtocolShape::Trojan
            | ResidentProtocolShape::VmessAead
                if matches!(
                    wrapper,
                    ResidentStreamWrapperPlan::Grpc
                        | ResidentStreamWrapperPlan::H2
                        | ResidentStreamWrapperPlan::Xhttp(_)
                ) =>
            {
                Self::GenerationMultiplexed
            }
            _ if matches!(
                wrapper,
                ResidentStreamWrapperPlan::TcpHttpHeader
                    | ResidentStreamWrapperPlan::HttpTransport
                    | ResidentStreamWrapperPlan::WebSocket
                    | ResidentStreamWrapperPlan::HttpUpgrade
                    | ResidentStreamWrapperPlan::SimpleObfsHttp
                    | ResidentStreamWrapperPlan::SimpleObfsTls
                    | ResidentStreamWrapperPlan::LegacyObfs
                    | ResidentStreamWrapperPlan::V2rayPluginTlsWebSocket
            ) =>
            {
                Self::PerFlowWrapped
            }
            _ => Self::PerFlowUnframed,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PerFlowUnframed => "per-flow-unframed",
            Self::PerFlowWrapped => "per-flow-wrapped",
            Self::GenerationFramed => "generation-framed",
            Self::GenerationMultiplexed => "generation-multiplexed",
        }
    }

    pub const fn cross_flow_reuse(self) -> bool {
        matches!(self, Self::GenerationFramed | Self::GenerationMultiplexed)
    }

    pub fn json(self) -> Value {
        let per_flow = !self.cross_flow_reuse();
        json!({
            "schemaVersion": 1,
            "ownership": self.as_str(),
            "physicalCarrierScope": if per_flow { "flow" } else { "generation-complete-transport-key" },
            "logicalStreamScope": if per_flow { "same-as-physical-flow" } else { "protocol-framed-logical-stream" },
            "crossFlowCarrierReuse": self.cross_flow_reuse(),
            "carrierReuseMode": match self {
                Self::PerFlowUnframed | Self::PerFlowWrapped => "none",
                Self::GenerationFramed => "bounded-sequential-or-exchange-framed",
                Self::GenerationMultiplexed => "protocol-multiplexed",
            },
            "unframedLiveStreamSharing": false,
            "flowCloseIsolation": if per_flow { "physical-stream-per-flow" } else { "protocol-logical-stream" },
            "sharedTlsMaterial": if per_flow { "config-verifier-ticket-material-only" } else { "complete-key-carrier-owner" },
            "halfCloseScope": if per_flow { "per-flow-relay" } else { "protocol-logical-stream" },
            "routingEvidenceScope": "per-flow",
            "errorEvidenceScope": "per-flow-or-physical-fanout",
        })
    }
}

#[cfg(test)]
#[path = "../../../tests/unit/model/execution/tcp/tests.rs"]
mod tests;

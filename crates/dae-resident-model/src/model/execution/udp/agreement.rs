use super::super::UdpPacketSemantics;
use super::ResidentUdpExecutorFactory;
use serde_json::{Value, json};

pub const RESIDENT_UDP_CLEANUP_OWNER: &str = "resident-udp-runtime-generation";
pub const RESIDENT_UDP_CLEANUP_POLICY: &str = "cancel-and-drain-on-generation-stop";

const MANAGED_TRAFFIC_SESSION_SCOPE: &str =
    "graph-outbound-peer-original-destination-packet-semantics";
const MANAGED_PROBE_SESSION_SCOPE: &str =
    "graph-outbound-probe-original-destination-packet-semantics";
const FIXED_TARGET_VALIDATION: &str = "required-before-payload-consumption-or-forwarding";
const FIXED_TARGET_REPLY_SOURCE: &str = "validated-original-destination";
const FIXED_TARGET_MULTI_TARGET_MODE: &str = "rejected-not-admitted";
const FIXED_TARGET_METRICS: &str = "fixed-low-cardinality-validation-counters";
const FIXED_TARGET_COMPATIBILITY: &str = "strict-fixed-target";
const POLICY_CLOSED: &str = "not-applicable-policy-closed";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ResidentUdpWireIdentityContract {
    DecodedSource,
    DecodedSourceAndProtocolSession,
    SessionBoundTarget,
    ProtocolSessionAndDecodedSource,
    PolicyClosed,
}

impl ResidentUdpWireIdentityContract {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DecodedSource => "decoded-wire-source",
            Self::DecodedSourceAndProtocolSession => "decoded-wire-source-and-protocol-session",
            Self::SessionBoundTarget => "session-bound-fixed-target",
            Self::ProtocolSessionAndDecodedSource => "protocol-session-and-decoded-wire-source",
            Self::PolicyClosed => POLICY_CLOSED,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ResidentUdpSourceContract {
    traffic_session_scope: &'static str,
    probe_session_scope: &'static str,
    wire_identity: ResidentUdpWireIdentityContract,
    fixed_target_validation: &'static str,
    multi_target_mode: &'static str,
    reply_source: &'static str,
    metrics: &'static str,
    compatibility_mode: &'static str,
}

impl ResidentUdpSourceContract {
    pub const fn fixed_target(wire_identity: ResidentUdpWireIdentityContract) -> Self {
        Self {
            traffic_session_scope: MANAGED_TRAFFIC_SESSION_SCOPE,
            probe_session_scope: MANAGED_PROBE_SESSION_SCOPE,
            wire_identity,
            fixed_target_validation: FIXED_TARGET_VALIDATION,
            multi_target_mode: FIXED_TARGET_MULTI_TARGET_MODE,
            reply_source: FIXED_TARGET_REPLY_SOURCE,
            metrics: FIXED_TARGET_METRICS,
            compatibility_mode: FIXED_TARGET_COMPATIBILITY,
        }
    }

    pub const fn direct() -> Self {
        Self {
            traffic_session_scope: "peer-original-destination-mark",
            probe_session_scope: "probe-original-destination-mark",
            wire_identity: ResidentUdpWireIdentityContract::DecodedSource,
            fixed_target_validation: FIXED_TARGET_VALIDATION,
            multi_target_mode: FIXED_TARGET_MULTI_TARGET_MODE,
            reply_source: FIXED_TARGET_REPLY_SOURCE,
            metrics: FIXED_TARGET_METRICS,
            compatibility_mode: FIXED_TARGET_COMPATIBILITY,
        }
    }

    pub const fn managed_dns() -> Self {
        Self::fixed_target(ResidentUdpWireIdentityContract::SessionBoundTarget)
    }

    pub const fn policy_closed() -> Self {
        Self {
            traffic_session_scope: POLICY_CLOSED,
            probe_session_scope: POLICY_CLOSED,
            wire_identity: ResidentUdpWireIdentityContract::PolicyClosed,
            fixed_target_validation: POLICY_CLOSED,
            multi_target_mode: "rejected-policy-closed",
            reply_source: POLICY_CLOSED,
            metrics: "fixed-low-cardinality-rejection-counters",
            compatibility_mode: "fail-closed",
        }
    }

    pub const fn wire_identity(self) -> ResidentUdpWireIdentityContract {
        self.wire_identity
    }

    pub const fn multi_target_mode(self) -> &'static str {
        self.multi_target_mode
    }

    pub const fn compatibility_mode(self) -> &'static str {
        self.compatibility_mode
    }

    pub fn json(self) -> Value {
        json!({
            "schemaVersion": 1,
            "trafficSessionScope": self.traffic_session_scope,
            "probeSessionScope": self.probe_session_scope,
            "wireIdentity": self.wire_identity().as_str(),
            "fixedTargetValidation": self.fixed_target_validation,
            "multiTargetMode": self.multi_target_mode(),
            "replySource": self.reply_source,
            "metrics": self.metrics,
            "compatibilityMode": self.compatibility_mode(),
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ResidentUdpExecutionDisposition {
    PacketRelay,
    PolicyClosed,
}

impl ResidentUdpExecutionDisposition {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PacketRelay => "packet-relay",
            Self::PolicyClosed => "policy-closed-negative-path",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ResidentUdpExecutionAgreement {
    factory: ResidentUdpExecutorFactory,
}

impl ResidentUdpExecutionAgreement {
    pub(super) const fn new(factory: ResidentUdpExecutorFactory) -> Self {
        Self { factory }
    }

    pub fn disposition(self) -> ResidentUdpExecutionDisposition {
        if self.factory.policy_closed() {
            ResidentUdpExecutionDisposition::PolicyClosed
        } else {
            ResidentUdpExecutionDisposition::PacketRelay
        }
    }

    pub fn executor_label(self) -> &'static str {
        self.factory.executor_label()
    }

    pub fn packet_semantics(self) -> UdpPacketSemantics {
        self.factory.packet_semantics()
    }

    pub const fn source_contract(self) -> ResidentUdpSourceContract {
        self.factory.source_contract()
    }

    pub fn policy_closed(self) -> bool {
        self.disposition() == ResidentUdpExecutionDisposition::PolicyClosed
    }

    pub fn unsupported_reason(self) -> Option<&'static str> {
        self.factory.policy_closed_reason()
    }

    pub fn component_status(self) -> &'static str {
        if self.policy_closed() {
            "fail-closed"
        } else {
            "admitted"
        }
    }

    pub fn negative_path_ready(self) -> bool {
        self.policy_closed()
    }

    pub fn admit_packet_relay(self, consumer: &str) -> Result<(), String> {
        match self.unsupported_reason() {
            None => Ok(()),
            Some(reason) => Err(format!(
                "{consumer} rejected by typed UDP agreement: executor={}, packetSemantics={}, reason={reason}",
                self.executor_label(),
                self.packet_semantics().as_str(),
            )),
        }
    }
}

#[cfg(test)]
#[path = "../../../../tests/unit/model/execution/udp/agreement/tests.rs"]
mod tests;

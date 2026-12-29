use std::fmt;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum NativeTcpProbeStage {
    Admission,
    OwnerAcquire,
    Connect,
    Security,
    ProtocolOpen,
    RequestWrite,
    ResponseRead,
    Cleanup,
}

impl NativeTcpProbeStage {
    pub(super) const fn as_str(self) -> &'static str {
        match self {
            Self::Admission => "admission",
            Self::OwnerAcquire => "owner-acquire",
            Self::Connect => "connect",
            Self::Security => "security",
            Self::ProtocolOpen => "protocol-open",
            Self::RequestWrite => "request-write",
            Self::ResponseRead => "response-read",
            Self::Cleanup => "cleanup",
        }
    }
}

#[derive(Debug)]
pub(crate) struct NativeTcpProbeFailure {
    timed_out: bool,
    stage: NativeTcpProbeStage,
    detail: String,
}

impl NativeTcpProbeFailure {
    pub(super) fn new(stage: NativeTcpProbeStage, detail: impl Into<String>) -> Self {
        Self {
            stage,
            detail: detail.into(),
            timed_out: false,
        }
    }

    pub(super) fn deadline(stage: NativeTcpProbeStage) -> Self {
        Self {
            timed_out: true,
            ..Self::new(stage, "deadline elapsed")
        }
    }
    pub(crate) fn error_kind(&self) -> &'static str {
        if self.timed_out {
            return "timeout";
        }
        match self.stage {
            NativeTcpProbeStage::Security => "tls_error",
            NativeTcpProbeStage::Connect => "connect_error",
            NativeTcpProbeStage::RequestWrite | NativeTcpProbeStage::ResponseRead => "http_error",
            _ => "unknown",
        }
    }
}

impl fmt::Display for NativeTcpProbeFailure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "native outbound probe [{}]: {}",
            self.stage.as_str(),
            self.detail
        )
    }
}

pub(super) enum NativeTcpProbeError {
    NotAdmitted,
    OwnerAcquire(String),
    Connect(String),
    Security(String),
    Open(String),
}

#[cfg(test)]
#[path = "../../../tests/unit/probe/native_tcp/errors/helpers.rs"]
mod test_helpers;

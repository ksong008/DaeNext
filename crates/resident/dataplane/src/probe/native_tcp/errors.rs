use std::fmt;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum NativeTcpProbeStage {
    Admission,
    OwnerAcquire,
    Connect,
    Security,
    TargetSecurity,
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
            Self::TargetSecurity => "target-security",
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
    // Export bounded labels only. Upstream errors may contain arbitrary data.
    pub(crate) fn diagnostic(&self) -> (&'static str, Option<u16>) {
        use NativeTcpProbeStage::*;
        let text = self.detail.to_ascii_lowercase();
        let has = |words: &[&str]| words.iter().any(|word| text.contains(word));
        let code = |prefix: &str| {
            text.split_once(prefix)
                .and_then(|(_, v)| v.split_whitespace().next())
                .and_then(|v| v.parse::<u16>().ok())
                .filter(|n| (100..600).contains(n))
        };
        let reason = match self.stage {
            TargetSecurity => {
                if self.timed_out {
                    "target_tls_timeout"
                } else {
                    "target_tls"
                }
            }
            ResponseRead if self.timed_out => "read_timeout",
            ResponseRead if text.starts_with("resident tcp probe bad http status: ") => {
                return ("status", code("bad http status: "));
            }
            ResponseRead if text.contains("empty response") => "empty",
            ResponseRead => "read",
            RequestWrite => "write",
            Admission => "admission",
            Cleanup => "cleanup",
            _ if self.timed_out || has(&["timed out", "deadline elapsed", "timeout"]) => {
                "connect_timeout"
            }
            _ if has(&[
                "websocket handshake",
                "websocket upgrade",
                "websocket response",
            ]) =>
            {
                return ("ws", code("unexpected status: "));
            }
            _ if has(&[
                "dns lookup",
                "failed to lookup",
                "resolve ",
                "name or service not known",
                "no such host",
                "name resolution",
            ]) =>
            {
                "node_dns"
            }
            _ if has(&["connection refused", "os error 111"]) => "refused",
            _ if has(&["network is unreachable", "no route to host"]) => "unreachable",
            _ if has(&["certificate", "certinvalid"]) && text.contains("expired") => "expired_cert",
            _ if has(&["certificate", "unknownissuer", "unknown issuer"]) => "cert",
            _ if has(&[
                "authentication failed",
                "authentication rejected",
                "unauthorized",
                "auth failed",
                "invalid password",
            ]) =>
            {
                "auth"
            }
            _ if has(&[
                "tls handshake",
                "tls alert",
                "handshakefailure",
                "tls error",
            ]) =>
            {
                "node_tls"
            }
            Security => "node_tls",
            Connect => "connect",
            ProtocolOpen => "protocol",
            OwnerAcquire => "owner",
        };
        (reason, None)
    }

    pub(crate) fn error_kind(&self) -> &'static str {
        if self.timed_out {
            return "timeout";
        }
        match self.stage {
            NativeTcpProbeStage::Security | NativeTcpProbeStage::TargetSecurity => "tls_error",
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

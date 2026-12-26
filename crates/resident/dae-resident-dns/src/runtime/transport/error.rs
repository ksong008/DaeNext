use std::fmt;
use std::net::SocketAddr;

use super::{ProxyDnsRequestError, ProxyDnsRequestFailure, ProxyDnsRequestStage};

#[derive(Debug)]
pub enum ResidentDnsTransportError {
    Message(String),
    TargetConnect(String),
    Refresh(String),
    ResponseTimeout(String),
    Protocol(String),
    UdpTruncated(SocketAddr),
    UdpIdExhausted,
    Proxy(ProxyDnsRequestError),
}

impl ResidentDnsTransportError {
    pub fn message(error: impl Into<String>) -> Self {
        Self::Message(error.into())
    }

    pub fn proxy(error: ProxyDnsRequestError) -> Self {
        Self::Proxy(error)
    }

    pub fn response_timeout(error: impl Into<String>) -> Self {
        Self::ResponseTimeout(error.into())
    }

    pub fn refresh(error: impl Into<String>) -> Self {
        Self::Refresh(error.into())
    }

    pub fn protocol(error: impl Into<String>) -> Self {
        Self::Protocol(error.into())
    }

    pub fn udp_truncated(target: SocketAddr) -> Self {
        Self::UdpTruncated(target)
    }

    pub fn combined_attempts(context: &str, first: Self, retry: Self) -> Self {
        let invalidates_stale_target =
            first.invalidates_stale_target() && retry.invalidates_stale_target();
        let upstream_failed = first.allows_stale_response() && retry.allows_stale_response();
        let detail = format!("{context} failed after {first}: {retry}");
        if invalidates_stale_target {
            Self::TargetConnect(detail)
        } else if upstream_failed {
            Self::ResponseTimeout(detail)
        } else {
            Self::Message(detail)
        }
    }

    pub(crate) fn allows_stale_response(&self) -> bool {
        match self {
            // Only the UDP branch of tcp+udp uses this error. The combined
            // result still requires a TCP failure eligible for stale fallback.
            Self::TargetConnect(_) | Self::ResponseTimeout(_) | Self::UdpTruncated(_) => true,
            Self::Proxy(error) => matches!(
                (error.stage(), error.failure()),
                (
                    ProxyDnsRequestStage::Connect
                        | ProxyDnsRequestStage::Send
                        | ProxyDnsRequestStage::Read,
                    ProxyDnsRequestFailure::Network | ProxyDnsRequestFailure::Deadline
                )
            ),
            _ => false,
        }
    }

    pub fn allows_next_candidate(&self) -> bool {
        match self {
            Self::Message(_) | Self::UdpIdExhausted => true,
            Self::TargetConnect(_) => true,
            Self::Refresh(_) => false,
            Self::ResponseTimeout(_) => true,
            Self::Protocol(_) => false,
            Self::UdpTruncated(_) => true,
            Self::Proxy(error) => match (error.stage(), error.failure()) {
                (ProxyDnsRequestStage::Cleanup, _) => false,
                (_, ProxyDnsRequestFailure::Network) => true,
                (ProxyDnsRequestStage::Connect, ProxyDnsRequestFailure::Deadline) => true,
                _ => false,
            },
        }
    }

    pub fn invalidates_stale_target(&self) -> bool {
        match self {
            Self::Message(_) | Self::UdpIdExhausted => false,
            Self::TargetConnect(_) => true,
            Self::Refresh(_) => false,
            Self::ResponseTimeout(_) | Self::Protocol(_) => false,
            Self::UdpTruncated(_) => false,
            Self::Proxy(error) => {
                error.stage() == ProxyDnsRequestStage::Connect
                    && matches!(
                        error.failure(),
                        ProxyDnsRequestFailure::Network | ProxyDnsRequestFailure::Deadline
                    )
            }
        }
    }

    pub const fn is_udp_truncated(&self) -> bool {
        matches!(self, Self::UdpTruncated(_))
    }
}

impl fmt::Display for ResidentDnsTransportError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Message(error)
            | Self::TargetConnect(error)
            | Self::Refresh(error)
            | Self::ResponseTimeout(error)
            | Self::Protocol(error) => formatter.write_str(error),
            Self::UdpIdExhausted => formatter.write_str("DNS UDP request id space is quarantined"),
            Self::UdpTruncated(target) => write!(formatter, "{target} UDP response truncated"),
            Self::Proxy(error) => error.fmt(formatter),
        }
    }
}

impl std::error::Error for ResidentDnsTransportError {}

#[cfg(all(test, feature = "dns-runtime-tests"))]
#[path = "../../../tests/unit/runtime/transport/error.rs"]
mod tests;

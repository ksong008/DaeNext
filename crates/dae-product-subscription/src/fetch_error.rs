use serde_json::{Value, json};
use std::io;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SubscriptionFetchFailureKind {
    InvalidSource,
    TlsUnknownIssuer,
    TlsCertificate,
    Dns,
    Connect,
    Timeout,
    HttpStatus,
    Redirect,
    ContentDecode,
    ResponseTooLarge,
    AccessDenied,
    ControlBusy,
    ControlUnavailable,
    SourceIo,
}

impl SubscriptionFetchFailureKind {
    fn code(self) -> &'static str {
        match self {
            Self::InvalidSource => "invalid_source",
            Self::TlsUnknownIssuer => "tls_unknown_issuer",
            Self::TlsCertificate => "tls_certificate",
            Self::Dns => "dns",
            Self::Connect => "connect",
            Self::Timeout => "timeout",
            Self::HttpStatus => "http_status",
            Self::Redirect => "redirect",
            Self::ContentDecode => "content_decode",
            Self::ResponseTooLarge => "response_too_large",
            Self::AccessDenied => "access_denied",
            Self::ControlBusy => "control_busy",
            Self::ControlUnavailable => "control_unavailable",
            Self::SourceIo => "source_io",
        }
    }

    fn message(self) -> &'static str {
        match self {
            Self::InvalidSource => "subscription source is invalid",
            Self::TlsUnknownIssuer => {
                "subscription TLS certificate is not issued by a trusted authority"
            }
            Self::TlsCertificate => "subscription TLS certificate validation failed",
            Self::Dns => "subscription endpoint name could not be resolved",
            Self::Connect => "subscription endpoint connection failed",
            Self::Timeout => "subscription fetch timed out",
            Self::HttpStatus => "subscription server returned an unsuccessful HTTP status",
            Self::Redirect => "subscription redirect was rejected",
            Self::ContentDecode => "subscription response content could not be decoded",
            Self::ResponseTooLarge => "subscription response exceeds the configured size limit",
            Self::AccessDenied => "subscription source access was denied",
            Self::ControlBusy => "subscription fetch capacity is currently busy",
            Self::ControlUnavailable => "subscription fetch service is unavailable",
            Self::SourceIo => "subscription source could not be read",
        }
    }

    fn retryable(self) -> bool {
        matches!(
            self,
            Self::Dns
                | Self::Connect
                | Self::Timeout
                | Self::HttpStatus
                | Self::ControlBusy
                | Self::ControlUnavailable
                | Self::SourceIo
        )
    }

    fn from_code(code: &str) -> Option<Self> {
        Some(match code {
            "invalid_source" => Self::InvalidSource,
            "tls_unknown_issuer" => Self::TlsUnknownIssuer,
            "tls_certificate" => Self::TlsCertificate,
            "dns" => Self::Dns,
            "connect" => Self::Connect,
            "timeout" => Self::Timeout,
            "http_status" => Self::HttpStatus,
            "redirect" => Self::Redirect,
            "content_decode" => Self::ContentDecode,
            "response_too_large" => Self::ResponseTooLarge,
            "access_denied" => Self::AccessDenied,
            "control_busy" => Self::ControlBusy,
            "control_unavailable" => Self::ControlUnavailable,
            "source_io" => Self::SourceIo,
            _ => return None,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubscriptionFetchFailure {
    kind: SubscriptionFetchFailureKind,
}

impl SubscriptionFetchFailure {
    pub fn from_io_error(error: &io::Error) -> Self {
        let message = error.to_string().to_ascii_lowercase();
        let tls_kind = tls_client_error(error).map(|error| error.kind());
        let kind = if tls_kind == Some(dae_tls::TlsClientErrorKind::UnknownIssuer)
            || message.contains("unknownissuer")
            || message.contains("unknown ca")
            || message.contains("unable to get local issuer")
        {
            SubscriptionFetchFailureKind::TlsUnknownIssuer
        } else if matches!(
            tls_kind,
            Some(
                dae_tls::TlsClientErrorKind::HostnameMismatch
                    | dae_tls::TlsClientErrorKind::Expired
                    | dae_tls::TlsClientErrorKind::NotYetValid
                    | dae_tls::TlsClientErrorKind::Certificate
            )
        ) || message.contains("invalid peer certificate")
            || message.contains("certificate validation")
            || message.contains("certificate verify failed")
            || message.contains("certificate verify error")
        {
            SubscriptionFetchFailureKind::TlsCertificate
        } else if message.contains("redirect") {
            SubscriptionFetchFailureKind::Redirect
        } else if message.contains("returned http") {
            SubscriptionFetchFailureKind::HttpStatus
        } else if message.contains("not utf-8")
            || message.contains("content-encoding")
            || message.contains("chunked body")
            || message.contains("brotli")
            || message.contains("gzip")
        {
            SubscriptionFetchFailureKind::ContentDecode
        } else if message.contains("exceeds") && message.contains("subscription") {
            SubscriptionFetchFailureKind::ResponseTooLarge
        } else if message.contains("resolve tcp endpoint")
            || message.contains("resolved to no socket addresses")
            || message.contains("lookup address")
        {
            SubscriptionFetchFailureKind::Dns
        } else if message.contains("control runtime is busy")
            || error.kind() == io::ErrorKind::WouldBlock
        {
            SubscriptionFetchFailureKind::ControlBusy
        } else if error.kind() == io::ErrorKind::NotConnected {
            SubscriptionFetchFailureKind::ControlUnavailable
        } else if error.kind() == io::ErrorKind::TimedOut {
            SubscriptionFetchFailureKind::Timeout
        } else if matches!(
            error.kind(),
            io::ErrorKind::ConnectionRefused
                | io::ErrorKind::ConnectionReset
                | io::ErrorKind::ConnectionAborted
                | io::ErrorKind::AddrNotAvailable
                | io::ErrorKind::NetworkUnreachable
                | io::ErrorKind::HostUnreachable
        ) {
            SubscriptionFetchFailureKind::Connect
        } else if error.kind() == io::ErrorKind::InvalidInput {
            SubscriptionFetchFailureKind::InvalidSource
        } else if error.kind() == io::ErrorKind::PermissionDenied {
            SubscriptionFetchFailureKind::AccessDenied
        } else {
            SubscriptionFetchFailureKind::SourceIo
        };
        Self { kind }
    }

    pub fn message(&self) -> &'static str {
        self.kind.message()
    }

    pub fn code(&self) -> &'static str {
        self.kind.code()
    }

    pub fn from_code(code: &str) -> Option<Self> {
        SubscriptionFetchFailureKind::from_code(code).map(|kind| Self { kind })
    }

    pub fn response_value(&self) -> Value {
        json!({
            "code": self.kind.code(),
            "message": self.kind.message(),
            "retryable": self.kind.retryable(),
        })
    }
}

fn tls_client_error(error: &io::Error) -> Option<&dae_tls::TlsClientError> {
    let inner = error.get_ref()?;
    let mut current: Option<&(dyn std::error::Error + 'static)> = Some(inner);
    while let Some(candidate) = current {
        if let Some(error) = candidate.downcast_ref::<dae_tls::TlsClientError>() {
            return Some(error);
        }
        current = candidate.source();
    }
    None
}

#[cfg(test)]
#[path = "../tests/unit/fetch_error/tests.rs"]
mod tests;

use std::io;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TlsClientErrorKind {
    UnknownIssuer,
    HostnameMismatch,
    Expired,
    NotYetValid,
    Certificate,
    Protocol,
    Io,
}

#[derive(Debug)]
pub struct TlsClientError {
    kind: TlsClientErrorKind,
    detail: String,
}

impl TlsClientError {
    pub(crate) fn from_rustls(error: io::Error) -> io::Error {
        use rustls::{CertificateError as Cert, Error as Tls};
        let kind = match error
            .get_ref()
            .and_then(|source| source.downcast_ref::<Tls>())
        {
            Some(Tls::InvalidCertificate(Cert::UnknownIssuer)) => TlsClientErrorKind::UnknownIssuer,
            Some(Tls::InvalidCertificate(
                Cert::NotValidForName | Cert::NotValidForNameContext { .. },
            )) => TlsClientErrorKind::HostnameMismatch,
            Some(Tls::InvalidCertificate(Cert::Expired | Cert::ExpiredContext { .. })) => {
                TlsClientErrorKind::Expired
            }
            Some(Tls::InvalidCertificate(Cert::NotValidYet | Cert::NotValidYetContext { .. })) => {
                TlsClientErrorKind::NotYetValid
            }
            Some(Tls::InvalidCertificate(_)) => TlsClientErrorKind::Certificate,
            Some(_) => TlsClientErrorKind::Protocol,
            None => TlsClientErrorKind::Io,
        };
        io::Error::new(
            error.kind(),
            Self {
                kind,
                detail: format!("rustls TLS handshake: {error}"),
            },
        )
    }

    pub const fn kind(&self) -> TlsClientErrorKind {
        self.kind
    }
}

impl std::fmt::Display for TlsClientError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.detail)
    }
}

impl std::error::Error for TlsClientError {}

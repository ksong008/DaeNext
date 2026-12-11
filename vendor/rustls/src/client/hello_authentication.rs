use crate::Error;
use crate::crypto::ActiveKeyExchange;

/// Per-connection authentication of the emitted TLS 1.3 ClientHello.
///
/// The input includes the handshake header and a zeroed 32-byte session ID.
/// Implementations must bind authentication to the supplied active key share.
/// Create a fresh authenticator and client configuration for each connection.
/// ECH, resumption and HelloRetryRequest are rejected while this hook is active.
pub trait ClientHelloAuthentication: core::fmt::Debug + Send + Sync {
    /// Return the authenticated session ID for this exact ClientHello.
    fn authenticate(
        &self,
        exchange: &dyn ActiveKeyExchange,
        hello: &[u8],
    ) -> Result<[u8; 32], Error>;

    /// Record the exact ServerHello handshake bytes before certificate verification.
    fn server_hello(&self, hello: &[u8]) -> Result<(), Error>;
}

#[cfg(all(test, feature = "aws_lc_rs", feature = "std"))]
mod tests;

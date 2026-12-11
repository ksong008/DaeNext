use dae_outbound_quic::runtime_tls::{QuicClientHelloProfile, QuicClientPolicy};

use super::*;

pub(super) fn xhttp_h3_tls_policy(
    endpoint: &ResidentXhttpEndpointPlan,
    tls_provider: ResidentXhttpQuicTlsProvider,
) -> Result<QuicClientPolicy, String> {
    let profile = match tls_provider {
        ResidentXhttpQuicTlsProvider::Boring => QuicClientHelloProfile::Generic,
        ResidentXhttpQuicTlsProvider::Rustls => QuicClientHelloProfile::Generic,
        ResidentXhttpQuicTlsProvider::RustlsChrome => QuicClientHelloProfile::Chrome,
        ResidentXhttpQuicTlsProvider::RustlsChromeHybrid => QuicClientHelloProfile::ChromeHybrid,
        ResidentXhttpQuicTlsProvider::ChromeBoring => QuicClientHelloProfile::Chrome,
        ResidentXhttpQuicTlsProvider::ChromeBoringHybrid => QuicClientHelloProfile::ChromeHybrid,
        ResidentXhttpQuicTlsProvider::Chrome152 => QuicClientHelloProfile::Chrome152,
        ResidentXhttpQuicTlsProvider::RustlsChrome152 => QuicClientHelloProfile::Chrome152,
    };
    QuicClientPolicy::new([b"h3".as_slice()])
        .map(|policy| {
            policy
                .allow_insecure(endpoint.allow_insecure)
                .zero_rtt(false)
                .client_hello_profile(profile)
        })
        .map_err(|err| format!("build xHTTP H3 QUIC TLS policy: {err}"))
}

#[cfg(test)]
#[path = "h3_boring_tls_tests.rs"]
pub mod tests;

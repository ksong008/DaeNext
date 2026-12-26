pub use dialer::http_proxy::{application_protocol, contract, link};
pub mod dataplane {
    pub use stream::http_proxy::dataplane::*;
}
pub mod request {
    pub use stream::http_proxy::request::*;
}

#[cfg(any(test, feature = "test-support"))]
#[path = "../tests/support/http_proxy/tls_dataplane.rs"]
mod tls_dataplane;

pub use dialer::http_proxy::{EffectiveHttpProxyApplicationProtocol, HTTP_1_1_ALPN};
pub use dialer::http_proxy::{HttpProxyLink, HttpScheme};
pub use stream::http_proxy::{
    HttpConnectExchangeReport, HttpConnectOptions, HttpForwardRequest, HttpTransportMode,
    connect_exchange, connect_exchange_over_stream,
};
#[cfg(any(test, feature = "test-support"))]
pub use tls_dataplane::{HttpsProxyTlsExchangeReport, connect_exchange_over_tls_stream};

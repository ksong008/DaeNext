use super::*;
pub fn async_tls_underlay_name(_client: &AsyncVlessTlsClient) -> &'static str {
    "rustls"
}

pub fn async_resident_tls_underlay_name(client: &AsyncResidentTlsClient) -> &'static str {
    async_tls_underlay_name(client)
}

use std::borrow::Cow;

pub mod error;
pub mod http;
pub mod normalize;
pub mod packet;
mod quic;
pub mod stream;
pub mod tls;

pub use error::{SniffingError, is_sniffing_error};
pub use http::{sniff_http, sniff_http_host};
pub use normalize::{normalize_domain, normalize_domain_cow};
pub use packet::{
    PACKET_SNIFFER_MAX_BUFFERED_BYTES, PACKET_SNIFFER_MAX_CHUNKS, PacketSniffer, sniff_udp_datagram,
};
pub use quic::{QuicInitialSni, QuicInitialSniffer};
pub use stream::TcpSniffBuffer;
pub use tls::{sniff_tls, sniff_tls_sni};

pub fn sniff_tcp(data: &[u8]) -> Result<String, SniffingError> {
    sniff_tcp_cow(data).map(Cow::into_owned)
}

pub fn sniff_tcp_cow(data: &[u8]) -> Result<Cow<'_, str>, SniffingError> {
    match sniff_tls_sni(data) {
        Ok(domain) => return Ok(normalize_domain_cow(domain)),
        Err(SniffingError::NotApplicable) => {}
        Err(SniffingError::NeedMore) => {
            return Err(SniffingError::Message(
                "sniffing error: need more: sniffing error: not applicable: context deadline exceeded"
                    .to_owned(),
            ));
        }
        Err(err) => return Err(err),
    }

    sniff_http_host(data).map(normalize_domain_cow)
}

#[cfg(test)]
#[path = "../tests/unit/sniffing.rs"]
mod tests;

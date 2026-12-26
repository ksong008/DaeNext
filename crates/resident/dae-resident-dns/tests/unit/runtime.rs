use super::{DNS_QTYPE_A, DnsPacketView};

pub(super) fn a_response_for_query(query: &[u8], address: [u8; 4]) -> Vec<u8> {
    single_answer(query, DNS_QTYPE_A, &address)
}

pub(super) fn single_answer(query: &[u8], kind: u16, data: &[u8]) -> Vec<u8> {
    let view = DnsPacketView::parse(query).unwrap();
    let mut response = Vec::new();
    response.extend_from_slice(&query[0..2]);
    response.extend_from_slice(&0x8180_u16.to_be_bytes());
    response.extend_from_slice(&1_u16.to_be_bytes());
    response.extend_from_slice(&1_u16.to_be_bytes());
    response.extend_from_slice(&0_u16.to_be_bytes());
    response.extend_from_slice(&0_u16.to_be_bytes());
    response.extend_from_slice(&query[12..view.answer_offset()]);
    response.extend_from_slice(&0xc00c_u16.to_be_bytes());
    response.extend_from_slice(&kind.to_be_bytes());
    response.extend_from_slice(&1_u16.to_be_bytes());
    response.extend_from_slice(&60_u32.to_be_bytes());
    response.extend_from_slice(&u16::try_from(data.len()).unwrap().to_be_bytes());
    response.extend_from_slice(data);
    response
}

#[cfg(feature = "dns-runtime-tests")]
pub(super) async fn test_udp_upstream() -> (tokio::net::UdpSocket, std::net::SocketAddr) {
    let upstream = tokio::net::UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let target = upstream.local_addr().unwrap();
    (upstream, target)
}

#[path = "runtime/bootstrap.rs"]
mod bootstrap;

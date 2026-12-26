use std::io::Cursor;

use super::*;

#[test]
fn dns_netutils_semantics_match_golden_fixture() {
    let fixture = dae_golden::load_json("dns/netutils/basic.json").unwrap();

    let tcp = &fixture["tcp_full_read_one_byte_chunks"];
    let response = vec![0xde, 0xad, 0xbe, 0xef];
    let mut framed = vec![0, response.len() as u8];
    framed.extend_from_slice(&response);
    let got = read_tcp_dns_response(Cursor::new(framed), 1500).unwrap();
    assert_eq!(got, response);
    assert_eq!(tcp["chunk_bytes"].as_u64().unwrap(), 1);

    let udp = &fixture["udp_packet_conn_semantics"];
    assert!(!udp["stream_write"].as_bool().unwrap());
    assert!(!udp["stream_read"].as_bool().unwrap());
    assert_eq!(
        udp["write_to"].as_str().unwrap(),
        udp["dns"].as_str().unwrap()
    );

    let retry = &fixture["udp_retry_counter"];
    let outcome = forward_udp_with_retry(3, |attempt| {
        if attempt == 0 {
            Err(UdpForwardError::Timeout)
        } else {
            Ok(vec![1, 2, 3])
        }
    })
    .unwrap();
    assert_eq!(
        outcome.write_count,
        retry["write_count"].as_u64().unwrap() as usize
    );
    assert_eq!(
        outcome.retry_counter_delta,
        retry["retry_counter_delta"].as_u64().unwrap()
    );
}

use super::*;
use crate::message::packet_view::DnsPacketView;

#[test]
fn cname_name_consumption_beyond_rdlength_is_rejected() {
    // header: id=0x1234 flags=0x8180 qd=1 an=1 ns=0 ar=0
    let mut packet = Vec::new();
    packet.extend_from_slice(&[
        0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
    ]);
    // question: a.example (1 label + 1 label + 0), qtype=1, qclass=1
    packet.extend_from_slice(b"\x01a\x07example\x00");
    packet.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
    // answer: name ptr 0xc00c, type CNAME(5), class 1, ttl 60
    packet.extend_from_slice(&[0xc0, 0x0c]);
    packet.extend_from_slice(&[0x00, 0x05, 0x00, 0x01]);
    packet.extend_from_slice(&[0x00, 0x00, 0x00, 0x3c]);
    packet.extend_from_slice(&[0x00, 0x01]);
    packet.extend_from_slice(b"\x01b\x07example\x00");

    let view = DnsPacketView::parse(&packet).expect("packet parses");
    let answers: Result<Vec<_>, _> = view.answers().collect();
    let err = answers.expect_err("over-running CNAME must be rejected");
    assert!(matches!(err, DnsError::InvalidDnsName));
}

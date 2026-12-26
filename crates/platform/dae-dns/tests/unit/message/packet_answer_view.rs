use super::*;
use crate::active::build_active_dns_a_response;
use crate::message::packet_view::DnsPacketView;
use crate::message::{DnsAnswer, decode_hex, parse_message};
use std::net::{IpAddr, Ipv4Addr};

#[test]
fn answer_view_matches_packed_cname_golden() {
    let fixture = dae_golden::load_json("dns/packed_response/basic.json").unwrap();
    let cname = &fixture["cname_restore"];
    let packet = decode_hex(cname["packed_hex"].as_str().unwrap()).unwrap();
    assert_answer_view_parity(&packet);

    let view = DnsPacketView::parse(&packet).unwrap();
    let answers: Vec<DnsPacketAnswerView<'_>> = view
        .answers()
        .collect::<Result<Vec<_>, _>>()
        .expect("packet answer view");
    assert_eq!(answers.len(), 2);
    assert_eq!(answers[0].kind(), "CNAME");
    assert_eq!(answers[0].ttl(), 60);
    assert!(
        answers[0]
            .cname_target()
            .unwrap()
            .canonical_eq_ignore_ascii_case(cname["target"].as_str().unwrap())
            .unwrap()
    );
    assert_eq!(
        answers[1].ip().map(|ip| ip.to_string()),
        Some(cname["target_ip"].as_str().unwrap().to_owned())
    );
}

#[test]
fn answer_view_matches_compressed_a_and_aaaa() {
    let query = [
        0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x07, b'e', b'x',
        b'a', b'm', b'p', b'l', b'e', 0x03, b'c', b'o', b'm', 0x00, 0x00, 0x01, 0x00, 0x01,
    ];
    let a_response =
        build_active_dns_a_response(&query, Ipv4Addr::new(203, 0, 113, 54), 30).unwrap();
    assert_answer_view_parity(&a_response);

    let a_view = DnsPacketView::parse(&a_response).unwrap();
    let a_answers: Vec<DnsPacketAnswerView<'_>> =
        a_view.answers().collect::<Result<Vec<_>, _>>().unwrap();
    assert_eq!(a_answers[0].kind(), "A");
    assert_eq!(a_answers[0].ttl(), 30);
    assert_eq!(
        a_answers[0].ip(),
        Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 54)))
    );

    let aaaa_response = [
        0x33, 0x33, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x07, b'e', b'x',
        b'a', b'm', b'p', b'l', b'e', 0x03, b'c', b'o', b'm', 0x00, 0x00, 0x1c, 0x00, 0x01, 0xc0,
        0x0c, 0x00, 0x1c, 0x00, 0x01, 0x00, 0x00, 0x00, 0x78, 0x00, 0x10, 0x20, 0x01, 0x0d, 0xb8,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
    ];
    assert_answer_view_parity(&aaaa_response);
    let aaaa_view = DnsPacketView::parse(&aaaa_response).unwrap();
    let aaaa_answers: Vec<DnsPacketAnswerView<'_>> =
        aaaa_view.answers().collect::<Result<Vec<_>, _>>().unwrap();
    assert_eq!(aaaa_answers[0].kind(), "AAAA");
    assert_eq!(aaaa_answers[0].ttl(), 120);
    assert_eq!(aaaa_answers[0].ip().unwrap().to_string(), "2001:db8::1");
}

fn assert_answer_view_parity(packet: &[u8]) {
    let owned = parse_message(packet).expect("owned dns parse");
    let view = DnsPacketView::parse(packet).expect("packet dns view");
    assert_eq!(view.answer_count(), owned.answers.len());
    let viewed: Vec<DnsPacketAnswerView<'_>> = view
        .answers()
        .collect::<Result<Vec<_>, _>>()
        .expect("packet answer view");
    assert_eq!(viewed.len(), owned.answers.len());

    for (owned, viewed) in owned.answers.iter().zip(viewed.iter()) {
        assert_eq!(viewed.ttl(), owned.ttl());
        assert_eq!(viewed.ip(), owned.ip());
        assert_eq!(viewed.kind(), owned.kind());
        match owned {
            DnsAnswer::A { name, .. }
            | DnsAnswer::Aaaa { name, .. }
            | DnsAnswer::Other { name, .. } => {
                assert!(viewed.name().canonical_eq_ignore_ascii_case(name).unwrap());
            }
            DnsAnswer::Cname { name, target, .. } => {
                assert!(viewed.name().canonical_eq_ignore_ascii_case(name).unwrap());
                assert!(
                    viewed
                        .cname_target()
                        .unwrap()
                        .canonical_eq_ignore_ascii_case(target)
                        .unwrap()
                );
            }
        }
    }
}

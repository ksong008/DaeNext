use super::*;
use crate::{DnsPacketView, build_response_cache_plan_from_packet, parse_message};

fn name(last: usize) -> Vec<u8> {
    let mut out = Vec::new();
    for n in [63, 63, 63, last] {
        out.push(n as u8);
        out.extend(vec![b'a'; n]);
    }
    out.push(0);
    out
}
#[test]
fn expanded_name_limits_apply_across_compression_and_scopes() {
    for last in [61, 62, 63] {
        let mut wire = name(last);
        let valid = last == 61; // 255 including root and label lengths
        assert_eq!(scan_dns_name(&wire, 0, wire.len(), false).is_ok(), valid);
        let ptr = wire.len();
        wire.extend([0xc0, 0]);
        assert_eq!(scan_dns_name(&wire, ptr, wire.len(), true).is_ok(), valid);
        assert!(scan_dns_name(&wire, ptr, ptr + 1, true).is_err());
        assert!(scan_dns_name(&wire, ptr, wire.len(), false).is_err());
        // An extra label before a pointer must count towards the same budget.
        let extra = wire.len();
        wire.extend([1, b'x', 0xc0, 0]);
        assert!(scan_dns_name(&wire, extra, wire.len(), true).is_err());
    }
    assert_eq!(scan_dns_name(&[0], 0, 1, false).unwrap(), 1);
    assert!(matches!(
        scan_dns_name(&[0xc0, 0], 0, 2, true),
        Err(DnsError::CompressionLoop)
    ));
    assert!(scan_dns_name(&[0xc0, 99], 0, 2, true).is_err());
}

#[test]
fn compressed_wire_bytes_do_not_consume_the_expanded_name_budget() {
    // Replacing the root with a two-byte pointer makes the encoding 256 B,
    // while the expanded name remains exactly 255 B.
    let mut packet = vec![0];
    packet.extend_from_slice(&name(61)[..254]);
    packet.extend([0xc0, 0]);
    assert_eq!(scan_dns_name(&packet, 1, packet.len(), true).unwrap(), 257);
    assert_eq!(NameLabels::new(&packet, 1, packet.len(), true).count(), 4);

    // Each pointer follows a prefix: the budget must survive every jump.
    let suffix = packet.len();
    packet.extend([1, b'b', 0xc0, 0]);
    let prefix = packet.len();
    packet.extend_from_slice(&name(59)[..252]);
    packet.extend([0xc0 | ((suffix >> 8) as u8), suffix as u8]);
    assert!(scan_dns_name(&packet, prefix, packet.len(), true).is_ok());
    let extra = packet.len();
    packet.extend([1, b'x', 0xc0 | ((prefix >> 8) as u8), prefix as u8]);
    assert!(scan_dns_name(&packet, extra, packet.len(), true).is_err());
    assert!(NameLabels::new(&packet, extra, packet.len(), true).any(|label| label.is_err()));
}
#[test]
fn all_question_and_answer_parsers_reject_overlong_names() {
    for last in [61, 62, 63] {
        let valid = last == 61;
        let mut query = vec![0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        query.extend(name(last));
        query.extend([0, 1, 0, 1]);
        assert_eq!(DnsPacketView::parse(&query).is_ok(), valid);
        assert_eq!(parse_message(&query).is_ok(), valid);
        // Valid short question, compressed answer owner pointing into RDATA.
        let mut response = vec![
            0, 1, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0, 1, b'x', 0, 0, 1, 0, 1, 0xc0, 31, 0, 16, 0,
            1, 0, 0, 0, 60,
        ];
        let wire = name(last);
        response.extend((wire.len() as u16).to_be_bytes());
        response.extend(wire);
        let view = DnsPacketView::parse(&response).unwrap();
        assert_eq!(view.answers().next().unwrap().is_ok(), valid);
        assert_eq!(parse_message(&response).is_ok(), valid);
        assert_eq!(
            build_response_cache_plan_from_packet(0, &response, None).is_ok(),
            valid
        );
        // CNAME target uses the same limit, even with a short owner.
        response[20] = 12;
        response[22] = 5;
        assert_eq!(
            DnsPacketView::parse(&response)
                .unwrap()
                .answers()
                .next()
                .unwrap()
                .is_ok(),
            valid
        );
    }
}

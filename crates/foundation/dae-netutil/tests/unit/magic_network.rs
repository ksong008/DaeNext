use super::*;

#[test]
fn magic_network_roundtrip_matches_golden_fixture() {
    let fixture = dae_golden::load_json("abi/magic_network/mark_mptcp.json").unwrap();

    for case in fixture["cases"].as_array().unwrap() {
        let input = &case["input"];
        let want = &case["want"];
        let network = input["network"].as_str().unwrap();
        let mark = input["mark"].as_u64().unwrap() as u32;
        let mptcp = input["mptcp"].as_bool().unwrap();

        let encoded = encode_magic_network(network, mark, mptcp).unwrap();
        assert_eq!(hex_encode(&encoded), want["encoded_hex"].as_str().unwrap());

        let parsed = parse_magic_network(&encoded).unwrap();
        assert_eq!(
            parsed.network_str().unwrap(),
            want["parsed"]["network"].as_str().unwrap()
        );
        assert_eq!(parsed.mark, want["parsed"]["mark"].as_u64().unwrap() as u32);
        assert_eq!(parsed.mptcp, want["parsed"]["mptcp"].as_bool().unwrap());
    }
}

#[test]
fn explicit_encoding_modes_keep_plain_and_framed_golden_vectors() {
    let plain = encode_magic_network_with_encoding(
        "tcp",
        0,
        false,
        MagicNetworkEncoding::PlainWhenEligible,
    )
    .unwrap();
    assert_eq!(plain, b"tcp");

    let framed =
        encode_magic_network_with_encoding("tcp", 0, false, MagicNetworkEncoding::Framed).unwrap();
    assert_eq!(hex_encode(&framed), "00037463700000000000");
    assert_eq!(
        parse_magic_network(&framed).unwrap(),
        MagicNetwork {
            network: b"tcp".to_vec(),
            mark: 0,
            mptcp: false,
        }
    );
}

#[test]
fn length_vec_and_slice_apis_emit_identical_framed_bytes() {
    let expected = encode_magic_network_with_encoding(
        b"udp\xff".as_slice(),
        u32::MAX,
        true,
        MagicNetworkEncoding::Framed,
    )
    .unwrap();
    let len = magic_network_encoded_len(
        b"udp\xff".as_slice(),
        u32::MAX,
        true,
        MagicNetworkEncoding::Framed,
    )
    .unwrap();
    assert_eq!(len, expected.len());

    let mut appended = b"prefix".to_vec();
    let written = write_magic_network_to_vec(
        b"udp\xff".as_slice(),
        u32::MAX,
        true,
        MagicNetworkEncoding::Framed,
        &mut appended,
    )
    .unwrap();
    assert_eq!(written, len);
    assert_eq!(&appended[b"prefix".len()..], expected);

    let mut slice = vec![0xa5; len + 1];
    let written = write_magic_network_to_slice(
        b"udp\xff".as_slice(),
        u32::MAX,
        true,
        MagicNetworkEncoding::Framed,
        &mut slice,
    )
    .unwrap();
    assert_eq!(written, len);
    assert_eq!(&slice[..len], expected);
    assert_eq!(slice[len], 0xa5);
}

#[test]
fn framed_length_and_output_capacity_are_bounded_explicitly() {
    let max_network = vec![b'x'; u8::MAX as usize];
    assert_eq!(
        magic_network_encoded_len(&max_network, 0, false, MagicNetworkEncoding::Framed,).unwrap(),
        max_network.len() + MAGIC_NETWORK_FRAME_OVERHEAD
    );

    let oversized = vec![b'x'; u8::MAX as usize + 1];
    assert_eq!(
        magic_network_encoded_len(&oversized, 0, false, MagicNetworkEncoding::Framed,),
        Err(MagicNetworkError::NetworkTooLong {
            len: oversized.len()
        })
    );
    assert_eq!(
        magic_network_encoded_len(
            &oversized,
            0,
            false,
            MagicNetworkEncoding::PlainWhenEligible,
        )
        .unwrap(),
        oversized.len()
    );

    let mut short = [0_u8; 9];
    assert_eq!(
        write_magic_network_to_slice("tcp", 0, false, MagicNetworkEncoding::Framed, &mut short,),
        Err(MagicNetworkError::OutputTooSmall {
            needed: 10,
            available: 9,
        })
    );
}

#[test]
fn parser_keeps_netproxy_edge_cases() {
    assert_eq!(
        parse_magic_network(b"").unwrap(),
        MagicNetwork {
            network: Vec::new(),
            mark: 0,
            mptcp: false
        }
    );
    assert_eq!(
        parse_magic_network(&[1, 0]),
        Err(MagicNetworkError::UnknownEncoding)
    );

    let mut encoded = encode_magic_network("tcp", 1, false).unwrap();
    encoded.extend_from_slice(b"trailing");
    assert_eq!(parse_magic_network(&encoded).unwrap().mark, 1);

    let plain = parse_magic_network(b"tcp\xff").unwrap();
    assert_eq!(plain.network, b"tcp\xff");
}

#[test]
fn control_char_networks_roundtrip_through_the_encoded_form() {
    // Networks that are not plaintext-eligible (leading control char,
    // embedded control byte) must be encoded and must decode back to the
    // exact original bytes. Before the fix, a leading control char was
    // emitted as plaintext but the parser refused to treat it as
    // plaintext, breaking the round-trip.
    let cases: &[&[u8]] = &[
        b"\x01tcp",
        b"\x00udp",
        b"\x1b",
        b"tcp\x00",
        b"a\x01b",
        b"\xc2\x80tcp", // U+0080 (C1 control) as first char
    ];
    for network in cases {
        let encoded = encode_magic_network(*network, 0, false).unwrap();
        assert_ne!(&encoded, network, "non-plaintext network must be encoded");
        let parsed = parse_magic_network(&encoded).unwrap();
        assert_eq!(parsed.network, *network, "round-trip for {network:?}");
        assert_eq!(parsed.mark, 0);
        assert!(!parsed.mptcp);
    }

    // mark/mptcp ride along the encoded form for these networks too.
    let encoded = encode_magic_network(b"\x01tcp", 7, true).unwrap();
    let parsed = parse_magic_network(&encoded).unwrap();
    assert_eq!(parsed.network, b"\x01tcp");
    assert_eq!(parsed.mark, 7);
    assert!(parsed.mptcp);
}

#[test]
fn plaintext_with_control_chars_is_no_longer_parsed_as_plaintext() {
    // The plaintext form is only produced for control-free networks, so a
    // plaintext-looking input that contains a control byte must not be
    // accepted as plaintext (it would otherwise be ambiguous); it must be
    // decoded from the encoded layout instead.
    assert_eq!(
        parse_magic_network(b"tcp\x00"),
        Err(MagicNetworkError::UnknownEncoding)
    );
    assert_eq!(
        parse_magic_network(b"\xff\xfe"),
        Err(MagicNetworkError::UnknownEncoding)
    );

    // Printable, control-free plaintext still round-trips as before,
    // including non-UTF-8 payloads without control bytes.
    let plain = parse_magic_network(b"tcp").unwrap();
    assert_eq!(plain.network, b"tcp");
    assert_eq!(encode_magic_network("tcp", 0, false).unwrap(), b"tcp");
    let raw = parse_magic_network(b"tcp\xff").unwrap();
    assert_eq!(raw.network, b"tcp\xff");
    let raw = parse_magic_network(b"tcp\xff\xfe").unwrap();
    assert_eq!(raw.network, b"tcp\xff\xfe");
    assert_eq!(
        encode_magic_network(b"tcp\xff\xfe", 0, false).unwrap(),
        b"tcp\xff\xfe"
    );
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

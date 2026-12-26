use super::*;

#[test]
fn http_simple_places_only_short_prefix_in_path() {
    let payload = (0_u8..=127).collect::<Vec<_>>();
    let request = http_simple_obfs_request("front.invalid", 443, &payload);
    let header_end = request
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .expect("HTTP header terminator")
        + 4;
    let header = std::str::from_utf8(&request[..header_end]).expect("HTTP header UTF-8");
    let path = header
        .lines()
        .next()
        .expect("request line")
        .split_whitespace()
        .nth(1)
        .expect("request path");
    assert_eq!(path.len(), 1 + 64 * 3);
    assert_eq!(&request[header_end..], &payload[64..]);
}

#[test]
fn in_place_stream_cipher_matches_allocating_wire_for_every_cipher() {
    let iv = [0x5a; AES_128_CFB_IV_LEN];
    for spec in shadowsocksr_stream_cipher_specs() {
        let mut allocating = ShadowsocksRStreamEncoder::new(spec.cipher, "secret", iv).unwrap();
        let mut in_place = ShadowsocksRStreamEncoder::new(spec.cipher, "secret", iv).unwrap();
        assert_eq!(
            allocating.encode(b"initial").unwrap(),
            in_place.encode(b"initial").unwrap(),
            "{}",
            spec.cipher
        );

        for payload_len in [1, 4097, 16 * 1024] {
            let payload = vec![payload_len as u8; payload_len];
            let expected = allocating.encode(&payload).unwrap();
            let mut actual = payload;
            in_place.encode_payload_in_place(&mut actual).unwrap();
            assert_eq!(actual, expected, "{}", spec.cipher);
        }

        let mut sender = ShadowsocksRStreamEncoder::new(spec.cipher, "secret", iv).unwrap();
        let wire = sender.encode(b"response payload").unwrap();
        let mut allocating_decoder = ShadowsocksRStreamDecoder::new(spec.cipher, "secret").unwrap();
        let expected = allocating_decoder.decode(&wire).unwrap();
        let mut in_place_decoder = ShadowsocksRStreamDecoder::new(spec.cipher, "secret").unwrap();
        let mut actual = wire;
        let actual = in_place_decoder.decode_in_place(&mut actual).unwrap();
        assert_eq!(actual, expected, "{}", spec.cipher);
    }
}

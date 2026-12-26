use super::*;

#[test]
fn quic_initial_sniffer_extracts_client_hello_sni() {
    let packet = test_quic_initial_packet("www.example.com");
    let got = sniff_quic_initial_sni(&[packet.as_slice()]).unwrap();
    assert_eq!(got, "www.example.com");
}

#[test]
fn quic_initial_sniffer_waits_for_split_crypto() {
    let handshake = test_tls_client_hello("www.example.com");
    let first = test_quic_initial_packet_with_crypto(0, &handshake[..20], 0);
    let second = test_quic_initial_packet_with_crypto(20, &handshake[20..], 1);

    assert_eq!(
        sniff_quic_initial_sni(&[first.as_slice()]).unwrap_err(),
        SniffingError::NeedMore
    );
    let got = sniff_quic_initial_sni(&[first.as_slice(), second.as_slice()]).unwrap();
    assert_eq!(got, "www.example.com");
}

#[test]
fn incremental_initial_reassembles_out_of_order_without_decrypting_duplicates() {
    let handshake = test_tls_client_hello("www.example.com");
    let first = test_quic_initial_packet_with_crypto(0, &handshake[..2], 0);
    let mut sniffer = QuicInitialSniffer::default();
    for _ in 0..12 {
        assert_eq!(sniffer.feed(&first), Err(SniffingError::NeedMore));
    }
    assert_eq!(sniffer.decrypt_attempts, 1);
    for (sequence, offset) in (4..handshake.len()).step_by(2).enumerate().rev() {
        let end = (offset + 2).min(handshake.len());
        let packet = test_quic_initial_packet_with_crypto(
            offset as u64,
            &handshake[offset..end],
            sequence as u64 + 2,
        );
        assert_eq!(sniffer.feed(&packet), Err(SniffingError::NeedMore));
    }
    let last = test_quic_initial_packet_with_crypto(2, &handshake[2..4], 1);
    assert_eq!(sniffer.feed(&last).unwrap(), "www.example.com");
    assert_eq!(
        sniffer.decrypt_attempts,
        (handshake.len() - 4).div_ceil(2) + 2
    );
}

#[test]
fn incremental_initial_bounds_crypto_and_decryption_work() {
    let handshake = test_tls_client_hello("www.example.com");
    let first = test_quic_initial_packet_with_crypto(0, &handshake[..2], 0);
    let mut sniffer = QuicInitialSniffer::default();
    assert_eq!(sniffer.feed(&first), Err(SniffingError::NeedMore));
    let conflict = test_quic_initial_packet_with_crypto(1, &[0xff], 1);
    assert_eq!(
        sniffer.feed(&conflict),
        Err(SniffingError::ConflictingQuicCrypto)
    );

    let mut sniffer = QuicInitialSniffer::default();
    let outside = test_quic_initial_packet_with_crypto(65_536, &[0], 0);
    assert_eq!(sniffer.feed(&outside), Err(SniffingError::DataTooLarge));

    let mut sniffer = QuicInitialSniffer::default();
    for number in 0..MAX_INITIAL_DECRYPT_ATTEMPTS {
        let packet = test_quic_initial_packet_with_crypto(0, &handshake[..2], number as u64);
        assert_eq!(sniffer.feed(&packet), Err(SniffingError::NeedMore));
    }
    let last = test_quic_initial_packet_with_crypto(
        2,
        &handshake[2..],
        MAX_INITIAL_DECRYPT_ATTEMPTS as u64,
    );
    assert_eq!(
        sniffer.feed(&last),
        Err(SniffingError::QuicDecryptionBudgetExhausted)
    );
}

#[test]
fn incremental_initial_does_not_mix_connection_ids() {
    let handshake = test_tls_client_hello("www.example.com");
    let first = test_quic_initial_packet_with_crypto(0, &handshake[..20], 0);
    let other = test_quic_initial_packet_for_dcid([3; 8], &[], 20, &handshake[20..], 1);
    let last = test_quic_initial_packet_with_crypto(20, &handshake[20..], 1);
    let mut sniffer = QuicInitialSniffer::default();
    assert_eq!(sniffer.feed(&first), Err(SniffingError::NeedMore));
    assert_eq!(sniffer.feed(&other), Err(SniffingError::NeedMore));
    assert_eq!(sniffer.decrypt_attempts, 1);
    assert_eq!(sniffer.feed(&last).unwrap(), "www.example.com");
}

#[test]
fn incremental_initial_reassembles_split_retry_flight_and_ignores_second_switch() {
    let hello = test_tls_client_hello("www.example.com");
    let first = test_quic_initial_packet_with_crypto(0, &hello[..20], 254);
    let retry_token = b"test retry token";
    let retry_tail = test_quic_initial_packet_for_dcid([3; 8], retry_token, 20, &hello[20..], 256);
    let retry_prefix = test_quic_initial_packet_for_dcid([3; 8], retry_token, 0, &hello[..20], 255);
    let second_switch = test_quic_initial_packet_for_dcid([4; 8], b"other token", 0, &hello, 257);

    let mut sniffer = QuicInitialSniffer::default();
    assert_eq!(sniffer.feed(&first), Err(SniffingError::NeedMore));
    assert_eq!(sniffer.feed(&retry_tail), Err(SniffingError::NeedMore));
    assert!(sniffer.restarted());

    // Old CRYPTO bytes and another candidate cannot finish this flight.
    for packet in [&first, &second_switch, &retry_tail] {
        assert_eq!(sniffer.feed(packet), Err(SniffingError::NeedMore));
    }
    assert_eq!(sniffer.decrypt_attempts, 2);
    assert_eq!(sniffer.feed(&retry_prefix).unwrap(), "www.example.com");
    assert_eq!(sniffer.decrypt_attempts, 3);
}

#[test]
fn incremental_initial_reassembles_a_client_hello_across_pages() {
    let mut hello = test_tls_client_hello("www.example.com");
    let extension_start = 47;
    let extension_len =
        u16::from_be_bytes([hello[extension_start - 2], hello[extension_start - 1]]);
    let padding = 2048u16;
    hello[extension_start - 2..extension_start]
        .copy_from_slice(&(extension_len + padding + 4).to_be_bytes());
    hello.splice(
        extension_start..extension_start,
        [0, 21]
            .into_iter()
            .chain(padding.to_be_bytes())
            .chain(std::iter::repeat_n(0, usize::from(padding))),
    );
    let len = (hello.len() as u32 - 4).to_be_bytes();
    hello[1..4].copy_from_slice(&len[1..]);

    let mut sniffer = QuicInitialSniffer::default();
    for (sequence, offset) in [(2, 1400), (1, 700)] {
        let packet = test_quic_initial_packet_with_crypto(
            offset as u64,
            &hello[offset..offset + 700],
            sequence,
        );
        assert_eq!(sniffer.feed(&packet), Err(SniffingError::NeedMore));
    }
    let last = test_quic_initial_packet_with_crypto(2100, &hello[2100..], 3);
    assert_eq!(sniffer.feed(&last), Err(SniffingError::NeedMore));
    let first = test_quic_initial_packet_with_crypto(0, &hello[..700], 0);
    assert_eq!(sniffer.feed(&first).unwrap(), "www.example.com");
}

#[test]
fn quic_initial_sniffer_reconstructs_packet_number_across_window() {
    let handshake = test_tls_client_hello("www.example.com");
    let first = test_quic_initial_packet_with_crypto(0, &handshake[..20], 255);
    let second = test_quic_initial_packet_with_crypto(20, &handshake[20..], 256);

    let got = sniff_quic_initial_sni(&[first.as_slice(), second.as_slice()]).unwrap();
    assert_eq!(got, "www.example.com");
}

#[test]
fn unauthenticated_packet_does_not_advance_packet_number_state() {
    let handshake = test_tls_client_hello("www.example.com");
    let mut corrupted = test_quic_initial_packet_with_crypto(0, &handshake, 255);
    let last = corrupted.len() - 1;
    corrupted[last] ^= 0x80;
    let valid = test_quic_initial_packet_with_crypto(0, &handshake, 0);

    let got = sniff_quic_initial_sni(&[corrupted.as_slice(), valid.as_slice()]).unwrap();
    assert_eq!(got, "www.example.com");
}

#[test]
fn packet_number_reconstruction_tracks_the_expected_window() {
    assert_eq!(reconstruct_packet_number(Some(254), 255, 1), 255);
    assert_eq!(reconstruct_packet_number(Some(255), 0, 1), 256);
    assert_eq!(reconstruct_packet_number(Some(256), 255, 1), 255);
}

fn test_quic_initial_packet(host: &str) -> Vec<u8> {
    let handshake = test_tls_client_hello(host);
    test_quic_initial_packet_with_crypto(0, &handshake, 0)
}

fn test_quic_initial_packet_with_crypto(
    crypto_offset: u64,
    crypto: &[u8],
    packet_number: u64,
) -> Vec<u8> {
    test_quic_initial_packet_for_dcid(
        [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08],
        &[],
        crypto_offset,
        crypto,
        packet_number,
    )
}

fn test_quic_initial_packet_for_dcid(
    dcid: [u8; 8],
    token: &[u8],
    crypto_offset: u64,
    crypto: &[u8],
    packet_number: u64,
) -> Vec<u8> {
    let scid = [0x12, 0x34, 0x56, 0x78];
    let mut plaintext = Vec::new();
    plaintext.push(0x06);
    write_varint(crypto_offset, &mut plaintext);
    write_varint(crypto.len() as u64, &mut plaintext);
    plaintext.extend_from_slice(crypto);
    while plaintext.len() < 48 {
        plaintext.push(0);
    }

    let keys = initial_keys(&dcid).unwrap();
    let unprotected_first = QUIC_LONG_HEADER_FORM | QUIC_FIXED_BIT;
    let pn_len = 1_usize;
    let truncated_pn = [(packet_number & 0xff) as u8];
    let packet_len = pn_len + plaintext.len() + QUIC_AEAD_TAG_LEN;
    let mut header = Vec::new();
    header.push(unprotected_first);
    header.extend_from_slice(&QUIC_V1.to_be_bytes());
    header.push(dcid.len() as u8);
    header.extend_from_slice(&dcid);
    header.push(scid.len() as u8);
    header.extend_from_slice(&scid);
    write_varint(token.len() as u64, &mut header);
    header.extend_from_slice(token);
    write_varint(packet_len as u64, &mut header);
    let pn_offset = header.len();
    header.extend_from_slice(&truncated_pn);

    let nonce = initial_nonce(&keys.iv, packet_number);
    let cipher = Aes128Gcm::new(GenericArray::from_slice(&keys.key));
    let mut ciphertext = plaintext;
    cipher
        .encrypt_in_place(GenericArray::from_slice(&nonce), &header, &mut ciphertext)
        .unwrap();
    let mut packet = header;
    packet.extend_from_slice(&ciphertext);

    let sample_offset = pn_offset + 4;
    let mask =
        header_protection_mask(&keys.hp, &packet[sample_offset..sample_offset + 16]).unwrap();
    packet[0] ^= mask[0] & QUIC_LONG_HEADER_HP_MASK;
    for i in 0..pn_len {
        packet[pn_offset + i] ^= mask[i + 1];
    }
    packet
}

fn test_tls_client_hello(host: &str) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(&[0x11; 32]);
    body.push(0);
    body.extend_from_slice(&2_u16.to_be_bytes());
    body.extend_from_slice(&[0x13, 0x01]);
    body.push(1);
    body.push(0);

    let host = host.as_bytes();
    let sni_list_len = 3 + host.len();
    let sni_ext_len = 2 + sni_list_len;
    let mut extensions = Vec::new();
    extensions.extend_from_slice(&0_u16.to_be_bytes());
    extensions.extend_from_slice(&(sni_ext_len as u16).to_be_bytes());
    extensions.extend_from_slice(&(sni_list_len as u16).to_be_bytes());
    extensions.push(0);
    extensions.extend_from_slice(&(host.len() as u16).to_be_bytes());
    extensions.extend_from_slice(host);
    body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    body.extend_from_slice(&extensions);

    let mut out = Vec::new();
    out.push(1);
    let len = body.len() as u32;
    out.extend_from_slice(&[(len >> 16) as u8, (len >> 8) as u8, len as u8]);
    out.extend_from_slice(&body);
    out
}

fn write_varint(value: u64, out: &mut Vec<u8>) {
    if value < 64 {
        out.push(value as u8);
    } else if value < 16384 {
        out.push(0x40 | ((value >> 8) as u8));
        out.push(value as u8);
    } else if value < 1 << 30 {
        out.extend_from_slice(&((value as u32) | (1 << 31)).to_be_bytes());
    } else {
        panic!("test varint too large");
    }
}

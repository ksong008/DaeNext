mod crypto;

use aes::Aes128;
use aes::cipher::{BlockEncrypt, KeyInit as BlockKeyInit, generic_array::GenericArray};
use aes_gcm::Aes128Gcm;
use aes_gcm::aead::AeadInPlace;
use hkdf::Hkdf;
use sha2::Sha256;

use self::crypto::CryptoReassembly;
use crate::SniffingError;
use crate::normalize_domain;
use crate::tls::sniff_tls_client_hello_sni;

const QUIC_V1: u32 = 1;
const QUIC_V1_INITIAL_SALT: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
    0xcc, 0xbb, 0x7f, 0x0a,
];
const QUIC_LONG_HEADER_FORM: u8 = 0x80;
const QUIC_FIXED_BIT: u8 = 0x40;
const QUIC_LONG_HEADER_TYPE_MASK: u8 = 0x30;
const QUIC_INITIAL_PACKET_TYPE: u8 = 0;
const QUIC_LONG_HEADER_HP_MASK: u8 = 0x0f;
const QUIC_HP_SAMPLE_LEN: usize = 16;
const QUIC_AEAD_TAG_LEN: usize = 16;
const QUIC_INITIAL_SECRET_LEN: usize = 32;
const QUIC_INITIAL_KEY_LEN: usize = 16;
const QUIC_INITIAL_IV_LEN: usize = 12;
const MAX_INITIAL_DECRYPT_ATTEMPTS: usize = 64;
const MAX_CONNECTION_ID_LEN: usize = 20;
// First byte, version, two CID lengths, token length, packet length, and HP sample window.
const MIN_INITIAL_PACKET_BYTES: usize = 1 + 4 + 1 + 1 + 1 + 1 + 4 + QUIC_HP_SAMPLE_LEN;

pub(crate) fn sniff_quic_initial_sni(chunks: &[&[u8]]) -> Result<String, SniffingError> {
    let mut sniffer = QuicInitialSniffer::default();
    let mut result = Err(SniffingError::NotApplicable);
    for chunk in chunks {
        result = sniffer.feed(chunk);
        if !matches!(
            result,
            Err(SniffingError::NeedMore | SniffingError::NotApplicable | SniffingError::NotFound)
        ) {
            break;
        }
    }
    result
}

/// Incrementally parses the CRYPTO stream of one client's QUIC Initial flight.
#[derive(Default)]
pub struct QuicInitialSniffer {
    initial: Option<QuicInitialState>,
    crypto: CryptoReassembly,
    decrypt_attempts: usize,
    restarted: bool,
}

#[derive(Debug, Eq, PartialEq)]
pub enum QuicInitialSni {
    Name(String),
    Absent,
}

impl QuicInitialSniffer {
    /// Cheap header check for deciding whether to revisit an unclassified UDP route.
    pub fn looks_like_initial(datagram: &[u8]) -> bool {
        datagram.len() >= MIN_INITIAL_PACKET_BYTES
            && datagram[0] & (QUIC_LONG_HEADER_FORM | QUIC_FIXED_BIT | QUIC_LONG_HEADER_TYPE_MASK)
                == QUIC_LONG_HEADER_FORM | QUIC_FIXED_BIT | (QUIC_INITIAL_PACKET_TYPE << 4)
            && datagram[1..5] == QUIC_V1.to_be_bytes()
    }

    pub fn feed(&mut self, datagram: &[u8]) -> Result<String, SniffingError> {
        match self.inspect(datagram)? {
            QuicInitialSni::Name(name) => Ok(name),
            QuicInitialSni::Absent => Err(SniffingError::NotFound),
        }
    }

    pub fn inspect(&mut self, datagram: &[u8]) -> Result<QuicInitialSni, SniffingError> {
        let mut offset = 0;
        while offset < datagram.len() {
            match decrypt_quic_initial_packet(
                &datagram[offset..],
                &mut self.initial,
                &mut self.decrypt_attempts,
                offset == 0 && !self.restarted,
            ) {
                Ok(packet) => {
                    offset += packet.consumed;
                    if packet.restarted {
                        self.restarted = true;
                        self.crypto = CryptoReassembly::default();
                    }
                    if let Some(plaintext) = packet.plaintext {
                        match extract_crypto_frames(&plaintext, &mut self.crypto) {
                            Ok(()) | Err(SniffingError::NeedMore | SniffingError::NotFound) => {}
                            Err(error) => return Err(error),
                        }
                    }
                }
                Err(
                    SniffingError::NeedMore
                    | SniffingError::NotApplicable
                    | SniffingError::NotFound,
                ) => break,
                Err(error) => return Err(error),
            }
        }
        if self.crypto.is_empty() {
            return Err(if self.initial.is_some() {
                SniffingError::NeedMore
            } else {
                SniffingError::NotApplicable
            });
        }
        let hello = self.crypto.client_hello()?;
        match sniff_tls_client_hello_sni(&hello) {
            Ok(name) => {
                let name = normalize_domain(name);
                if name.is_empty() {
                    return Err(SniffingError::NotApplicable);
                }
                Ok(QuicInitialSni::Name(name))
            }
            Err(SniffingError::NotFound) => Ok(QuicInitialSni::Absent),
            Err(error) => Err(error),
        }
    }

    pub fn has_initial(&self) -> bool {
        self.initial.is_some()
    }

    /// Whether a token-bearing Initial with a new DCID replaced the first flight.
    pub fn restarted(&self) -> bool {
        self.restarted
    }
}

struct DecryptedInitialPacket {
    consumed: usize,
    plaintext: Option<Vec<u8>>, // Already processed or for a different DCID.
    restarted: bool,
}

fn decrypt_quic_initial_packet(
    packet: &[u8],
    initial: &mut Option<QuicInitialState>,
    decrypt_attempts: &mut usize,
    allow_restart: bool,
) -> Result<DecryptedInitialPacket, SniffingError> {
    if !QuicInitialSniffer::looks_like_initial(packet) {
        return Err(SniffingError::NotApplicable);
    }
    let first = packet[0];

    let mut offset = 5_usize;
    let dcid_len = read_u8(packet, &mut offset)? as usize;
    if dcid_len > MAX_CONNECTION_ID_LEN {
        return Err(SniffingError::NotApplicable);
    }
    let dcid = read_slice(packet, &mut offset, dcid_len)?;
    let scid_len = read_u8(packet, &mut offset)? as usize;
    if scid_len > MAX_CONNECTION_ID_LEN {
        return Err(SniffingError::NotApplicable);
    }
    let scid = read_slice(packet, &mut offset, scid_len)?;
    let token_len = read_length(packet, &mut offset)?;
    let _token = read_slice(packet, &mut offset, token_len)?;
    let packet_len = read_length(packet, &mut offset)?;
    let pn_offset = offset;
    let packet_end = pn_offset
        .checked_add(packet_len)
        .ok_or(SniffingError::NotApplicable)?;
    if packet_end > packet.len() {
        return Err(SniffingError::NeedMore);
    }
    if packet_len <= QUIC_AEAD_TAG_LEN {
        return Err(SniffingError::NotApplicable);
    }
    if pn_offset + 4 + QUIC_HP_SAMPLE_LEN > packet_end {
        return Err(SniffingError::NeedMore);
    }

    let existing = initial.as_ref().filter(|state| state.dcid == dcid);
    let changed_dcid = initial.is_some() && existing.is_none();
    // Retry keeps the client's SCID and packet number space, and supplies a token.
    // This is a heuristic using client Initials. Their keys are derived from the
    // public DCID, and the server's Retry and token are unavailable for validation.
    // Allow one candidate and start a separate CRYPTO stream after decryption.
    if changed_dcid
        && !(allow_restart
            && token_len != 0
            && initial.as_ref().is_some_and(|state| state.scid == scid))
    {
        return Ok(DecryptedInitialPacket {
            consumed: packet_end,
            plaintext: None,
            restarted: false,
        });
    }
    let first_keys = if existing.is_none() {
        if *decrypt_attempts >= MAX_INITIAL_DECRYPT_ATTEMPTS {
            return Err(SniffingError::QuicDecryptionBudgetExhausted);
        }
        Some(initial_keys(dcid)?)
    } else {
        None
    };
    let keys = existing
        .map(|state| &state.keys)
        .or(first_keys.as_ref())
        .expect("Initial keys are available");
    let sample = &packet[pn_offset + 4..pn_offset + 4 + QUIC_HP_SAMPLE_LEN];
    let mask = header_protection_mask(&keys.hp, sample)?;
    let unprotected_first = first ^ (mask[0] & QUIC_LONG_HEADER_HP_MASK);
    let pn_len = ((unprotected_first & 0x03) + 1) as usize;
    if pn_len > packet_len || pn_offset + pn_len > packet_end {
        return Err(SniffingError::NotApplicable);
    }
    let mut truncated_packet_number = 0_u64;
    let mut pn_bytes = [0_u8; 4];
    for i in 0..pn_len {
        let byte = packet[pn_offset + i] ^ mask[i + 1];
        pn_bytes[i] = byte;
        truncated_packet_number = (truncated_packet_number << 8) | u64::from(byte);
    }
    let packet_number = reconstruct_packet_number(
        initial.as_ref().map(|state| state.largest_packet_number),
        truncated_packet_number,
        pn_len,
    );
    if existing.is_some_and(|state| state.authenticated_packets.contains(&packet_number)) {
        return Ok(DecryptedInitialPacket {
            consumed: packet_end,
            plaintext: None,
            restarted: false,
        });
    }
    if *decrypt_attempts >= MAX_INITIAL_DECRYPT_ATTEMPTS {
        return Err(SniffingError::QuicDecryptionBudgetExhausted);
    }
    *decrypt_attempts += 1;

    let mut header = packet[..pn_offset + pn_len].to_vec();
    header[0] = unprotected_first;
    header[pn_offset..pn_offset + pn_len].copy_from_slice(&pn_bytes[..pn_len]);
    let mut ciphertext = packet[pn_offset + pn_len..packet_end].to_vec();
    let nonce = initial_nonce(&keys.iv, packet_number);
    let cipher = Aes128Gcm::new(GenericArray::from_slice(&keys.key));
    cipher
        .decrypt_in_place(GenericArray::from_slice(&nonce), &header, &mut ciphertext)
        .map_err(|_| SniffingError::NotApplicable)?;
    if let Some(state) = initial.as_mut().filter(|_| !changed_dcid) {
        state.largest_packet_number = state.largest_packet_number.max(packet_number);
        state.authenticated_packets.push(packet_number);
    } else {
        *initial = Some(QuicInitialState {
            dcid: dcid.to_vec(),
            scid: scid.to_vec(),
            keys: first_keys.expect("new Initial keys"),
            largest_packet_number: packet_number,
            authenticated_packets: vec![packet_number],
        });
    }
    Ok(DecryptedInitialPacket {
        consumed: packet_end,
        plaintext: Some(ciphertext),
        restarted: changed_dcid,
    })
}

struct InitialKeys {
    key: [u8; QUIC_INITIAL_KEY_LEN],
    iv: [u8; QUIC_INITIAL_IV_LEN],
    hp: [u8; QUIC_INITIAL_KEY_LEN],
}

struct QuicInitialState {
    dcid: Vec<u8>,
    scid: Vec<u8>,
    keys: InitialKeys,
    largest_packet_number: u64,
    authenticated_packets: Vec<u64>,
}

fn reconstruct_packet_number(
    largest_authenticated: Option<u64>,
    truncated: u64,
    packet_number_len: usize,
) -> u64 {
    const MAX_PACKET_NUMBER: u64 = (1_u64 << 62) - 1;

    let expected = largest_authenticated
        .map(|largest| largest.saturating_add(1).min(MAX_PACKET_NUMBER))
        .unwrap_or(0);
    let window = 1_u64 << (packet_number_len * 8);
    let half_window = window / 2;
    let mask = window - 1;
    let mut candidate = (expected & !mask) | truncated;
    if candidate.saturating_add(half_window) <= expected
        && candidate <= MAX_PACKET_NUMBER.saturating_sub(window)
    {
        candidate += window;
    } else if candidate > expected.saturating_add(half_window) && candidate >= window {
        candidate -= window;
    }
    candidate
}

fn initial_keys(dcid: &[u8]) -> Result<InitialKeys, SniffingError> {
    let initial_secret = Hkdf::<Sha256>::new(Some(&QUIC_V1_INITIAL_SALT), dcid);
    let mut client_initial_secret = [0_u8; QUIC_INITIAL_SECRET_LEN];
    hkdf_expand_label(&initial_secret, b"client in", &mut client_initial_secret)?;
    let client_initial = Hkdf::<Sha256>::from_prk(&client_initial_secret)
        .map_err(|_| SniffingError::NotApplicable)?;

    let mut key = [0_u8; QUIC_INITIAL_KEY_LEN];
    let mut iv = [0_u8; QUIC_INITIAL_IV_LEN];
    let mut hp = [0_u8; QUIC_INITIAL_KEY_LEN];
    hkdf_expand_label(&client_initial, b"quic key", &mut key)?;
    hkdf_expand_label(&client_initial, b"quic iv", &mut iv)?;
    hkdf_expand_label(&client_initial, b"quic hp", &mut hp)?;
    Ok(InitialKeys { key, iv, hp })
}

fn hkdf_expand_label(
    hkdf: &Hkdf<Sha256>,
    label: &[u8],
    out: &mut [u8],
) -> Result<(), SniffingError> {
    const TLS13_PREFIX: &[u8] = b"tls13 ";
    let full_label_len = TLS13_PREFIX.len() + label.len();
    let mut info = Vec::with_capacity(2 + 1 + full_label_len + 1);
    info.extend_from_slice(&(out.len() as u16).to_be_bytes());
    info.push(full_label_len as u8);
    info.extend_from_slice(TLS13_PREFIX);
    info.extend_from_slice(label);
    info.push(0);
    hkdf.expand(&info, out)
        .map_err(|_| SniffingError::NotApplicable)
}

fn header_protection_mask(
    hp_key: &[u8; QUIC_INITIAL_KEY_LEN],
    sample: &[u8],
) -> Result<[u8; QUIC_HP_SAMPLE_LEN], SniffingError> {
    if sample.len() != QUIC_HP_SAMPLE_LEN {
        return Err(SniffingError::NeedMore);
    }
    let cipher = Aes128::new(GenericArray::from_slice(hp_key));
    let mut block = GenericArray::clone_from_slice(sample);
    cipher.encrypt_block(&mut block);
    let mut out = [0_u8; QUIC_HP_SAMPLE_LEN];
    out.copy_from_slice(&block);
    Ok(out)
}

fn initial_nonce(iv: &[u8; QUIC_INITIAL_IV_LEN], packet_number: u64) -> [u8; QUIC_INITIAL_IV_LEN] {
    let mut nonce = *iv;
    let pn = packet_number.to_be_bytes();
    for (dst, src) in nonce[QUIC_INITIAL_IV_LEN - pn.len()..].iter_mut().zip(pn) {
        *dst ^= src;
    }
    nonce
}

fn extract_crypto_frames(
    plaintext: &[u8],
    crypto: &mut CryptoReassembly,
) -> Result<(), SniffingError> {
    let mut offset = 0_usize;
    while offset < plaintext.len() {
        let frame_type = plaintext[offset];
        offset += 1;
        match frame_type {
            0x00 => {
                let padding = &plaintext[offset..];
                offset += padding.iter().take_while(|&&byte| byte == 0).count();
            }
            0x01 => {}
            0x02 | 0x03 => skip_ack_frame(plaintext, &mut offset, frame_type == 0x03)?,
            0x06 => {
                let crypto_offset = read_varint(plaintext, &mut offset)?;
                let crypto_len = read_length(plaintext, &mut offset)?;
                let data = read_slice(plaintext, &mut offset, crypto_len)?;
                crypto.insert(crypto_offset, data)?;
            }
            0x1c | 0x1d => break,
            _ => return Err(SniffingError::NotFound),
        }
    }
    Ok(())
}

fn skip_ack_frame(input: &[u8], offset: &mut usize, has_ecn: bool) -> Result<(), SniffingError> {
    let _largest_ack = read_varint(input, offset)?;
    let _ack_delay = read_varint(input, offset)?;
    let range_count = read_varint(input, offset)?;
    let _first_range = read_varint(input, offset)?;
    for _ in 0..range_count {
        let _gap = read_varint(input, offset)?;
        let _ack_range = read_varint(input, offset)?;
    }
    if has_ecn {
        let _ect0 = read_varint(input, offset)?;
        let _ect1 = read_varint(input, offset)?;
        let _ecn_ce = read_varint(input, offset)?;
    }
    Ok(())
}

fn read_u8(input: &[u8], offset: &mut usize) -> Result<u8, SniffingError> {
    let Some(byte) = input.get(*offset).copied() else {
        return Err(SniffingError::NeedMore);
    };
    *offset += 1;
    Ok(byte)
}

fn read_slice<'a>(
    input: &'a [u8],
    offset: &mut usize,
    len: usize,
) -> Result<&'a [u8], SniffingError> {
    let end = offset
        .checked_add(len)
        .ok_or(SniffingError::NotApplicable)?;
    if end > input.len() {
        return Err(SniffingError::NeedMore);
    }
    let slice = &input[*offset..end];
    *offset = end;
    Ok(slice)
}

fn read_varint(input: &[u8], offset: &mut usize) -> Result<u64, SniffingError> {
    let first = read_u8(input, offset)?;
    let len = 1_usize << ((first >> 6) as usize);
    let mut value = u64::from(first & 0x3f);
    for _ in 1..len {
        value = (value << 8) | u64::from(read_u8(input, offset)?);
    }
    Ok(value)
}

fn read_length(input: &[u8], offset: &mut usize) -> Result<usize, SniffingError> {
    usize::try_from(read_varint(input, offset)?).map_err(|_| SniffingError::NotApplicable)
}

#[cfg(test)]
mod tests {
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
        let retry_tail =
            test_quic_initial_packet_for_dcid([3; 8], retry_token, 20, &hello[20..], 256);
        let retry_prefix =
            test_quic_initial_packet_for_dcid([3; 8], retry_token, 0, &hello[..20], 255);
        let second_switch =
            test_quic_initial_packet_for_dcid([4; 8], b"other token", 0, &hello, 257);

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
}

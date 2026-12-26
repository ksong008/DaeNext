use super::HUFFMAN_TABLE;
use super::decode_huffman;

fn huffman_encode(input: &[u8]) -> Vec<u8> {
    let mut bits: u64 = 0;
    let mut bit_count: u32 = 0;
    let mut out = Vec::new();
    for &byte in input {
        let (code, len) = HUFFMAN_TABLE[byte as usize];
        bits = (bits << len) | u64::from(code);
        bit_count += u32::from(len);
        while bit_count >= 8 {
            bit_count -= 8;
            out.push((bits >> bit_count) as u8);
            bits &= (1_u64 << bit_count) - 1;
        }
    }
    if bit_count > 0 {
        let padding = 8 - bit_count;
        bits = (bits << padding) | ((1_u64 << padding) - 1);
        out.push(bits as u8);
    }
    out
}

#[test]
fn huffman_round_trip_typical_header_values() {
    for sample in [
        b"application/octet-stream".as_slice(),
        b"GET".as_slice(),
        b"https".as_slice(),
        b"grpc-encoding".as_slice(),
        b"x-dae-xhttp-mode".as_slice(),
        b"packet-up".as_slice(),
    ] {
        let encoded = huffman_encode(sample);
        let decoded = decode_huffman(&encoded).unwrap();
        assert_eq!(decoded, sample, "round trip for {sample:?}");
    }
}

#[test]
fn huffman_trie_decodes_every_symbol() {
    let input = (0_u8..=u8::MAX).collect::<Vec<_>>();
    let encoded = huffman_encode(&input);
    assert_eq!(decode_huffman(&encoded).unwrap(), input);
}

#[test]
fn huffman_trie_rejects_padding_longer_than_seven_bits() {
    assert!(decode_huffman(&[0xff]).is_err());
}

use super::{HpackHeader, decode_header_block, semantic_headers_match};

fn header(name: &str, value: &str) -> HpackHeader {
    HpackHeader {
        name: name.as_bytes().to_vec(),
        value: value.as_bytes().to_vec(),
    }
}

#[test]
fn matches_required_fields_case_insensitive_names() {
    let decoded = vec![
        header(":method", "POST"),
        header(":path", "/hello/Tun"),
        header("Content-Type", "application/grpc"),
    ];
    assert!(semantic_headers_match(
        &decoded,
        &[
            (":method", "POST"),
            (":path", "/hello/Tun"),
            ("content-type", "application/grpc"),
        ]
    ));
    assert!(!semantic_headers_match(
        &decoded,
        &[("content-type", "text/html")]
    ));
    assert!(!semantic_headers_match(
        &decoded,
        &[(":path", "/other/Tun")]
    ));
}

#[test]
fn huffman_encoded_literal_decodes_to_same_semantics() {
    use super::HUFFMAN_TABLE;
    fn huffman_encode(input: &[u8]) -> (Vec<u8>, u8) {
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
        let len = out.len() as u8;
        (out, len)
    }
    let (name_bytes, name_len) = huffman_encode(b"test");
    let (value_bytes, value_len) = huffman_encode(b"hello");
    let mut block = vec![0x00];
    block.push(0x80 | name_len);
    block.extend_from_slice(&name_bytes);
    block.push(0x80 | value_len);
    block.extend_from_slice(&value_bytes);
    let decoded = decode_header_block(&block).unwrap();
    assert_eq!(decoded[0].name, b"test");
    assert_eq!(decoded[0].value, b"hello");
}

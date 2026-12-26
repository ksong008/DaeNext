use super::*;

#[test]
fn decodes_plain_literal_new_name() {
    // 0x00 + len(4) "test" + len(12) "hello world"
    let block = [
        0x00, 0x04, b't', b'e', b's', b't', 0x0b, b'h', b'e', b'l', b'l', b'o', b' ', b'w', b'o',
        b'r', b'l', b'd',
    ];
    let headers = decode_header_block(&block).unwrap();
    assert_eq!(headers.len(), 1);
    assert_eq!(headers[0].name, b"test");
    assert_eq!(headers[0].value, b"hello world");
}

#[test]
fn decodes_indexed_name_with_value() {
    // 0x01 + 0x02 "ok" :method=GET? no——index 1 = :authority
    // literal with indexed name: 0100_0001 (index 1) + len(2) "ok"
    let block = [0x41, 0x02, b'o', b'k'];
    let headers = decode_header_block(&block).unwrap();
    assert_eq!(headers[0].name, b":authority");
    assert_eq!(headers[0].value, b"ok");
}

#[test]
fn decodes_indexed_entry() {
    // 0x82 = index 2 = :method GET
    let block = [0x82];
    let headers = decode_header_block(&block).unwrap();
    assert_eq!(headers[0].name, b":method");
    assert_eq!(headers[0].value, b"GET");
}

#[test]
fn rejects_truncated_block() {
    assert!(decode_header_block(&[0x00, 0x05, b'a']).is_err());
}

#[test]
fn decodes_dynamic_entry_inserted_in_same_block() {
    let block = [0x40, 0x01, b'x', 0x01, b'y', 0xbe];
    let headers = decode_header_block(&block).unwrap();
    assert_eq!(headers.len(), 2);
    assert_eq!(headers[0].name, b"x");
    assert_eq!(headers[0].value, b"y");
    assert_eq!(headers[1], headers[0]);
}

#[test]
fn decodes_never_indexed_literal() {
    let block = [0x10, 0x01, b'x', 0x01, b'y'];
    let headers = decode_header_block(&block).unwrap();
    assert_eq!(headers.len(), 1);
    assert_eq!(headers[0].name, b"x");
    assert_eq!(headers[0].value, b"y");
}

#[test]
fn rejects_dynamic_size_update_after_header() {
    assert!(decode_header_block(&[0x82, 0x20]).is_err());
}

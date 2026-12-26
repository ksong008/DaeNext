use super::*;
use std::io::Cursor;

#[test]
fn streamed_entry_rejects_oversized_length_before_allocation() {
    let length = MAX_STREAMED_GEODATA_ENTRY_BYTES + 1;
    let mut encoded = vec![10];
    let mut value = length;
    while value >= 0x80 {
        encoded.push((value as u8 & 0x7f) | 0x80);
        value >>= 7;
    }
    encoded.push(value as u8);
    assert_eq!(
        decode_entry_reader(Cursor::new(encoded), "US"),
        Err(GeoDataError::EntryTooLarge(length))
    );
}

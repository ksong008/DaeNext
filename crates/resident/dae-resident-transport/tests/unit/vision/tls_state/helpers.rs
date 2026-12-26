use super::*;

pub fn tls_application_data_records_complete(mut input: &[u8]) -> bool {
    if input.is_empty() {
        return false;
    }
    while !input.is_empty() {
        if input.len() < TLS_RECORD_HEADER_LEN {
            return false;
        }
        if input[0] != 23 || input[1] != 3 || input[2] != 3 {
            return false;
        }
        let len = u16::from_be_bytes([input[3], input[4]]) as usize;
        let record_len = TLS_RECORD_HEADER_LEN + len;
        if input.len() < record_len {
            return false;
        }
        input = &input[record_len..];
    }
    true
}

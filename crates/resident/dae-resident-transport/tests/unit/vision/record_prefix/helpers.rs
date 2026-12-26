use super::*;

pub fn pop_complete_tls_record(pending: &mut Vec<u8>) -> Result<Option<(u8, Vec<u8>)>, String> {
    let Some((record_type, record_len)) = peek_complete_tls_record(pending)? else {
        return Ok(None);
    };
    let record = take_vec_prefix(pending, record_len);
    Ok(Some((record_type, record)))
}

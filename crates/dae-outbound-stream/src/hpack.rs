pub fn push_hpack_integer(out: &mut Vec<u8>, mut value: usize, prefix_bits: u8, first_mask: u8) {
    debug_assert!(prefix_bits <= 8);
    let prefix_max = (1_usize << prefix_bits) - 1;
    if value < prefix_max {
        out.push(first_mask | value as u8);
        return;
    }
    out.push(first_mask | prefix_max as u8);
    value -= prefix_max;
    while value >= 128 {
        out.push((value as u8 & 0x7f) | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

pub fn push_hpack_string(out: &mut Vec<u8>, value: &[u8]) {
    push_hpack_integer(out, value.len(), 7, 0);
    out.extend_from_slice(value);
}

#[cfg(test)]
#[path = "../tests/unit/hpack/tests.rs"]
mod tests;

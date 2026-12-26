pub fn vision_padding_block(
    payload: &[u8],
    command: u8,
    user_uuid: [u8; 16],
    uuid_sent: &mut bool,
    long_padding: bool,
) -> Vec<u8> {
    let mut out = Vec::new();
    let len = payload.len().min(u16::MAX as usize) as u16;
    append_vision_block(
        &mut out,
        len,
        command,
        user_uuid,
        uuid_sent,
        long_padding,
        |out| out.extend_from_slice(&payload[..usize::from(len)]),
    );
    out
}

/// Write one block into the caller's packet, including its optional UUID.
/// The body writer must append exactly `content_len` bytes.
pub fn append_vision_block(
    out: &mut Vec<u8>,
    content_len: u16,
    command: u8,
    user_uuid: [u8; 16],
    uuid_sent: &mut bool,
    long_padding: bool,
    body: impl FnOnce(&mut Vec<u8>),
) {
    let padding_len = vision_padding_len(usize::from(content_len), long_padding);
    out.reserve(
        if *uuid_sent { 0 } else { user_uuid.len() } + 5 + usize::from(content_len) + padding_len,
    );
    if !*uuid_sent {
        out.extend_from_slice(&user_uuid);
        *uuid_sent = true;
    }
    out.push(command);
    out.extend_from_slice(&content_len.to_be_bytes());
    out.extend_from_slice(&(padding_len as u16).to_be_bytes());
    let start = out.len();
    body(out);
    debug_assert_eq!(out.len() - start, usize::from(content_len));
    out.resize(out.len() + padding_len, 0);
}

pub fn vision_padding_len(content_len: usize, long_padding: bool) -> usize {
    if content_len < 900 && long_padding {
        900 - content_len + secure_random_range(500)
    } else {
        secure_random_range(256)
    }
}

fn secure_random_range(bound: usize) -> usize {
    debug_assert!(bound > 0);
    let limit = u64::MAX - (u64::MAX % bound as u64);
    loop {
        let mut bytes = [0_u8; 8];
        if getrandom::fill(&mut bytes).is_err() {
            // Entropy source failure: degrade to the process PRNG for
            // availability (weaker padding indistinguishability); see the
            // same trade-off in xhttp `random_index`.
            return fastrand::usize(..bound);
        }
        let value = u64::from_ne_bytes(bytes);
        if value < limit {
            return (value % bound as u64) as usize;
        }
    }
}

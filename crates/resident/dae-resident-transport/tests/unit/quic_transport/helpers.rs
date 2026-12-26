use super::*;

pub(super) fn salamander_obfuscate_packet_into(
    key: &[u8],
    payload: &[u8],
    salt: &[u8; HYSTERIA2_SALAMANDER_UDP_PACKET_OVERHEAD],
    out: &mut Vec<u8>,
) {
    out.clear();
    out.extend_from_slice(salt);
    out.extend_from_slice(payload);
    let hash = salamander_hash(key, salt);
    salamander_xor_in_place(&mut out[HYSTERIA2_SALAMANDER_UDP_PACKET_OVERHEAD..], &hash);
}

pub(super) fn salamander_obfuscate_packet(key: &[u8], payload: &[u8]) -> Vec<u8> {
    let mut salt = [0_u8; HYSTERIA2_SALAMANDER_UDP_PACKET_OVERHEAD];
    dae_resident_core::fill_wire_random(&mut salt).expect("test salt entropy");
    let mut out = Vec::with_capacity(HYSTERIA2_SALAMANDER_UDP_PACKET_OVERHEAD + payload.len());
    salamander_obfuscate_packet_into(key, payload, &salt, &mut out);
    out
}

pub(super) const TLS_ALERT_UNKNOWN_CA: u8 = 48;

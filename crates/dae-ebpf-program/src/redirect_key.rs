use core::ptr;

use crate::abi::{
    BpfRedirectKey, BpfTuplesKey, REDIRECT_TRACK_ABI_VERSION, param_redirect_generation,
};
use crate::packet;

#[inline(always)]
pub unsafe fn from_forward_tuple(tuple: *const BpfTuplesKey, key: *mut BpfRedirectKey) {
    unsafe {
        ptr::write(
            key,
            BpfRedirectKey {
                sip: (*tuple).sip,
                dip: (*tuple).dip,
                sport: (*tuple).sport,
                dport: (*tuple).dport,
                l4proto: (*tuple).l4proto,
                abi_version: REDIRECT_TRACK_ABI_VERSION,
                padding: [0; 2],
                generation: param_redirect_generation(),
            },
        );
    }
}

#[inline(always)]
pub fn from_return_packet(packet: &packet::ParsedPacket) -> BpfRedirectKey {
    BpfRedirectKey {
        sip: packet.dip,
        dip: packet.sip,
        sport: packet.dport,
        dport: packet.sport,
        l4proto: packet.l4proto,
        abi_version: REDIRECT_TRACK_ABI_VERSION,
        padding: [0; 2],
        generation: param_redirect_generation(),
    }
}

#[cfg(test)]
#[path = "../tests/unit/redirect_key/tests.rs"]
mod tests;

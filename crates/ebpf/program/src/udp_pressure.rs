//! Admission runs on misses only. No shared lock on established traffic.
//! A reservation precedes publication, so a racing expiry can safely debit it.
use crate::{abi::BpfUdpPressure, helpers, maps};
use core::ptr;

pub(super) const DIRECTION: u32 = 0;
pub(super) const REPLY: u32 = 1;
const RESERVE: i64 = 1;
const DNS: i64 = 2;
pub(super) const REJECTED: i64 = 5;
pub(super) const EXPIRED: i64 = 3;
pub(super) const ABANDONED: i64 = 4;

#[inline(always)]
pub(super) fn reserve(row: u32, port: u16) -> bool {
    account(row, if port == 53u16.to_be() { DNS } else { RESERVE })
}

// Each reservation is completed by its NOEXIST return code, including zero.
// Only successful deletions release an established entry.
#[inline(never)]
pub(super) fn account(row: u32, event: i64) -> bool {
    unsafe {
        let p = helpers::bpf_map_lookup_elem(maps::udp_pressure_ptr(), ptr::addr_of!(row).cast())
            .cast::<BpfUdpPressure>();
        if p.is_null() {
            return true;
        }
        helpers::locked(ptr::addr_of_mut!((*p).lock), || {
            if event == RESERVE || event == DNS {
                let capacity = (*p).capacity;
                let used = (*p).charged;
                // Leave 1/256 of the configured profile for new DNS flows.
                // A zero limit is possible with a legacy external loader.
                if event == RESERVE && used >= capacity - (capacity >> 8) && capacity != 0 {
                    return false;
                }
                (*p).charged = used + 1;
                (*p).pending += 1;
                return true;
            }
            if event == REJECTED {
                // The caller rechecked the map and found no existing flow.
                (*p).reserved_rejects += 1;
                return true;
            }
            if event <= 0 {
                (*p).pending = (*p).pending.saturating_sub(1);
            }
            if event == 0 {
                (*p).peak = (*p).peak.max((*p).occupied() as u64);
            } else {
                (*p).charged = (*p).charged.saturating_sub(1);
                match event {
                    EXPIRED => (*p).expired += 1,
                    ABANDONED => (*p).abandoned += 1,
                    -7 => (*p).full += 1,       // E2BIG
                    -12 => (*p).no_memory += 1, // ENOMEM
                    -17 => {}                   // EEXIST
                    _ => (*p).other_errors += 1,
                }
            }
            true
        })
    }
}

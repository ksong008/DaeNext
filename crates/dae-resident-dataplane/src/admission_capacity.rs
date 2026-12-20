use std::fs;
use std::mem::MaybeUninit;
use std::sync::atomic::{AtomicU64, Ordering};

use dae_resident_core::{
    ResidentMemoryHeadroom, ResidentUdpSessionAdmission, TcpAdmissionMemoryPressure,
    UDP_DIRECT_SESSION_RESERVATION_BYTES,
};

use crate::tcp::ResidentTcpAdmission;

// A direct TCP flow normally uses two sockets. Leave room for connection races
// and transport setup. UDP can need an upstream and a separate reply socket.
const TCP_FDS_PER_FLOW: usize = 4;
const UDP_FDS_PER_SESSION: usize = 2;
const HEADROOM_SHARES: usize = 16;

pub(crate) struct ResidentAdmissionCapacity {
    last_udp_rejected: AtomicU64,
}

pub(crate) struct ResidentAdmissionSample {
    tcp: Option<usize>,
    udp: Option<usize>,
    tcp_pressure: TcpAdmissionMemoryPressure,
    tcp_complete: bool,
    udp_complete: bool,
    udp_memory: Option<(u64, u64)>,
    udp_cgroup_pressure: Option<bool>,
}

impl ResidentAdmissionCapacity {
    pub(crate) fn new() -> Self {
        Self {
            last_udp_rejected: AtomicU64::new(0),
        }
    }

    pub(crate) fn sample(
        &self,
        tcp: &ResidentTcpAdmission,
        udp: &ResidentUdpSessionAdmission,
    ) -> ResidentAdmissionSample {
        // Read reservations before OS occupancy. At worst a newly accepted flow
        // consumes some of this sample's headroom before the next tick.
        let (tcp_used, tcp_waiting) = tcp.demand();
        let udp_used = udp.current();
        let udp_admitted_bytes = udp.admitted_bytes();
        let rejected = udp.rejected();
        let last_rejected = self.last_udp_rejected.swap(rejected, Ordering::Relaxed);
        let udp_rejected = udp.configured_limit().is_none() && rejected != last_rejected;
        let tcp_share = tcp_headroom_share(tcp_used, udp_used, tcp_waiting, udp_rejected);
        let fds = fd_headroom();
        let headroom = ResidentMemoryHeadroom::sample();
        let memory = headroom
            .udp_available_bytes
            .map(|bytes| usize::try_from(bytes).unwrap_or(usize::MAX));
        ResidentAdmissionSample {
            tcp: admission_ceiling(tcp_used, fds, None, TCP_FDS_PER_FLOW, tcp_share),
            udp: admission_ceiling(
                udp_used,
                fds,
                memory.map(|bytes| (bytes, UDP_DIRECT_SESSION_RESERVATION_BYTES)),
                UDP_FDS_PER_SESSION,
                HEADROOM_SHARES - tcp_share,
            ),
            tcp_pressure: headroom.tcp_pressure,
            tcp_complete: fds.is_some() && headroom.tcp_complete,
            udp_complete: fds.is_some() && memory.is_some(),
            udp_memory: headroom.udp_available_bytes.map(|bytes| {
                (
                    udp_admitted_bytes,
                    share_of_headroom(bytes, HEADROOM_SHARES - tcp_share),
                )
            }),
            udp_cgroup_pressure: headroom.udp_cgroup_pressure,
        }
    }
}

impl ResidentAdmissionSample {
    pub(crate) fn unavailable() -> Self {
        Self {
            tcp: None,
            udp: None,
            tcp_pressure: TcpAdmissionMemoryPressure::Hold,
            tcp_complete: false,
            udp_complete: false,
            udp_memory: None,
            udp_cgroup_pressure: None,
        }
    }

    pub(crate) fn apply(
        self,
        tcp: &ResidentTcpAdmission,
        udp: &ResidentUdpSessionAdmission,
        pressure: bool,
    ) {
        tcp.refresh_automatic_limit(self.tcp, self.tcp_complete, self.tcp_pressure);
        udp.set_memory_pressure(pressure);
        udp.refresh_sample(
            self.udp,
            self.udp_complete,
            self.udp_memory,
            self.udp_cgroup_pressure,
        );
    }
}

fn share_of_headroom(available: u64, share: usize) -> u64 {
    ((available as u128 * share as u128) / HEADROOM_SHARES as u128) as u64
}

// UDP cannot wait in a listen backlog, so keep a quarter of headroom available
// for new sessions. TCP retains one sixteenth. Give a contending protocol at
// least half of the next sample's headroom.
fn tcp_headroom_share(
    tcp_used: usize,
    udp_used: usize,
    tcp_waiting: bool,
    udp_rejected: bool,
) -> usize {
    let half = HEADROOM_SHARES / 2;
    if tcp_waiting && udp_rejected || tcp_used == 0 && udp_used == 0 {
        return half;
    }

    let total = tcp_used as u128 + udp_used as u128;
    let share = ((HEADROOM_SHARES as u128 * tcp_used as u128 + total / 2) / total) as usize;
    let minimum = if tcp_waiting { half } else { 1 };
    let maximum = if udp_rejected {
        half
    } else {
        HEADROOM_SHARES - HEADROOM_SHARES / 4
    };
    share.clamp(minimum, maximum)
}

fn admission_ceiling(
    used: usize,
    fds: Option<usize>,
    memory: Option<(usize, usize)>,
    fds_per_flow: usize,
    share: usize,
) -> Option<usize> {
    let portion = |available: usize| share_of_headroom(available as u64, share) as usize;
    fds.map(|available| portion(available) / fds_per_flow)
        .into_iter()
        .chain(memory.map(|(available, bytes_per_flow)| portion(available) / bytes_per_flow))
        .min()
        .map(|extra| {
            if extra == 0 {
                0
            } else {
                used.saturating_add(extra)
            }
        })
}

fn fd_headroom() -> Option<usize> {
    let mut limit = MaybeUninit::<libc::rlimit>::uninit();
    // SAFETY: getrlimit initializes the structure on success.
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, limit.as_mut_ptr()) } != 0 {
        return None;
    }
    // SAFETY: getrlimit returned success.
    let soft = unsafe { limit.assume_init() }.rlim_cur;
    let soft = usize::try_from(soft).unwrap_or(usize::MAX);
    let fd_path = "/proc/self/fd";
    // Linux exposes the live count as directory size on newer kernels.
    let open = match fs::metadata(fd_path).ok().map(|metadata| metadata.len()) {
        Some(count) if count != 0 => usize::try_from(count).ok()?,
        _ => fs::read_dir(fd_path)
            .ok()?
            .try_fold(0usize, |count, entry| entry.map(|_| count + 1))
            .ok()?
            .saturating_sub(1),
    };
    let reserve = (soft / 8).clamp(16, 256);
    Some(soft.saturating_sub(open).saturating_sub(reserve))
}

#[cfg(test)]
#[path = "../tests/unit/admission_capacity/tests.rs"]
mod tests;
